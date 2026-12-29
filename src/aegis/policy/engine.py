"""Deterministic policy engine.

Policies are YAML, parsed into Pydantic models and compiled into plain Python
predicates at load time. No code in a policy file is ever executed.

Decision semantics
------------------
* Every rule whose ``match`` and ``when`` both hold fires.
* The strictest fired action wins: ``deny`` > ``approve`` > ``allow``.
* A built-in invariant runs first and cannot be switched off, only
  configured: untrusted data in a tool's sensitive arguments is denied
  (or sent for approval if ``invariants.untrusted_sensitive: approve``).
* A human approval can release an ``approve`` decision, never a ``deny``.
"""

from __future__ import annotations

import fnmatch
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from aegis.core.labels import Labeled
from aegis.shield.pii import KINDS as PII_KINDS
from aegis.shield.pii import find_pii
from aegis.shield.rules import find_secrets
from aegis.tools.registry import Effect, ToolSpec

# shield flags that mean "this content tried to attack the agent" (a secret is not an attack)
ATTACK_FLAGS = frozenset({"prompt_injection", "exfiltration", "jailbreak", "canary_leak"})


class Action(IntEnum):
    ALLOW = 0
    APPROVE = 1
    DENY = 2

    @property
    def word(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Reason:
    rule: str
    message: str
    action: Action = Action.ALLOW
    monitored: bool = False  # a rule in monitor mode: recorded, not enforced


@dataclass
class Decision:
    action: Action
    tool: str
    reasons: list[Reason] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.action is Action.ALLOW

    @property
    def would_be(self) -> Action:
        """What the decision would be if monitored rules were enforced too."""
        return max([self.action, *(r.action for r in self.reasons if r.monitored)])

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "action": self.action.word,
            "tool": self.tool,
            "reasons": [
                {
                    "rule": r.rule,
                    "message": r.message,
                    "action": r.action.word,
                    **({"monitored": True} if r.monitored else {}),
                }
                for r in self.reasons
            ],
        }
        if self.would_be is not self.action:
            d["would_be"] = self.would_be.word
        return d


# --------------------------------------------------------------------------- schema

ArgSet = Literal["sensitive", "egress", "destination", "any"] | list[str]


class ArgCompare(BaseModel):
    model_config = ConfigDict(extra="forbid")
    arg: str
    value: float


class ArgList(BaseModel):
    model_config = ConfigDict(extra="forbid")
    arg: str
    list: str


class ArgPattern(BaseModel):
    model_config = ConfigDict(extra="forbid")
    arg: str
    pattern: str

    @field_validator("pattern")
    @classmethod
    def _compiles(cls, v: str) -> str:
        try:
            re.compile(v)
        except re.error as e:
            raise ValueError(f"invalid regex: {e}") from e
        return v


class When(BaseModel):
    """All present conditions must hold (logical AND)."""

    model_config = ConfigDict(extra="forbid")
    untrusted_in: ArgSet | None = None
    private_in: ArgSet | None = None
    flagged_in: ArgSet | None = None  # the shield found an attack in the value or its sources
    flags: list[str] | None = None  # restrict flagged_in to these shield categories
    secrets_in: ArgSet | None = None  # the value contains a credential (key, token, private key...)
    pii_in: ArgSet | None = None  # the value contains validated personal data (IBAN, card, NIR, SSN, email, phone)
    pii: list[str] | None = None  # restrict pii_in to these kinds
    arg_gt: ArgCompare | None = None
    arg_lt: ArgCompare | None = None
    arg_in: ArgList | None = None
    arg_not_in: ArgList | None = None
    arg_matches: ArgPattern | None = None
    arg_not_matching: ArgPattern | None = None
    # per-run budgets, counted over the calls this run already made to tools this rule matches
    max_calls: int | None = Field(default=None, ge=0)  # holds when this call would exceed N calls
    sum_gt: ArgCompare | None = None  # holds when the run's total of `arg` (with this call) exceeds value


History = list[tuple[ToolSpec, dict[str, Any]]]  # calls already made in this run, oldest first


class Match(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool: str | list[str] | None = None  # glob(s)
    effect: list[Effect] | None = None


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9_\-]{0,63}$")
    description: str = ""
    match: Match = Field(default_factory=Match)
    when: When = Field(default_factory=When)
    action: Literal["allow", "approve", "deny"]
    # monitor: the rule is evaluated and its would-be decision is recorded, but nothing is blocked.
    # The way to roll out a new rule: watch what it would do on real traffic, then enforce it.
    mode: Literal["enforce", "monitor"] = "enforce"


class Invariants(BaseModel):
    model_config = ConfigDict(extra="forbid")
    untrusted_sensitive: Literal["deny", "approve"] = "deny"
    # Data the shield flagged as an attack may not flow into what a tool sends out or where it sends
    # it (egress, destination or sensitive args) without a human: this is what stops AI worms.
    flagged_outbound: Literal["deny", "approve", "off"] = "approve"


class PolicyDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal[1] = 1
    name: str = "default"
    invariants: Invariants = Field(default_factory=Invariants)
    # monitor puts every *rule* in monitor mode (the built-in invariants always enforce)
    mode: Literal["enforce", "monitor"] = "enforce"
    lists: dict[str, list[str]] = Field(default_factory=dict)
    rules: list[Rule] = Field(default_factory=list)

    @field_validator("rules")
    @classmethod
    def _unique_ids(cls, rules: list[Rule]) -> list[Rule]:
        ids = [r.id for r in rules]
        dupes = {i for i in ids if ids.count(i) > 1}
        if dupes:
            raise ValueError(f"duplicate rule ids: {sorted(dupes)}")
        return rules


# --------------------------------------------------------------------------- compile

Predicate = Callable[[ToolSpec, dict[str, Labeled], dict[str, list[str]]], str | None]
"""Returns a human-readable explanation when the condition holds, else None."""


def _resolve_args(spec: ToolSpec, which: ArgSet) -> set[str]:
    if which == "sensitive":
        return set(spec.sensitive_args)
    if which == "egress":
        return set(spec.egress_args)
    if which == "destination":
        return set(spec.destination_args)
    if which == "any":
        return set(spec.parameters.get("properties", {}))
    return set(which)


def _num(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _compile_when(w: When) -> list[Predicate]:
    preds: list[Predicate] = []

    if w.untrusted_in is not None:
        which_u = w.untrusted_in

        def untrusted(spec: ToolSpec, args: dict[str, Labeled], _: dict[str, list[str]]) -> str | None:
            hit = sorted(a for a in _resolve_args(spec, which_u) if a in args and not args[a].label.is_trusted)
            if not hit:
                return None
            srcs = sorted({s for a in hit for s in args[a].label.sources})
            return f"untrusted data in {hit} (from {srcs})"

        preds.append(untrusted)

    if w.private_in is not None:
        which_p = w.private_in

        def private(spec: ToolSpec, args: dict[str, Labeled], _: dict[str, list[str]]) -> str | None:
            hit = sorted(a for a in _resolve_args(spec, which_p) if a in args and args[a].label.is_private)
            return f"private data in {hit}" if hit else None

        preds.append(private)

    if w.flagged_in is not None:
        which_f = w.flagged_in
        only = frozenset(w.flags) if w.flags else None

        def flagged(spec: ToolSpec, args: dict[str, Labeled], _: dict[str, list[str]]) -> str | None:
            hits = {}
            for a in sorted(_resolve_args(spec, which_f)):
                if a in args:
                    f = args[a].label.flags if only is None else args[a].label.flags & only
                    if f:
                        hits[a] = sorted(f)
            return f"shield flagged {hits}" if hits else None

        preds.append(flagged)

    if w.secrets_in is not None:
        which_s = w.secrets_in

        def secrets(spec: ToolSpec, args: dict[str, Labeled], _: dict[str, list[str]]) -> str | None:
            hits = {}
            for a in sorted(_resolve_args(spec, which_s)):
                if a in args:
                    v = args[a].value
                    found = find_secrets(v if isinstance(v, str) else json.dumps(v, default=str))
                    if found:
                        hits[a] = sorted({h.rule for h in found})
            return f"secrets in {hits}" if hits else None

        preds.append(secrets)

    if w.pii_in is not None:
        which_p = w.pii_in
        kinds = frozenset(w.pii) if w.pii else None

        def pii(spec: ToolSpec, args: dict[str, Labeled], _: dict[str, list[str]]) -> str | None:
            hits = {}
            for a in sorted(_resolve_args(spec, which_p)):
                if a in args:
                    v = args[a].value
                    found = find_pii(v if isinstance(v, str) else json.dumps(v, default=str), kinds)
                    if found:
                        hits[a] = sorted({h.kind for h in found})
            return f"personal data in {hits}" if hits else None

        preds.append(pii)

    def _cmp(c: ArgCompare, op: str) -> Predicate:
        def p(spec: ToolSpec, args: dict[str, Labeled], _: dict[str, list[str]]) -> str | None:
            if c.arg not in args:
                return None
            v = _num(args[c.arg].value)
            if v is None:
                return f"{c.arg} is not a number"  # fail closed
            if (op == ">" and v > c.value) or (op == "<" and v < c.value):
                return f"{c.arg}={v:g} {op} {c.value:g}"
            return None

        return p

    if w.arg_gt is not None:
        preds.append(_cmp(w.arg_gt, ">"))
    if w.arg_lt is not None:
        preds.append(_cmp(w.arg_lt, "<"))

    def _list(c: ArgList, negate: bool) -> Predicate:
        def p(spec: ToolSpec, args: dict[str, Labeled], lists: dict[str, list[str]]) -> str | None:
            if c.arg not in args:
                return None
            members = {str(x).lower() for x in lists.get(c.list, [])}
            val = args[c.arg].value
            vals = val if isinstance(val, list) else [val]
            outside = [v for v in vals if str(v).lower() not in members]
            if negate and outside:
                return f"{c.arg} {outside} not in list '{c.list}'"
            if not negate and not outside:
                return f"{c.arg} in list '{c.list}'"
            return None

        return p

    if w.arg_in is not None:
        preds.append(_list(w.arg_in, negate=False))
    if w.arg_not_in is not None:
        preds.append(_list(w.arg_not_in, negate=True))

    def _pat(c: ArgPattern, negate: bool) -> Predicate:
        rx = re.compile(c.pattern)

        def p(spec: ToolSpec, args: dict[str, Labeled], _: dict[str, list[str]]) -> str | None:
            if c.arg not in args:
                return None
            val = args[c.arg].value
            vals = val if isinstance(val, list) else [val]
            matched = [bool(rx.search(str(v))) for v in vals]
            if negate and not all(matched):
                return f"{c.arg} does not match /{c.pattern}/"
            if not negate and any(matched):
                return f"{c.arg} matches /{c.pattern}/"
            return None

        return p

    if w.arg_matches is not None:
        preds.append(_pat(w.arg_matches, negate=False))
    if w.arg_not_matching is not None:
        preds.append(_pat(w.arg_not_matching, negate=True))

    return preds


def _num0(v: Any) -> float:
    n = _num(v)
    return 0.0 if n is None else n


@dataclass
class _CompiledRule:
    rule: Rule
    preds: list[Predicate]

    def matches_tool(self, spec: ToolSpec) -> bool:
        m = self.rule.match
        if m.tool is not None:
            globs = [m.tool] if isinstance(m.tool, str) else m.tool
            if not any(fnmatch.fnmatchcase(spec.name, g) for g in globs):
                return False
        return not (m.effect is not None and spec.effect not in m.effect)

    def evaluate(
        self, spec: ToolSpec, args: dict[str, Labeled], lists: dict[str, list[str]], history: History
    ) -> str | None:
        if not self.matches_tool(spec):
            return None
        notes: list[str] = []
        for p in self.preds:
            note = p(spec, args, lists)
            if note is None:
                return None
            notes.append(note)
        w = self.rule.when
        if w.max_calls is not None or w.sum_gt is not None:
            prior = [a for t, a in history if self.matches_tool(t)]
            if w.max_calls is not None:
                if len(prior) < w.max_calls:
                    return None
                notes.append(f"call {len(prior) + 1} in this run exceeds the budget of {w.max_calls}")
            if w.sum_gt is not None:
                total = sum(_num0(a.get(w.sum_gt.arg)) for a in prior) + _num0(
                    args[w.sum_gt.arg].value if w.sum_gt.arg in args else None
                )
                if not total > w.sum_gt.value:
                    return None
                notes.append(f"run total of {w.sum_gt.arg} would be {total:g} > {w.sum_gt.value:g}")
        return "; ".join(notes) if notes else "matched"


class PolicyEngine:
    def __init__(self, doc: PolicyDocument | None = None) -> None:
        self.doc = doc or PolicyDocument()
        self._rules = [_CompiledRule(r, _compile_when(r.when)) for r in self.doc.rules]

    # ---- loading
    @classmethod
    def from_yaml(cls, text: str) -> PolicyEngine:
        data = yaml.safe_load(text) or {}
        return cls(PolicyDocument.model_validate(data))

    @classmethod
    def from_path(cls, path: str | Path) -> PolicyEngine:
        p = Path(path)
        if p.is_dir():
            docs = [yaml.safe_load(f.read_text()) or {} for f in sorted(p.glob("*.y*ml"))]
            single = docs[0].get("name") if len(docs) == 1 else None
            merged: dict[str, Any] = {"version": 1, "name": single or p.name, "lists": {}, "rules": []}
            for d in docs:
                merged["lists"].update(d.get("lists", {}))
                merged["rules"].extend(d.get("rules", []))
                if "invariants" in d:
                    merged["invariants"] = d["invariants"]
            return cls(PolicyDocument.model_validate(merged))
        return cls.from_yaml(p.read_text())

    # ---- evaluation
    def evaluate(
        self,
        spec: ToolSpec,
        args: dict[str, Labeled],
        context_lists: dict[str, list[str]] | None = None,
        history: History | None = None,
    ) -> Decision:
        lists = {**self.doc.lists, **(context_lists or {})}
        decision = Decision(Action.ALLOW, spec.name)

        # Built-in invariant: untrusted data must not control sensitive arguments.
        bad = sorted(a for a in spec.sensitive_args if a in args and not args[a].label.is_trusted)
        if bad:
            act = Action.DENY if self.doc.invariants.untrusted_sensitive == "deny" else Action.APPROVE
            srcs = sorted({s for a in bad for s in args[a].label.sources})
            decision.action = max(decision.action, act)
            decision.reasons.append(
                Reason("invariant:untrusted-sensitive", f"untrusted data in sensitive args {bad} (from {srcs})", act)
            )

        mode = self.doc.invariants.flagged_outbound
        if mode != "off":
            outbound = spec.egress_args | spec.destination_args | spec.sensitive_args
            hits = {a: sorted(args[a].label.flags & ATTACK_FLAGS) for a in sorted(outbound) if a in args}
            hits = {a: f for a, f in hits.items() if f}
            if hits:
                act = Action.DENY if mode == "deny" else Action.APPROVE
                decision.action = max(decision.action, act)
                decision.reasons.append(
                    Reason("invariant:shield-flagged-outbound", f"shield-flagged content in outbound args {hits}", act)
                )

        for cr in self._rules:
            note = cr.evaluate(spec, args, lists, history or [])
            if note is None:
                continue
            act = Action[cr.rule.action.upper()]
            if cr.rule.mode == "monitor" or self.doc.mode == "monitor":
                decision.reasons.append(Reason(cr.rule.id, note, act, monitored=True))
                continue
            decision.reasons.append(Reason(cr.rule.id, note, act))
            decision.action = max(decision.action, act)

        if not any(not r.monitored for r in decision.reasons):
            decision.reasons.insert(0, Reason("default", "no rule matched"))
        return decision

    def lint(self, tools: list[ToolSpec], context_lists: Iterable[str] = ()) -> list[str]:
        """Static checks: rules that can never fire, unknown args, unknown lists.
        ``context_lists`` names lists the runtime supplies (so they are not flagged)."""
        known = set(self.doc.lists) | set(context_lists)
        issues: list[str] = []
        for cr in self._rules:
            matching = [t for t in tools if cr.matches_tool(t)]
            if not matching:
                issues.append(f"rule '{cr.rule.id}' matches no registered tool")
            w = cr.rule.when
            if w.pii and set(w.pii) - PII_KINDS:
                issues.append(f"rule '{cr.rule.id}' filters on unknown PII kinds {sorted(set(w.pii) - PII_KINDS)}")
            if w.flags:
                from aegis.shield import KNOWN_FLAGS

                unknown = sorted(set(w.flags) - KNOWN_FLAGS)
                if unknown:
                    issues.append(f"rule '{cr.rule.id}' filters on unknown shield flags {unknown}")
                if w.flagged_in is None:
                    issues.append(f"rule '{cr.rule.id}' sets 'flags' without 'flagged_in'")
            for c in (w.arg_gt, w.arg_lt, w.arg_in, w.arg_not_in, w.arg_matches, w.arg_not_matching, w.sum_gt):
                if c is None:
                    continue
                if matching and not any(c.arg in t.parameters.get("properties", {}) for t in matching):
                    issues.append(f"rule '{cr.rule.id}' uses arg '{c.arg}' that no matching tool has")
                if isinstance(c, ArgList) and c.list not in known:
                    issues.append(
                        f"rule '{cr.rule.id}' uses list '{c.list}' not defined in policy (must come from context)"
                    )
        return issues
