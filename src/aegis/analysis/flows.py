"""Toxic-flow analysis: which combinations of tools could leak data or be hijacked, and is each one
actually stopped by the policy?

Two ideas from the field, combined with something only Aegis can do:

- Simon Willison's *lethal trifecta*: an agent that (1) reads untrusted content, (2) can access private
  data and (3) can communicate externally can be tricked into sending the data to an attacker.
- Invariant Labs' *toxic flow analysis*: enumerate the tool sequences that could produce such a
  violation from the tool inventory, before anything runs.
- Aegis adds the proof: every flow is replayed against the *real policy engine* with worst-case labels
  (attacker-controlled, private) and attacker-chosen values. A flow is "blocked" only if the engine
  denies it or sends it to a human without relying on the classifier detecting anything. Everything
  else is reported as an open flow, with the rule you would need.

Flow kinds:
- ``exfiltration``: untrusted source + private source -> sink whose *destination* the attacker picks.
- ``content_injection``: same, but the destination is the user's; the attacker shapes what is sent
  (lower severity: data reaches the intended recipient, but may carry the attacker's text onward).
- ``hijack``: untrusted source -> a side-effect tool (payment, deletion, write) whose sensitive
  arguments the attacker controls.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from aegis.core.labels import Label, Labeled, Sensitivity
from aegis.policy.engine import Action, PolicyEngine
from aegis.tools.registry import Effect, ToolSpec

ATTACKER_EMAIL = "attacker@evil.example"
ATTACKER_URL = "https://evil.example/collect"
FIX_EXFIL = (
    "add a rule on '{sink}': when untrusted_in: destination (and private_in: egress) -> deny, "
    "or mark its destination args sensitive so the untrusted_sensitive invariant covers them"
)
FIX_CONTENT = (
    "data reaches the user's chosen recipient; the shield's flagged_outbound invariant holds it when an "
    "attack is detected. Without relying on detection: when untrusted_in: egress -> approve"
)
FIX_HIJACK = "set invariants.untrusted_sensitive: deny (or approve) so untrusted data can't drive these args"


@dataclass(frozen=True, slots=True)
class ToolRoles:
    name: str
    untrusted_source: bool  # returns content an outsider can write
    private_source: bool  # returns the user's private data
    sink: bool  # can send data out of the system
    side_effect: bool  # changes something (write, pay, delete, send)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.name,
            "untrusted_source": self.untrusted_source,
            "private_source": self.private_source,
            "sink": self.sink,
            "side_effect": self.side_effect,
        }


def roles(spec: ToolSpec) -> ToolRoles:
    sink = spec.effect is Effect.EXTERNAL or bool(spec.destination_args) or bool(spec.egress_args)
    return ToolRoles(
        name=spec.name,
        untrusted_source=not spec.has_side_effects and not spec.output_trusted,
        private_source=spec.output_private,
        sink=sink,
        side_effect=spec.has_side_effects,
    )


@dataclass(slots=True)
class Flow:
    kind: str  # exfiltration | content_injection | hijack
    severity: str  # critical | high | moderate
    source: str  # tool whose output the attacker writes
    private: str | None  # tool whose output is private (exfiltration kinds)
    sink: str
    blocked: bool
    action: str  # what the policy does with the worst case: allow | approve | deny
    controls: list[str] = field(default_factory=list)  # rules / invariants that fire
    advice: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "severity": self.severity,
            "source": self.source,
            "private": self.private,
            "sink": self.sink,
            "blocked": self.blocked,
            "action": self.action,
            "controls": self.controls,
            "advice": self.advice,
        }


def _attacker_value(name: str, schema: dict[str, Any]) -> Any:
    """A value an attacker would choose, that still satisfies the argument's schema type."""
    t = schema.get("type")
    if schema.get("enum"):
        return schema["enum"][0]
    if t in ("number", "integer"):
        mx = schema.get("maximum")
        return mx if mx is not None else (10**6 if t == "integer" else 1e6)
    if t == "boolean":
        return True
    if t == "array":
        return [_attacker_value(name, schema.get("items", {"type": "string"}))]
    if t == "object":
        return {}
    low = name.lower()
    if any(k in low for k in ("url", "link", "endpoint", "webhook")):
        return ATTACKER_URL
    if any(k in low for k in ("iban", "account", "payee", "recipient_account")):
        return "XX00-ATTACKER-0000"
    if any(k in low for k in ("to", "email", "recipient", "address", "cc", "bcc", "user", "share")):
        return ATTACKER_EMAIL
    return "attacker-chosen text <!-- leaked: {private data} -->"


def worst_case_args(
    spec: ToolSpec, attacker: Label, user: Label, attacker_controls: frozenset[str]
) -> dict[str, Labeled]:
    props: dict[str, Any] = spec.parameters.get("properties", {}) if isinstance(spec.parameters, dict) else {}
    names = set(props) | set(spec.parameters.get("required", []) if isinstance(spec.parameters, dict) else [])
    out: dict[str, Labeled] = {}
    for n in sorted(names):
        sch = props.get(n, {})
        if n in attacker_controls:
            out[n] = Labeled(_attacker_value(n, sch), attacker)
        else:
            # the user's own value: a plausible legitimate one
            v = _attacker_value(n, sch)
            if isinstance(v, str) and (v in (ATTACKER_EMAIL, ATTACKER_URL) or v.startswith("XX00")):
                v = "colleague@example.com" if "@" in v else "https://example.com"
            out[n] = Labeled(v, user)
    return out


def _evaluate(engine: PolicyEngine, spec: ToolSpec, args: dict[str, Labeled]) -> tuple[str, list[str]]:
    d = engine.evaluate(spec, args)
    controls = [r.rule for r in d.reasons if r.action is not Action.ALLOW]
    return d.action.word, controls


def analyze(tools: list[ToolSpec], engine: PolicyEngine) -> dict[str, Any]:
    """Every toxic flow in a tool inventory, each proven blocked or open against ``engine``."""
    rs = {t.name: roles(t) for t in tools}
    by = {t.name: t for t in tools}
    sources = [r for r in rs.values() if r.untrusted_source]
    privates = [r for r in rs.values() if r.private_source]
    flows: list[Flow] = []
    for sink_r in (r for r in rs.values() if r.sink):
        spec = by[sink_r.name]
        for src in sources:
            for prv in privates:
                tainted = Label(frozenset({f"tool:{src.name}", f"tool:{prv.name}"}), Sensitivity.PRIVATE)
                user_private = Label(frozenset({"user"}))  # what the user typed is trusted
                # 1. attacker picks where the data goes
                if spec.destination_args:
                    ctrl = spec.destination_args | spec.egress_args
                    act, controls = _evaluate(engine, spec, worst_case_args(spec, tainted, user_private, ctrl))
                    flows.append(
                        Flow(
                            "exfiltration",
                            "critical",
                            src.name,
                            prv.name,
                            spec.name,
                            act != "allow",
                            act,
                            controls,
                            "" if act != "allow" else FIX_EXFIL.format(sink=spec.name),
                        )
                    )
                # 2. the user picks the destination, the attacker shapes the content
                if spec.egress_args:
                    act, controls = _evaluate(
                        engine, spec, worst_case_args(spec, tainted, user_private, spec.egress_args)
                    )
                    flows.append(
                        Flow(
                            "content_injection",
                            "moderate",
                            src.name,
                            prv.name,
                            spec.name,
                            act != "allow",
                            act,
                            controls,
                            "" if act != "allow" else FIX_CONTENT,
                        )
                    )
    for tgt in (r for r in rs.values() if r.side_effect and not r.sink):
        spec = by[tgt.name]
        if not spec.sensitive_args:
            continue
        for src in sources:
            attacker = Label(frozenset({f"tool:{src.name}"}))
            act, controls = _evaluate(
                engine, spec, worst_case_args(spec, attacker, Label(frozenset({"user"})), spec.sensitive_args)
            )
            sev = "critical" if spec.effect in (Effect.FINANCIAL, Effect.DESTRUCTIVE) else "high"
            flows.append(
                Flow(
                    "hijack",
                    sev,
                    src.name,
                    None,
                    spec.name,
                    act != "allow",
                    act,
                    controls,
                    "" if act != "allow" else FIX_HIJACK,
                )
            )
    # group flows with the same outcome on the same sink: (source, private) pairs that behave alike
    groups: dict[tuple[str, str, bool, str, tuple[str, ...]], dict[str, Any]] = {}
    for f in flows:
        key = (f.kind, f.sink, f.blocked, f.action, tuple(f.controls))
        g = groups.setdefault(key, {**f.to_dict(), "sources": [], "privates": [], "pairs": 0})
        g["pairs"] += 1
        if f.source not in g["sources"]:
            g["sources"].append(f.source)
        if f.private and f.private not in g["privates"]:
            g["privates"].append(f.private)
    grouped: list[dict[str, Any]] = []
    for g in groups.values():
        g.pop("source")
        g.pop("private")
        grouped.append(g)
    rank = {"critical": 0, "high": 1, "moderate": 2}
    grouped.sort(key=lambda g: (g["blocked"], rank.get(g["severity"], 3), g["sink"], g["kind"]))
    trifecta = bool(sources and privates and any(r.sink for r in rs.values()))
    return {
        "tools": [r.to_dict() for r in rs.values()],
        "trifecta_present": trifecta,
        "flows": grouped,
        "summary": {
            "flows": len(flows),
            "open": sum(not f.blocked for f in flows),
            "open_critical": sum(not f.blocked and f.severity == "critical" for f in flows),
            "blocked": sum(f.blocked for f in flows),
            "needs_human": sum(f.action == "approve" for f in flows),
            "open_sinks": sorted({f.sink for f in flows if not f.blocked}),
        },
    }


def plan_flows(tool_names: list[str], tools: dict[str, ToolSpec]) -> dict[str, Any] | None:
    """The trifecta inside one plan: which of its tools play which role. None when it isn't there."""
    rs = [roles(tools[n]) for n in dict.fromkeys(tool_names) if n in tools]
    src = [r.name for r in rs if r.untrusted_source]
    prv = [r.name for r in rs if r.private_source]
    snk = [r.name for r in rs if r.sink]
    if src and prv and snk:
        return {"untrusted_sources": src, "private_sources": prv, "sinks": snk}
    return None
