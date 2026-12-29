"""Policy impact simulator: replay what really happened against a candidate policy.

Every tool call Aegis decided on is in the event log with its arguments *and their provenance
labels*. Re-evaluating those calls under a new policy shows, before anything is deployed, which past
calls would now be blocked, sent to a human or let through: the same idea as Lakera's Policy Impact
Simulator and the "monitor first, then enforce" rollout that AI gateways recommend, but exact,
because the decision is re-computed by the same engine on the same labeled inputs.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from aegis.core.labels import Labeled
from aegis.policy.engine import PolicyEngine
from aegis.tools.registry import ToolError, ToolRegistry


@dataclass
class SimulationReport:
    evaluated: int = 0
    skipped: int = 0  # tool no longer registered, or an unreadable event
    unchanged: int = 0
    transitions: Counter[str] = field(default_factory=Counter)  # "allow->deny": n
    by_rule: Counter[str] = field(default_factory=Counter)  # rules that caused a change
    changes: list[dict[str, Any]] = field(default_factory=list)

    @property
    def stricter(self) -> int:
        return sum(n for k, n in self.transitions.items() if _rank(k.split("->")[1]) > _rank(k.split("->")[0]))

    @property
    def looser(self) -> int:
        return sum(n for k, n in self.transitions.items() if _rank(k.split("->")[1]) < _rank(k.split("->")[0]))

    def to_dict(self) -> dict[str, Any]:
        return {
            "evaluated": self.evaluated,
            "skipped": self.skipped,
            "unchanged": self.unchanged,
            "changed": sum(self.transitions.values()),
            "stricter": self.stricter,
            "looser": self.looser,
            "transitions": dict(self.transitions),
            "by_rule": dict(self.by_rule.most_common()),
            "changes": self.changes,
        }


def _rank(word: str) -> int:
    return {"allow": 0, "approve": 1, "deny": 2}.get(word, 0)


def simulate(
    events: list[tuple[str, dict[str, Any]]],
    candidate: PolicyEngine,
    registry: ToolRegistry,
    lists: dict[str, list[str]] | None = None,
    max_examples: int = 50,
) -> SimulationReport:
    """``events``: (run_id, recorded "policy" event) pairs, newest first."""
    rep = SimulationReport()
    for run_id, ev in events:
        try:
            spec = registry.get(ev["tool"])
            args = {k: Labeled.from_dict(v) for k, v in ev["args"].items()}
            old = ev["decision"]["action"]
        except (ToolError, KeyError, TypeError, ValueError):
            rep.skipped += 1
            continue
        d = candidate.evaluate(spec, args, lists)
        rep.evaluated += 1
        new = d.action.word
        if new == old:
            rep.unchanged += 1
            continue
        rep.transitions[f"{old}->{new}"] += 1
        old_rules = {r["rule"] for r in ev["decision"].get("reasons", []) if not r.get("monitored")}
        new_rules = {r.rule for r in d.reasons if not r.monitored and r.action.word != "allow"}
        cause = sorted(new_rules - old_rules) if _rank(new) > _rank(old) else sorted(old_rules - new_rules)
        for r in cause:
            rep.by_rule[r] += 1
        if len(rep.changes) < max_examples:
            rep.changes.append(
                {
                    "run_id": run_id,
                    "step": ev.get("step"),
                    "tool": spec.name,
                    "before": old,
                    "after": new,
                    "because": cause,
                    "at": ev.get("ts"),
                }
            )
    return rep
