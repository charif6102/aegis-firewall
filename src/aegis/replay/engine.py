"""Replay a recorded run with recorded tool and model outputs.

Uses:
* "What if": would yesterday's runs be blocked under the new policy?
* Regression tests: export a run (e.g. a production incident) as a JSON fixture
  and assert the policy decisions in CI forever after.
"""

from __future__ import annotations

import copy
import json
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aegis.core.plan import Plan
from aegis.policy.engine import PolicyEngine
from aegis.providers.simulator import RecordedProvider
from aegis.runtime.executor import ToolExecutor
from aegis.runtime.interpreter import Interpreter
from aegis.runtime.quarantine import QuarantinedReader
from aegis.runtime.reliability import RetryPolicy
from aegis.runtime.state import RunState, RunStatus, new_id
from aegis.store.base import Store
from aegis.store.sqlite import SQLiteStore
from aegis.tools.registry import ToolError, ToolRegistry


@dataclass
class Fixture:
    request: str
    plan: dict[str, Any]
    tool_results: dict[str, list[Any]]  # tool name -> results in call order
    extractions: list[str]  # raw quarantined-model outputs in order
    decisions: list[dict[str, Any]]  # expected [{"step","tool","action"}]
    lists: dict[str, list[str]] = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(self.__dict__, indent=1, default=str)

    @classmethod
    def from_json(cls, text: str) -> Fixture:
        return cls(**json.loads(text))


def fixture_from_events(events: list[dict[str, Any]], lists: dict[str, list[str]] | None = None) -> Fixture:
    request, plan = "", None
    tools: dict[str, list[Any]] = defaultdict(list)
    extractions: list[str] = []
    decisions: list[dict[str, Any]] = []
    for e in events:
        t = e["type"]
        if t == "request":
            request = e["request"]
        elif t == "plan":
            plan = e["plan"]
        elif t == "tool_result":
            tools[e["tool"]].append(e["result"])
        elif t == "extract":
            extractions.append(e["raw"])
        elif t == "policy":
            decisions.append({"step": e["step"], "tool": e["tool"], "action": e["decision"]["action"]})
    if plan is None:
        raise ValueError("run has no recorded plan")
    return Fixture(request, plan, dict(tools), extractions, decisions, lists or {})


def _recorded_registry(base: ToolRegistry, results: dict[str, list[Any]]) -> ToolRegistry:
    queues = {k: list(v) for k, v in results.items()}
    reg = ToolRegistry()
    for spec in base.all():

        def fn(_name: str = spec.name, **_kw: Any) -> Any:
            q = queues.get(_name, [])
            if not q:
                raise ToolError(f"replay diverged: no recorded result left for {_name}")
            return q.pop(0)

        clone = copy.copy(spec)
        clone.fn = fn
        clone.max_retries = 0
        reg.register(clone)
    return reg


@dataclass
class ReplayResult:
    status: str
    decisions: list[dict[str, Any]]
    expected: list[dict[str, Any]]
    error: str | None = None

    @property
    def matches(self) -> bool:
        return self.decisions == self.expected

    def diff(self) -> list[dict[str, Any]]:
        out = []
        for i in range(max(len(self.decisions), len(self.expected))):
            a = self.expected[i] if i < len(self.expected) else None
            b = self.decisions[i] if i < len(self.decisions) else None
            if a != b:
                out.append({"index": i, "recorded": a, "replayed": b})
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "matches": self.matches,
            "decisions": self.decisions,
            "expected": self.expected,
            "diff": self.diff(),
            "error": self.error,
        }


async def replay(
    fixture: Fixture, registry: ToolRegistry, policy: PolicyEngine, auto_approve: bool = True
) -> ReplayResult:
    """Re-run a fixture against ``policy``. Approvals are auto-granted so the replay
    reaches every decision point (``auto_approve=False`` stops at the first one)."""
    store: Store = SQLiteStore(":memory:")
    await store.init()
    reg = _recorded_registry(registry, fixture.tool_results)
    interp = Interpreter(
        reg,
        policy,
        ToolExecutor(store, base_retry=RetryPolicy(max_retries=0, base_delay_s=0)),
        QuarantinedReader(RecordedProvider({"quarantine": fixture.extractions})),
        store,
        lists_provider=lambda _t: fixture.lists,
    )
    state = RunState(id=new_id("replay"), request=fixture.request, plan=Plan.model_validate(fixture.plan))
    state = await interp.start(state)
    while state.status is RunStatus.AWAITING_APPROVAL and auto_approve and state.pending_approval:
        # a recorded run that is still waiting at this approval (or was rejected there) has no results
        # beyond it: going on would "diverge" on outputs that were never recorded
        so_far = sum(1 for e in await store.get_events(state.id) if e["type"] == "policy")
        if so_far >= len(fixture.decisions):
            break
        state = await interp.resolve_approval(state.pending_approval, True, "replay")
    events = await store.get_events(state.id)
    await store.close()
    got = [
        {"step": e["step"], "tool": e["tool"], "action": e["decision"]["action"]}
        for e in events
        if e["type"] == "policy"
    ]
    return ReplayResult(state.status.value, got, fixture.decisions, state.error)


async def replay_run(
    store: Store,
    run_id: str,
    registry: ToolRegistry,
    policy: PolicyEngine,
    lists: dict[str, list[str]] | None = None,
) -> ReplayResult:
    events = await store.get_events(run_id)
    if not events:
        raise KeyError(run_id)
    return await replay(fixture_from_events(events, lists), registry, policy)


def save_fixture(fixture: Fixture, path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(fixture.to_json())
    return p
