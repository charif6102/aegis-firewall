"""The Aegis facade: plan a request, run it safely, resume it, approve it."""

from __future__ import annotations

from aegis.core.plan import Plan
from aegis.observability.metrics import Metrics
from aegis.policy.engine import PolicyEngine
from aegis.providers.base import Provider
from aegis.runtime.executor import ToolExecutor
from aegis.runtime.interpreter import Interpreter, ListsProvider
from aegis.runtime.planner import Planner, PlanningError
from aegis.runtime.quarantine import QuarantinedReader
from aegis.runtime.reliability import BreakerRegistry, RetryPolicy
from aegis.runtime.state import RunState, RunStatus, new_id
from aegis.store.base import Store
from aegis.tools.registry import ToolRegistry


class Aegis:
    def __init__(
        self,
        registry: ToolRegistry,
        policy: PolicyEngine,
        store: Store,
        planner_provider: Provider,
        quarantine_provider: Provider | None = None,
        metrics: Metrics | None = None,
        lists_provider: ListsProvider | None = None,
        retry: RetryPolicy | None = None,
        breakers: BreakerRegistry | None = None,
    ) -> None:
        self.registry = registry
        self.policy = policy
        self.store = store
        self.metrics = metrics or Metrics()
        self.planner = Planner(planner_provider, registry)
        self.executor = ToolExecutor(store, self.metrics, breakers or BreakerRegistry(), retry)
        self.interpreter = Interpreter(
            registry,
            policy,
            self.executor,
            QuarantinedReader(quarantine_provider or planner_provider),
            store,
            self.metrics,
            lists_provider,
        )

    async def run(
        self, request: str, tenant: str = "default", plan: Plan | None = None, run_id: str | None = None
    ) -> RunState:
        state = RunState(id=run_id or new_id("run"), request=request, tenant=tenant)
        await self.store.save_run(state)
        await self.interpreter.emit(state, "request", request=request, tenant=tenant)
        if plan is None:
            try:
                plan, raw = await self.planner.plan(request)
            except PlanningError as e:
                state.status = RunStatus.FAILED
                state.error = str(e)
                await self.store.save_run(state)
                await self.interpreter.emit(state, "status", status="failed", error=str(e))
                self.metrics.runs.inc(status="failed")
                return state
            self.metrics.llm_calls.inc(
                len(raw),
                purpose="planner",
                provider=getattr(self.planner.provider, "last_used", None) or self.planner.provider.name,
            )
            await self.interpreter.emit(state, "plan", plan=plan.model_dump(mode="json"), raw=raw)
        else:
            await self.interpreter.emit(state, "plan", plan=plan.model_dump(mode="json"), raw=[], supplied=True)
        state.plan = plan
        return await self.interpreter.start(state)

    async def resume(self, run_id: str) -> RunState:
        return await self.interpreter.resume(run_id)

    async def decide(self, approval_id: str, approved: bool, actor: str) -> RunState:
        return await self.interpreter.resolve_approval(approval_id, approved, actor)
