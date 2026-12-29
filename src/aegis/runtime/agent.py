"""The Aegis facade: plan a request, run it safely, resume it, approve it."""

from __future__ import annotations

from aegis.core.plan import Plan, ToolStep
from aegis.observability.metrics import Metrics
from aegis.policy.engine import PolicyEngine
from aegis.providers.base import Provider
from aegis.runtime.alignment import AlignmentCheck
from aegis.runtime.executor import ToolExecutor
from aegis.runtime.interpreter import Interpreter, ListsProvider
from aegis.runtime.planner import Planner, PlanningError
from aegis.runtime.quarantine import QuarantinedReader
from aegis.runtime.reliability import BreakerRegistry, RetryPolicy
from aegis.runtime.state import RunState, RunStatus, new_id
from aegis.runtime.worker import LeaseLost, lease_keeper, owner_id
from aegis.shield import Shield
from aegis.store.base import Store
from aegis.tools.integrity import ToolIntegrity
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
        lease_s: float = 30.0,
        shield: Shield | None = None,
        integrity: ToolIntegrity | None = None,
        redact_events: str = "secrets",
        alignment: AlignmentCheck | None = None,
    ) -> None:
        self.shield = shield
        self.integrity = integrity
        self.owner = owner_id()  # this process, as a lease holder
        self.lease_s = lease_s
        self.registry = registry
        self.policy = policy
        self.store = store
        self.metrics = metrics or Metrics()
        self.planner = Planner(planner_provider, registry, visible=integrity.visible if integrity else None)
        self.executor = ToolExecutor(store, self.metrics, breakers or BreakerRegistry(), retry)
        self.interpreter = Interpreter(
            registry,
            policy,
            self.executor,
            QuarantinedReader(quarantine_provider or planner_provider),
            store,
            self.metrics,
            lists_provider,
            shield,
            integrity,
            alignment=alignment,
            redact=redact_events,
        )

    async def run(
        self, request: str, tenant: str = "default", plan: Plan | None = None, run_id: str | None = None
    ) -> RunState:
        """Run to the next stop (completed, denied, failed or waiting for approval) in this process."""
        return await self.submit(request, tenant, plan, run_id, wait=True)

    async def submit(
        self,
        request: str,
        tenant: str = "default",
        plan: Plan | None = None,
        run_id: str | None = None,
        wait: bool = True,
    ) -> RunState:
        """wait=True: this process owns the run from its first instant (lease) and executes it.
        wait=False: the run is queued durably and any worker process picks it up."""
        state = self.new_run(request, tenant, plan, run_id)
        if not wait:
            await self.store.create_run(state, None, self.lease_s)
            return state
        await self.store.create_run(state, self.owner, self.lease_s)
        try:
            async with lease_keeper(self, state.id, self.owner, self.lease_s):
                return await self.execute(state)
        except LeaseLost:
            return await self.store.get_run(state.id) or state

    def new_run(
        self, request: str, tenant: str = "default", plan: Plan | None = None, run_id: str | None = None
    ) -> RunState:
        """A run that has not started: QUEUED, with the caller's plan if one was supplied."""
        return RunState(id=run_id or new_id("run"), request=request, tenant=tenant, status=RunStatus.QUEUED, plan=plan)

    async def execute(self, state: RunState) -> RunState:
        """Take a run created by ``new_run`` (or taken over from a dead owner) to its next stop.

        QUEUED: plan (unless a plan was supplied) and start. PLANNING: the owner died while the LLM
        was planning, so plan again. RUNNING: continue from the last checkpoint.
        """
        if state.status is RunStatus.RUNNING and state.plan is not None:
            return await self.interpreter.resume(state.id)
        supplied = state.plan is not None and state.status is RunStatus.QUEUED
        if state.status is RunStatus.QUEUED:
            await self.interpreter.emit(state, "request", request=state.request, tenant=state.tenant)
            if self.shield is not None:
                # the user's own request: a harmful one stops here, before any model or tool runs
                verdict = await self.interpreter.shield_scan(state.request, "request")
                if verdict.action != "allow":
                    await self.interpreter.emit(state, "shield", verdict=verdict.to_dict())
                if verdict.action == "block":
                    top = verdict.top
                    state.status = RunStatus.DENIED
                    state.error = f"shield blocked the request ({top.name if top else 'policy'})"
                    await self.interpreter._finish(state)
                    return state
        state.status = RunStatus.PLANNING
        await self.store.save_run(state)
        if supplied:
            assert state.plan is not None
            await self.interpreter.emit(state, "plan", plan=state.plan.model_dump(mode="json"), raw=[], supplied=True)
            await self._note_toxic_flow(state, state.plan)
            return await self.interpreter.start(state)
        try:
            plan, raw = await self.planner.plan(state.request)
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
        await self._note_toxic_flow(state, plan)
        state.plan = plan
        return await self.interpreter.start(state)

    async def _note_toxic_flow(self, state: RunState, plan: Plan) -> None:
        """The plan combines untrusted input, private data and a way out: say so in the run's log, so a
        reviewer sees why the following steps are watched closely (the policy still decides)."""
        from aegis.analysis.flows import plan_flows

        tools = {t.name: t for t in self.registry.all()}
        names = [s.tool for s in plan.steps if isinstance(s, ToolStep)]
        found = plan_flows(names, tools)
        if found:
            await self.interpreter.emit(state, "toxic_flow", **found)
            self.metrics.toxic_flow_plans.inc()

    async def resume(self, run_id: str) -> RunState:
        if not await self.store.acquire_lease(run_id, self.owner, self.lease_s):
            raise RunBusy(run_id)
        try:
            async with lease_keeper(self, run_id, self.owner, self.lease_s):
                return await self.interpreter.resume(run_id)
        except LeaseLost:
            return await self.store.get_run(run_id)  # type: ignore[return-value]

    async def decide(self, approval_id: str, approved: bool, actor: str) -> RunState:
        appr = await self.store.get_approval(approval_id)
        if appr is None:
            raise KeyError(approval_id)
        # take the run before touching it: a decision and a worker must never drive it at the same time
        if not await self.store.acquire_lease(appr.run_id, self.owner, self.lease_s):
            raise RunBusy(appr.run_id)
        try:
            async with lease_keeper(self, appr.run_id, self.owner, self.lease_s):
                return await self.interpreter.resolve_approval(approval_id, approved, actor)
        except LeaseLost:
            return await self.store.get_run(appr.run_id)  # type: ignore[return-value]


class RunBusy(ValueError):
    """Another process holds the run's lease right now."""
