"""Plan interpreter: runs a plan step by step with labels, policy checks and checkpoints."""

from __future__ import annotations

import inspect
import json
import logging
import time
from collections.abc import Awaitable, Callable
from typing import Any

from aegis.core.labels import USER, Label, Labeled, Sensitivity
from aegis.core.plan import Arg, ExtractStep, FormatStep, Literal_, Ref, ToolStep, render_template
from aegis.observability.metrics import Metrics
from aegis.observability.tracing import genai_attrs, span
from aegis.policy.engine import Action, PolicyEngine, Reason
from aegis.runtime.alignment import AlignmentCheck, needs_check
from aegis.runtime.executor import InDoubtError, ToolExecutor, idempotency_key
from aegis.runtime.quarantine import ExtractionError, QuarantinedReader
from aegis.runtime.state import Approval, ApprovalStatus, RunState, RunStatus, new_id
from aegis.shield import Shield, Verdict, text_of
from aegis.store.base import Store
from aegis.tools.integrity import ToolIntegrity
from aegis.tools.registry import ToolError, ToolRegistry, ToolSpec

log = logging.getLogger("aegis.interpreter")

ListsProvider = Callable[[str], Awaitable[dict[str, list[str]]] | dict[str, list[str]]]

MAX_EVENT_BYTES = 200_000


def _needs_redaction(raw: str, mode: str) -> bool:
    from aegis.shield.pii import find_pii
    from aegis.shield.rules import find_secrets

    return bool(find_secrets(raw)) or (mode == "secrets+pii" and bool(find_pii(raw)))


def _redact(v: Any, mode: str) -> tuple[Any, int]:
    from aegis.shield.pii import redact_pii
    from aegis.shield.rules import redact_secrets

    if isinstance(v, str):
        out, n = redact_secrets(v)
        if mode == "secrets+pii":
            out, m = redact_pii(out)
            n += m
        return out, n
    if isinstance(v, dict):
        total = 0
        d = {}
        for k, x in v.items():
            d[k], c = _redact(x, mode)
            total += c
        return d, total
    if isinstance(v, list):
        items = [_redact(x, mode) for x in v]
        return [x for x, _ in items], sum(c for _, c in items)
    return v, 0


FREE_TEXT_CHARS = 160  # extracted strings longer than this are free text, which keeps its flags


def _strings(v: Any) -> Any:
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for x in v.values():
            yield from _strings(x)
    elif isinstance(v, list):
        for x in v:
            yield from _strings(x)


_STOP = object()


class StepError(Exception):
    pass


class Interpreter:
    def __init__(
        self,
        registry: ToolRegistry,
        policy: PolicyEngine,
        executor: ToolExecutor,
        quarantine: QuarantinedReader,
        store: Store,
        metrics: Metrics | None = None,
        lists_provider: ListsProvider | None = None,
        shield: Shield | None = None,
        integrity: ToolIntegrity | None = None,
        alignment: AlignmentCheck | None = None,
        clear_clean_extractions: bool = False,
        redact: str = "secrets",
    ) -> None:
        self.redact = redact  # off | secrets | secrets+pii: what is masked in the stored event log
        self.shield = shield
        self.integrity = integrity
        self.alignment = alignment
        # off by default: a compromised reader can return an attacker's short value (an address, an
        # IBAN) that looks clean, so clearing flags re-opens the path the flags exist to close
        self.clear_clean_extractions = clear_clean_extractions
        self.registry = registry
        self.policy = policy
        self.executor = executor
        self.quarantine = quarantine
        self.store = store
        self.metrics = metrics or executor.metrics
        self.lists_provider = lists_provider

    # ------------------------------------------------------------------ public API
    async def start(self, state: RunState) -> RunState:
        if state.plan is None:
            raise ValueError("run has no plan")
        state.status = RunStatus.RUNNING
        await self.store.save_run(state)
        return await self._drive(state)

    async def resume(self, run_id: str) -> RunState:
        """Continue a run from its last checkpoint (after a crash or a restart)."""
        state = await self.store.get_run(run_id)
        if state is None:
            raise KeyError(run_id)
        if state.status is not RunStatus.RUNNING:
            return state
        await self.emit(state, "resume", next_step=state.next_step)
        return await self._drive(state)

    async def resolve_approval(self, approval_id: str, approved: bool, actor: str) -> RunState:
        appr = await self.store.get_approval(approval_id)
        if appr is None:
            raise KeyError(approval_id)
        if appr.status is not ApprovalStatus.PENDING:
            raise ValueError(f"approval {approval_id} is already {appr.status.value}")
        state = await self.store.get_run(appr.run_id)
        if state is None or state.pending_approval != approval_id:
            raise ValueError("run is not waiting for this approval")
        appr.status = ApprovalStatus.APPROVED if approved else ApprovalStatus.REJECTED
        appr.actor = actor
        appr.resolved_at = time.time()
        await self.store.save_approval(appr)
        await self.emit(state, "approval_resolved", step=appr.step_id, approved=approved, actor=actor)
        state.pending_approval = None
        if not approved:
            state.status = RunStatus.REJECTED
            state.error = f"{actor} rejected step {appr.step_id} ({appr.tool})"
            await self._finish(state)
            return state
        state.approved_steps.append(appr.step_id)
        state.status = RunStatus.RUNNING
        await self.store.save_run(state)
        return await self._drive(state)

    # ------------------------------------------------------------------ engine
    async def emit(self, state: RunState, type_: str, step: str | None = None, **data: Any) -> None:
        ev = {"ts": time.time(), "type": type_, "step": step, **data}
        raw = json.dumps(ev, default=str)
        if self.redact != "off" and _needs_redaction(raw, self.redact):
            # the event log is read by operators and kept for months: credentials (and, if asked,
            # personal data) a tool returned must not live on in it
            ev, n = _redact(ev, self.redact)
            ev["redacted"] = n
            self.metrics.redactions.inc(n)
            raw = json.dumps(ev, default=str)
        if len(raw) > MAX_EVENT_BYTES:
            ev = {"ts": ev["ts"], "type": type_, "step": step, "truncated": True, "size": len(raw)}
        await self.store.append_event(state.id, ev)

    async def _finish(self, state: RunState) -> None:
        await self.store.save_run(state)
        await self.emit(state, "status", status=state.status.value, error=state.error)
        self.metrics.runs.inc(status=state.status.value)

    async def _drive(self, state: RunState) -> RunState:
        assert state.plan is not None
        with span("aegis.run", **{"aegis.run_id": state.id, "aegis.tenant": state.tenant}):
            while state.next_step < len(state.plan.steps):
                step = state.plan.steps[state.next_step]
                t0 = time.perf_counter()
                try:
                    with span(f"aegis.step.{step.kind}", **{"aegis.step_id": step.id}):
                        outcome = await self._run_step(state, step)
                except (StepError, ToolError, ExtractionError) as e:
                    state.status = RunStatus.FAILED
                    state.error = f"step {step.id}: {e}"
                    await self._finish(state)
                    return state
                except Exception as e:  # dependency outage after retries, breaker open, etc.
                    log.exception("step failed", extra={"fields": {"run_id": state.id, "step": step.id}})
                    state.status = RunStatus.FAILED
                    state.error = f"step {step.id}: {type(e).__name__}: {e}"
                    await self._finish(state)
                    return state
                self.metrics.step_latency.observe(time.perf_counter() - t0, kind=step.kind)
                if outcome is _STOP:
                    return state
                state.values[step.id] = outcome
                state.next_step += 1
                await self.store.save_run(state)  # checkpoint after every step
            state.status = RunStatus.COMPLETED
            await self._finish(state)
            return state

    def _resolve(self, state: RunState, arg: Arg) -> Labeled:
        if isinstance(arg, Literal_):
            return Labeled(arg.value, USER)
        assert isinstance(arg, Ref)
        if arg.step not in state.values:
            raise StepError(f"reference to '{arg.step}', which has no value")
        try:
            return state.values[arg.step].get(arg.path)
        except (KeyError, IndexError) as e:
            raise StepError(f"bad reference '{arg.ref}': {e}") from e

    async def _lists(self, tenant: str) -> dict[str, list[str]]:
        if self.lists_provider is None:
            return {}
        out = self.lists_provider(tenant)
        if inspect.isawaitable(out):
            out = await out
        return dict(out)

    async def _run_step(self, state: RunState, step: ToolStep | ExtractStep | FormatStep) -> Any:
        if isinstance(step, ToolStep):
            return await self._tool_step(state, step)
        if isinstance(step, ExtractStep):
            return await self._extract_step(state, step)
        return await self._format_step(state, step)

    async def _tool_step(self, state: RunState, step: ToolStep) -> Any:
        spec = self.registry.get(step.tool)
        args = {k: self._resolve(state, a) for k, a in step.args.items()}
        raw = {k: v.value for k, v in args.items()}
        spec.validate_args(raw)

        t0 = time.perf_counter()
        decision = self.policy.evaluate(spec, args, await self._lists(state.tenant), self._history(state))
        held = self.integrity.held(spec.name) if self.integrity is not None else None
        if held:
            decision.action = Action.DENY
            decision.reasons.insert(0, Reason("invariant:tool-integrity", held, Action.DENY))
        if (
            self.alignment is not None
            and decision.action is Action.ALLOW
            and step.id not in state.approved_steps
            and needs_check(spec, args)
        ):
            al = await self.alignment.check(state.request, spec, args)
            await self.emit(state, "alignment", step=step.id, tool=spec.name, result=al.to_dict())
            self.metrics.alignment_checks.inc(
                outcome="failed" if al.failed else ("aligned" if al.aligned else "misaligned")
            )
            if not al.aligned:
                decision.action = Action.APPROVE
                decision.reasons.append(Reason("alignment-check", al.reason, Action.APPROVE))
        dt = time.perf_counter() - t0
        self.metrics.policy_latency.observe(dt)
        for r in decision.reasons:
            if r.monitored:
                self.metrics.policy_monitored.inc(tool=spec.name, action=r.action.word, rule=r.rule)
            else:
                self.metrics.policy_decisions.inc(tool=spec.name, action=r.action.word, rule=r.rule)
        await self.emit(
            state,
            "policy",
            step=step.id,
            tool=spec.name,
            args={k: v.to_dict() for k, v in args.items()},
            decision=decision.to_dict(),
            eval_us=round(dt * 1e6, 1),
        )

        if decision.action is Action.DENY:
            state.status = RunStatus.DENIED
            state.error = f"policy denied {spec.name} at step {step.id}: " + "; ".join(
                f"[{r.rule}] {r.message}" for r in decision.reasons if not r.monitored
            )
            await self._finish(state)
            return _STOP

        if decision.action is Action.APPROVE and step.id not in state.approved_steps:
            enforced = [r for r in decision.to_dict()["reasons"] if not r.get("monitored")]
            return await self._request_approval(state, step.id, spec.name, args, enforced)

        key = idempotency_key(state.id, step.id, spec.name, raw)
        force = f"{step.id}:in_doubt" in state.approved_steps
        try:
            res = await self.executor.execute(spec, raw, key, force_in_doubt=force)
        except InDoubtError as e:
            return await self._request_approval(
                state,
                f"{step.id}:in_doubt",
                spec.name,
                args,
                [{"rule": "runtime:in-doubt", "message": str(e) + "; approve to run it again"}],
            )
        source = f"operator:{spec.name}" if spec.output_trusted else f"tool:{spec.name}"
        label = Label(frozenset({source}), Sensitivity.PRIVATE if spec.output_private else Sensitivity.PUBLIC)
        await self.emit(
            state,
            "tool_result",
            step=step.id,
            tool=spec.name,
            result=res.value,
            attempts=res.attempts,
            cached=res.cached,
            latency_ms=round(res.latency_ms, 2),
        )
        if self.shield is not None and not spec.output_trusted:
            verdict = await self.shield_scan(text_of(res.value), "content")
            if verdict.flags:
                label = label.flagged(*verdict.flags)
            if verdict.action != "allow":
                await self.emit(state, "shield", step=step.id, tool=spec.name, verdict=verdict.to_dict())
        return Labeled(res.value, label)

    async def _reassess_flags(self, state: RunState, step_id: str, value: Labeled) -> Labeled:
        """A reader's output inherits the flags of its document. When the output is short, structured
        data that is itself clean (an amount, a date, a name), the attack did not travel with it, so
        the inherited flags are dropped (the value stays *untrusted*). Long free text keeps them: it
        is how a self-replicating prompt would ride along, even rephrased."""
        lab = value.label
        if self.shield is None or not lab.flags or "canary_leak" in lab.flags:
            return value
        strings = list(_strings(value.value))
        if any(len(s) > FREE_TEXT_CHARS for s in strings):
            return value
        verdict = await self.shield_scan(text_of(value.value), "content")
        if verdict.flags:
            return Labeled(value.value, lab.flagged(*verdict.flags))
        await self.emit(
            state, "shield", step=step_id, tool="quarantine", cleared=sorted(lab.flags), verdict=verdict.to_dict()
        )
        return Labeled(value.value, Label(lab.sources, lab.sensitivity))

    def _history(self, state: RunState) -> list[tuple[ToolSpec, dict[str, Any]]]:
        """Tool calls this run already made (every tool step before the current one ran: a denied
        step ends the run). Budgets in the policy count over these."""
        if state.plan is None:
            return []
        out: list[tuple[ToolSpec, dict[str, Any]]] = []
        for s in state.plan.steps[: state.next_step]:
            if isinstance(s, ToolStep) and s.id in state.values:
                try:
                    spec = self.registry.get(s.tool)
                    out.append((spec, {k: self._resolve(state, a).value for k, a in s.args.items()}))
                except Exception:  # noqa: BLE001,S112 - a step whose inputs can't be resolved isn't counted
                    continue
        return out

    async def shield_scan(self, text: str, side: str) -> Verdict:
        assert self.shield is not None
        v = await self.shield.ascan(text, side)  # type: ignore[arg-type]
        self.metrics.shield_latency.observe(v.latency_ms / 1000, side=side)
        top = v.top
        self.metrics.shield_verdicts.inc(side=side, action=v.action, category=top.name if top else "none")
        if v.escalated:
            self.metrics.shield_escalations.inc()
        return v

    async def _request_approval(
        self, state: RunState, step_key: str, tool: str, args: dict[str, Labeled], reasons: list[dict[str, str]]
    ) -> Any:
        appr = Approval(
            id=new_id("apr"),
            run_id=state.id,
            step_id=step_key,
            tool=tool,
            args={k: v.to_dict() for k, v in args.items()},
            reasons=reasons,
            tenant=state.tenant,
        )
        await self.store.save_approval(appr)
        state.status = RunStatus.AWAITING_APPROVAL
        state.pending_approval = appr.id
        await self.store.save_run(state)
        await self.emit(state, "approval_requested", step=step_key, approval_id=appr.id, tool=tool, reasons=reasons)
        return _STOP

    async def _extract_step(self, state: RunState, step: ExtractStep) -> Labeled:
        source = self._resolve(state, step.source)
        value, resp = await self.quarantine.extract(step.id, source, step.instruction, step.output_schema)
        self.metrics.llm_calls.inc(purpose="quarantine", provider=resp.provider)
        self.metrics.llm_tokens.inc(resp.input_tokens, purpose="quarantine", direction="input")
        self.metrics.llm_tokens.inc(resp.output_tokens, purpose="quarantine", direction="output")
        with span(
            "gen_ai.quarantine",
            **genai_attrs("quarantine", resp.provider, resp.model, resp.input_tokens, resp.output_tokens),
        ):
            pass
        await self.emit(
            state,
            "extract",
            step=step.id,
            raw=resp.text,
            output=value.to_dict(),
            provider=resp.provider,
            model=resp.model,
        )
        if self.clear_clean_extractions:
            value = await self._reassess_flags(state, step.id, value)
        if "canary_leak" in value.label.flags and "canary_leak" not in source.label.flags:
            await self.emit(
                state,
                "shield",
                step=step.id,
                tool="quarantine",
                verdict={
                    "action": "flag",
                    "side": "output",
                    "categories": [
                        {"name": "canary_leak", "score": 1.0, "source": "rule:reader_canary", "view": "text"}
                    ],
                },
            )
        return value

    async def _format_step(self, state: RunState, step: FormatStep) -> Labeled:
        parts: dict[str, str] = {}
        labels = [USER]
        for r in step.refs():
            v = self._resolve(state, r)
            parts[r.ref] = v.value if isinstance(v.value, str) else json.dumps(v.value, default=str)
            labels.append(v.label)
        text = render_template(step.template, parts)
        return Labeled(text, Label.join_all(labels))
