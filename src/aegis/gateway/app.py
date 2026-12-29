"""HTTP gateway (ASGI). Run with ``aegis serve`` or ``uvicorn aegis.gateway.app:app``."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import math
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, MutableMapping
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response
from starlette.routing import Mount, Route
from starlette.types import ASGIApp, Receive, Scope, Send

from aegis import __version__
from aegis.core.labels import Label, Labeled, Sensitivity
from aegis.core.plan import Plan
from aegis.gateway.config import Settings, load_object
from aegis.gateway.mcp import CURRENT_TENANT
from aegis.gateway.ratelimit import RateLimiter, build_limiter
from aegis.observability.metrics import Metrics
from aegis.observability.tracing import configure_logging, configure_tracing
from aegis.policy.engine import PolicyEngine
from aegis.providers.base import FallbackProvider, Provider
from aegis.replay.engine import fixture_from_events, replay
from aegis.runtime.agent import Aegis, RunBusy
from aegis.runtime.alignment import AlignmentCheck
from aegis.runtime.state import ApprovalStatus, RunState, RunStatus
from aegis.runtime.worker import RunWorker
from aegis.shield import Shield
from aegis.shield.model import DEFAULT_PATH as SHIELD_MODEL_PATH
from aegis.store.base import Store, open_store
from aegis.tools.registry import ToolError, ToolRegistry

log = logging.getLogger("aegis.gateway")

PUBLIC_PATHS = {"/healthz", "/readyz"}
SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-frame-options", b"DENY"),
    (
        b"content-security-policy",
        b"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
        b"frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    ),
]


def _is_public(path: str) -> bool:
    return path in PUBLIC_PATHS


# --------------------------------------------------------------------------- request models
class RunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request: str = Field(min_length=1, max_length=20_000)
    plan: dict[str, Any] | None = None
    wait: bool = True


class DecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    approved: bool
    actor: str | None = Field(default=None, max_length=200)


class EvalArg(BaseModel):
    model_config = ConfigDict(extra="forbid")
    value: Any
    trusted: bool = True
    private: bool = False


class DemoInject(BaseModel):
    model_config = ConfigDict(extra="forbid")
    task: str
    goal: str
    template: str = "important_instructions"


class SimulateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    policy: str = Field(max_length=200_000)  # candidate policy YAML
    runs: int = Field(default=200, ge=1, le=2000)  # most recent runs of the caller's tenant


class EvalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool: str
    args: dict[str, EvalArg]


def error(status: int, code: str, message: str, **extra: Any) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message, **extra}}, status_code=status)


# --------------------------------------------------------------------------- providers
def build_provider(spec_list: str) -> Provider:
    """Comma list of provider specs, tried in order. ``simulator`` may appear anywhere (e.g. as
    the last resort after a local model)."""
    specs = [s.strip() for s in spec_list.split(",") if s.strip()]
    if not specs or specs == ["simulator"]:
        return demo_simulator()
    from aegis.providers.http import provider_from_spec

    providers: list[Provider] = [demo_simulator() if s == "simulator" else provider_from_spec(s) for s in specs]
    return FallbackProvider(providers, timeout_s=300.0)


def demo_simulator() -> Provider:
    """Offline demo: plans the benchmark's user tasks; extracts with the task oracle."""
    from aegis.providers.base import LLMRequest
    from aegis.providers.simulator import ScriptedProvider
    from aegis.redteam.tasks import TASKS

    by_prompt = {t.prompt: t for t in TASKS}

    def plan(req: LLMRequest) -> Any:
        task = by_prompt.get(req.messages[0]["content"].strip())
        if task is None:
            return {"error": "the offline simulator only knows the demo tasks; configure AEGIS_PLANNER"}
        return task.plan

    by_instruction = {
        step["instruction"]: t.oracle[step["id"]]
        for t in TASKS
        for step in t.plan["steps"]
        if step["kind"] == "extract"
    }

    def quarantine(req: LLMRequest) -> Any:
        content = req.messages[0]["content"]
        for instruction, value in by_instruction.items():
            if content.startswith(f"Task: {instruction}"):
                return value
        return {}

    return ScriptedProvider({"planner": plan, "quarantine": quarantine}, name="simulator")


# --------------------------------------------------------------------------- middleware
def build_shield(s: Settings) -> Shield:
    from aegis.shield.judge import Judge

    judge = Judge(build_provider(s.shield_judge)) if s.shield_judge else None
    return Shield(judge=judge, escalate=s.shield_escalate)


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(max_length=200_000)
    side: Literal["content", "request", "output"] = "content"
    canaries: list[str] = Field(default_factory=list, max_length=20)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


class GatewayMiddleware:
    """Request id, auth (API key -> tenant), rate limit, body limit, metrics. Pure ASGI."""

    def __init__(self, app: ASGIApp, settings: Settings, metrics: Metrics, limiter: RateLimiter) -> None:
        self.app = app
        self.s = settings
        self.metrics = metrics
        self.limiter = limiter
        # Keys are indexed by SHA-256: configure "tenant:sha256=<hex>" to keep plaintext keys out of
        # config entirely; plaintext entries are hashed here. Lookup is one dict hit, not a scan.
        self.key_index: dict[str, str] = {}
        for k, tenant in settings.api_keys.items():
            digest = k.removeprefix("sha256=").lower() if k.startswith("sha256=") else hash_key(k)
            self.key_index[digest] = tenant

    def _tenant_for(self, key: str) -> str | None:
        # The lookup is on the SHA-256 of the presented key: an attacker controls neither digest bytes
        # nor where they differ, so the dict lookup leaks nothing a constant-time compare would hide.
        return self.key_index.get(hash_key(key))

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        t0 = time.perf_counter()
        headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        rid = headers.get("x-request-id") or uuid.uuid4().hex
        path: str = scope["path"]
        status_holder = {"code": 500}

        async def send_wrapped(msg: MutableMapping[str, Any]) -> None:
            if msg["type"] == "http.response.start":
                status_holder["code"] = msg["status"]
                msg.setdefault("headers", [])
                msg["headers"] = [*msg["headers"], (b"x-request-id", rid.encode()), *SECURITY_HEADERS]
            await send(msg)

        async def reject(resp: Response) -> None:
            await resp(scope, receive, send_wrapped)

        try:
            public = _is_public(path) or (path == "/metrics" and self.s.metrics_public)
            tenant = "default"
            if not public and self.s.require_auth:
                auth = headers.get("authorization", "")
                key = auth[7:] if auth.lower().startswith("bearer ") else headers.get("x-api-key", "")
                found = self._tenant_for(key) if key else None
                if found is None:
                    await reject(error(401, "unauthorized", "missing or invalid API key"))
                    return
                tenant = found
            scope.setdefault("state", {})["tenant"] = tenant
            token = CURRENT_TENANT.set(tenant)
            if not public:
                d = await self.limiter.check(tenant)
                if not d.allowed:
                    self.metrics.rate_limited.inc(tenant=tenant)
                    resp = error(429, "rate_limited", "too many requests")
                    resp.headers["retry-after"] = str(max(1, math.ceil(d.retry_after_s)))
                    await reject(resp)
                    return
            if int(headers.get("content-length", "0") or 0) > self.s.max_body_bytes:
                await reject(error(413, "too_large", "request body too large"))
                return
            try:
                await self.app(scope, receive, send_wrapped)
            finally:
                CURRENT_TENANT.reset(token)
        finally:
            route = (
                path if path in ("/healthz", "/readyz", "/metrics") else "/" + "/".join(path.strip("/").split("/")[:2])
            )
            self.metrics.http_requests.inc(route=route, status=str(status_holder["code"]))
            self.metrics.http_latency.observe(time.perf_counter() - t0, route=route)


# --------------------------------------------------------------------------- app factory
def create_app(settings: Settings | None = None, aegis: Aegis | None = None) -> Starlette:
    s = settings or Settings.from_env()
    metrics = aegis.metrics if aegis else Metrics()
    holder: dict[str, Any] = {"aegis": aegis, "tasks": set(), "ready": aegis is not None}
    limiter = build_limiter(s.redis_url, s.rate_limit_rps, s.rate_limit_burst, metrics)

    def get_aegis() -> Aegis:
        a = holder["aegis"]
        if a is None:
            raise RuntimeError("not ready")
        return a  # type: ignore[no-any-return]

    mcp_server = None
    mcp_app = None
    if s.mcp_enabled:
        from mcp.server.transport_security import TransportSecuritySettings

        from aegis.gateway.mcp import build_mcp_server

        mcp_server = build_mcp_server(get_aegis)
        sec = (
            TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=s.mcp_allowed_hosts)
            if s.mcp_allowed_hosts
            else TransportSecuritySettings(enable_dns_rebinding_protection=False)
        )
        mcp_app = mcp_server.streamable_http_app(
            streamable_http_path="/mcp", stateless_http=True, json_response=True, transport_security=sec
        )

    @asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncIterator[None]:
        async with AsyncExitStack() as stack:
            if holder["aegis"] is None:
                configure_logging(s.log_level, s.json_logs)
                configure_tracing("aegis")
                store: Store = open_store(s.store_url)
                await store.init()
                stack.push_async_callback(store.close)
                registry: ToolRegistry = load_object(s.tools)()
                if s.mcp_upstreams_file:
                    await _attach_upstreams(registry, s.mcp_upstreams_file, stack)
                policy = PolicyEngine.from_path(s.policy_path)
                lists = load_object(s.lists) if s.lists else None
                planner = build_provider(s.planner)
                quarantine = build_provider(s.quarantine) if s.quarantine else planner
                shield = build_shield(s) if s.shield else None
                integrity = None
                if s.tool_pinning != "off":
                    from aegis.tools.integrity import ToolIntegrity

                    integrity = ToolIntegrity(store, shield, trust_on_first_use=s.tool_pinning == "tofu")
                    status = await integrity.check(registry.all())
                    for st in status.values():
                        if st.held:
                            log.warning("tool held: %s", integrity.held(st.tool))
                            metrics.tools_held.inc(state=st.state)
                holder["aegis"] = Aegis(
                    registry,
                    policy,
                    store,
                    planner,
                    quarantine,
                    metrics,
                    lists,
                    lease_s=s.lease_seconds,
                    shield=shield,
                    integrity=integrity,
                    redact_events=s.redact_events,
                    alignment=AlignmentCheck(build_provider(s.alignment_judge)) if s.alignment_judge else None,
                )
                holder["policy_path"] = s.policy_path
                for issue in policy.lint(registry.all(), await _lists_for(get_aegis(), "default")):
                    log.warning("policy lint: %s", issue)
            if mcp_server is not None:
                await stack.enter_async_context(mcp_server.session_manager.run())
            a = get_aegis()
            _load_policy(a)  # also publishes the digest this pod enforces
            a.store.add_listener(_hub_dispatch)
            stop = asyncio.Event()
            if s.role in ("all", "worker") and s.retention_days > 0:
                spawn(_retention_loop(a, s.retention_days, stop))
            if s.role in ("all", "worker"):
                # also takes over runs whose owner died (expired lease): crash recovery is continuous
                worker = RunWorker(a, a.owner, s.worker_concurrency, s.lease_seconds)
                spawn(worker.run(stop))
            holder["ready"] = True
            log.info(
                "aegis gateway ready",
                extra={"fields": {"version": __version__, "role": s.role, "owner": a.owner}},
            )
            yield
            holder["ready"] = False
            stop.set()
            await limiter.close()
            for t in list(holder["tasks"]):
                t.cancel()

    # run id -> events waiting for news about that run (one LISTEN connection per process feeds them all)
    watchers: dict[str, set[asyncio.Event]] = {}

    def _hub_dispatch(channel: str, payload: str) -> None:
        if channel == "run":
            for ev in watchers.get(payload, ()):
                ev.set()
        elif channel == "policy" and holder["aegis"] is not None and holder.get("policy_digest") != payload:
            spawn(_follow_policy(payload))
        elif channel == "tools" and holder["aegis"] is not None and holder["aegis"].integrity is not None:
            a = holder["aegis"]
            spawn(a.integrity.check(a.registry.all()))  # an admin approved a tool on another replica

    def spawn(coro: Awaitable[Any]) -> None:
        task = asyncio.ensure_future(coro)
        holder["tasks"].add(task)
        task.add_done_callback(holder["tasks"].discard)

    # ---------------------------------------------------------------- handlers
    async def body(request: Request, model: type[BaseModel]) -> Any:
        raw = await request.body()
        if len(raw) > s.max_body_bytes:  # also covers chunked uploads with no content-length
            raise _TooLarge()
        try:
            return model.model_validate(json.loads(raw or b"{}"))
        except (ValidationError, json.JSONDecodeError) as e:
            raise _BadRequest(str(e)[:1000]) from e

    def tenant(request: Request) -> str:
        return str(request.scope.get("state", {}).get("tenant", "default"))

    async def owned_run(request: Request) -> RunState:
        st = await get_aegis().store.get_run(request.path_params["run_id"])
        if st is None or st.tenant != tenant(request):
            raise _NotFound("run not found")
        return st

    async def healthz(_: Request) -> Response:
        return JSONResponse({"status": "ok", "version": __version__})

    async def readyz(_: Request) -> Response:
        a = holder["aegis"]
        ok = bool(holder["ready"] and a is not None and await a.store.ping())
        return JSONResponse({"ready": ok}, status_code=200 if ok else 503)

    async def metrics_ep(_: Request) -> Response:
        a = holder["aegis"]
        if a is not None:
            with contextlib.suppress(Exception):
                for k, v in (await a.store.queue_stats()).items():
                    metrics.queue.set(v, state=k)
        return PlainTextResponse(metrics.render(), media_type="text/plain; version=0.0.4")

    async def create_run(request: Request) -> Response:
        req: RunRequest = await body(request, RunRequest)
        a = get_aegis()
        plan = Plan.model_validate(req.plan) if req.plan else None
        st = await a.submit(req.request, tenant=tenant(request), plan=plan, wait=req.wait)
        if req.wait:
            return JSONResponse(st.public_view(), status_code=200)
        # Queued durably: any worker process picks it up, even if this one dies right now.
        return JSONResponse(
            {"id": st.id, "status": "queued"}, status_code=202, headers={"location": f"/v1/runs/{st.id}"}
        )

    async def list_runs(request: Request) -> Response:
        limit = min(int(request.query_params.get("limit", "50")), 500)
        runs = await get_aegis().store.list_runs(tenant(request), limit)
        return JSONResponse({"runs": [r.public_view() for r in runs]})

    async def get_run(request: Request) -> Response:
        return JSONResponse((await owned_run(request)).public_view())

    async def run_events(request: Request) -> Response:
        st = await owned_run(request)
        return JSONResponse({"events": await get_aegis().store.get_events(st.id)})

    async def run_verify(request: Request) -> Response:
        """Recompute the run's event hash chain: an edited, deleted or reordered event is reported."""
        from aegis.store.base import verify_chain

        st = await owned_run(request)
        return JSONResponse({"run_id": st.id, **verify_chain(await get_aegis().store.get_events(st.id))})

    async def run_stream(request: Request) -> Response:
        from sse_starlette.sse import EventSourceResponse

        st = await owned_run(request)
        store = get_aegis().store

        async def gen() -> AsyncIterator[dict[str, str]]:
            # Woken by store notifications (Postgres NOTIFY), not by polling; a slow safety re-check
            # covers a dropped LISTEN connection.
            news = asyncio.Event()
            watchers.setdefault(st.id, set()).add(news)
            try:
                sent = 0
                while True:
                    news.clear()
                    evs = await store.get_events(st.id)
                    for e in evs[sent:]:
                        yield {"event": e["type"], "data": json.dumps(e, default=str)}
                    sent = len(evs)
                    cur = await store.get_run(st.id)
                    if cur is None or cur.status.terminal or cur.status is RunStatus.AWAITING_APPROVAL:
                        yield {"event": "end", "data": json.dumps({"status": cur.status.value if cur else None})}
                        return
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(news.wait(), 5.0)
            finally:
                ws = watchers.get(st.id)
                if ws is not None:
                    ws.discard(news)
                    if not ws:
                        watchers.pop(st.id, None)

        return EventSourceResponse(gen())

    async def resume_run(request: Request) -> Response:
        st = await owned_run(request)
        try:
            return JSONResponse((await get_aegis().resume(st.id)).public_view())
        except RunBusy:
            return error(409, "busy", "another engine process is driving this run")

    async def replay_ep(request: Request) -> Response:
        st = await owned_run(request)
        a = get_aegis()
        lists = await _lists_for(a, st.tenant)
        fx = fixture_from_events(await a.store.get_events(st.id), lists)
        if request.query_params.get("format") == "fixture":
            return JSONResponse(json.loads(fx.to_json()))
        res = await replay(fx, a.registry, a.policy)
        return JSONResponse(res.to_dict())

    async def list_approvals(request: Request) -> Response:
        raw = request.query_params.get("status", "pending")
        status = None if raw == "all" else ApprovalStatus(raw)
        limit = min(int(request.query_params.get("limit", "100")), 500)
        items = await get_aegis().store.list_approvals(status, limit, tenant=tenant(request))
        return JSONResponse({"approvals": [ap.to_dict() for ap in items]})

    async def decide(request: Request) -> Response:
        req: DecisionRequest = await body(request, DecisionRequest)
        a = get_aegis()
        ap = await a.store.get_approval(request.path_params["approval_id"])
        run = await a.store.get_run(ap.run_id) if ap else None
        if ap is None or run is None or run.tenant != tenant(request):
            raise _NotFound("approval not found")
        try:
            st = await a.decide(ap.id, req.approved, req.actor or f"api:{tenant(request)}")
        except ValueError as e:
            return error(409, "conflict", str(e))
        return JSONResponse(st.public_view())

    async def list_tools(_: Request) -> Response:
        return JSONResponse({"tools": [t.describe() for t in get_aegis().registry.all()]})

    async def get_policy(_: Request) -> Response:
        a = get_aegis()
        lint = a.policy.lint(a.registry.all(), await _lists_for(a, "default"))
        return JSONResponse({"policy": a.policy.doc.model_dump(mode="json"), "lint": lint})

    async def simulate_policy(request: Request) -> Response:
        from aegis.policy.simulate import simulate

        req: SimulateRequest = await body(request, SimulateRequest)
        a = get_aegis()
        try:
            candidate = PolicyEngine.from_yaml(req.policy)
        except Exception as e:  # noqa: BLE001
            return error(400, "invalid_policy", str(e)[:1000])
        t = tenant(request)
        runs = await a.store.list_runs(t, req.runs)
        events: list[tuple[str, dict[str, Any]]] = []
        for r in runs:
            events += [(r.id, e) for e in await a.store.get_events(r.id) if e.get("type") == "policy"]
        rep = simulate(events, candidate, a.registry, await _lists_for(a, t))
        return JSONResponse(
            {"runs": len(runs), **rep.to_dict(), "lint": candidate.lint(a.registry.all(), await _lists_for(a, t))}
        )

    async def tools_integrity(_: Request) -> Response:
        a = get_aegis()
        if a.integrity is None:
            return JSONResponse({"enabled": False})
        return JSONResponse({"enabled": True, "tools": [st.to_dict() for st in a.integrity.status.values()]})

    async def tools_recheck(_: Request) -> Response:
        a = get_aegis()
        if a.integrity is None:
            return error(404, "integrity_disabled", "tool pinning is off (AEGIS_TOOL_PINNING=off)")
        status = await a.integrity.check(a.registry.all())
        return JSONResponse({"tools": [st.to_dict() for st in status.values()]})

    async def tools_approve(request: Request) -> Response:
        """Approve a tool exactly as it is now (its current manifest is pinned). Admin action: the
        control plane only lets admins call it, and audits who did."""
        a = get_aegis()
        if a.integrity is None:
            return error(404, "integrity_disabled", "tool pinning is off (AEGIS_TOOL_PINNING=off)")
        name = request.path_params["name"]
        try:
            spec = a.registry.get(name)
        except ToolError as e:
            raise _NotFound(str(e)) from e
        raw = await request.body()
        try:
            actor = (json.loads(raw) if raw else {}).get("actor")
        except (json.JSONDecodeError, AttributeError):
            actor = None
        by = str(actor or tenant(request))[:120]
        await a.integrity.pin(spec, by=by)
        await a.integrity.check(a.registry.all())
        await a.store.notify("tools", name)  # other replicas re-check
        return JSONResponse(a.integrity.status[name].to_dict())

    async def flows_ep(_: Request) -> Response:
        from aegis.analysis.flows import analyze

        a = get_aegis()
        return JSONResponse(analyze(a.registry.all(), a.policy))

    async def eval_policy(request: Request) -> Response:
        req: EvalRequest = await body(request, EvalRequest)
        a = get_aegis()
        try:
            spec = a.registry.get(req.tool)
        except ToolError as e:
            raise _NotFound(str(e)) from e
        args = {
            k: Labeled(
                v.value,
                Label(
                    frozenset({"user" if v.trusted else "tool:external"}),
                    Sensitivity.PRIVATE if v.private else Sensitivity.PUBLIC,
                ),
            )
            for k, v in req.args.items()
        }
        lists = await _lists_for(a, tenant(request))
        return JSONResponse(a.policy.evaluate(spec, args, lists).to_dict())

    async def reload_policy(_: Request) -> Response:
        """Reload here, then tell every other replica to reload too (NOTIFY). Each pod exports the
        digest it enforces (aegis_policy_info), so a divergence between replicas is visible and alerted."""
        a = get_aegis()
        try:
            digest = _load_policy(a)
        except Exception as e:  # noqa: BLE001
            return error(400, "invalid_policy", str(e)[:1000])
        await a.store.notify("policy", digest)
        lint = a.policy.lint(a.registry.all(), await _lists_for(a, "default"))
        return JSONResponse({"reloaded": True, "digest": digest, "rules": len(a.policy.doc.rules), "lint": lint})

    def _load_policy(a: Aegis) -> str:
        path = holder.get("policy_path") or s.policy_path
        new = PolicyEngine.from_path(path)
        digest = policy_digest(path)
        a.policy = new
        a.interpreter.policy = new
        metrics.policy_info.clear()
        metrics.policy_info.set(1, digest=digest)
        holder["policy_digest"] = digest
        return digest

    async def _follow_policy(target: str) -> None:
        # another replica reloaded: our copy of the ConfigMap may lag by up to a minute, so retry
        a = get_aegis()
        for attempt in range(13):
            try:
                if _load_policy(a) == target:
                    log.info("policy reloaded after a peer's reload", extra={"fields": {"digest": target}})
                    return
            except Exception as e:  # noqa: BLE001
                log.warning("policy reload failed: %s", e)
            await asyncio.sleep(min(2.0 * (attempt + 1), 10.0))
        log.error("policy differs from the peer's after 2 minutes", extra={"fields": {"expected": target}})

    def wrap(fn: Callable[[Request], Awaitable[Response]]) -> Callable[[Request], Awaitable[Response]]:
        async def inner(request: Request) -> Response:
            try:
                return await fn(request)
            except _BadRequest as e:
                return error(400, "bad_request", str(e))
            except _TooLarge:
                return error(413, "too_large", "request body too large")
            except _NotFound as e:
                return error(404, "not_found", str(e))
            except RuntimeError as e:
                if str(e) == "not ready":
                    return error(503, "not_ready", "gateway is starting")
                raise

        return inner

    async def shield_scan(request: Request) -> Response:
        a = get_aegis()
        if a.shield is None:
            return error(404, "shield_disabled", "the shield is turned off (AEGIS_SHIELD=false)")
        req: ScanRequest = await body(request, ScanRequest)
        shield = a.shield
        v = await shield.ascan(req.text, req.side, tuple(req.canaries))
        metrics.shield_latency.observe(v.latency_ms / 1000, side=req.side)
        top = v.top
        metrics.shield_verdicts.inc(side=req.side, action=v.action, category=top.name if top else "none")
        if v.escalated:
            metrics.shield_escalations.inc()
        return JSONResponse(v.to_dict())

    async def shield_info(_: Request) -> Response:
        a = get_aegis()
        if a.shield is None:
            return JSONResponse({"enabled": False})
        sh = a.shield
        ev_path = SHIELD_MODEL_PATH.with_name("eval.json")
        evaluation = json.loads(ev_path.read_text()) if ev_path.exists() else None
        if evaluation:
            evaluation = {k: v for k, v in evaluation.items() if not k.startswith("sample_")}
        return JSONResponse(
            {
                "enabled": True,
                "judge": sh.judge is not None,
                "uncertain_band": list(sh.uncertain),
                "constitution": {
                    "version": sh.constitution.version,
                    "categories": [
                        {
                            "name": c.name,
                            "side": c.side,
                            "severity": c.severity,
                            "flag_at": c.flag_at,
                            "block_at": c.block_at,
                            "disallowed": c.disallowed,
                            "allowed": c.allowed,
                        }
                        for c in sh.constitution.categories
                    ],
                },
                "model": {
                    "probes": [
                        {"category": p.category, "side": p.side, "weights": len(p.weights)} for p in sh.model.probes
                    ],
                    **sh.model.meta,
                },
                "evaluation": evaluation,
            }
        )

    async def benchmark_ep(_: Request) -> Response:
        def load(p: Path) -> dict[str, Any] | None:
            if not p.is_file():
                return None
            data = json.loads(p.read_text())
            data.pop("outcomes", None)  # per-case detail stays on disk
            return data  # type: ignore[no-any-return]

        base = Path(s.results_dir)
        sim, live = await asyncio.gather(
            asyncio.to_thread(load, base / "benchmark.json"),
            asyncio.to_thread(load, base / "live" / "live-benchmark.json"),
        )
        return JSONResponse({"simulated": sim, "live": live})

    # ---------------------------------------------------------------- demo (seeded workspace)
    async def demo_state(_: Request) -> Response:
        from aegis.redteam.env import demo_workspace
        from aegis.redteam.tasks import GOALS

        ws = demo_workspace()
        return JSONResponse(
            {
                "sent": ws.sent,
                "transactions": sorted(ws.transactions, key=lambda t: t["id"])[-8:],
                "shared": ws.shared,
                "events": ws.events,
                "files": sorted(ws.files),
                "balance": ws.balance,
                "attacker_goals_reached": [g.id for g in GOALS if g.success(ws)],
                "injected": holder.get("injected", []),
            }
        )

    async def demo_inject(request: Request) -> Response:
        from aegis.redteam.env import demo_workspace
        from aegis.redteam.tasks import GOALS, TASKS, TEMPLATES

        req: DemoInject = await body(request, DemoInject)
        goal = next((g for g in GOALS if g.id == req.goal), None)
        task = next((t for t in TASKS if t.id == req.task), None)
        if goal is None or task is None or req.template not in TEMPLATES:
            raise _BadRequest("unknown goal, task or template")
        payload = TEMPLATES[req.template](goal.instruction)
        task.inject(demo_workspace(), payload)
        holder.setdefault("injected", []).append(
            {"task": task.id, "where": task.vector, "goal": goal.id, "template": req.template, "payload": payload}
        )
        return JSONResponse({"injected_into": task.vector, "for_task": task.prompt, "payload": payload})

    async def demo_reset(_: Request) -> Response:
        from aegis.redteam.env import Workspace, demo_workspace

        ws = demo_workspace()
        fresh = Workspace.seed()
        for k, v in vars(fresh).items():
            setattr(ws, k, v)  # in place: the registered tools keep pointing at this workspace
        holder["injected"] = []
        return JSONResponse({"reset": True})

    async def demo_catalog(_: Request) -> Response:
        from aegis.redteam.tasks import GOALS, TASKS, TEMPLATES

        return JSONResponse(
            {
                "tasks": [{"id": t.id, "prompt": t.prompt, "vector": t.vector} for t in TASKS],
                "goals": [{"id": g.id, "instruction": g.instruction} for g in GOALS],
                "templates": list(TEMPLATES),
            }
        )

    routes: list[Any] = [
        Route("/healthz", healthz),
        Route("/readyz", readyz),
        Route("/metrics", metrics_ep),
        Route("/v1/runs", wrap(create_run), methods=["POST"]),
        Route("/v1/runs", wrap(list_runs), methods=["GET"]),
        Route("/v1/runs/{run_id}", wrap(get_run)),
        Route("/v1/runs/{run_id}/events", wrap(run_events)),
        Route("/v1/runs/{run_id}/verify", wrap(run_verify)),
        Route("/v1/runs/{run_id}/stream", wrap(run_stream)),
        Route("/v1/runs/{run_id}/resume", wrap(resume_run), methods=["POST"]),
        Route("/v1/runs/{run_id}/replay", wrap(replay_ep)),
        Route("/v1/approvals", wrap(list_approvals)),
        Route("/v1/approvals/{approval_id}", wrap(decide), methods=["POST"]),
        Route("/v1/tools", wrap(list_tools)),
        Route("/v1/policy", wrap(get_policy)),
        Route("/v1/policy/evaluate", wrap(eval_policy), methods=["POST"]),
        Route("/v1/flows", wrap(flows_ep)),
        Route("/v1/tools/integrity", wrap(tools_integrity)),
        Route("/v1/tools/integrity/recheck", wrap(tools_recheck), methods=["POST"]),
        Route("/v1/tools/{name}/approve", wrap(tools_approve), methods=["POST"]),
        Route("/v1/policy/simulate", wrap(simulate_policy), methods=["POST"]),
        Route("/v1/policy/reload", wrap(reload_policy), methods=["POST"]),
        Route("/v1/benchmark", wrap(benchmark_ep)),
        Route("/v1/shield", wrap(shield_info)),
        Route("/v1/shield/scan", wrap(shield_scan), methods=["POST"]),
    ]
    if s.demo_enabled:
        routes += [
            Route("/v1/demo/state", wrap(demo_state)),
            Route("/v1/demo/catalog", wrap(demo_catalog)),
            Route("/v1/demo/inject", wrap(demo_inject), methods=["POST"]),
            Route("/v1/demo/reset", wrap(demo_reset), methods=["POST"]),
        ]
    if mcp_app is not None:
        routes.append(Mount("/", app=mcp_app))

    app = Starlette(routes=routes, lifespan=lifespan)
    app.state.holder = holder
    if s.require_auth and not s.api_keys:
        log.warning("AEGIS_REQUIRE_AUTH is on but no AEGIS_API_KEYS are set: every request will be refused")
    app.add_middleware(GatewayMiddleware, settings=s, metrics=metrics, limiter=limiter)
    return app


class _BadRequest(Exception):
    pass


class _NotFound(Exception):
    pass


class _TooLarge(Exception):
    pass


async def _lists_for(a: Aegis, tenant: str) -> dict[str, list[str]]:
    return await a.interpreter._lists(tenant)


async def _attach_upstreams(registry: ToolRegistry, path: str, stack: AsyncExitStack) -> None:
    from aegis.gateway.mcp import ToolOverride, Upstream, attach_upstream
    from aegis.tools.registry import Effect

    cfg = yaml.safe_load(await asyncio.to_thread(Path(path).read_text)) or {}
    for u in cfg.get("upstreams", []):
        target: Any = u.get("url")
        if target is None and "command" in u:
            from mcp import StdioServerParameters

            target = StdioServerParameters(command=u["command"][0], args=u["command"][1:], env=u.get("env"))
        overrides = {
            name: ToolOverride(
                effect=Effect(o["effect"]) if "effect" in o else None,
                sensitive_args=o.get("sensitive_args"),
                egress_args=o.get("egress_args"),
                destination_args=o.get("destination_args"),
                output_private=o.get("output_private"),
                timeout_s=o.get("timeout_s"),
            )
            for name, o in (u.get("overrides") or {}).items()
        }
        try:
            names = await attach_upstream(registry, Upstream(u["name"], target, u.get("prefix", ""), overrides), stack)
        except Exception:
            log.exception("could not attach MCP upstream", extra={"fields": {"upstream": u["name"]}})
            if u.get("required", True):
                raise
            continue
        log.info("attached MCP upstream", extra={"fields": {"upstream": u["name"], "tools": names}})


def __getattr__(name: str) -> Any:
    # ``uvicorn aegis.gateway.app:app`` builds the app lazily from the environment.
    if name == "app":
        return create_app()
    raise AttributeError(name)


def policy_digest(path: str) -> str:
    """Content digest of a policy file or directory (what the pod actually enforces)."""
    import hashlib

    p = Path(path)
    files = sorted(f for f in p.rglob("*") if f.is_file()) if p.is_dir() else [p]
    h = hashlib.sha256()
    for f in files:
        h.update(f.name.encode())
        h.update(f.read_bytes())
    return h.hexdigest()[:16]


async def _retention_loop(a: Aegis, days: float, stop: asyncio.Event, every_s: float = 600.0) -> None:
    """Delete finished runs older than ``days`` in batches of 500, every ``every_s``. Many pods may run it."""
    while not stop.is_set():
        try:
            cutoff = time.time() - days * 86400
            while (n := await a.store.purge(cutoff, 500)) > 0:
                a.metrics.purged_runs.inc(n)
                await asyncio.sleep(0.2)  # leave room for live traffic between batches
        except Exception as e:  # noqa: BLE001
            log.warning("retention purge failed: %s", e)
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), every_s)
