"""HTTP gateway (ASGI). Run with ``aegis serve`` or ``uvicorn aegis.gateway.app:app``."""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, MutableMapping
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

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
from aegis.observability.metrics import Metrics
from aegis.observability.tracing import configure_logging, configure_tracing
from aegis.policy.engine import PolicyEngine
from aegis.providers.base import FallbackProvider, Provider
from aegis.replay.engine import fixture_from_events, replay
from aegis.runtime.agent import Aegis
from aegis.runtime.state import ApprovalStatus, RunState, RunStatus, new_id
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
@dataclass
class _Bucket:
    tokens: float
    ts: float


class GatewayMiddleware:
    """Request id, auth (API key -> tenant), rate limit, body limit, metrics. Pure ASGI."""

    def __init__(self, app: ASGIApp, settings: Settings, metrics: Metrics) -> None:
        self.app = app
        self.s = settings
        self.metrics = metrics
        self.buckets: dict[str, _Bucket] = {}

    def _tenant_for(self, key: str) -> str | None:
        for k, tenant in self.s.api_keys.items():
            if hmac.compare_digest(k.encode(), key.encode()):
                return tenant
        return None

    def _allow(self, tenant: str) -> bool:
        now = time.monotonic()
        b = self.buckets.get(tenant) or _Bucket(float(self.s.rate_limit_burst), now)
        b.tokens = min(self.s.rate_limit_burst, b.tokens + (now - b.ts) * self.s.rate_limit_rps)
        b.ts = now
        self.buckets[tenant] = b
        if b.tokens < 1:
            return False
        b.tokens -= 1
        return True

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
            if not public and not self._allow(tenant):
                await reject(error(429, "rate_limited", "too many requests"))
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
                holder["aegis"] = Aegis(registry, policy, store, planner, quarantine, metrics, lists)
                holder["policy_path"] = s.policy_path
                for issue in policy.lint(registry.all(), await _lists_for(get_aegis(), "default")):
                    log.warning("policy lint: %s", issue)
            if mcp_server is not None:
                await stack.enter_async_context(mcp_server.session_manager.run())
            holder["ready"] = True
            if s.resume_on_start:
                await _resume_interrupted(get_aegis(), holder)
            log.info("aegis gateway ready", extra={"fields": {"version": __version__}})
            yield
            holder["ready"] = False
            for t in list(holder["tasks"]):
                t.cancel()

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
        return PlainTextResponse(metrics.render(), media_type="text/plain; version=0.0.4")

    async def create_run(request: Request) -> Response:
        req: RunRequest = await body(request, RunRequest)
        a = get_aegis()
        plan = Plan.model_validate(req.plan) if req.plan else None
        if req.wait:
            st = await a.run(req.request, tenant=tenant(request), plan=plan)
            return JSONResponse(st.public_view(), status_code=200)
        # Fire and forget: the run id is fixed now, the work happens in the background.
        run_id = new_id("run")
        spawn(a.run(req.request, tenant=tenant(request), plan=plan, run_id=run_id))
        return JSONResponse(
            {"id": run_id, "status": "accepted"}, status_code=202, headers={"location": f"/v1/runs/{run_id}"}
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

    async def run_stream(request: Request) -> Response:
        from sse_starlette.sse import EventSourceResponse

        st = await owned_run(request)
        store = get_aegis().store

        async def gen() -> AsyncIterator[dict[str, str]]:
            sent = 0
            while True:
                evs = await store.get_events(st.id)
                for e in evs[sent:]:
                    yield {"event": e["type"], "data": json.dumps(e, default=str)}
                sent = len(evs)
                cur = await store.get_run(st.id)
                if cur is None or cur.status.terminal or cur.status is RunStatus.AWAITING_APPROVAL:
                    yield {"event": "end", "data": json.dumps({"status": cur.status.value if cur else None})}
                    return
                await asyncio.sleep(0.25)

        return EventSourceResponse(gen())

    async def resume_run(request: Request) -> Response:
        st = await owned_run(request)
        return JSONResponse((await get_aegis().resume(st.id)).public_view())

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
        items = await get_aegis().store.list_approvals(status)
        mine = []
        for ap in items:
            run = await get_aegis().store.get_run(ap.run_id)
            if run and run.tenant == tenant(request):
                mine.append(ap.to_dict())
        return JSONResponse({"approvals": mine})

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
        a = get_aegis()
        path = holder.get("policy_path") or s.policy_path
        try:
            new = PolicyEngine.from_path(path)
        except Exception as e:  # noqa: BLE001
            return error(400, "invalid_policy", str(e)[:1000])
        a.policy = new
        a.interpreter.policy = new
        lint = new.lint(a.registry.all(), await _lists_for(a, "default"))
        return JSONResponse({"reloaded": True, "rules": len(new.doc.rules), "lint": lint})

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
        Route("/v1/runs/{run_id}/stream", wrap(run_stream)),
        Route("/v1/runs/{run_id}/resume", wrap(resume_run), methods=["POST"]),
        Route("/v1/runs/{run_id}/replay", wrap(replay_ep)),
        Route("/v1/approvals", wrap(list_approvals)),
        Route("/v1/approvals/{approval_id}", wrap(decide), methods=["POST"]),
        Route("/v1/tools", wrap(list_tools)),
        Route("/v1/policy", wrap(get_policy)),
        Route("/v1/policy/evaluate", wrap(eval_policy), methods=["POST"]),
        Route("/v1/policy/reload", wrap(reload_policy), methods=["POST"]),
        Route("/v1/benchmark", wrap(benchmark_ep)),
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
    app.add_middleware(GatewayMiddleware, settings=s, metrics=metrics)
    return app


class _BadRequest(Exception):
    pass


class _NotFound(Exception):
    pass


class _TooLarge(Exception):
    pass


async def _lists_for(a: Aegis, tenant: str) -> dict[str, list[str]]:
    return await a.interpreter._lists(tenant)


async def _resume_interrupted(a: Aegis, holder: dict[str, Any]) -> None:
    """Crash recovery: runs left in RUNNING by a dead process continue from their checkpoint."""
    for st in await a.store.list_runs(limit=500):
        if st.status is RunStatus.RUNNING and st.plan is not None:
            log.info("resuming interrupted run", extra={"fields": {"run_id": st.id, "step": st.next_step}})
            task = asyncio.ensure_future(a.resume(st.id))
            holder["tasks"].add(task)
            task.add_done_callback(holder["tasks"].discard)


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
