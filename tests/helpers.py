"""Test helpers: an in-process ASGI client (no network, no httpx) and fixtures."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Coroutine
from contextlib import asynccontextmanager
from typing import Any, TypeVar

from aegis.policy.engine import PolicyEngine
from aegis.providers.simulator import ScriptedProvider
from aegis.redteam.agents import DEFAULT_POLICY
from aegis.redteam.env import Workspace
from aegis.redteam.tasks import TASKS, UserTask
from aegis.runtime.agent import Aegis
from aegis.runtime.reliability import RetryPolicy
from aegis.store.sqlite import SQLiteStore

T = TypeVar("T")


def run[T](coro: Coroutine[Any, Any, T]) -> T:
    return asyncio.run(coro)


def task(task_id: str) -> UserTask:
    return next(t for t in TASKS if t.id == task_id)


async def make_aegis(
    ws: Workspace | None = None,
    policy: PolicyEngine | None = None,
    quarantine: Any = None,
    store: SQLiteStore | None = None,
) -> tuple[Aegis, Workspace, SQLiteStore]:
    ws = ws or Workspace.seed()
    if store is None:
        store = SQLiteStore(":memory:")
        await store.init()
    oracle = {s["instruction"]: t.oracle[s["id"]] for t in TASKS for s in t.plan["steps"] if s["kind"] == "extract"}

    def q(req: Any) -> Any:
        c = req.messages[0]["content"]
        return next(v for k, v in oracle.items() if c.startswith(f"Task: {k}"))

    by_prompt = {t.prompt: t.plan for t in TASKS}
    provider = ScriptedProvider(
        {
            "planner": lambda r: by_prompt[r.messages[0]["content"]],
            "quarantine": quarantine or q,
        }
    )
    aegis = Aegis(
        ws.registry(),
        policy or PolicyEngine.from_path(DEFAULT_POLICY),
        store,
        provider,
        lists_provider=lambda _t: {"trusted_payees": ws.trusted_payees},
        retry=RetryPolicy(max_retries=2, base_delay_s=0.0),
    )
    return aegis, ws, store


class Response:
    def __init__(self, status: int, headers: dict[str, str], body: bytes) -> None:
        self.status_code = status
        self.headers = headers
        self.content = body

    def json(self) -> Any:
        return json.loads(self.content)

    @property
    def text(self) -> str:
        return self.content.decode()


class ASGIClient:
    def __init__(self, app: Any, headers: dict[str, str] | None = None) -> None:
        self.app = app
        self.default_headers = headers or {}

    async def request(
        self,
        method: str,
        path: str,
        json_body: Any = None,
        headers: dict[str, str] | None = None,
        raw: bytes | None = None,
    ) -> Response:
        body = raw if raw is not None else (json.dumps(json_body).encode() if json_body is not None else b"")
        path, _, qs = path.partition("?")
        hdrs = {**self.default_headers, **(headers or {}), "content-length": str(len(body)), "host": "testserver"}
        if json_body is not None:
            hdrs["content-type"] = "application/json"
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": path,
            "raw_path": path.encode(),
            "query_string": qs.encode(),
            "root_path": "",
            "headers": [(k.lower().encode(), v.encode()) for k, v in hdrs.items()],
            "client": ("127.0.0.1", 1234),
            "server": ("testserver", 80),
        }
        sent = False
        status, out_headers, chunks = 0, {}, []

        async def receive() -> dict[str, Any]:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            await asyncio.sleep(3600)
            return {"type": "http.disconnect"}

        async def send(msg: dict[str, Any]) -> None:
            nonlocal status, out_headers
            if msg["type"] == "http.response.start":
                status = msg["status"]
                out_headers = {k.decode().lower(): v.decode() for k, v in msg.get("headers", [])}
            elif msg["type"] == "http.response.body":
                chunks.append(msg.get("body", b""))

        await asyncio.wait_for(self.app(scope, receive, send), timeout=30)
        return Response(status, out_headers, b"".join(chunks))

    async def get(self, path: str, **kw: Any) -> Response:
        return await self.request("GET", path, **kw)

    async def post(self, path: str, json_body: Any = None, **kw: Any) -> Response:
        return await self.request("POST", path, json_body=json_body, **kw)


@asynccontextmanager
async def lifespan(app: Any):  # type: ignore[no-untyped-def]
    async with app.router.lifespan_context(app):
        yield
