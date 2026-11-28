"""SQLite store (standard library). WAL mode; all calls run in a worker thread."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
import time
from typing import Any

from aegis.runtime.state import Approval, ApprovalStatus, RunState

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    status TEXT NOT NULL,
    data TEXT NOT NULL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS runs_tenant_updated ON runs(tenant, updated_at DESC);
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    ts REAL NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_run ON events(run_id, seq);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    status TEXT NOT NULL,
    data TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS approvals_status ON approvals(status, created_at);
CREATE TABLE IF NOT EXISTS idempotency (
    key TEXT PRIMARY KEY,
    result TEXT NOT NULL,
    created_at REAL NOT NULL
);
"""


class SQLiteStore:
    def __init__(self, path: str = ":memory:") -> None:
        self.path = path
        self._conn: sqlite3.Connection | None = None
        self._lock = threading.Lock()

    def _c(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("store not initialised; call init()")
        return self._conn

    async def _run(self, fn: Any, *args: Any) -> Any:
        def locked() -> Any:
            with self._lock:
                return fn(*args)

        return await asyncio.to_thread(locked)

    async def init(self) -> None:
        def _open() -> None:
            conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.executescript(SCHEMA)
            self._conn = conn

        await self._run(_open)

    async def close(self) -> None:
        if self._conn is not None:
            await self._run(self._conn.close)
            self._conn = None

    async def ping(self) -> bool:
        try:
            await self._run(lambda: self._c().execute("SELECT 1").fetchone())
            return True
        except Exception:  # noqa: BLE001 (a health probe must never raise)
            return False

    # ---- runs
    async def save_run(self, state: RunState) -> None:
        state.updated_at = time.time()
        d = state.to_dict()
        await self._run(
            lambda: self._c().execute(
                "INSERT INTO runs(id, tenant, status, data, created_at, updated_at) VALUES (?,?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET status=excluded.status, data=excluded.data, "
                "updated_at=excluded.updated_at",
                (state.id, state.tenant, state.status.value, json.dumps(d), state.created_at, state.updated_at),
            )
        )

    async def get_run(self, run_id: str) -> RunState | None:
        row = await self._run(lambda: self._c().execute("SELECT data FROM runs WHERE id=?", (run_id,)).fetchone())
        return RunState.from_dict(json.loads(row[0])) if row else None

    async def list_runs(self, tenant: str | None = None, limit: int = 50) -> list[RunState]:
        def q() -> list[Any]:
            if tenant:
                return (
                    self._c()
                    .execute("SELECT data FROM runs WHERE tenant=? ORDER BY updated_at DESC LIMIT ?", (tenant, limit))
                    .fetchall()
                )
            return self._c().execute("SELECT data FROM runs ORDER BY updated_at DESC LIMIT ?", (limit,)).fetchall()

        return [RunState.from_dict(json.loads(r[0])) for r in await self._run(q)]

    # ---- events
    async def append_event(self, run_id: str, event: dict[str, Any]) -> None:
        await self._run(
            lambda: self._c().execute(
                "INSERT INTO events(run_id, ts, data) VALUES (?,?,?)",
                (run_id, event.get("ts", time.time()), json.dumps(event, default=str)),
            )
        )

    async def get_events(self, run_id: str) -> list[dict[str, Any]]:
        rows = await self._run(
            lambda: self._c().execute("SELECT data FROM events WHERE run_id=? ORDER BY seq", (run_id,)).fetchall()
        )
        return [json.loads(r[0]) for r in rows]

    # ---- approvals
    async def save_approval(self, approval: Approval) -> None:
        await self._run(
            lambda: self._c().execute(
                "INSERT INTO approvals(id, run_id, status, data, created_at) VALUES (?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET status=excluded.status, data=excluded.data",
                (
                    approval.id,
                    approval.run_id,
                    approval.status.value,
                    json.dumps(approval.to_dict()),
                    approval.created_at,
                ),
            )
        )

    async def get_approval(self, approval_id: str) -> Approval | None:
        row = await self._run(
            lambda: self._c().execute("SELECT data FROM approvals WHERE id=?", (approval_id,)).fetchone()
        )
        return Approval.from_dict(json.loads(row[0])) if row else None

    async def list_approvals(self, status: ApprovalStatus | None = None, limit: int = 100) -> list[Approval]:
        def q() -> list[Any]:
            if status:
                return (
                    self._c()
                    .execute(
                        "SELECT data FROM approvals WHERE status=? ORDER BY created_at LIMIT ?", (status.value, limit)
                    )
                    .fetchall()
                )
            return self._c().execute("SELECT data FROM approvals ORDER BY created_at LIMIT ?", (limit,)).fetchall()

        return [Approval.from_dict(json.loads(r[0])) for r in await self._run(q)]

    # ---- idempotency
    async def get_idempotent(self, key: str) -> Any | None:
        row = await self._run(
            lambda: self._c().execute("SELECT result FROM idempotency WHERE key=?", (key,)).fetchone()
        )
        return json.loads(row[0]) if row else None

    async def put_idempotent(self, key: str, result: Any) -> None:
        await self._run(
            lambda: self._c().execute(
                "INSERT OR IGNORE INTO idempotency(key, result, created_at) VALUES (?,?,?)",
                (key, json.dumps({"result": result}, default=str), time.time()),
            )
        )
