"""SQLite store (standard library). WAL mode; all calls run in a worker thread."""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import threading
import time
from collections.abc import Callable
from typing import Any, ClassVar

from aegis.runtime.state import Approval, ApprovalStatus, RunState
from aegis.store.base import chain_event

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
# v2: leases and work queue, tenant-scoped approvals (applied one by one; "duplicate column" is fine)
MIGRATIONS = [
    "ALTER TABLE runs ADD COLUMN lease_owner TEXT",
    "ALTER TABLE runs ADD COLUMN lease_until REAL NOT NULL DEFAULT 0",
    "CREATE INDEX IF NOT EXISTS runs_active ON runs(created_at) WHERE status IN ('queued','planning','running')",
    "ALTER TABLE approvals ADD COLUMN tenant TEXT",
    "UPDATE approvals SET tenant = (SELECT tenant FROM runs WHERE runs.id = approvals.run_id) WHERE tenant IS NULL",
    "CREATE INDEX IF NOT EXISTS approvals_tenant ON approvals(tenant, status, created_at)",
    "CREATE INDEX IF NOT EXISTS runs_finished ON runs(updated_at) "
    "WHERE status IN ('completed','denied','rejected','failed')",
    "CREATE INDEX IF NOT EXISTS approvals_run ON approvals(run_id)",
    "CREATE INDEX IF NOT EXISTS idempotency_created ON idempotency(created_at)",
    # v4: tamper-evident event log, durable settings (tool pins)
    "ALTER TABLE events ADD COLUMN hash TEXT",
    "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at REAL NOT NULL)",
]
FINISHED = "('completed','denied','rejected','failed')"
ACTIVE = "('queued','planning','running')"


class SQLiteStore:
    # Stores opened on the same database file in one process share listeners, so a notification
    # reaches every app instance on that file (the single-host equivalent of Postgres NOTIFY).
    _registry: ClassVar[dict[str, list[Callable[[str, str], None]]]] = {}

    def __init__(self, path: str = ":memory:") -> None:
        self.path = path
        self._conn: sqlite3.Connection | None = None
        self._lock = threading.Lock()
        key = f"mem:{id(self)}" if path in ("", ":memory:") else os.path.abspath(path)
        self._handlers = SQLiteStore._registry.setdefault(key, [])
        self._mine: list[Callable[[str, str], None]] = []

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
            for m in MIGRATIONS:
                try:
                    conn.execute(m)
                except sqlite3.OperationalError as e:
                    if "duplicate column" not in str(e):
                        raise
            self._conn = conn

        await self._run(_open)

    async def close(self) -> None:
        for h in self._mine:
            if h in self._handlers:
                self._handlers.remove(h)
        self._mine.clear()
        if self._conn is not None:
            await self._run(self._conn.close)
            self._conn = None

    async def ping(self) -> bool:
        try:
            await self._run(lambda: self._c().execute("SELECT 1").fetchone())
            return True
        except Exception:  # noqa: BLE001 (a health probe must never raise)
            return False

    # ---- notifications (in-process: SQLite is single-host by nature)
    def add_listener(self, handler: Callable[[str, str], None]) -> None:
        self._handlers.append(handler)
        self._mine.append(handler)

    def _notify(self, channel: str, payload: str) -> None:
        for h in list(self._handlers):
            h(channel, payload)

    async def notify(self, channel: str, payload: str) -> None:
        self._notify(channel, payload)

    async def purge(self, older_than: float, limit: int) -> int:
        def q() -> int:
            c = self._c()
            c.execute("BEGIN IMMEDIATE")
            try:
                ids = [
                    r[0]
                    for r in c.execute(
                        f"SELECT id FROM runs WHERE status IN {FINISHED} AND updated_at < ? "  # noqa: S608 (constants)
                        "ORDER BY updated_at LIMIT ?",
                        (older_than, limit),
                    ).fetchall()
                ]
                for table, col in (("events", "run_id"), ("approvals", "run_id"), ("runs", "id")):
                    c.executemany(f"DELETE FROM {table} WHERE {col}=?", [(i,) for i in ids])  # noqa: S608
                c.execute(
                    "DELETE FROM idempotency WHERE key IN (SELECT key FROM idempotency WHERE created_at < ? LIMIT ?)",
                    (older_than, limit),
                )
                c.execute("COMMIT")
            except BaseException:
                c.execute("ROLLBACK")
                raise
            return len(ids)

        return int(await self._run(q))

    # ---- work distribution
    async def create_run(self, state: RunState, owner: str | None, lease_s: float) -> None:
        state.updated_at = time.time()
        until = time.time() + lease_s if owner else 0.0
        await self._run(
            lambda: self._c().execute(
                "INSERT INTO runs(id, tenant, status, data, created_at, updated_at, lease_owner, lease_until) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (
                    state.id,
                    state.tenant,
                    state.status.value,
                    json.dumps(state.to_dict()),
                    state.created_at,
                    state.updated_at,
                    owner,
                    until,
                ),
            )
        )
        if owner is None:
            self._notify("work", state.id)

    async def claim_runs(self, owner: str, lease_s: float, limit: int) -> list[RunState]:
        def q() -> list[Any]:
            c = self._c()
            now = time.time()
            c.execute("BEGIN IMMEDIATE")
            try:
                rows = c.execute(
                    f"SELECT id, data FROM runs WHERE status IN {ACTIVE} AND lease_until < ? "  # noqa: S608 (constant fragments only)
                    "ORDER BY created_at LIMIT ?",
                    (now, limit),
                ).fetchall()
                c.executemany(
                    "UPDATE runs SET lease_owner=?, lease_until=? WHERE id=?",
                    [(owner, now + lease_s, r[0]) for r in rows],
                )
                c.execute("COMMIT")
            except BaseException:
                c.execute("ROLLBACK")
                raise
            return rows

        return [RunState.from_dict(json.loads(r[1])) for r in await self._run(q)]

    async def acquire_lease(self, run_id: str, owner: str, lease_s: float) -> bool:
        now = time.time()
        cur = await self._run(
            lambda: self._c().execute(
                "UPDATE runs SET lease_owner=?, lease_until=? WHERE id=? AND (lease_until < ? OR lease_owner=?)",
                (owner, now + lease_s, run_id, now, owner),
            )
        )
        return bool(cur.rowcount)

    async def renew_lease(self, run_id: str, owner: str, lease_s: float) -> bool:
        cur = await self._run(
            lambda: self._c().execute(
                "UPDATE runs SET lease_until=? WHERE id=? AND lease_owner=?", (time.time() + lease_s, run_id, owner)
            )
        )
        return bool(cur.rowcount)

    async def release_lease(self, run_id: str, owner: str) -> None:
        await self._run(
            lambda: self._c().execute(
                "UPDATE runs SET lease_owner=NULL, lease_until=0 WHERE id=? AND lease_owner=?", (run_id, owner)
            )
        )

    async def queue_stats(self) -> dict[str, float]:
        now = time.time()
        row = await self._run(
            lambda: (
                self._c()
                .execute(
                    "SELECT sum(status='queued'), sum(status<>'queued'), "  # noqa: S608 (constant fragments only)
                    "coalesce(max(CASE WHEN status='queued' THEN ? - created_at END), 0) "
                    f"FROM runs WHERE status IN {ACTIVE}",
                    (now,),
                )
                .fetchone()
            )
        )
        return {"queued": float(row[0] or 0), "active": float(row[1] or 0), "oldest_queued_s": float(row[2] or 0)}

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
        def write() -> None:
            c = self._c()
            row = c.execute("SELECT hash FROM events WHERE run_id=? ORDER BY seq DESC LIMIT 1", (run_id,)).fetchone()
            ev = chain_event(row[0] if row else None, event)
            c.execute(
                "INSERT INTO events(run_id, ts, data, hash) VALUES (?,?,?,?)",
                (run_id, ev.get("ts", time.time()), json.dumps(ev), ev["hash"]),
            )

        await self._run(write)
        self._notify("run", run_id)

    # ---- settings
    async def get_setting(self, key: str) -> Any | None:
        row = await self._run(lambda: self._c().execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone())
        return json.loads(row[0]) if row else None

    async def put_setting(self, key: str, value: Any) -> None:
        await self._run(
            lambda: self._c().execute(
                "INSERT INTO settings(key, value, updated_at) VALUES (?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                (key, json.dumps(value, default=str), time.time()),
            )
        )

    async def list_settings(self, prefix: str) -> dict[str, Any]:
        rows = await self._run(
            lambda: (
                self._c()
                .execute(
                    "SELECT key, value FROM settings WHERE key >= ? AND key < ? ORDER BY key",
                    (prefix, prefix + "\uffff"),
                )
                .fetchall()
            )
        )
        return {k: json.loads(v) for k, v in rows}

    async def get_events(self, run_id: str) -> list[dict[str, Any]]:
        rows = await self._run(
            lambda: self._c().execute("SELECT data FROM events WHERE run_id=? ORDER BY seq", (run_id,)).fetchall()
        )
        return [json.loads(r[0]) for r in rows]

    # ---- approvals
    async def save_approval(self, approval: Approval) -> None:
        await self._run(
            lambda: self._c().execute(
                "INSERT INTO approvals(id, run_id, status, data, created_at, tenant) VALUES (?,?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET status=excluded.status, data=excluded.data",
                (
                    approval.id,
                    approval.run_id,
                    approval.status.value,
                    json.dumps(approval.to_dict()),
                    approval.created_at,
                    approval.tenant,
                ),
            )
        )

    async def get_approval(self, approval_id: str) -> Approval | None:
        row = await self._run(
            lambda: self._c().execute("SELECT data FROM approvals WHERE id=?", (approval_id,)).fetchone()
        )
        return Approval.from_dict(json.loads(row[0])) if row else None

    async def list_approvals(
        self, status: ApprovalStatus | None = None, limit: int = 100, tenant: str | None = None
    ) -> list[Approval]:
        def q() -> list[Any]:
            st = status.value if status else None
            return (
                self._c()
                .execute(
                    "SELECT data FROM approvals WHERE (? IS NULL OR status=?) AND (? IS NULL OR tenant=?) "
                    "ORDER BY created_at LIMIT ?",
                    (st, st, tenant, tenant, limit),
                )
                .fetchall()
            )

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
