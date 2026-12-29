"""Postgres store (production). Requires ``asyncpg`` (installed by the ``postgres`` extra).

Same contract as the SQLite store; the shared tests in ``tests/test_store_replay_metrics.py`` and
``tests/test_scale.py`` run against both in CI (``AEGIS_TEST_PG_URL``).

Scale-out design: any number of engine processes share this database. Runs are distributed with
``FOR UPDATE SKIP LOCKED`` and owned through leases measured on the database clock; LISTEN/NOTIFY
wakes idle workers and live streams without polling.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Callable
from typing import Any

from aegis.runtime.state import Approval, ApprovalStatus, RunState
from aegis.store.base import chain_event

log = logging.getLogger("aegis.store.postgres")
NOW = "extract(epoch from clock_timestamp())"
ACTIVE = "('queued','planning','running')"

SCHEMA = """
CREATE TABLE IF NOT EXISTS aegis_runs (
    id TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    status TEXT NOT NULL,
    data JSONB NOT NULL,
    created_at DOUBLE PRECISION NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL
);
CREATE INDEX IF NOT EXISTS aegis_runs_tenant_updated ON aegis_runs(tenant, updated_at DESC);
CREATE TABLE IF NOT EXISTS aegis_events (
    seq BIGSERIAL PRIMARY KEY,
    run_id TEXT NOT NULL,
    ts DOUBLE PRECISION NOT NULL,
    data JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS aegis_events_run ON aegis_events(run_id, seq);
CREATE TABLE IF NOT EXISTS aegis_approvals (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    status TEXT NOT NULL,
    data JSONB NOT NULL,
    created_at DOUBLE PRECISION NOT NULL
);
CREATE INDEX IF NOT EXISTS aegis_approvals_status ON aegis_approvals(status, created_at);
CREATE TABLE IF NOT EXISTS aegis_idempotency (
    key TEXT PRIMARY KEY,
    result JSONB NOT NULL,
    created_at DOUBLE PRECISION NOT NULL
);
-- v2: leases and work queue, tenant-scoped approvals (idempotent migrations)
ALTER TABLE aegis_runs ADD COLUMN IF NOT EXISTS lease_owner TEXT;
ALTER TABLE aegis_runs ADD COLUMN IF NOT EXISTS lease_until DOUBLE PRECISION NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS aegis_runs_active ON aegis_runs(created_at) WHERE status IN ('queued','planning','running');
ALTER TABLE aegis_approvals ADD COLUMN IF NOT EXISTS tenant TEXT;
UPDATE aegis_approvals a SET tenant = r.tenant FROM aegis_runs r WHERE a.tenant IS NULL AND r.id = a.run_id;
CREATE INDEX IF NOT EXISTS aegis_approvals_tenant ON aegis_approvals(tenant, status, created_at);
-- v3: retention
CREATE INDEX IF NOT EXISTS aegis_runs_finished ON aegis_runs(updated_at)
    WHERE status IN ('completed','denied','rejected','failed');
CREATE INDEX IF NOT EXISTS aegis_approvals_run ON aegis_approvals(run_id);
CREATE INDEX IF NOT EXISTS aegis_idempotency_created ON aegis_idempotency(created_at);
-- v4: tamper-evident event log, durable settings (tool pins)
ALTER TABLE aegis_events ADD COLUMN IF NOT EXISTS hash TEXT;
CREATE TABLE IF NOT EXISTS aegis_settings (
    key TEXT PRIMARY KEY,
    value JSONB NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL
);
"""
FINISHED = "('completed','denied','rejected','failed')"


class PostgresStore:
    def __init__(self, dsn: str, min_size: int = 2, max_size: int = 20) -> None:
        self.dsn = dsn
        self.min_size = min_size
        self.max_size = max_size
        self._pool: Any = None
        self._listen_conn: Any = None
        self._handlers: list[Callable[[str, str], None]] = []
        self._listen_task: asyncio.Task[None] | None = None

    async def init(self) -> None:
        import asyncpg  # imported lazily so the dev image works without it

        self._pool = await asyncpg.create_pool(self.dsn, min_size=self.min_size, max_size=self.max_size)
        async with self._pool.acquire() as c, c.transaction():
            # many pods start at once: one migrates, the others wait for it
            await c.execute("SELECT pg_advisory_xact_lock(hashtext('aegis_schema'))")
            await c.execute(SCHEMA)

    async def close(self) -> None:
        if self._listen_task is not None:
            self._listen_task.cancel()
        if self._listen_conn is not None:
            await self._listen_conn.close()
        if self._pool is not None:
            await self._pool.close()

    # ---- notifications (LISTEN/NOTIFY on one dedicated connection per process)
    def add_listener(self, handler: Callable[[str, str], None]) -> None:
        self._handlers.append(handler)
        if self._listen_task is None:
            self._listen_task = asyncio.ensure_future(self._listen_forever())

    def _dispatch(self, _conn: Any, _pid: int, channel: str, payload: str) -> None:
        for h in self._handlers:
            h(channel.removeprefix("aegis_"), payload)

    async def _listen_forever(self) -> None:
        import asyncpg

        while True:  # reconnect with back-off; consumers fall back to polling meanwhile
            try:
                self._listen_conn = await asyncpg.connect(self.dsn)
                lost = asyncio.Event()
                self._listen_conn.add_termination_listener(lambda _c, lost=lost: lost.set())
                for ch in ("aegis_work", "aegis_run", "aegis_policy", "aegis_tools"):
                    await self._listen_conn.add_listener(ch, self._dispatch)
                await lost.wait()
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                log.warning("LISTEN connection failed: %s", e)
            await asyncio.sleep(2)

    async def notify(self, channel: str, payload: str) -> None:
        async with self._pool.acquire() as c:
            await c.execute("SELECT pg_notify($1, $2)", f"aegis_{channel}", payload)

    async def purge(self, older_than: float, limit: int) -> int:
        async with self._pool.acquire() as c, c.transaction():
            ids = await c.fetch(
                f"SELECT id FROM aegis_runs WHERE status IN {FINISHED} AND updated_at < $1 "  # noqa: S608 (constants)
                "ORDER BY updated_at LIMIT $2 FOR UPDATE SKIP LOCKED",
                older_than,
                limit,
            )
            run_ids = [r["id"] for r in ids]
            if run_ids:
                await c.execute("DELETE FROM aegis_events WHERE run_id = ANY($1::text[])", run_ids)
                await c.execute("DELETE FROM aegis_approvals WHERE run_id = ANY($1::text[])", run_ids)
                await c.execute("DELETE FROM aegis_runs WHERE id = ANY($1::text[])", run_ids)
            await c.execute(
                "DELETE FROM aegis_idempotency WHERE key IN "
                "(SELECT key FROM aegis_idempotency WHERE created_at < $1 LIMIT $2)",
                older_than,
                limit,
            )
        return len(run_ids)

    # ---- work distribution
    async def create_run(self, state: RunState, owner: str | None, lease_s: float) -> None:
        state.updated_at = time.time()
        async with self._pool.acquire() as c:
            await c.execute(
                "INSERT INTO aegis_runs(id, tenant, status, data, created_at, updated_at, lease_owner, lease_until) "  # noqa: S608 (constant fragments only)
                f"VALUES ($1,$2,$3,$4::jsonb,$5,$6,$7::text, CASE WHEN $7::text IS NULL THEN 0 ELSE {NOW} + $8 END)",
                state.id,
                state.tenant,
                state.status.value,
                json.dumps(state.to_dict()),
                state.created_at,
                state.updated_at,
                owner,
                lease_s,
            )
            if owner is None:
                await c.execute("SELECT pg_notify('aegis_work', $1)", state.id)

    async def claim_runs(self, owner: str, lease_s: float, limit: int) -> list[RunState]:
        async with self._pool.acquire() as c:
            rows = await c.fetch(
                f"WITH c AS (SELECT id FROM aegis_runs WHERE status IN {ACTIVE} AND lease_until < {NOW} "  # noqa: S608 (constant fragments only)
                "ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT $3) "
                f"UPDATE aegis_runs r SET lease_owner=$1, lease_until={NOW} + $2 FROM c WHERE r.id = c.id "
                "RETURNING r.data::text AS d",
                owner,
                lease_s,
                limit,
            )
        return [RunState.from_dict(json.loads(r["d"])) for r in rows]

    async def acquire_lease(self, run_id: str, owner: str, lease_s: float) -> bool:
        async with self._pool.acquire() as c:
            got = await c.fetchval(
                f"UPDATE aegis_runs SET lease_owner=$2, lease_until={NOW} + $3 "  # noqa: S608 (constant fragments only)
                f"WHERE id=$1 AND (lease_until < {NOW} OR lease_owner=$2) RETURNING 1",
                run_id,
                owner,
                lease_s,
            )
        return got is not None

    async def renew_lease(self, run_id: str, owner: str, lease_s: float) -> bool:
        async with self._pool.acquire() as c:
            got = await c.fetchval(
                f"UPDATE aegis_runs SET lease_until={NOW} + $3 WHERE id=$1 AND lease_owner=$2 RETURNING 1",  # noqa: S608 (constant fragments only)
                run_id,
                owner,
                lease_s,
            )
        return got is not None

    async def release_lease(self, run_id: str, owner: str) -> None:
        async with self._pool.acquire() as c:
            await c.execute(
                "UPDATE aegis_runs SET lease_owner=NULL, lease_until=0 WHERE id=$1 AND lease_owner=$2", run_id, owner
            )

    async def queue_stats(self) -> dict[str, float]:
        async with self._pool.acquire() as c:
            r = await c.fetchrow(
                "SELECT count(*) FILTER (WHERE status='queued') AS queued, "  # noqa: S608 (constant fragments only)
                "count(*) FILTER (WHERE status<>'queued') AS active, "
                f"coalesce(max({NOW} - created_at) FILTER (WHERE status='queued'), 0) AS oldest "
                f"FROM aegis_runs WHERE status IN {ACTIVE}"
            )
        return {"queued": float(r["queued"]), "active": float(r["active"]), "oldest_queued_s": float(r["oldest"])}

    async def ping(self) -> bool:
        try:
            async with self._pool.acquire() as c:
                return bool(await c.fetchval("SELECT 1"))
        except Exception:  # noqa: BLE001 (a health probe must never raise)
            return False

    async def save_run(self, state: RunState) -> None:
        state.updated_at = time.time()
        async with self._pool.acquire() as c:
            await c.execute(
                "INSERT INTO aegis_runs(id, tenant, status, data, created_at, updated_at) "
                "VALUES ($1,$2,$3,$4::jsonb,$5,$6) ON CONFLICT(id) DO UPDATE SET "
                "status=EXCLUDED.status, data=EXCLUDED.data, updated_at=EXCLUDED.updated_at",
                state.id,
                state.tenant,
                state.status.value,
                json.dumps(state.to_dict()),
                state.created_at,
                state.updated_at,
            )

    async def get_run(self, run_id: str) -> RunState | None:
        async with self._pool.acquire() as c:
            row = await c.fetchval("SELECT data::text FROM aegis_runs WHERE id=$1", run_id)
        return RunState.from_dict(json.loads(row)) if row else None

    async def list_runs(self, tenant: str | None = None, limit: int = 50) -> list[RunState]:
        async with self._pool.acquire() as c:
            if tenant:
                rows = await c.fetch(
                    "SELECT data::text AS d FROM aegis_runs WHERE tenant=$1 ORDER BY updated_at DESC LIMIT $2",
                    tenant,
                    limit,
                )
            else:
                rows = await c.fetch("SELECT data::text AS d FROM aegis_runs ORDER BY updated_at DESC LIMIT $1", limit)
        return [RunState.from_dict(json.loads(r["d"])) for r in rows]

    async def append_event(self, run_id: str, event: dict[str, Any]) -> None:
        async with self._pool.acquire() as c, c.transaction():
            # one writer per run at a time, so two events can't both link to the same predecessor
            await c.execute("SELECT pg_advisory_xact_lock(hashtext($1))", run_id)
            prev = await c.fetchval("SELECT hash FROM aegis_events WHERE run_id=$1 ORDER BY seq DESC LIMIT 1", run_id)
            ev = chain_event(prev, event)
            await c.execute(
                "WITH ins AS (INSERT INTO aegis_events(run_id, ts, data, hash) VALUES ($1,$2,$3::jsonb,$4) "
                "RETURNING run_id) SELECT pg_notify('aegis_run', run_id) FROM ins",
                run_id,
                ev.get("ts", time.time()),
                json.dumps(ev),
                ev["hash"],
            )

    async def get_setting(self, key: str) -> Any | None:
        async with self._pool.acquire() as c:
            v = await c.fetchval("SELECT value::text FROM aegis_settings WHERE key=$1", key)
        return json.loads(v) if v is not None else None

    async def put_setting(self, key: str, value: Any) -> None:
        async with self._pool.acquire() as c:
            await c.execute(
                "INSERT INTO aegis_settings(key, value, updated_at) VALUES ($1,$2::jsonb,$3) "
                "ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value, updated_at=EXCLUDED.updated_at",
                key,
                json.dumps(value, default=str),
                time.time(),
            )

    async def list_settings(self, prefix: str) -> dict[str, Any]:
        async with self._pool.acquire() as c:
            rows = await c.fetch(
                "SELECT key, value::text AS v FROM aegis_settings WHERE starts_with(key, $1) ORDER BY key", prefix
            )
        return {r["key"]: json.loads(r["v"]) for r in rows}

    async def get_events(self, run_id: str) -> list[dict[str, Any]]:
        async with self._pool.acquire() as c:
            rows = await c.fetch("SELECT data::text AS d FROM aegis_events WHERE run_id=$1 ORDER BY seq", run_id)
        return [json.loads(r["d"]) for r in rows]

    async def save_approval(self, approval: Approval) -> None:
        async with self._pool.acquire() as c:
            await c.execute(
                "INSERT INTO aegis_approvals(id, run_id, status, data, created_at, tenant) "
                "VALUES ($1,$2,$3,$4::jsonb,$5,$6) "
                "ON CONFLICT(id) DO UPDATE SET status=EXCLUDED.status, data=EXCLUDED.data",
                approval.id,
                approval.run_id,
                approval.status.value,
                json.dumps(approval.to_dict()),
                approval.created_at,
                approval.tenant,
            )

    async def get_approval(self, approval_id: str) -> Approval | None:
        async with self._pool.acquire() as c:
            row = await c.fetchval("SELECT data::text FROM aegis_approvals WHERE id=$1", approval_id)
        return Approval.from_dict(json.loads(row)) if row else None

    async def list_approvals(
        self, status: ApprovalStatus | None = None, limit: int = 100, tenant: str | None = None
    ) -> list[Approval]:
        async with self._pool.acquire() as c:
            rows = await c.fetch(
                "SELECT data::text AS d FROM aegis_approvals WHERE ($1::text IS NULL OR status=$1) "
                "AND ($2::text IS NULL OR tenant=$2) ORDER BY created_at LIMIT $3",
                status.value if status else None,
                tenant,
                limit,
            )
        return [Approval.from_dict(json.loads(r["d"])) for r in rows]

    async def get_idempotent(self, key: str) -> Any | None:
        async with self._pool.acquire() as c:
            row = await c.fetchval("SELECT result::text FROM aegis_idempotency WHERE key=$1", key)
        return json.loads(row) if row else None

    async def put_idempotent(self, key: str, result: Any) -> None:
        async with self._pool.acquire() as c:
            await c.execute(
                "INSERT INTO aegis_idempotency(key, result, created_at) VALUES ($1,$2::jsonb,$3) "
                "ON CONFLICT(key) DO NOTHING",
                key,
                json.dumps({"result": result}, default=str),
                time.time(),
            )
