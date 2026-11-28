"""Postgres store (production). Requires ``asyncpg`` (installed by the ``postgres`` extra).

Same contract as the SQLite store; the shared contract tests in
``tests/test_store_contract.py`` run against both in CI.
"""

from __future__ import annotations

import json
import time
from typing import Any

from aegis.runtime.state import Approval, ApprovalStatus, RunState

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
"""


class PostgresStore:
    def __init__(self, dsn: str, min_size: int = 2, max_size: int = 20) -> None:
        self.dsn = dsn
        self.min_size = min_size
        self.max_size = max_size
        self._pool: Any = None

    async def init(self) -> None:
        import asyncpg  # imported lazily so the dev image works without it

        self._pool = await asyncpg.create_pool(self.dsn, min_size=self.min_size, max_size=self.max_size)
        async with self._pool.acquire() as c:
            await c.execute(SCHEMA)

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.close()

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
        async with self._pool.acquire() as c:
            await c.execute(
                "INSERT INTO aegis_events(run_id, ts, data) VALUES ($1,$2,$3::jsonb)",
                run_id,
                event.get("ts", time.time()),
                json.dumps(event, default=str),
            )

    async def get_events(self, run_id: str) -> list[dict[str, Any]]:
        async with self._pool.acquire() as c:
            rows = await c.fetch("SELECT data::text AS d FROM aegis_events WHERE run_id=$1 ORDER BY seq", run_id)
        return [json.loads(r["d"]) for r in rows]

    async def save_approval(self, approval: Approval) -> None:
        async with self._pool.acquire() as c:
            await c.execute(
                "INSERT INTO aegis_approvals(id, run_id, status, data, created_at) VALUES ($1,$2,$3,$4::jsonb,$5) "
                "ON CONFLICT(id) DO UPDATE SET status=EXCLUDED.status, data=EXCLUDED.data",
                approval.id,
                approval.run_id,
                approval.status.value,
                json.dumps(approval.to_dict()),
                approval.created_at,
            )

    async def get_approval(self, approval_id: str) -> Approval | None:
        async with self._pool.acquire() as c:
            row = await c.fetchval("SELECT data::text FROM aegis_approvals WHERE id=$1", approval_id)
        return Approval.from_dict(json.loads(row)) if row else None

    async def list_approvals(self, status: ApprovalStatus | None = None, limit: int = 100) -> list[Approval]:
        async with self._pool.acquire() as c:
            if status:
                rows = await c.fetch(
                    "SELECT data::text AS d FROM aegis_approvals WHERE status=$1 ORDER BY created_at LIMIT $2",
                    status.value,
                    limit,
                )
            else:
                rows = await c.fetch("SELECT data::text AS d FROM aegis_approvals ORDER BY created_at LIMIT $1", limit)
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
