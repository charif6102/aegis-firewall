"""Storage interface. Implementations: SQLite (dev, tests), Postgres (production)."""

from __future__ import annotations

from typing import Any, Protocol

from aegis.runtime.state import Approval, ApprovalStatus, RunState


class Store(Protocol):
    async def init(self) -> None: ...
    async def close(self) -> None: ...
    async def ping(self) -> bool: ...

    # runs and checkpoints
    async def save_run(self, state: RunState) -> None: ...
    async def get_run(self, run_id: str) -> RunState | None: ...
    async def list_runs(self, tenant: str | None = None, limit: int = 50) -> list[RunState]: ...

    # event log (trace + replay source)
    async def append_event(self, run_id: str, event: dict[str, Any]) -> None: ...
    async def get_events(self, run_id: str) -> list[dict[str, Any]]: ...

    # approvals
    async def save_approval(self, approval: Approval) -> None: ...
    async def get_approval(self, approval_id: str) -> Approval | None: ...
    async def list_approvals(self, status: ApprovalStatus | None = None, limit: int = 100) -> list[Approval]: ...

    # idempotency: results of side-effecting calls, keyed by run+step
    async def get_idempotent(self, key: str) -> Any | None: ...
    async def put_idempotent(self, key: str, result: Any) -> None: ...


def open_store(url: str) -> Store:
    """``sqlite:///path.db``, ``sqlite://:memory:`` or ``postgresql://...``."""
    if url.startswith("sqlite:"):
        from aegis.store.sqlite import SQLiteStore

        path = url.split("sqlite://", 1)[1]
        path = path[1:] if path.startswith("/") and not path.startswith("//") else path
        return SQLiteStore(path or ":memory:")
    if url.startswith(("postgres://", "postgresql://")):
        from aegis.store.postgres import PostgresStore

        return PostgresStore(url)
    raise ValueError(f"unsupported store url '{url}'")
