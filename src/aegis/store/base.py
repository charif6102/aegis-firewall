"""Storage interface. Implementations: SQLite (dev, tests), Postgres (production)."""

from __future__ import annotations

from collections.abc import Callable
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
    async def list_approvals(
        self, status: ApprovalStatus | None = None, limit: int = 100, tenant: str | None = None
    ) -> list[Approval]: ...

    # idempotency: results of side-effecting calls, keyed by run+step
    async def get_idempotent(self, key: str) -> Any | None: ...
    async def put_idempotent(self, key: str, result: Any) -> None: ...

    # Work distribution. A run is owned by at most one process at a time through a lease that the
    # owner renews; a lease that expires (the owner died) makes the run claimable again. Lease times
    # come from the store's clock, so clock skew between pods cannot cause an early takeover.
    async def create_run(self, state: RunState, owner: str | None, lease_s: float) -> None:
        """Insert a new run. With an owner the caller holds the lease from the first instant;
        without one the run is queued and workers are woken up."""
        ...

    async def claim_runs(self, owner: str, lease_s: float, limit: int) -> list[RunState]:
        """Atomically take up to ``limit`` queued runs or runs whose lease expired (oldest first)."""
        ...

    async def acquire_lease(self, run_id: str, owner: str, lease_s: float) -> bool: ...
    async def renew_lease(self, run_id: str, owner: str, lease_s: float) -> bool: ...
    async def release_lease(self, run_id: str, owner: str) -> None: ...
    async def queue_stats(self) -> dict[str, float]: ...

    async def notify(self, channel: str, payload: str) -> None:
        """Broadcast to every process's listeners (all replicas with Postgres)."""
        ...

    async def purge(self, older_than: float, limit: int) -> int:
        """Delete up to ``limit`` finished runs last updated before ``older_than`` (epoch seconds), with
        their events, approvals and idempotency records. Safe to run from many processes at once."""
        ...

    def add_listener(self, handler: Callable[[str, str], None]) -> None:
        """Call ``handler(channel, payload)`` on "work" (a run was queued) and "run" (a run changed,
        payload = run id). Postgres delivers these across processes with LISTEN/NOTIFY."""
        ...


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
