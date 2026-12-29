"""Storage interface. Implementations: SQLite (dev, tests), Postgres (production)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from typing import Any, Protocol

from aegis.runtime.state import Approval, ApprovalStatus, RunState

GENESIS = "0" * 64


def canonical(event: dict[str, Any]) -> str:
    return json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def chain_event(prev: str | None, event: dict[str, Any]) -> dict[str, Any]:
    """Link an event to the previous one of its run: ``hash = sha256(canonical(event with prev))``.
    The event is first normalised through JSON, exactly as the store will keep it, so the hash can be
    recomputed from what is read back."""
    ev: dict[str, Any] = json.loads(json.dumps(event, default=str))
    ev.pop("hash", None)
    ev["prev"] = prev or GENESIS
    ev["hash"] = hashlib.sha256(canonical(ev).encode()).hexdigest()
    return ev


def verify_chain(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Check a run's event log: every event's hash matches its content and links to the one before.
    An edited event breaks its own hash; a deleted or reordered one breaks the next link."""
    prev: str | None = None
    legacy = 0
    for i, ev in enumerate(events):
        h = ev.get("hash")
        if h is None:
            if prev is None:  # written before the chain existed
                legacy += 1
                continue
            return {
                "ok": False,
                "events": len(events),
                "broken_at": i,
                "reason": "event without a hash after the chain started",
            }
        body = {k: v for k, v in ev.items() if k != "hash"}
        if hashlib.sha256(canonical(body).encode()).hexdigest() != h:
            return {
                "ok": False,
                "events": len(events),
                "broken_at": i,
                "reason": "event content does not match its hash",
            }
        if ev.get("prev") != (prev or GENESIS):
            return {
                "ok": False,
                "events": len(events),
                "broken_at": i,
                "reason": "link to the previous event is broken",
            }
        prev = h
    return {"ok": True, "events": len(events), "legacy_unchained": legacy, "head": prev}


class Store(Protocol):
    async def init(self) -> None: ...
    async def close(self) -> None: ...
    async def ping(self) -> bool: ...

    # runs and checkpoints
    async def save_run(self, state: RunState) -> None: ...
    async def get_run(self, run_id: str) -> RunState | None: ...
    async def list_runs(self, tenant: str | None = None, limit: int = 50) -> list[RunState]: ...

    # event log (trace + replay source)
    async def append_event(self, run_id: str, event: dict[str, Any]) -> None:
        """Append to the run's log, hash-chained to the run's previous event (see ``chain_event``)."""
        ...

    async def get_events(self, run_id: str) -> list[dict[str, Any]]: ...

    # approvals
    async def save_approval(self, approval: Approval) -> None: ...
    async def get_approval(self, approval_id: str) -> Approval | None: ...
    async def list_approvals(
        self, status: ApprovalStatus | None = None, limit: int = 100, tenant: str | None = None
    ) -> list[Approval]: ...

    # settings: small durable key/value records (tool pins); never purged by retention
    async def get_setting(self, key: str) -> Any | None: ...
    async def put_setting(self, key: str, value: Any) -> None: ...
    async def list_settings(self, prefix: str) -> dict[str, Any]: ...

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
