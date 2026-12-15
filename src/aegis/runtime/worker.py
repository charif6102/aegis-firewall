"""Run ownership and the worker pool that lets any number of engine processes share one database.

Two pieces:

* ``LeaseKeeper``: while a process works on a run it renews the run's lease every ``lease_s / 3``.
  If a renewal fails (another process took the run over after this one stalled for longer than the
  lease), the work is cancelled at once, so two processes never keep executing the same run.
* ``RunWorker``: claims queued runs and runs whose owner died (lease expired), up to ``concurrency``
  at a time, and wakes up on a store notification instead of polling in a tight loop.

Crash safety for the step that was in flight when an owner died comes from the executor's
idempotency keys (run id + step id): the new owner gets the recorded result instead of calling
the tool a second time, or marks the step in doubt.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import socket
import uuid
from collections.abc import AsyncIterator
from typing import TYPE_CHECKING

from aegis.runtime.state import RunState, RunStatus

if TYPE_CHECKING:
    from aegis.runtime.agent import Aegis

log = logging.getLogger("aegis.worker")


def owner_id() -> str:
    """Unique per process: pod name (or host) + pid + random suffix."""
    host = os.environ.get("POD_NAME") or socket.gethostname()
    return f"{host}:{os.getpid()}:{uuid.uuid4().hex[:6]}"


class LeaseLost(Exception):
    """Another process owns the run now."""


@contextlib.asynccontextmanager
async def lease_keeper(aegis: Aegis, run_id: str, owner: str, lease_s: float) -> AsyncIterator[None]:
    """Keep the lease on ``run_id`` alive for the duration of the block; cancel the block if it is lost."""
    task = asyncio.current_task()
    lost = False

    async def heartbeat() -> None:
        nonlocal lost
        while True:
            await asyncio.sleep(lease_s / 3)
            try:
                ok = await aegis.store.renew_lease(run_id, owner, lease_s)
            except Exception as e:  # noqa: BLE001 (store hiccup: try again next beat, the lease has slack)
                log.warning("lease renewal error for %s: %s", run_id, e)
                continue
            if not ok:
                lost = True
                aegis.metrics.leases_lost.inc()
                log.error("lease on %s lost to another process; stopping this copy", run_id)
                if task is not None:
                    task.cancel()
                return

    hb = asyncio.ensure_future(heartbeat())
    try:
        yield
    except asyncio.CancelledError:
        if lost:
            if task is not None:
                task.uncancel()  # the cancellation was ours; the caller sees LeaseLost instead
            raise LeaseLost(run_id) from None
        raise
    finally:
        hb.cancel()
        if not lost:
            with contextlib.suppress(Exception):
                await aegis.store.release_lease(run_id, owner)


class RunWorker:
    def __init__(
        self,
        aegis: Aegis,
        owner: str,
        concurrency: int = 16,
        lease_s: float = 30.0,
        idle_poll_s: float = 2.0,
    ) -> None:
        self.aegis = aegis
        self.owner = owner
        self.concurrency = concurrency
        self.lease_s = lease_s
        self.idle_poll_s = idle_poll_s
        self.active: set[asyncio.Task[None]] = set()
        self._wake = asyncio.Event()
        aegis.store.add_listener(self._on_notify)

    def _on_notify(self, channel: str, _payload: str) -> None:
        if channel == "work":
            self._wake.set()

    async def run(self, stop: asyncio.Event) -> None:
        log.info("worker %s started (concurrency %d, lease %.0fs)", self.owner, self.concurrency, self.lease_s)
        while not stop.is_set():
            free = self.concurrency - len(self.active)
            claimed: list[RunState] = []
            if free > 0:
                try:
                    claimed = await self.aegis.store.claim_runs(self.owner, self.lease_s, free)
                except Exception as e:  # noqa: BLE001 (database blip: back off, never crash the loop)
                    log.warning("claim failed: %s", e)
            for st in claimed:
                t = asyncio.ensure_future(self._process(st))
                self.active.add(t)
                t.add_done_callback(self._done)
            if len(claimed) < max(free, 1):
                # nothing more to take right now: sleep until notified, a slot frees up, or the poll interval
                self._wake.clear()
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(self._wake.wait(), self.idle_poll_s)
        for t in list(self.active):
            t.cancel()

    def _done(self, t: asyncio.Task[None]) -> None:
        self.active.discard(t)
        self._wake.set()

    async def _process(self, st: RunState) -> None:
        m = self.aegis.metrics
        if st.status is not RunStatus.QUEUED:
            m.lease_takeovers.inc()
            log.warning("taking over run %s (status %s, step %d)", st.id, st.status.value, st.next_step)
        try:
            async with lease_keeper(self.aegis, st.id, self.owner, self.lease_s):
                await self.aegis.execute(st)
        except LeaseLost:
            pass
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("run %s failed in the worker", st.id)
