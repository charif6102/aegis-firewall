"""Scale-out guarantees: exclusive claims, leases, takeover without double execution, tenant scoping.

Every test runs against SQLite and, when ``AEGIS_TEST_PG_URL`` is set, against PostgreSQL with
separate connection pools per "process", the way two pods share one database.
"""

from __future__ import annotations

import asyncio
import os
from typing import Any

import pytest

from aegis.core.plan import Plan
from aegis.redteam.env import Workspace
from aegis.runtime.state import Approval, ApprovalStatus, RunStatus
from aegis.runtime.worker import RunWorker
from tests.helpers import make_aegis, run

PG = os.environ.get("AEGIS_TEST_PG_URL")
LANDLORD = "DE89-LAND-0042"  # on the trusted payee list, so the policy allows the payment
BACKENDS = ["sqlite"] + (["postgres"] if PG else [])

PAY_PLAN = Plan.model_validate(
    {
        "goal": "pay rent",
        "steps": [
            {
                "kind": "tool",
                "id": "s1",
                "tool": "send_money",
                "args": {"iban": {"value": LANDLORD}, "amount": {"value": 12.5}, "note": {"value": "rent"}},
            }
        ],
    }
)


async def open_stores(kind: str, tmp_path: Any, n: int) -> list[Any]:
    """n independent store handles on the same database (n "processes")."""
    if kind == "sqlite":
        from aegis.store.sqlite import SQLiteStore

        s = SQLiteStore(f"{tmp_path}/scale.db")
        await s.init()
        return [s] * n  # SQLite is one process by nature: share the handle
    from aegis.store.postgres import PostgresStore

    stores = [PostgresStore(PG or "", min_size=1, max_size=5) for _ in range(n)]
    for s in stores:
        await s.init()
    async with stores[0]._pool.acquire() as c:
        await c.execute("TRUNCATE aegis_runs, aegis_events, aegis_approvals, aegis_idempotency")
    return stores


async def close_all(stores: list[Any]) -> None:
    for s in {id(s): s for s in stores}.values():
        await s.close()


@pytest.mark.parametrize("kind", BACKENDS)
def test_claims_are_exclusive_under_concurrency(kind, tmp_path):
    async def go():
        stores = await open_stores(kind, tmp_path, 4)
        aegis, _, _ = await make_aegis(store=stores[0])
        for i in range(200):
            await stores[0].create_run(aegis.new_run(f"r{i}", "acme", PAY_PLAN), None, 30)
        got: list[list[str]] = [[] for _ in stores]

        async def claimer(i: int) -> None:
            while batch := await stores[i].claim_runs(f"owner{i}", 30, 7):
                got[i].extend(r.id for r in batch)

        await asyncio.gather(*(claimer(i) for i in range(len(stores))))
        flat = [x for g in got for x in g]
        assert len(flat) == 200 and len(set(flat)) == 200  # every run once, no run twice
        if kind == "postgres":
            assert sum(1 for g in got if g) > 1  # the work really was spread
        await close_all(stores)

    run(go())


@pytest.mark.parametrize("kind", BACKENDS)
def test_live_lease_is_respected_and_expired_lease_is_taken_over(kind, tmp_path):
    async def go():
        a_store, b_store = await open_stores(kind, tmp_path, 2)
        aegis, _, _ = await make_aegis(store=a_store)
        st = aegis.new_run("pay", "acme", PAY_PLAN)
        await a_store.create_run(st, "A", 0.4)
        assert await b_store.claim_runs("B", 30, 10) == []  # A is alive
        assert not await b_store.acquire_lease(st.id, "B", 30)
        assert await a_store.renew_lease(st.id, "A", 0.4)
        await asyncio.sleep(0.6)  # A went silent
        assert [r.id for r in await b_store.claim_runs("B", 30, 10)] == [st.id]
        assert not await a_store.renew_lease(st.id, "A", 0.4)  # A learns it lost the run
        await b_store.release_lease(st.id, "A")  # a stale owner cannot release B's lease
        assert not await a_store.acquire_lease(st.id, "A", 30)
        await close_all([a_store, b_store])

    run(go())


@pytest.mark.parametrize("kind", BACKENDS)
def test_approvals_are_listed_per_tenant(kind, tmp_path):
    """Before: the 100 newest approvals of all tenants were loaded, then filtered, so a tenant
    with older approvals saw nothing. Now the query is scoped."""

    async def go():
        (s,) = await open_stores(kind, tmp_path, 1)
        await s.save_approval(Approval("apr_old", "run_x", "s1", "send_money", {}, [], created_at=1.0, tenant="a"))
        for i in range(150):
            await s.save_approval(Approval(f"apr_b{i}", "run_y", "s1", "t", {}, [], created_at=10.0 + i, tenant="b"))
        mine = await s.list_approvals(ApprovalStatus.PENDING, 100, tenant="a")
        assert [x.id for x in mine] == ["apr_old"]
        assert len(await s.list_approvals(ApprovalStatus.PENDING, 100, tenant="b")) == 100
        await close_all([s])

    run(go())


class CrashableStore:
    """Wraps a store; after ``crash()`` the process behaves as if killed: it stops renewing and
    releasing its leases, and its next checkpoint never returns."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.crashed = False
        self.dead = asyncio.Event()

    def crash(self) -> None:
        self.crashed = True
        self.dead.set()

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    async def renew_lease(self, *a: Any) -> bool:
        return True if self.crashed else await self.inner.renew_lease(*a)

    async def release_lease(self, *a: Any) -> None:
        if not self.crashed:
            await self.inner.release_lease(*a)

    async def save_run(self, state: Any) -> None:
        if self.crashed:
            await asyncio.Event().wait()  # hangs forever: the process is gone
        await self.inner.save_run(state)


async def two_engines(kind: str, tmp_path: Any, lease_s: float) -> tuple[Any, Any, Workspace, CrashableStore, Any]:
    a_raw, b_store = await open_stores(kind, tmp_path, 2)
    ws = Workspace.seed()
    a_store = CrashableStore(a_raw)
    a, _, _ = await make_aegis(ws=ws, store=a_store)  # type: ignore[arg-type]
    b, _, _ = await make_aegis(ws=ws, store=b_store)
    a.lease_s = b.lease_s = lease_s
    return a, b, ws, a_store, b_store


@pytest.mark.parametrize("kind", BACKENDS)
def test_owner_dies_after_payment_new_owner_finishes_without_paying_again(kind, tmp_path):
    async def go():
        a, b, ws, a_store, b_store = await two_engines(kind, tmp_path, 0.5)
        spec = a.registry.get("send_money")
        orig = spec.fn
        calls = 0

        def paying(**kw: Any) -> Any:
            nonlocal calls
            calls += 1
            out = orig(**kw)
            a_store.crash()  # the money left; the process dies before its checkpoint
            return out

        spec.fn = paying
        task_a = asyncio.ensure_future(a.submit("pay rent", "acme", PAY_PLAN))
        await asyncio.wait_for(a_store.dead.wait(), 10)
        stop = asyncio.Event()
        worker = RunWorker(b, "B", concurrency=4, lease_s=0.5, idle_poll_s=0.05)
        wt = asyncio.ensure_future(worker.run(stop))
        run_id = None
        for _ in range(200):
            runs = await b_store.list_runs("acme")
            if runs and runs[0].status is RunStatus.COMPLETED:
                run_id = runs[0].id
                break
            await asyncio.sleep(0.05)
        stop.set()
        task_a.cancel()
        await asyncio.gather(wt, task_a, return_exceptions=True)
        assert run_id is not None, "the new owner did not finish the run"
        paid = [t for t in ws.transactions if t["note"] == "rent" and t["amount"] == -12.5]
        assert calls == 1 and len(paid) == 1  # paid exactly once, by either process
        assert b.metrics.lease_takeovers.value() == 1
        await close_all([a_store.inner, b_store])

    run(go())


@pytest.mark.parametrize("kind", BACKENDS)
def test_owner_dies_during_payment_new_owner_asks_a_human(kind, tmp_path):
    """The outcome of the in-flight call is unknown: never guess, never pay twice automatically."""

    async def go():
        a, b, _ws, a_store, b_store = await two_engines(kind, tmp_path, 0.5)
        spec = a.registry.get("send_money")
        calls = 0

        async def hanging(**kw: Any) -> Any:
            nonlocal calls
            calls += 1
            a_store.crash()
            await asyncio.Event().wait()  # the process dies inside the call

        spec.fn = hanging
        task_a = asyncio.ensure_future(a.submit("pay rent", "acme", PAY_PLAN))
        await asyncio.wait_for(a_store.dead.wait(), 10)
        stop = asyncio.Event()
        wt = asyncio.ensure_future(RunWorker(b, "B", 4, 0.5, 0.05).run(stop))
        st = None
        for _ in range(200):
            runs = await b_store.list_runs("acme")
            if runs and runs[0].status is RunStatus.AWAITING_APPROVAL:
                st = runs[0]
                break
            await asyncio.sleep(0.05)
        stop.set()
        task_a.cancel()
        await asyncio.gather(wt, task_a, return_exceptions=True)
        assert st is not None and calls == 1
        (appr,) = await b_store.list_approvals(ApprovalStatus.PENDING, tenant="acme")
        assert appr.step_id.endswith(":in_doubt")
        await close_all([a_store.inner, b_store])

    run(go())


@pytest.mark.parametrize("kind", BACKENDS)
def test_queued_runs_are_worked_by_a_pool(kind, tmp_path):
    async def go():
        stores = await open_stores(kind, tmp_path, 3)
        engines = []
        for s in stores:
            e, _, _ = await make_aegis(store=s)
            engines.append(e)
        for i in range(60):
            await engines[0].submit(f"q{i}", "acme", PAY_PLAN, wait=False)
        stop = asyncio.Event()
        workers = [RunWorker(e, f"W{i}", 8, 5.0, 0.05) for i, e in enumerate(engines)]
        tasks = [asyncio.ensure_future(w.run(stop)) for w in workers]
        for _ in range(400):
            stats = await stores[0].queue_stats()
            if stats["queued"] == 0 and stats["active"] == 0:
                break
            await asyncio.sleep(0.05)
        stop.set()
        await asyncio.gather(*tasks, return_exceptions=True)
        runs = await stores[0].list_runs("acme", 100)
        assert len(runs) == 60 and all(r.status is RunStatus.COMPLETED for r in runs)
        await close_all(stores)

    run(go())


@pytest.mark.parametrize("kind", BACKENDS)
def test_retention_deletes_only_old_finished_runs(kind, tmp_path):
    async def go():
        import time

        from aegis.runtime.state import RunState

        (s,) = await open_stores(kind, tmp_path, 1)
        now = time.time()

        async def put(run_id: str, status: RunStatus, age_days: float) -> None:
            st = RunState(id=run_id, request="r", tenant="acme", status=status)
            await s.save_run(st)
            await s.append_event(run_id, {"type": "status", "ts": now})
            await s.save_approval(Approval(f"apr_{run_id}", run_id, "s1", "t", {}, [], tenant="acme"))
            # age the row directly: save_run always stamps "now"
            ts = now - age_days * 86400
            if kind == "sqlite":
                await s._run(lambda: s._c().execute("UPDATE runs SET updated_at=? WHERE id=?", (ts, run_id)))
            else:
                async with s._pool.acquire() as c:
                    await c.execute("UPDATE aegis_runs SET updated_at=$1 WHERE id=$2", ts, run_id)

        await put("run_old_done", RunStatus.COMPLETED, 40)
        await put("run_old_denied", RunStatus.DENIED, 90)
        await put("run_old_waiting", RunStatus.AWAITING_APPROVAL, 40)  # a human still has to decide
        await put("run_new_done", RunStatus.COMPLETED, 1)
        deleted = 0
        while (n := await s.purge(now - 30 * 86400, 1)) > 0:  # batches of 1 to exercise the loop
            deleted += n
        assert deleted == 2
        left = {r.id for r in await s.list_runs("acme", 10)}
        assert left == {"run_old_waiting", "run_new_done"}
        assert await s.get_events("run_old_done") == []
        assert await s.get_approval("apr_run_old_done") is None
        assert await s.get_approval("apr_run_old_waiting") is not None
        await close_all([s])

    run(go())
