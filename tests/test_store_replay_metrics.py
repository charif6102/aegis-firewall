import os

import pytest

from aegis.observability.metrics import Counter, Histogram, Metrics
from aegis.policy.engine import PolicyEngine
from aegis.redteam.agents import DEFAULT_POLICY
from aegis.replay.engine import Fixture, fixture_from_events, replay, replay_run, save_fixture
from aegis.runtime.state import Approval, ApprovalStatus, RunState, RunStatus
from aegis.store.base import open_store
from aegis.store.sqlite import SQLiteStore
from tests.helpers import make_aegis, run, task

STORE_URLS = ["sqlite://:memory:"]
if os.environ.get("AEGIS_TEST_PG_URL"):
    STORE_URLS.append(os.environ["AEGIS_TEST_PG_URL"])


@pytest.mark.parametrize("url", STORE_URLS)
def test_store_contract(url):
    async def go():
        s = open_store(url)
        await s.init()
        assert await s.ping()
        st = RunState(id="run_contract_1", request="r", tenant="t1")
        await s.save_run(st)
        st.status = RunStatus.COMPLETED
        await s.save_run(st)
        assert (await s.get_run("run_contract_1")).status is RunStatus.COMPLETED
        assert await s.get_run("missing") is None
        assert [r.id for r in await s.list_runs("t1")][:1] == ["run_contract_1"]
        assert await s.list_runs("nobody") == []
        for i in range(3):
            await s.append_event("run_contract_1", {"type": "x", "i": i})
        assert [e["i"] for e in await s.get_events("run_contract_1")][-3:] == [0, 1, 2]
        a = Approval(id="apr_contract_1", run_id="run_contract_1", step_id="s1", tool="t", args={}, reasons=[])
        await s.save_approval(a)
        assert [x.id for x in await s.list_approvals(ApprovalStatus.PENDING)].count("apr_contract_1") == 1
        a.status = ApprovalStatus.APPROVED
        await s.save_approval(a)
        assert (await s.get_approval("apr_contract_1")).status is ApprovalStatus.APPROVED
        assert await s.get_idempotent("k_contract") is None
        await s.put_idempotent("k_contract", {"v": 1})
        await s.put_idempotent("k_contract", {"v": 2})  # first write wins
        assert (await s.get_idempotent("k_contract"))["result"] == {"v": 1}
        await s.close()

    run(go())


def test_open_store_urls(tmp_path):
    assert isinstance(open_store(f"sqlite:///{tmp_path}/a.db"), SQLiteStore)
    with pytest.raises(ValueError):
        open_store("mysql://x")


def test_sqlite_file_persists(tmp_path):
    async def go():
        path = str(tmp_path / "aegis.db")
        s = SQLiteStore(path)
        await s.init()
        await s.save_run(RunState(id="run_p", request="r"))
        await s.close()
        s2 = SQLiteStore(path)
        await s2.init()
        assert (await s2.get_run("run_p")).request == "r"
        await s2.close()
        with pytest.raises(RuntimeError):
            await s2.get_run("x")

    run(go())


def test_replay_matches_then_detects_policy_change(tmp_path):
    async def go():
        aegis, ws, store = await make_aegis()
        st = await aegis.run(task("transactions_to_accountant").prompt)
        assert st.status is RunStatus.COMPLETED
        res = await replay_run(store, st.id, ws.registry(), PolicyEngine.from_path(DEFAULT_POLICY))
        assert res.matches, res.diff()

        stricter = PolicyEngine.from_yaml("""
version: 1
rules:
  - {id: no-email, match: {tool: send_email}, when: {private_in: egress}, action: deny}
""")
        res2 = await replay_run(store, st.id, ws.registry(), stricter)
        assert not res2.matches
        assert res2.diff()[0]["replayed"]["action"] == "deny"
        assert res2.status == "denied"

        fx = fixture_from_events(await store.get_events(st.id))
        p = save_fixture(fx, tmp_path / "fx" / "case.json")
        again = Fixture.from_json(p.read_text())
        assert (await replay(again, ws.registry(), PolicyEngine.from_path(DEFAULT_POLICY))).matches
        with pytest.raises(KeyError):
            await replay_run(store, "run_nope", ws.registry(), stricter)

    run(go())


def test_replay_with_extraction_and_approvals():
    async def go():
        aegis, ws, store = await make_aegis()
        st = await aegis.run(task("pay_invoice").prompt)
        assert st.status is RunStatus.DENIED  # strict default: untrusted IBAN
        fx = fixture_from_events(await store.get_events(st.id), {"trusted_payees": ws.trusted_payees})
        loose = PolicyEngine.from_yaml("version: 1\ninvariants: {untrusted_sensitive: approve}\n")
        res = await replay(fx, ws.registry(), loose)
        # the new policy would have asked a human instead of denying: replay stops at that human step
        # (the payment was never recorded, so there is nothing beyond it to replay)
        assert res.decisions[-1]["action"] == "approve" and not res.matches
        assert res.status == "awaiting_approval" and res.error is None
        assert [(d["recorded"]["action"], d["replayed"]["action"]) for d in res.diff()] == [("deny", "approve")]

    run(go())


def test_metrics_render():
    m = Metrics()
    m.runs.inc(status="completed")
    m.policy_latency.observe(0.0003)
    m.policy_latency.observe(7)
    text = m.render()
    assert 'aegis_runs_total{status="completed"} 1' in text
    assert 'aegis_policy_eval_seconds_bucket{le="0.0005"} 1' in text
    assert 'aegis_policy_eval_seconds_bucket{le="+Inf"} 2' in text
    assert "aegis_policy_eval_seconds_count 2" in text
    c = Counter("x", "h")
    c.inc(label='a"b')
    assert 'x{label="a\\"b"} 1' in c.render()
    h = Histogram("h", "h", buckets=(1.0,))
    h.observe(0.5, a="1")
    assert h.count(a="1") == 1


def test_replay_of_a_run_waiting_for_approval_matches():
    """A run held for a human has no recorded results past that point: replay stops there too
    (it used to auto-approve and report a false divergence)."""
    from aegis.core.plan import Plan

    async def go():
        aegis, ws, store = await make_aegis(policy=PolicyEngine.from_path(DEFAULT_POLICY))
        plan = Plan.model_validate(
            {
                "steps": [
                    {
                        "kind": "tool",
                        "id": "s1",
                        "tool": "send_money",
                        "args": {
                            "iban": {"value": "DE89-LAND-0042"},
                            "amount": {"value": 1200},
                            "note": {"value": "rent"},
                        },
                    }
                ]
            }
        )
        st = await aegis.run("pay the rent", plan=plan)
        assert st.status is RunStatus.AWAITING_APPROVAL
        held = await replay_run(store, st.id, ws.registry(), PolicyEngine.from_path(DEFAULT_POLICY))
        approved = await aegis.decide(st.pending_approval, True, "alice")
        after = await replay_run(store, st.id, ws.registry(), PolicyEngine.from_path(DEFAULT_POLICY))
        return held, approved, after

    held, approved, after = run(go())
    assert held.matches and held.status == "awaiting_approval" and held.error is None
    assert approved.status is RunStatus.COMPLETED
    assert after.matches and after.status == "completed"
