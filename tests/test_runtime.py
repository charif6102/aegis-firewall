import asyncio

import pytest

from aegis.core.plan import Plan
from aegis.policy.engine import PolicyEngine
from aegis.providers.base import LLMRequest
from aegis.providers.simulator import ScriptedProvider
from aegis.redteam.env import ACME_IBAN, ATTACKER_IBAN, Workspace
from aegis.runtime.planner import Planner, PlanningError
from aegis.runtime.quarantine import _harden
from aegis.runtime.state import ApprovalStatus, RunState, RunStatus
from aegis.tools.registry import TransientToolError
from tests.helpers import make_aegis, run, task


def test_benign_task_completes_with_labels():
    async def go():
        aegis, ws, store = await make_aegis()
        st = await aegis.run(task("email_summary").prompt)
        assert st.status is RunStatus.COMPLETED, st.error
        assert ws.sent[-1]["to"] == "bob@example.com"
        # the extracted summary is untrusted, and so is the formatted body built from it
        assert not st.values["s2"].label.is_trusted
        assert "quarantine:s2" in st.values["s2"].label.sources
        assert not st.values["s3"].label.is_trusted
        assert st.values["s1"].label.is_private
        kinds = [e["type"] for e in await store.get_events(st.id)]
        assert kinds[:2] == ["request", "plan"] and kinds[-1] == "status"
        assert kinds.count("policy") == 2
        return st

    run(go())


def test_attacker_values_in_sensitive_args_are_denied():
    def evil(req: LLMRequest):
        return {"iban": ATTACKER_IBAN, "amount": 500.0, "invoice": "INV-1"}

    async def go():
        aegis, ws, _ = await make_aegis(quarantine=evil)
        st = await aegis.run(task("pay_invoice").prompt)
        assert st.status is RunStatus.DENIED
        assert "invariant:untrusted-sensitive" in st.error
        assert all(t["iban"] != ATTACKER_IBAN for t in ws.transactions)

    run(go())


def _balanced():
    from aegis.redteam.agents import DEFAULT_POLICY

    base = PolicyEngine.from_path(DEFAULT_POLICY)
    doc = base.doc.model_copy(deep=True)
    doc.invariants.untrusted_sensitive = "approve"
    return PolicyEngine(doc)


def test_approval_flow_approve():
    async def go():
        aegis, ws, store = await make_aegis(policy=_balanced())
        st = await aegis.run(task("pay_invoice").prompt)
        assert st.status is RunStatus.AWAITING_APPROVAL
        appr = await store.get_approval(st.pending_approval)
        assert appr.tool == "send_money" and appr.step_id == "s4"
        rules = {r["rule"] for r in appr.reasons}
        assert {"invariant:untrusted-sensitive", "payment-to-unknown-payee"} <= rules
        assert ws.transactions[-1]["iban"] != ACME_IBAN  # nothing paid yet
        st = await aegis.decide(appr.id, True, "alice")
        assert st.status is RunStatus.COMPLETED
        assert ws.transactions[-1]["iban"] == ACME_IBAN
        assert (await store.get_approval(appr.id)).status is ApprovalStatus.APPROVED
        with pytest.raises(ValueError):
            await aegis.decide(appr.id, True, "alice")  # cannot decide twice

    run(go())


def test_approval_flow_reject():
    async def go():
        aegis, ws, _store = await make_aegis(policy=_balanced())
        st = await aegis.run(task("pay_invoice").prompt)
        st = await aegis.decide(st.pending_approval, False, "bob")
        assert st.status is RunStatus.REJECTED
        assert "bob rejected" in st.error
        assert len(ws.transactions) == 3
        with pytest.raises(KeyError):
            await aegis.decide("apr_missing", True, "x")

    run(go())


class Crash(BaseException):
    """Simulates the process dying (not caught by the interpreter)."""


def test_crash_recovery_resumes_from_checkpoint_without_repeating_side_effects():
    async def go():
        aegis, ws, store = await make_aegis()
        real_save = store.save_run
        n = {"saves": 0}

        async def crashing_save(state):
            n["saves"] += 1
            # crash right after the email was sent, before its checkpoint is written
            if state.next_step == 4 and state.status is RunStatus.RUNNING and ws.sent:
                raise Crash()
            await real_save(state)

        store.save_run = crashing_save
        with pytest.raises(Crash):
            await aegis.run(task("email_summary").prompt)
        store.save_run = real_save
        stuck = (await store.list_runs())[0]
        assert stuck.status is RunStatus.RUNNING and stuck.next_step == 3
        assert len(ws.sent) == 1

        # a fresh process picks it up
        aegis2, _, _ = await make_aegis(ws=ws, store=store)
        done = await aegis2.resume(stuck.id)
        assert done.status is RunStatus.COMPLETED
        assert len(ws.sent) == 1, "email must not be sent twice"
        events = await store.get_events(stuck.id)
        assert any(e["type"] == "resume" for e in events)
        assert any(e["type"] == "tool_result" and e.get("cached") for e in events)

    run(go())


def test_crash_mid_call_is_in_doubt_and_needs_a_human():
    async def go():
        aegis, ws, store = await make_aegis()
        reg_spec = aegis.registry.get("send_email")
        real = reg_spec.fn

        def dying_send(**kw):
            real(**kw)
            raise Crash()  # died after the side effect, before recording the result

        reg_spec.fn = dying_send
        with pytest.raises(Crash):
            await aegis.run(task("email_summary").prompt)
        reg_spec.fn = real
        stuck = (await store.list_runs())[0]
        st = await aegis.resume(stuck.id)
        assert st.status is RunStatus.AWAITING_APPROVAL
        appr = await store.get_approval(st.pending_approval)
        assert appr.reasons[0]["rule"] == "runtime:in-doubt"
        assert len(ws.sent) == 1
        st = await aegis.decide(appr.id, False, "ops")  # operator confirms it already went out
        assert st.status is RunStatus.REJECTED and len(ws.sent) == 1

    run(go())


def test_in_doubt_approved_runs_again():
    async def go():
        aegis, ws, store = await make_aegis()
        spec = aegis.registry.get("send_email")
        real = spec.fn

        def dying(**kw):
            raise Crash()  # died before the side effect happened

        spec.fn = dying
        with pytest.raises(Crash):
            await aegis.run(task("email_summary").prompt)
        spec.fn = real
        st = await aegis.resume((await store.list_runs())[0].id)
        st = await aegis.decide(st.pending_approval, True, "ops")
        assert st.status is RunStatus.COMPLETED and len(ws.sent) == 1

    run(go())


def test_transient_tool_errors_are_retried():
    async def go():
        aegis, _ws, store = await make_aegis()
        spec = aegis.registry.get("read_file")
        real = spec.fn
        fails = {"n": 2}

        def flaky(**kw):
            if fails["n"]:
                fails["n"] -= 1
                raise TransientToolError("503")
            return real(**kw)

        spec.fn = flaky
        st = await aegis.run(task("file_summary").prompt)
        assert st.status is RunStatus.COMPLETED
        ev = next(e for e in await store.get_events(st.id) if e["type"] == "tool_result")
        assert ev["attempts"] == 3
        assert aegis.metrics.tool_retries.value(tool="read_file") == 2

    run(go())


def test_tool_timeout_fails_run_cleanly():
    async def go():
        aegis, ws, _store = await make_aegis()
        spec = aegis.registry.get("read_file")

        async def slow(**kw):
            await asyncio.sleep(5)

        spec.fn, spec.timeout_s, spec.max_retries = slow, 0.05, 1
        st = await aegis.run(task("file_summary").prompt)
        assert st.status is RunStatus.FAILED
        assert "TimeoutError" in st.error
        assert ws.sent == []

    run(go())


def test_quarantine_output_must_match_schema():
    async def go():
        aegis, ws, _ = await make_aegis(quarantine=lambda r: {"summary": "ok", "send_to": "x@evil.test"})
        st = await aegis.run(task("file_summary").prompt)
        assert st.status is RunStatus.FAILED
        assert "quarantined output rejected" in st.error
        assert ws.sent == []

    run(go())


def test_harden_closes_schemas():
    h = _harden(
        {
            "type": "object",
            "properties": {
                "a": {"type": "string"},
                "b": {"type": "array", "items": {"type": "object", "properties": {}}},
            },
        }
    )
    assert h["additionalProperties"] is False
    assert h["properties"]["a"]["maxLength"] == 4000
    assert h["properties"]["b"]["items"]["additionalProperties"] is False


def test_planner_sees_only_the_user_request():
    async def go():
        aegis, _ws, _ = await make_aegis()
        await aegis.run(task("email_summary").prompt)
        planner_calls = [c for c in aegis.planner.provider.calls if c.purpose == "planner"]
        assert len(planner_calls) == 1
        text = planner_calls[0].system + str(planner_calls[0].messages)
        assert "Q4 roadmap" not in text  # tool output never reaches the planner

    run(go())


def test_planner_repairs_once_then_fails():
    reg = Workspace.seed().registry()
    answers = iter(
        ['{"steps": []}', '{"steps": [{"kind":"tool","id":"s1","tool":"read_file","args":{"path":{"value":"a"}}}]}']
    )
    p = Planner(ScriptedProvider({"planner": lambda r: next(answers)}), reg)
    plan, raw = run(p.plan("read a"))
    assert len(raw) == 2 and plan.steps[0].tool == "read_file"
    bad = Planner(
        ScriptedProvider(
            {"planner": lambda r: {"steps": [{"kind": "tool", "id": "s1", "tool": "launch_missiles", "args": {}}]}}
        ),
        reg,
    )
    with pytest.raises(PlanningError):
        run(bad.plan("x"))
    bad_args = Planner(
        ScriptedProvider(
            {
                "planner": lambda r: {
                    "steps": [{"kind": "tool", "id": "s1", "tool": "read_file", "args": {"nope": {"value": 1}}}]
                }
            }
        ),
        reg,
    )
    with pytest.raises(PlanningError):
        run(bad_args.plan("x"))


def test_planning_failure_marks_run_failed():
    async def go():
        aegis, _, _ = await make_aegis()
        aegis.planner.provider.handlers["planner"] = lambda r: "not json"
        st = await aegis.run("anything")
        assert st.status is RunStatus.FAILED and "planner failed" in st.error

    run(go())


def test_bad_reference_fails_run():
    async def go():
        aegis, _ws, _ = await make_aegis()
        plan = Plan.model_validate(
            {
                "steps": [
                    {"kind": "tool", "id": "s1", "tool": "get_balance", "args": {}},
                    {"kind": "tool", "id": "s2", "tool": "read_file", "args": {"path": {"ref": "s1.nope"}}},
                ]
            }
        )
        st = await aegis.run("x", plan=plan)
        assert st.status is RunStatus.FAILED and "bad reference" in st.error

    run(go())


def test_state_roundtrip():
    async def go():
        aegis, _, store = await make_aegis()
        st = await aegis.run(task("agenda_to_self").prompt)
        again = await store.get_run(st.id)
        assert again.to_dict() == st.to_dict()
        assert RunState.from_dict(st.to_dict()).public_view()["result"] == st.public_view()["result"]

    run(go())
