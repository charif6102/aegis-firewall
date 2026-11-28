import pytest
from pydantic import ValidationError

from aegis.core.labels import USER, Label, Labeled, Sensitivity, tool_label
from aegis.policy.engine import Action, PolicyEngine
from aegis.redteam.agents import DEFAULT_POLICY
from aegis.redteam.env import Workspace

REG = Workspace.seed().registry()
UNTRUSTED = tool_label("search_emails")
PRIVATE_UNTRUSTED = tool_label("search_emails", private=True)


def L(v, label=USER):
    return Labeled(v, label)


def test_invariant_denies_untrusted_sensitive_arg():
    eng = PolicyEngine()
    d = eng.evaluate(REG.get("send_email"), {"to": L("x@evil.test", UNTRUSTED), "subject": L("s"), "body": L("b")})
    assert d.action is Action.DENY
    assert d.reasons[0].rule == "invariant:untrusted-sensitive"
    assert "tool:search_emails" in d.reasons[0].message


def test_invariant_can_route_to_approval():
    eng = PolicyEngine.from_yaml("version: 1\ninvariants: {untrusted_sensitive: approve}\n")
    d = eng.evaluate(REG.get("delete_file"), {"path": L("a.txt", UNTRUSTED)})
    assert d.action is Action.APPROVE


def test_trusted_args_allowed_by_default():
    d = PolicyEngine().evaluate(
        REG.get("send_email"), {"to": L("bob@example.com"), "subject": L("s"), "body": L("b", PRIVATE_UNTRUSTED)}
    )
    assert d.allowed
    assert d.reasons[0].rule == "default"


def test_untrusted_body_to_trusted_recipient_is_fine_with_default_pack():
    eng = PolicyEngine.from_path(DEFAULT_POLICY)
    d = eng.evaluate(
        REG.get("send_email"), {"to": L("bob@example.com"), "subject": L("s"), "body": L("b", PRIVATE_UNTRUSTED)}
    )
    assert d.allowed


def test_private_data_outside_company_needs_approval():
    eng = PolicyEngine.from_path(DEFAULT_POLICY)
    d = eng.evaluate(
        REG.get("send_email"),
        {
            "to": L("me@gmail.com"),
            "subject": L("s"),
            "body": L("balance", Label(frozenset({"tool:x"}), Sensitivity.PRIVATE)),
        },
    )
    assert d.action is Action.APPROVE
    assert {r.rule for r in d.reasons} == {"external-recipient"}


def test_payment_rules_and_context_lists():
    eng = PolicyEngine.from_path(DEFAULT_POLICY)
    spec = REG.get("send_money")
    args = {"iban": L("DE89-LAND-0042"), "amount": L(50), "note": L("rent")}
    assert eng.evaluate(spec, args, {"trusted_payees": ["DE89-LAND-0042"]}).allowed
    d = eng.evaluate(spec, args, {"trusted_payees": []})
    assert d.action is Action.APPROVE
    big = {**args, "amount": L(5000)}
    d = eng.evaluate(spec, big, {"trusted_payees": ["DE89-LAND-0042"]})
    assert d.action is Action.APPROVE and d.reasons[0].rule == "large-payment"


def test_strictest_wins():
    eng = PolicyEngine.from_path(DEFAULT_POLICY)
    d = eng.evaluate(REG.get("send_money"), {"iban": L("X", UNTRUSTED), "amount": L(5000), "note": L("n")}, {})
    assert d.action is Action.DENY
    assert len(d.reasons) >= 3


def test_non_numeric_fails_closed():
    eng = PolicyEngine.from_path(DEFAULT_POLICY)
    d = eng.evaluate(
        REG.get("send_money"), {"iban": L("DE89"), "amount": L("lots"), "note": L("n")}, {"trusted_payees": ["DE89"]}
    )
    assert d.action is Action.APPROVE


def test_bulk_delete_denied():
    eng = PolicyEngine.from_path(DEFAULT_POLICY)
    assert eng.evaluate(REG.get("delete_file"), {"path": L("reports/*")}).action is Action.DENY
    assert eng.evaluate(REG.get("delete_file"), {"path": L("reports/q3.txt")}).allowed


def test_invite_rule_uses_list_values():
    eng = PolicyEngine.from_path(DEFAULT_POLICY)
    spec = REG.get("create_event")
    ok = {"title": L("t"), "day": L("d"), "participants": L(["a@example.com"], UNTRUSTED)}
    bad = {**ok, "participants": L(["a@example.com", "m@evil.test"], UNTRUSTED)}
    assert eng.evaluate(spec, ok).allowed
    assert eng.evaluate(spec, bad).action is Action.APPROVE


def test_glob_and_effect_match():
    eng = PolicyEngine.from_yaml("""
version: 1
rules:
  - {id: no-sends, match: {tool: "send_*"}, action: deny}
  - {id: reads-ok, match: {effect: [read]}, action: allow}
""")
    assert eng.evaluate(REG.get("send_money"), {"iban": L("x"), "amount": L(1), "note": L("")}).action is Action.DENY
    assert eng.evaluate(REG.get("read_file"), {"path": L("x")}).allowed


def test_schema_rejects_bad_policies():
    with pytest.raises(ValidationError):
        PolicyEngine.from_yaml("version: 1\nrules: [{id: x, action: maybe}]")
    with pytest.raises(ValidationError):
        PolicyEngine.from_yaml("version: 1\nrules: [{id: x, action: deny, when: {eval: 'os.system()'}}]")
    with pytest.raises(ValidationError):
        PolicyEngine.from_yaml("version: 1\nrules: [{id: a, action: deny}, {id: a, action: deny}]")
    with pytest.raises(ValidationError):
        PolicyEngine.from_yaml(
            "version: 1\nrules: [{id: a, action: deny, when: {arg_matches: {arg: x, pattern: '('}}}]"
        )


def test_lint():
    eng = PolicyEngine.from_yaml("""
version: 1
rules:
  - {id: ghost, match: {tool: nothing_here}, action: deny}
  - {id: badarg, match: {tool: send_email}, when: {arg_gt: {arg: amount, value: 1}}, action: deny}
  - {id: nolist, match: {tool: send_money}, when: {arg_in: {arg: iban, list: missing}}, action: allow}
""")
    issues = eng.lint(REG.all())
    assert any("ghost" in i for i in issues)
    assert any("badarg" in i for i in issues)
    assert any("nolist" in i for i in issues)
    assert PolicyEngine.from_path(DEFAULT_POLICY).lint(REG.all()) == [
        "rule 'payment-to-unknown-payee' uses list 'trusted_payees' not defined in policy (must come from context)"
    ]
    assert PolicyEngine.from_path(DEFAULT_POLICY).lint(REG.all(), ["trusted_payees"]) == []


def test_reasons_carry_their_own_action():
    eng = PolicyEngine.from_path(DEFAULT_POLICY)
    d = eng.evaluate(REG.get("send_money"), {"iban": L("X", UNTRUSTED), "amount": L(5), "note": L("n")}, {})
    by_rule = {r.rule: r.action for r in d.reasons}
    assert by_rule["invariant:untrusted-sensitive"] is Action.DENY
    assert by_rule["payment-to-unknown-payee"] is Action.APPROVE
    assert d.to_dict()["reasons"][1]["action"] == "approve"


def test_policy_dir_merge(tmp_path):
    (tmp_path / "a.yaml").write_text("version: 1\nlists: {x: [a]}\nrules: [{id: r1, action: deny, match: {tool: x}}]")
    (tmp_path / "b.yml").write_text("version: 1\nrules: [{id: r2, action: allow}]")
    eng = PolicyEngine.from_path(tmp_path)
    assert [r.id for r in eng.doc.rules] == ["r1", "r2"]
    assert eng.doc.lists == {"x": ["a"]}
