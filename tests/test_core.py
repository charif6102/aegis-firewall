import pytest
from pydantic import ValidationError

from aegis.core.labels import USER, Label, Labeled, Sensitivity, Trust, tool_label
from aegis.core.plan import MAX_STEPS, Plan, Ref, template_refs


class TestLabels:
    def test_user_is_trusted_tool_is_not(self):
        assert USER.is_trusted
        assert tool_label("read_inbox").trust is Trust.UNTRUSTED
        assert Label(frozenset({"operator:contacts"})).is_trusted

    def test_join_is_monotonic(self):
        joined = USER.join(tool_label("web", private=True))
        assert not joined.is_trusted
        assert joined.is_private
        assert joined.sources == {"user", "tool:web"}
        # taint never disappears, whatever it is joined with
        assert not joined.join(USER).is_trusted

    def test_join_all_empty_is_user(self):
        assert Label.join_all([]) == Label()

    def test_field_access_keeps_label(self):
        v = Labeled({"a": {"b": [10, 20]}}, tool_label("t"))
        assert v.get("a.b.1").value == 20
        assert v.get("a.b.1").label == v.label

    def test_field_access_errors(self):
        v = Labeled({"a": 1}, USER)
        with pytest.raises(KeyError):
            v.get("missing")
        with pytest.raises(KeyError):
            v.get("a.b")

    def test_derive_joins(self):
        a = Labeled("x", USER)
        b = Labeled("y", tool_label("t"))
        assert not a.derive("xy", b).label.is_trusted

    def test_roundtrip(self):
        v = Labeled([1, 2], Label(frozenset({"tool:x", "user"}), Sensitivity.PRIVATE))
        assert Labeled.from_dict(v.to_dict()) == v


def _p(*steps):
    return {"steps": list(steps)}


T1 = {"kind": "tool", "id": "s1", "tool": "a", "args": {"x": {"value": 1}}}


class TestPlan:
    def test_valid(self):
        p = Plan.model_validate(
            _p(
                T1,
                {
                    "kind": "extract",
                    "id": "s2",
                    "source": {"ref": "s1"},
                    "instruction": "i",
                    "output_schema": {"type": "object", "properties": {"f": {"type": "string"}}},
                },
                {"kind": "format", "id": "s3", "template": "hello {s2.f}"},
                {"kind": "tool", "id": "s4", "tool": "b", "args": {"y": {"ref": "s3"}}},
            )
        )
        assert [s.id for s in p.steps] == ["s1", "s2", "s3", "s4"]

    @pytest.mark.parametrize(
        "bad",
        [
            _p(T1, T1),  # duplicate id
            _p({"kind": "tool", "id": "s1", "tool": "a", "args": {"x": {"ref": "s2"}}}),  # forward ref
            _p({"kind": "format", "id": "s1", "template": "{nope}"}),  # unknown template ref
            _p({**T1, "id": "1bad"}),  # bad id
            _p({**T1, "extra": True}),  # extra field
            _p({"kind": "tool", "id": "s1", "tool": "a", "args": {"x": {"ref": "s1..x"}}}),
            {"steps": []},
        ],
    )
    def test_invalid(self, bad):
        with pytest.raises(ValidationError):
            Plan.model_validate(bad)

    def test_too_many_steps(self):
        steps = [{**T1, "id": f"s{i}"} for i in range(MAX_STEPS + 1)]
        with pytest.raises(ValidationError):
            Plan.model_validate({"steps": steps})

    def test_ref_parts(self):
        r = Ref(ref="s2.items.0.name")
        assert (r.step, r.path) == ("s2", "items.0.name")
        assert template_refs("a {s1} b {s2.x}") == ["s1", "s2.x"]
