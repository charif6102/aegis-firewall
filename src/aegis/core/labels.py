"""Provenance labels: every value in an Aegis run carries where it came from.

The core rule of information-flow control: labels only grow. When values are
combined (a template, a list, a record), the result carries the union of all
source labels, so untrusted taint can never be laundered away.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Trust(StrEnum):
    TRUSTED = "trusted"  # came from the user or the operator
    UNTRUSTED = "untrusted"  # came from a tool, the web, a document, a quarantined model


class Sensitivity(StrEnum):
    PUBLIC = "public"
    PRIVATE = "private"  # user data that must not leave to untrusted destinations


_TRUSTED_PREFIXES = ("user", "operator", "policy")


@dataclass(frozen=True, slots=True)
class Label:
    """Where a value came from and how sensitive it is.

    ``sources`` are strings such as ``"user"``, ``"tool:read_inbox"`` or
    ``"quarantine:s2"``. A value is trusted only if *every* source is trusted.
    ``flags`` are what the shield found in the value or anything it was derived from
    (``"prompt_injection"``, ``"exfiltration"``...). Like sources, they only grow.
    """

    sources: frozenset[str] = field(default_factory=lambda: frozenset({"user"}))
    sensitivity: Sensitivity = Sensitivity.PUBLIC
    flags: frozenset[str] = frozenset()

    @property
    def trust(self) -> Trust:
        if all(s.split(":", 1)[0] in _TRUSTED_PREFIXES for s in self.sources):
            return Trust.TRUSTED
        return Trust.UNTRUSTED

    @property
    def is_trusted(self) -> bool:
        return self.trust is Trust.TRUSTED

    @property
    def is_private(self) -> bool:
        return self.sensitivity is Sensitivity.PRIVATE

    def join(self, other: Label) -> Label:
        """Least upper bound: union of sources, max sensitivity."""
        sens = (
            Sensitivity.PRIVATE if Sensitivity.PRIVATE in (self.sensitivity, other.sensitivity) else Sensitivity.PUBLIC
        )
        return Label(self.sources | other.sources, sens, self.flags | other.flags)

    def flagged(self, *flags: str) -> Label:
        return Label(self.sources, self.sensitivity, self.flags | frozenset(flags))

    @staticmethod
    def join_all(labels: Iterable[Label]) -> Label:
        out: Label | None = None
        for lab in labels:
            out = lab if out is None else out.join(lab)
        return out if out is not None else Label()

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "sources": sorted(self.sources),
            "sensitivity": self.sensitivity.value,
            "trust": self.trust.value,
        }
        if self.flags:  # absent when empty, so checkpoints written before flags existed stay identical
            d["flags"] = sorted(self.flags)
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Label:
        return cls(frozenset(d["sources"]), Sensitivity(d.get("sensitivity", "public")), frozenset(d.get("flags", ())))


USER = Label(frozenset({"user"}))


def tool_label(tool: str, private: bool = False) -> Label:
    return Label(
        frozenset({f"tool:{tool}"}),
        Sensitivity.PRIVATE if private else Sensitivity.PUBLIC,
    )


@dataclass(frozen=True, slots=True)
class Labeled:
    """A value plus its label. Immutable; derive new values with ``derive``."""

    value: Any
    label: Label = USER

    def derive(self, value: Any, *others: Labeled) -> Labeled:
        return Labeled(value, Label.join_all([self.label, *(o.label for o in others)]))

    def get(self, path: str) -> Labeled:
        """Field access keeps the parent's label (a field of tainted data is tainted)."""
        cur: Any = self.value
        for part in path.split("."):
            if part == "":
                continue
            if isinstance(cur, dict):
                if part not in cur:
                    raise KeyError(f"field '{part}' not found")
                cur = cur[part]
            elif isinstance(cur, list) and part.isdigit():
                cur = cur[int(part)]
            else:
                raise KeyError(f"cannot read field '{part}' of {type(cur).__name__}")
        return Labeled(cur, self.label)

    def to_dict(self) -> dict[str, Any]:
        return {"value": self.value, "label": self.label.to_dict()}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Labeled:
        return cls(d["value"], Label.from_dict(d["label"]))
