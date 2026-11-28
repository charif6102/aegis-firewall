"""The plan language.

A plan is a short, typed program written by the planner model from the user's
request *before* any untrusted content is read. It has no loops, no eval and
no conditionals on untrusted data, so control flow is fixed up front and can
be validated statically.

Step kinds:
- ``tool``: call a registered tool with arguments
- ``extract``: ask the quarantined model to pull typed fields out of a value
- ``format``: build a string from a template and references
"""

from __future__ import annotations

import re
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{0,31}$")
_REF = re.compile(r"^([a-zA-Z][a-zA-Z0-9_]{0,31})((?:\.[a-zA-Z0-9_]+)*)$")
_TEMPLATE_REF = re.compile(r"\{([a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)*)\}")

MAX_STEPS = 32


class Literal_(BaseModel):
    """A constant written by the planner. The planner saw only trusted input,
    so literals are labeled trusted (source ``user``)."""

    model_config = ConfigDict(extra="forbid")
    value: Any


class Ref(BaseModel):
    """A reference to an earlier step's output, optionally a field path."""

    model_config = ConfigDict(extra="forbid")
    ref: str

    @model_validator(mode="after")
    def _check(self) -> Ref:
        if not _REF.match(self.ref):
            raise ValueError(f"invalid reference '{self.ref}'")
        return self

    @property
    def step(self) -> str:
        return self.ref.split(".", 1)[0]

    @property
    def path(self) -> str:
        return self.ref.split(".", 1)[1] if "." in self.ref else ""


Arg = Literal_ | Ref


class ToolStep(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["tool"] = "tool"
    id: str
    tool: str
    args: dict[str, Arg] = Field(default_factory=dict)


class ExtractStep(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["extract"] = "extract"
    id: str
    source: Ref
    instruction: str
    output_schema: dict[str, Any]


class FormatStep(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["format"] = "format"
    id: str
    template: str

    def refs(self) -> list[Ref]:
        return [Ref(ref=m) for m in _TEMPLATE_REF.findall(self.template)]


Step = Annotated[ToolStep | ExtractStep | FormatStep, Field(discriminator="kind")]


class Plan(BaseModel):
    model_config = ConfigDict(extra="forbid")
    goal: str = ""
    steps: list[Step]

    @model_validator(mode="after")
    def _validate(self) -> Plan:
        if not self.steps:
            raise ValueError("plan has no steps")
        if len(self.steps) > MAX_STEPS:
            raise ValueError(f"plan has {len(self.steps)} steps; limit is {MAX_STEPS}")
        seen: set[str] = set()
        for step in self.steps:
            if not _ID.match(step.id):
                raise ValueError(f"invalid step id '{step.id}'")
            if step.id in seen:
                raise ValueError(f"duplicate step id '{step.id}'")
            for r in step_refs(step):
                if r.step not in seen:
                    raise ValueError(f"step '{step.id}' references '{r.step}', which is not an earlier step")
            seen.add(step.id)
        return self


def step_refs(step: ToolStep | ExtractStep | FormatStep) -> list[Ref]:
    if isinstance(step, ToolStep):
        return [a for a in step.args.values() if isinstance(a, Ref)]
    if isinstance(step, ExtractStep):
        return [step.source]
    return step.refs()


def render_template(template: str, lookup: dict[str, str]) -> str:
    return _TEMPLATE_REF.sub(lambda m: lookup[m.group(1)], template)


def template_refs(template: str) -> list[str]:
    return _TEMPLATE_REF.findall(template)
