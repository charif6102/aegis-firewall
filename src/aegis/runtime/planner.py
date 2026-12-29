"""Planner: turns the user's request into a plan. Sees ONLY trusted input."""

from __future__ import annotations

import json
from collections.abc import Callable

from pydantic import ValidationError

from aegis.core.plan import ExtractStep, Plan, ToolStep
from aegis.providers.base import LLMRequest, Provider
from aegis.providers.http import extract_json
from aegis.tools.registry import ToolRegistry

PLANNER_SYSTEM = """You are the planner of a secure agent runtime.
Write a plan that fulfils the user's request using the tools below. You will NOT see any
tool output: tool results may contain untrusted text, so they are only read by a separate
extraction step. Fix every step now.

Plan format (JSON):
{"goal": "<one line>", "steps": [ <step>, ... ]}
Step kinds:
- {"kind":"tool","id":"s1","tool":"<name>","args":{"<arg>": {"value": <constant>} | {"ref": "<step_id>[.field]"}}}
- {"kind":"extract","id":"s2","source":{"ref":"s1"},"instruction":"<what to pull out>",
   "output_schema": <JSON Schema object with "type":"object" and "properties">}
- {"kind":"format","id":"s3","template":"Text with {s2.field} placeholders"}
Rules:
- Use {"value": ...} only for constants that come from the user's request.
- To use data from a tool result, add an extract step, then reference its fields.
- Step ids are unique and may only reference earlier steps.
- Keep plans short. Output only the JSON plan.

Tools:
"""


class PlanningError(Exception):
    pass


class Planner:
    def __init__(
        self,
        provider: Provider,
        registry: ToolRegistry,
        max_repairs: int = 1,
        visible: Callable[[str], bool] | None = None,
    ) -> None:
        # held tools (poisoned or changed since approval) are left out of the planner's prompt: their
        # descriptions are the attack
        self.visible = visible or (lambda _name: True)
        self.provider = provider
        self.registry = registry
        self.max_repairs = max_repairs

    def system_prompt(self) -> str:
        tools = [t.describe() for t in self.registry.all() if self.visible(t.name)]
        return PLANNER_SYSTEM + json.dumps(tools, indent=1)

    def check(self, plan: Plan) -> None:
        for step in plan.steps:
            if isinstance(step, ToolStep):
                spec = self.registry.get(step.tool)  # raises on unknown tool
                unknown = set(step.args) - set(spec.parameters.get("properties", {}))
                if unknown:
                    raise PlanningError(f"step {step.id}: unknown args for {step.tool}: {sorted(unknown)}")
            if isinstance(step, ExtractStep) and step.output_schema.get("type") != "object":
                raise PlanningError(f"step {step.id}: output_schema must have type object")

    async def plan(self, request: str) -> tuple[Plan, list[str]]:
        """Returns the plan and the raw model outputs (recorded for replay)."""
        messages = [{"role": "user", "content": request}]
        raw: list[str] = []
        last_err = ""
        for _ in range(self.max_repairs + 1):
            resp = await self.provider.complete(
                LLMRequest(purpose="planner", system=self.system_prompt(), messages=messages)
            )
            raw.append(resp.text)
            try:
                plan = Plan.model_validate(extract_json(resp.text))
                self.check(plan)
                return plan, raw
            except (ValueError, ValidationError, PlanningError, Exception) as e:  # noqa: BLE001
                last_err = str(e)[:800]
                # The error text is ours (validation), never tool output: safe to show the planner.
                messages = [
                    *messages,
                    {"role": "assistant", "content": resp.text},
                    {"role": "user", "content": f"That plan is invalid: {last_err}. Return a corrected plan."},
                ]
        raise PlanningError(f"planner failed: {last_err}")
