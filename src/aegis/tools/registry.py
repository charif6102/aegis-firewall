"""Tool registry: what each tool does, how risky it is, and how to call it reliably."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from jsonschema.exceptions import best_match

from aegis.core.schema import compiled


class Effect(StrEnum):
    READ = "read"  # no side effects
    WRITE = "write"  # changes the user's own data
    EXTERNAL = "external"  # sends data outside (email, HTTP, share)
    FINANCIAL = "financial"  # moves money
    DESTRUCTIVE = "destructive"  # deletes data


SIDE_EFFECTS = {Effect.WRITE, Effect.EXTERNAL, Effect.FINANCIAL, Effect.DESTRUCTIVE}

ToolFn = Callable[..., Any] | Callable[..., Awaitable[Any]]


class ToolError(Exception):
    """A tool failed permanently (bad input, not found). Not retried."""


class TransientToolError(ToolError):
    """A tool failed in a way worth retrying (timeout, 5xx, rate limit)."""


@dataclass
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]  # JSON Schema for the arguments object
    effect: Effect = Effect.READ
    sensitive_args: frozenset[str] = frozenset()  # args untrusted data must not control
    egress_args: frozenset[str] = frozenset()  # args whose content leaves the system
    destination_args: frozenset[str] = frozenset()  # args naming where data goes
    output_private: bool = False  # tool returns the user's private data
    output_trusted: bool = False  # operator vouches for this tool's output (e.g. the user's own contacts)
    timeout_s: float = 10.0
    max_retries: int = 2
    fn: ToolFn | None = field(default=None, repr=False)
    _validator: Any = field(default=None, init=False, repr=False, compare=False)

    @property
    def has_side_effects(self) -> bool:
        return self.effect in SIDE_EFFECTS

    def validate_args(self, args: dict[str, Any]) -> None:
        if self._validator is None:
            self._validator = compiled(self.parameters)  # checked and compiled once per tool
        err = best_match(self._validator.iter_errors(args))
        if err is not None:
            raise ToolError(f"invalid arguments for {self.name}: {err.message}") from err

    async def invoke(self, args: dict[str, Any]) -> Any:
        if self.fn is None:
            raise ToolError(f"tool {self.name} has no implementation")
        result = self.fn(**args)
        if inspect.isawaitable(result):
            result = await result
        return result

    def describe(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "parameters": self.parameters,
            "effect": self.effect.value,
            "sensitive_args": sorted(self.sensitive_args),
        }


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> ToolSpec:
        if spec.name in self._tools:
            raise ValueError(f"tool '{spec.name}' already registered")
        unknown = (spec.sensitive_args | spec.egress_args | spec.destination_args) - set(
            spec.parameters.get("properties", {})
        )
        if unknown:
            raise ValueError(f"tool '{spec.name}' marks unknown args: {sorted(unknown)}")
        self._tools[spec.name] = spec
        return spec

    def tool(self, **kwargs: Any) -> Callable[[ToolFn], ToolFn]:
        """Decorator form: ``@registry.tool(name=..., parameters=..., effect=...)``."""

        def wrap(fn: ToolFn) -> ToolFn:
            kwargs.setdefault("name", fn.__name__)
            kwargs.setdefault("description", (fn.__doc__ or "").strip())
            for key in ("sensitive_args", "egress_args", "destination_args"):
                if key in kwargs:
                    kwargs[key] = frozenset(kwargs[key])
            self.register(ToolSpec(fn=fn, **kwargs))
            return fn

        return wrap

    def get(self, name: str) -> ToolSpec:
        try:
            return self._tools[name]
        except KeyError:
            raise ToolError(f"unknown tool '{name}'") from None

    def __contains__(self, name: str) -> bool:
        return name in self._tools

    def all(self) -> list[ToolSpec]:
        return list(self._tools.values())
