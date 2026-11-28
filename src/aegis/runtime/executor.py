"""Tool executor: timeouts, retries, circuit breakers, idempotency for side effects."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any

from aegis.observability.metrics import Metrics
from aegis.runtime.reliability import BreakerRegistry, RetryPolicy, call_with_retry
from aegis.store.base import Store
from aegis.tools.registry import ToolSpec, TransientToolError


class InDoubtError(Exception):
    """A side-effecting call started before a crash and its outcome is unknown."""

    def __init__(self, tool: str, key: str) -> None:
        super().__init__(f"call to {tool} may have already run before a crash (key {key})")
        self.tool = tool
        self.key = key


@dataclass
class ExecResult:
    value: Any
    attempts: int
    cached: bool
    latency_ms: float


def idempotency_key(run_id: str, step_id: str, tool: str, args: dict[str, Any]) -> str:
    h = hashlib.sha256(json.dumps(args, sort_keys=True, default=str).encode()).hexdigest()[:16]
    return f"{run_id}:{step_id}:{tool}:{h}"


class ToolExecutor:
    def __init__(
        self,
        store: Store,
        metrics: Metrics | None = None,
        breakers: BreakerRegistry | None = None,
        base_retry: RetryPolicy | None = None,
    ) -> None:
        self.store = store
        self.metrics = metrics or Metrics()
        self.breakers = breakers or BreakerRegistry()
        self.base_retry = base_retry or RetryPolicy()

    async def execute(
        self, spec: ToolSpec, args: dict[str, Any], idem_key: str | None, force_in_doubt: bool = False
    ) -> ExecResult:
        spec.validate_args(args)
        t0 = time.perf_counter()

        # A side-effecting call that already ran (before a crash) is not repeated.
        # An intent marker without a result means we crashed mid-call: the outcome
        # is unknown, so we refuse to guess and hand the decision to a human.
        if spec.has_side_effects and idem_key:
            cached = await self.store.get_idempotent(idem_key)
            if cached is not None:
                self.metrics.tool_calls.inc(tool=spec.name, outcome="idempotent_hit")
                return ExecResult(cached["result"], 0, True, 0.0)
            if not force_in_doubt and await self.store.get_idempotent(idem_key + ":intent") is not None:
                self.metrics.tool_calls.inc(tool=spec.name, outcome="in_doubt")
                raise InDoubtError(spec.name, idem_key)
            await self.store.put_idempotent(idem_key + ":intent", {"started": time.time()})

        attempts = 0

        async def once() -> Any:
            nonlocal attempts
            attempts += 1
            return await spec.invoke(args)

        def on_retry(n: int, exc: BaseException) -> None:
            self.metrics.tool_retries.inc(tool=spec.name)

        policy = RetryPolicy(
            max_retries=spec.max_retries,
            base_delay_s=self.base_retry.base_delay_s,
            max_delay_s=self.base_retry.max_delay_s,
            jitter=self.base_retry.jitter,
        )
        try:
            value = await call_with_retry(
                once,
                policy=policy,
                retry_on=(TransientToolError,),
                timeout_s=spec.timeout_s,
                breaker=self.breakers.get(f"tool:{spec.name}"),
                on_retry=on_retry,
            )
        except Exception:
            self.metrics.tool_calls.inc(tool=spec.name, outcome="error")
            self.metrics.tool_latency.observe(time.perf_counter() - t0, tool=spec.name)
            raise
        if spec.has_side_effects and idem_key:
            await self.store.put_idempotent(idem_key, value)
        dt = time.perf_counter() - t0
        self.metrics.tool_calls.inc(tool=spec.name, outcome="ok")
        self.metrics.tool_latency.observe(dt, tool=spec.name)
        return ExecResult(value, attempts, False, dt * 1000)
