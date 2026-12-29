"""Model provider interface and the fallback chain."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

from aegis.runtime.reliability import (
    BreakerRegistry,
    CircuitOpenError,
    RetryPolicy,
    call_with_retry,
)

Purpose = Literal["planner", "quarantine", "agent", "shield"]


class ProviderError(Exception):
    """Permanent failure (bad request, auth)."""


class TransientProviderError(ProviderError):
    """Retryable failure (rate limit, 5xx, network)."""


@dataclass
class LLMRequest:
    purpose: Purpose
    system: str
    messages: list[dict[str, str]]
    json_schema: dict[str, Any] | None = None
    temperature: float = 0.0
    max_tokens: int = 2048
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class LLMResponse:
    text: str
    model: str
    provider: str
    input_tokens: int = 0
    output_tokens: int = 0
    latency_ms: float = 0.0


@runtime_checkable
class Provider(Protocol):
    name: str

    async def complete(self, req: LLMRequest) -> LLMResponse: ...


class FallbackProvider:
    """Tries providers in order. Each has its own breaker and retry budget, so one
    provider's outage moves traffic to the next instead of failing the run."""

    def __init__(
        self,
        providers: list[Provider],
        retry: RetryPolicy | None = None,
        breakers: BreakerRegistry | None = None,
        timeout_s: float = 60.0,
    ) -> None:
        if not providers:
            raise ValueError("FallbackProvider needs at least one provider")
        self.providers = providers
        self.retry = retry or RetryPolicy(max_retries=2)
        self.breakers = breakers or BreakerRegistry(failure_threshold=3, reset_timeout_s=30)
        self.timeout_s = timeout_s
        self.name = "fallback(" + ",".join(p.name for p in providers) + ")"
        self.last_used: str | None = None

    async def complete(self, req: LLMRequest) -> LLMResponse:
        errors: list[str] = []
        for p in self.providers:
            breaker = self.breakers.get(f"provider:{p.name}")
            start = time.perf_counter()
            try:
                resp: LLMResponse = await call_with_retry(
                    lambda p=p: p.complete(req),  # type: ignore[misc]
                    policy=self.retry,
                    retry_on=(TransientProviderError,),
                    timeout_s=self.timeout_s,
                    breaker=breaker,
                )
            except (TransientProviderError, TimeoutError, CircuitOpenError) as e:
                errors.append(f"{p.name}: {e or type(e).__name__}")
                continue
            resp.latency_ms = resp.latency_ms or (time.perf_counter() - start) * 1000
            self.last_used = p.name
            return resp
        raise TransientProviderError("all providers failed: " + " | ".join(errors))
