"""Reliability primitives: retries with backoff and jitter, timeouts, circuit breakers."""

from __future__ import annotations

import asyncio
import random
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import TypeVar

T = TypeVar("T")


class CircuitOpenError(Exception):
    def __init__(self, name: str, retry_in: float) -> None:
        super().__init__(f"circuit '{name}' is open; retry in {retry_in:.1f}s")
        self.name = name
        self.retry_in = retry_in


class BreakerState(StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass
class CircuitBreaker:
    """Classic three-state breaker. Opens after ``failure_threshold`` consecutive
    failures, waits ``reset_timeout_s``, then lets one trial call through."""

    name: str
    failure_threshold: int = 5
    reset_timeout_s: float = 30.0
    clock: Callable[[], float] = field(default=time.monotonic, repr=False)
    _failures: int = 0
    _opened_at: float | None = None
    _trial_in_flight: bool = False

    @property
    def state(self) -> BreakerState:
        if self._opened_at is None:
            return BreakerState.CLOSED
        if self.clock() - self._opened_at >= self.reset_timeout_s:
            return BreakerState.HALF_OPEN
        return BreakerState.OPEN

    def before_call(self) -> None:
        st = self.state
        if st is BreakerState.OPEN:
            assert self._opened_at is not None
            raise CircuitOpenError(self.name, self.reset_timeout_s - (self.clock() - self._opened_at))
        if st is BreakerState.HALF_OPEN:
            if self._trial_in_flight:
                raise CircuitOpenError(self.name, 0.0)
            self._trial_in_flight = True

    def on_success(self) -> None:
        self._failures = 0
        self._opened_at = None
        self._trial_in_flight = False

    def on_failure(self) -> None:
        self._trial_in_flight = False
        self._failures += 1
        if self._failures >= self.failure_threshold or self._opened_at is not None:
            self._opened_at = self.clock()


class BreakerRegistry:
    def __init__(self, failure_threshold: int = 5, reset_timeout_s: float = 30.0) -> None:
        self._breakers: dict[str, CircuitBreaker] = {}
        self.failure_threshold = failure_threshold
        self.reset_timeout_s = reset_timeout_s

    def get(self, name: str) -> CircuitBreaker:
        if name not in self._breakers:
            self._breakers[name] = CircuitBreaker(name, self.failure_threshold, self.reset_timeout_s)
        return self._breakers[name]

    def snapshot(self) -> dict[str, str]:
        return {n: b.state.value for n, b in self._breakers.items()}


@dataclass(frozen=True)
class RetryPolicy:
    max_retries: int = 2
    base_delay_s: float = 0.2
    max_delay_s: float = 5.0
    jitter: float = 0.5  # fraction of the delay randomised ("full jitter" when 1.0)

    def delay(self, attempt: int, rng: random.Random | None = None) -> float:
        roll: float = (rng or random).random()
        d = min(self.max_delay_s, self.base_delay_s * (2.0**attempt))
        return d * (1 - self.jitter) + d * self.jitter * roll


async def call_with_retry[T](
    fn: Callable[[], Awaitable[T]],
    *,
    policy: RetryPolicy,
    retry_on: tuple[type[BaseException], ...],
    timeout_s: float | None = None,
    breaker: CircuitBreaker | None = None,
    on_retry: Callable[[int, BaseException], None] | None = None,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> T:
    """Run ``fn`` with a per-attempt timeout, retrying listed errors with backoff.

    Timeouts count as retryable. The breaker sees every attempt.
    """
    attempt = 0
    retryable: tuple[type[BaseException], ...] = (TimeoutError, *retry_on)
    while True:
        if breaker is not None:
            breaker.before_call()
        try:
            if timeout_s is not None:
                result = await asyncio.wait_for(fn(), timeout=timeout_s)
            else:
                result = await fn()
        except retryable as exc:
            if breaker is not None:
                breaker.on_failure()
            if attempt >= policy.max_retries:
                raise
            if on_retry is not None:
                on_retry(attempt + 1, exc)
            await sleep(policy.delay(attempt))
            attempt += 1
            continue
        except BaseException:
            # Permanent errors are not the dependency's fault: do not trip the breaker.
            if breaker is not None:
                breaker._trial_in_flight = False
            raise
        if breaker is not None:
            breaker.on_success()
        return result
