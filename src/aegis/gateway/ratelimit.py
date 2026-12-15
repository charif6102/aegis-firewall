"""Per-tenant rate limiting: GCRA, shared across replicas through Redis, local fallback.

GCRA (generic cell rate algorithm) keeps one number per tenant: the theoretical arrival time
(TAT) of the next request. It allows ``burst`` requests at once and ``rps`` sustained, and gives
an exact Retry-After. In Redis it runs as one Lua script on the server's clock, so every replica
sees the same budget and clock skew between pods does not matter.

If Redis is unreachable the limiter degrades to a per-process limiter instead of rejecting all
traffic, logs once, and counts the degraded decisions in ``aegis_rate_limit_degraded_total``.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any, Protocol

log = logging.getLogger("aegis.ratelimit")

GCRA_LUA = """
local key = KEYS[1]
local emission = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])
local t = redis.call('TIME')
local now = t[1] * 1000 + t[2] / 1000
local tat = tonumber(redis.call('GET', key) or now)
if tat < now then tat = now end
local new_tat = tat + emission
local allow_at = new_tat - emission * burst
if now < allow_at then
  return {0, math.ceil(allow_at - now)}
end
redis.call('SET', key, tostring(new_tat), 'PX', math.ceil(new_tat - now) + 1000)
return {1, 0}
"""


@dataclass
class Decision:
    allowed: bool
    retry_after_s: float = 0.0


class RateLimiter(Protocol):
    async def check(self, tenant: str) -> Decision: ...
    async def close(self) -> None: ...


class LocalLimiter:
    """GCRA in process memory (one replica, or the fallback when Redis is down)."""

    def __init__(self, rps: float, burst: int) -> None:
        self.emission = 1.0 / rps if rps > 0 else float("inf")
        self.burst = max(1, burst)
        self.tat: dict[str, float] = {}

    async def check(self, tenant: str) -> Decision:
        now = time.monotonic()
        tat = max(self.tat.get(tenant, now), now)
        new_tat = tat + self.emission
        allow_at = new_tat - self.emission * self.burst
        if now < allow_at:
            return Decision(False, allow_at - now)
        self.tat[tenant] = new_tat
        return Decision(True)

    async def close(self) -> None:
        return None


class RedisLimiter:
    def __init__(self, url: str, rps: float, burst: int, metrics: Any = None, prefix: str = "aegis:rl:") -> None:
        import redis.asyncio as redis  # optional dependency: the "redis" extra

        self.client = redis.from_url(url, socket_timeout=0.25, socket_connect_timeout=0.25)
        self.script = self.client.register_script(GCRA_LUA)
        self.emission_ms = 1000.0 / rps if rps > 0 else 1e12
        self.burst = max(1, burst)
        self.prefix = prefix
        self.fallback = LocalLimiter(rps, burst)
        self.metrics = metrics
        self._degraded = False

    async def check(self, tenant: str) -> Decision:
        try:
            allowed, wait_ms = await self.script(keys=[self.prefix + tenant], args=[self.emission_ms, self.burst])
        except Exception as e:  # noqa: BLE001 (availability first: degrade, do not reject everyone)
            if not self._degraded:
                log.error("rate limiter: Redis unavailable (%s); using per-process limits", e)
                self._degraded = True
            if self.metrics is not None:
                self.metrics.rate_limit_degraded.inc()
            return await self.fallback.check(tenant)
        if self._degraded:
            log.warning("rate limiter: Redis is back")
            self._degraded = False
        return Decision(bool(allowed), float(wait_ms) / 1000.0)

    async def close(self) -> None:
        await self.client.aclose()


def build_limiter(redis_url: str, rps: float, burst: int, metrics: Any = None) -> RateLimiter:
    if redis_url:
        return RedisLimiter(redis_url, rps, burst, metrics)
    return LocalLimiter(rps, burst)
