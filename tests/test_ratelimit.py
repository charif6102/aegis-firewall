"""Rate limiting (local and shared through Redis) and hashed API keys."""

from __future__ import annotations

import asyncio
import hashlib
import os

import pytest

from aegis.gateway.app import create_app
from aegis.gateway.ratelimit import LocalLimiter, RedisLimiter
from aegis.observability.metrics import Metrics
from tests.helpers import ASGIClient, lifespan, run
from tests.test_gateway import KEY_A, settings

REDIS = os.environ.get("AEGIS_TEST_REDIS_URL")
needs_redis = pytest.mark.skipif(not REDIS, reason="set AEGIS_TEST_REDIS_URL")


def test_local_gcra_allows_burst_then_gives_retry_after():
    async def go():
        lim = LocalLimiter(rps=2, burst=3)
        got = [(await lim.check("t")).allowed for _ in range(5)]
        assert got == [True, True, True, False, False]
        d = await lim.check("t")
        assert not d.allowed and 0 < d.retry_after_s <= 0.5
        assert (await lim.check("other")).allowed  # tenants are independent

    run(go())


def test_429_carries_retry_after(tmp_path):
    async def go():
        app = create_app(settings(tmp_path, rate_limit_rps=0.5, rate_limit_burst=2))
        async with lifespan(app):
            a = ASGIClient(app, {"x-api-key": KEY_A})
            codes = [(await a.get("/v1/tools")).status_code for _ in range(3)]
            assert codes == [200, 200, 429]
            r = await a.get("/v1/tools")
            assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1

    run(go())


def test_hashed_api_keys(tmp_path):
    """Config can hold only the SHA-256 of a key; clients still send the key itself."""

    async def go():
        digest = hashlib.sha256(b"sk_secret_value").hexdigest()
        app = create_app(settings(tmp_path, api_keys={f"sha256={digest}": "acme"}))
        async with lifespan(app):
            assert (await ASGIClient(app, {"x-api-key": "sk_secret_value"}).get("/v1/tools")).status_code == 200
            assert (await ASGIClient(app, {"x-api-key": digest}).get("/v1/tools")).status_code == 401

    run(go())


@needs_redis
def test_replicas_share_one_budget_through_redis(tmp_path):
    """Two gateway replicas, one Redis: together they allow the burst once, not once each."""

    async def go():
        import redis.asyncio as r

        await r.from_url(REDIS).delete("aegis:rl:acme")
        kw = {"rate_limit_rps": 0.01, "rate_limit_burst": 5, "redis_url": REDIS}
        app1 = create_app(settings(tmp_path, **kw))
        app2 = create_app(settings(tmp_path, **kw))  # a second replica on the same store
        async with lifespan(app1), lifespan(app2):
            c1, c2 = ASGIClient(app1, {"x-api-key": KEY_A}), ASGIClient(app2, {"x-api-key": KEY_A})
            codes = []
            for i in range(10):
                codes.append((await (c1 if i % 2 else c2).get("/v1/tools")).status_code)
            assert codes.count(200) == 5 and codes.count(429) == 5

    run(go())


@needs_redis
def test_redis_down_degrades_to_local_limits():
    async def go():
        m = Metrics()
        lim = RedisLimiter("redis://127.0.0.1:1/0", rps=1, burst=2, metrics=m)
        got = [(await lim.check("t")).allowed for _ in range(3)]
        assert got == [True, True, False]  # still limited, by the process this time
        assert m.rate_limit_degraded.value() == 3
        await lim.close()

    run(go())


@needs_redis
def test_redis_gcra_is_atomic_under_concurrency():
    async def go():
        import redis.asyncio as r

        await r.from_url(REDIS).delete("aegis:rl:burst")
        lims = [RedisLimiter(REDIS, rps=0.001, burst=25) for _ in range(4)]
        results = await asyncio.gather(*(lims[i % 4].check("burst") for i in range(200)))
        assert sum(d.allowed for d in results) == 25
        for lim in lims:
            await lim.close()

    run(go())
