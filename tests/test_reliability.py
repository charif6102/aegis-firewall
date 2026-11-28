import asyncio

import pytest

from aegis.providers.base import FallbackProvider, LLMRequest, ProviderError, TransientProviderError
from aegis.providers.http import extract_json, provider_from_spec
from aegis.providers.simulator import FlakyProvider, RecordedProvider, ScriptedProvider
from aegis.runtime.reliability import (
    BreakerRegistry,
    BreakerState,
    CircuitBreaker,
    CircuitOpenError,
    RetryPolicy,
    call_with_retry,
)
from tests.helpers import run


async def _nosleep(_s):
    return None


class Boom(Exception):
    pass


def test_retry_then_success():
    calls = []

    async def fn():
        calls.append(1)
        if len(calls) < 3:
            raise Boom()
        return "ok"

    retries = []
    out = run(
        call_with_retry(
            fn,
            policy=RetryPolicy(max_retries=3),
            retry_on=(Boom,),
            sleep=_nosleep,
            on_retry=lambda n, e: retries.append(n),
        )
    )
    assert out == "ok" and len(calls) == 3 and retries == [1, 2]


def test_retry_gives_up():
    async def fn():
        raise Boom()

    with pytest.raises(Boom):
        run(call_with_retry(fn, policy=RetryPolicy(max_retries=2), retry_on=(Boom,), sleep=_nosleep))


def test_permanent_errors_not_retried():
    calls = []

    async def fn():
        calls.append(1)
        raise ValueError("bad input")

    with pytest.raises(ValueError):
        run(call_with_retry(fn, policy=RetryPolicy(max_retries=5), retry_on=(Boom,), sleep=_nosleep))
    assert len(calls) == 1


def test_timeout_is_retried():
    calls = []

    async def fn():
        calls.append(1)
        if len(calls) == 1:
            await asyncio.sleep(1)
        return "ok"

    assert (
        run(call_with_retry(fn, policy=RetryPolicy(max_retries=1), retry_on=(), timeout_s=0.05, sleep=_nosleep)) == "ok"
    )


def test_backoff_grows_and_caps():
    p = RetryPolicy(base_delay_s=0.1, max_delay_s=1.0, jitter=0.0)
    assert [p.delay(i) for i in range(5)] == [0.1, 0.2, 0.4, 0.8, 1.0]


def test_breaker_lifecycle():
    now = [0.0]
    b = CircuitBreaker("x", failure_threshold=2, reset_timeout_s=10, clock=lambda: now[0])
    b.on_failure()
    assert b.state is BreakerState.CLOSED
    b.on_failure()
    assert b.state is BreakerState.OPEN
    with pytest.raises(CircuitOpenError):
        b.before_call()
    now[0] = 11
    assert b.state is BreakerState.HALF_OPEN
    b.before_call()  # one trial allowed
    with pytest.raises(CircuitOpenError):
        b.before_call()  # second concurrent trial refused
    b.on_failure()  # trial failed -> open again
    assert b.state is BreakerState.OPEN
    now[0] = 22
    b.before_call()
    b.on_success()
    assert b.state is BreakerState.CLOSED


def test_breaker_registry_snapshot():
    r = BreakerRegistry()
    r.get("a").on_failure()
    assert r.snapshot() == {"a": "closed"}


REQ = LLMRequest(purpose="planner", system="s", messages=[{"role": "user", "content": "hi"}])


def test_fallback_moves_to_next_provider():
    good = ScriptedProvider({"planner": lambda r: "fine"}, name="good")
    bad = FlakyProvider(good, failures=99, name="bad")
    fb = FallbackProvider([bad, good], retry=RetryPolicy(max_retries=1, base_delay_s=0))
    assert run(fb.complete(REQ)).text == "fine"
    assert fb.last_used == "good"


def test_fallback_recovers_from_flake_on_same_provider():
    inner = ScriptedProvider({"planner": lambda r: "fine"})
    fb = FallbackProvider([FlakyProvider(inner, failures=1)], retry=RetryPolicy(max_retries=2, base_delay_s=0))
    assert run(fb.complete(REQ)).text == "fine"


def test_fallback_all_fail():
    bad = FlakyProvider(None, failures=99)
    fb = FallbackProvider([bad], retry=RetryPolicy(max_retries=0, base_delay_s=0))
    with pytest.raises(TransientProviderError):
        run(fb.complete(REQ))
    with pytest.raises(ValueError):
        FallbackProvider([])


def test_recorded_provider():
    p = RecordedProvider({"planner": ["a", "b"]})
    assert run(p.complete(REQ)).text == "a"
    assert run(p.complete(REQ)).text == "b"
    with pytest.raises(TransientProviderError):
        run(p.complete(REQ))


@pytest.mark.parametrize(
    "text,expected",
    [
        ('{"a": 1}', {"a": 1}),
        ('```json\n{"a": 1}\n```', {"a": 1}),
        ('Here you go: {"a": [1, 2]} hope it helps', {"a": [1, 2]}),
        ("[1,2]", [1, 2]),
    ],
)
def test_extract_json(text, expected):
    assert extract_json(text) == expected


def test_extract_json_fails():
    with pytest.raises(ValueError):
        extract_json("no json here")


def test_provider_specs():
    assert provider_from_spec("anthropic:claude-sonnet-5-5").name == "anthropic:claude-sonnet-5-5"
    p = provider_from_spec("openai:llama3@http://localhost:11434/v1")
    assert p.base_url == "http://localhost:11434/v1"
    with pytest.raises(ValueError):
        provider_from_spec("nope:x")
    assert issubclass(TransientProviderError, ProviderError)
