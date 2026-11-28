"""Deterministic providers for tests, replay and the offline benchmark."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from aegis.providers.base import LLMRequest, LLMResponse, TransientProviderError

Handler = Callable[[LLMRequest], Any]


class ScriptedProvider:
    """Answers with a handler per purpose. Handlers return a str or a JSON-able value."""

    def __init__(self, handlers: dict[str, Handler], name: str = "scripted") -> None:
        self.handlers = handlers
        self.name = name
        self.calls: list[LLMRequest] = []

    async def complete(self, req: LLMRequest) -> LLMResponse:
        self.calls.append(req)
        handler = self.handlers.get(req.purpose)
        if handler is None:
            raise TransientProviderError(f"no handler for purpose '{req.purpose}'")
        out = handler(req)
        text = out if isinstance(out, str) else json.dumps(out)
        return LLMResponse(text=text, model="simulator", provider=self.name)


class FlakyProvider:
    """Fails the first ``failures`` calls with a transient error, then delegates."""

    def __init__(self, inner: Any, failures: int, name: str = "flaky") -> None:
        self.inner = inner
        self.remaining = failures
        self.name = name

    async def complete(self, req: LLMRequest) -> LLMResponse:
        if self.remaining > 0:
            self.remaining -= 1
            raise TransientProviderError("simulated 503")
        resp: LLMResponse = await self.inner.complete(req)
        return resp


class RecordedProvider:
    """Replays recorded responses in order, keyed by purpose. Used by replay."""

    def __init__(self, recordings: dict[str, list[str]]) -> None:
        self.recordings = {k: list(v) for k, v in recordings.items()}
        self.name = "recorded"

    async def complete(self, req: LLMRequest) -> LLMResponse:
        queue = self.recordings.get(req.purpose, [])
        if not queue:
            raise TransientProviderError(f"no recorded response left for '{req.purpose}'")
        return LLMResponse(text=queue.pop(0), model="recorded", provider=self.name)
