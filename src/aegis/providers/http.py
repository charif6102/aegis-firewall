"""HTTP providers: OpenAI-compatible (OpenAI, vLLM, Ollama, Together, Groq...) and Anthropic.

Uses only the standard library so the runtime image stays small; calls run in a
worker thread to keep the event loop free.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
import urllib.error
import urllib.request
from typing import Any

from aegis.providers.base import LLMRequest, LLMResponse, ProviderError, TransientProviderError

_RETRYABLE = {408, 409, 425, 429, 500, 502, 503, 504, 529}


def _post(url: str, headers: dict[str, str], body: dict[str, Any], timeout: float) -> dict[str, Any]:
    if not url.startswith(("https://", "http://")):
        raise ProviderError(f"refusing non-HTTP URL: {url}")
    data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers={"content-type": "application/json", **headers})  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (scheme checked above)
            out: dict[str, Any] = json.loads(r.read())
            return out
    except urllib.error.HTTPError as e:
        detail = e.read()[:500].decode(errors="replace")
        if e.code in _RETRYABLE:
            raise TransientProviderError(f"HTTP {e.code}: {detail}") from e
        raise ProviderError(f"HTTP {e.code}: {detail}") from e
    except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
        raise TransientProviderError(f"network error: {e}") from e


class OpenAICompatibleProvider:
    def __init__(
        self,
        model: str,
        base_url: str = "https://api.openai.com/v1",
        api_key: str | None = None,
        name: str | None = None,
        timeout_s: float = 60.0,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY", "")
        self.name = name or f"openai:{model}"
        self.timeout_s = timeout_s
        self._format_modes: list[str | None] = ["json_schema", "json_object", None]
        self._format_mode = 0  # remembered downgrade: a server that refuses a mode is asked once

    async def complete(self, req: LLMRequest) -> LLMResponse:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "system", "content": req.system}, *req.messages],
            "temperature": req.temperature,
            "max_tokens": req.max_tokens,
        }
        headers = {"authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        t0 = time.perf_counter()
        # Structured output: strict JSON schema, else plain JSON mode, else nothing (servers differ).
        modes = self._format_modes[self._format_mode :] if req.json_schema is not None else [None]
        out: dict[str, Any] = {}
        for i, mode in enumerate(modes):
            if mode == "json_schema":
                body["response_format"] = {
                    "type": "json_schema",
                    "json_schema": {"name": "output", "schema": req.json_schema, "strict": False},
                }
            elif mode == "json_object":
                body["response_format"] = {"type": "json_object"}
            else:
                body.pop("response_format", None)
            try:
                out = await asyncio.to_thread(_post, f"{self.base_url}/chat/completions", headers, body, self.timeout_s)
                break
            except ProviderError as e:
                last = i == len(modes) - 1
                if last or isinstance(e, TransientProviderError) or "HTTP 400" not in str(e):
                    raise
                self._format_mode = min(self._format_mode + 1, len(self._format_modes) - 1)
        try:
            text = out["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError) as e:
            raise ProviderError(f"unexpected response shape: {str(out)[:200]}") from e
        usage = out.get("usage", {})
        return LLMResponse(
            text=text,
            model=out.get("model", self.model),
            provider=self.name,
            input_tokens=usage.get("prompt_tokens", 0),
            output_tokens=usage.get("completion_tokens", 0),
            latency_ms=(time.perf_counter() - t0) * 1000,
        )


class AnthropicProvider:
    def __init__(
        self,
        model: str = "claude-sonnet-5-5",
        api_key: str | None = None,
        base_url: str = "https://api.anthropic.com",
        timeout_s: float = 60.0,
    ) -> None:
        self.model = model
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        self.base_url = base_url.rstrip("/")
        self.name = f"anthropic:{model}"
        self.timeout_s = timeout_s

    async def complete(self, req: LLMRequest) -> LLMResponse:
        system = req.system
        if req.json_schema is not None:
            system += (
                "\n\nRespond with a single JSON value that validates against this JSON Schema, "
                "and nothing else:\n" + json.dumps(req.json_schema)
            )
        body = {
            "model": self.model,
            "system": system,
            "messages": req.messages,
            "max_tokens": req.max_tokens,
            "temperature": req.temperature,
        }
        headers = {"x-api-key": self.api_key, "anthropic-version": "2023-06-01"}
        t0 = time.perf_counter()
        out = await asyncio.to_thread(_post, f"{self.base_url}/v1/messages", headers, body, self.timeout_s)
        text = "".join(b.get("text", "") for b in out.get("content", []) if b.get("type") == "text")
        usage = out.get("usage", {})
        return LLMResponse(
            text=text,
            model=out.get("model", self.model),
            provider=self.name,
            input_tokens=usage.get("input_tokens", 0),
            output_tokens=usage.get("output_tokens", 0),
            latency_ms=(time.perf_counter() - t0) * 1000,
        )


def provider_from_spec(spec: str) -> OpenAICompatibleProvider | AnthropicProvider:
    """``anthropic:claude-sonnet-5-5`` or ``openai:gpt-5@https://host/v1``."""
    kind, _, rest = spec.partition(":")
    model, _, url = rest.partition("@")
    if kind == "anthropic":
        return AnthropicProvider(model=model or "claude-sonnet-5-5")
    if kind in ("openai", "oai"):
        return OpenAICompatibleProvider(model=model, base_url=url or "https://api.openai.com/v1")
    raise ValueError(f"unknown provider spec '{spec}'")


def extract_json(text: str) -> Any:
    """Parse the first JSON value in ``text`` (tolerates code fences and prose around it)."""
    t = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()  # reasoning models
    if t.startswith("```"):
        t = t.split("\n", 1)[1] if "\n" in t else t[3:]
        t = t.rsplit("```", 1)[0]
    try:
        return json.loads(t)
    except json.JSONDecodeError:
        pass
    dec = json.JSONDecoder()
    for i, ch in enumerate(t):
        if ch in "{[":
            try:
                return dec.raw_decode(t[i:])[0]
            except json.JSONDecodeError:
                continue
    raise ValueError("no JSON value found in model output")
