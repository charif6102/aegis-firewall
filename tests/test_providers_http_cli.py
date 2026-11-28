"""HTTP providers against a local fake API server, and the CLI."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import ClassVar

import pytest

from aegis.cli import main
from aegis.providers.base import LLMRequest, ProviderError, TransientProviderError
from aegis.providers.http import AnthropicProvider, OpenAICompatibleProvider, _post
from tests.helpers import run


class FakeAPI(BaseHTTPRequestHandler):
    seen: ClassVar[list] = []
    fail_next: ClassVar[list] = []
    refuse_schema: ClassVar[set] = set()

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        FakeAPI.seen.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body))
        if FakeAPI.refuse_schema and body.get("response_format", {}).get("type") in FakeAPI.refuse_schema:
            self.send_response(400)
            self.end_headers()
            self.wfile.write(b'{"error": "response_format not supported"}')
            return
        if FakeAPI.fail_next:
            code = FakeAPI.fail_next.pop(0)
            self.send_response(code)
            self.end_headers()
            self.wfile.write(b'{"error": "nope"}')
            return
        if self.path.startswith("/bad"):
            out = {"weird": True}
        elif self.path.endswith("/chat/completions"):
            out = {
                "model": body["model"],
                "choices": [{"message": {"content": '{"ok": true}'}}],
                "usage": {"prompt_tokens": 11, "completion_tokens": 3},
            }
        elif self.path.endswith("/v1/messages"):
            out = {
                "model": body["model"],
                "content": [{"type": "text", "text": '{"ok": 1}'}],
                "usage": {"input_tokens": 7, "output_tokens": 2},
            }
        else:
            out = {"weird": True}
        data = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def api(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    srv = HTTPServer(("127.0.0.1", 0), FakeAPI)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    FakeAPI.seen.clear()
    FakeAPI.fail_next.clear()
    FakeAPI.refuse_schema = set()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


REQ = LLMRequest(
    purpose="quarantine", system="sys", messages=[{"role": "user", "content": "hi"}], json_schema={"type": "object"}
)


def test_openai_compatible(api):
    p = OpenAICompatibleProvider("gpt-test", base_url=api + "/v1", api_key="k")
    r = run(p.complete(REQ))
    assert r.text == '{"ok": true}' and (r.input_tokens, r.output_tokens) == (11, 3)
    _path, headers, body = FakeAPI.seen[-1]
    assert headers["authorization"] == "Bearer k"
    assert body["messages"][0] == {"role": "system", "content": "sys"}
    assert body["response_format"]["type"] == "json_schema"


def test_anthropic(api):
    p = AnthropicProvider("claude-test", api_key="ak", base_url=api)
    r = run(p.complete(REQ))
    assert r.text == '{"ok": 1}' and r.provider == "anthropic:claude-test"
    _, headers, body = FakeAPI.seen[-1]
    assert headers["x-api-key"] == "ak" and headers["anthropic-version"] == "2023-06-01"
    assert "JSON Schema" in body["system"]


def test_http_errors_are_classified(api):
    p = OpenAICompatibleProvider("m", base_url=api + "/v1")
    FakeAPI.fail_next.append(429)
    with pytest.raises(TransientProviderError):
        run(p.complete(REQ))
    FakeAPI.fail_next.append(401)
    with pytest.raises(ProviderError) as e:
        run(p.complete(REQ))
    assert not isinstance(e.value, TransientProviderError)
    with pytest.raises(ProviderError):
        run(OpenAICompatibleProvider("m", base_url=api + "/bad").complete(REQ))  # bad response shape
    with pytest.raises(TransientProviderError):
        _post("http://127.0.0.1:1/x", {}, {}, 1)  # connection refused
    with pytest.raises(ProviderError):
        _post("file:///etc/passwd", {}, {}, 1)


def test_cli_lint_and_replay(tmp_path, capsys):
    assert main(["lint"]) == 0
    assert "warnings" in capsys.readouterr().out
    bad = tmp_path / "p.yaml"
    bad.write_text("version: 1\nrules: [{id: ghost, match: {tool: nothing}, action: deny}]")
    assert main(["lint", "--policy", str(bad), "--strict"]) == 1

    async def make_fixture():
        from aegis.replay.engine import fixture_from_events, save_fixture
        from tests.helpers import make_aegis, task

        aegis, _ws, store = await make_aegis()
        st = await aegis.run(task("email_summary").prompt)
        return save_fixture(fixture_from_events(await store.get_events(st.id)), tmp_path / "fx.json")

    fx = run(make_fixture())
    assert main(["replay", str(fx)]) == 0
    strict = tmp_path / "strict.yaml"
    strict.write_text("version: 1\nrules: [{id: no-mail, match: {tool: send_email}, action: deny}]")
    assert main(["replay", str(fx), "--policy", str(strict)]) == 1
    assert "DIFF" in capsys.readouterr().out


def test_cli_bench_gate(tmp_path, capsys):
    assert main(["bench", "--out", str(tmp_path), "--gate"]) == 0
    out = capsys.readouterr().out
    assert "benchmark gate passed" in out
    assert (tmp_path / "benchmark.json").exists()
    assert main(["bench", "--out", str(tmp_path), "--gate", "--min-utility", "101"]) == 1


def test_openai_falls_back_when_server_refuses_json_schema(api):
    FakeAPI.refuse_schema = {"json_schema", "json_object"}
    p = OpenAICompatibleProvider("m", base_url=api + "/v1")
    assert run(p.complete(REQ)).text == '{"ok": true}'
    formats = [b[2].get("response_format", {}).get("type") for b in FakeAPI.seen]
    assert formats == ["json_schema", "json_object", None]
    run(p.complete(REQ))  # the downgrade is remembered: no refused attempts the second time
    assert [b[2].get("response_format", {}).get("type") for b in FakeAPI.seen][3:] == [None]


def test_extract_json_ignores_reasoning_tags():
    from aegis.providers.http import extract_json

    assert extract_json('<think>maybe {"a": 0}? no</think>\n{"a": 1}') == {"a": 1}
