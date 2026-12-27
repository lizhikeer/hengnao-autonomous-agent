"""在本地模拟上游，核对单模型、单密钥、流式工具调用与错误脱敏。"""

import hashlib
import json
from unittest.mock import AsyncMock

import httpx
import pytest
from starlette.testclient import TestClient

from src.operations import model_relay as relay

KEY = "local-test-credential"
AUTH = {"Authorization": "Bearer " + KEY}
REQUEST = {"model": "local-unit-test", "messages": [{"role": "user", "content": "hello"}]}


@pytest.fixture
def service(tmp_path, monkeypatch):
    path = tmp_path / "digest"
    path.write_text(hashlib.sha256(KEY.encode()).hexdigest(), encoding="ascii")
    monkeypatch.setenv("SECLOG_RELAY_DIGEST_FILE", str(path))
    monkeypatch.setenv("SECLOG_RELAY_ORIGIN", "https://example.invalid:8443/v1")
    monkeypatch.setenv("SECLOG_RELAY_MODEL", REQUEST["model"])
    monkeypatch.delenv("SECLOG_RELAY_THINKING", raising=False)
    with TestClient(relay.app) as client:
        send = AsyncMock(side_effect=AssertionError("不应请求上游"))
        monkeypatch.setattr(relay.app.state.client, "send", send)
        yield client, send


def test_identity_and_target_are_mandatory(service):
    client, send = service
    for headers in ({}, {"Authorization": "Bearer other"}, [*AUTH.items(), *AUTH.items()]):
        assert client.post(relay.PATH, headers=headers, json=REQUEST).status_code == 401
    assert client.post(relay.PATH, headers=AUTH, json={**REQUEST, "model": "other"}).status_code == 403
    assert client.post(relay.PATH + "?url=x", headers=AUTH, json=REQUEST).status_code == 400
    assert client.get(relay.PATH, headers=AUTH).status_code == 405
    assert client.post("/model/v1/models", headers=AUTH, json=REQUEST).status_code == 404
    send.assert_not_called()


@pytest.mark.parametrize("body", [b'{"model":"x","model":"local-unit-test","messages":[1]}',
                                  b'{"model":"local-unit-test","messages":[NaN]}', b"null", b"{}", b"["])
def test_rejects_ambiguous_input(service, body):
    client, send = service
    res = client.post(relay.PATH, content=body, headers={**AUTH, "Content-Type": "application/json"})
    assert res.status_code == 400
    send.assert_not_called()


def test_size_limit_is_enforced_without_upstream_request(service, monkeypatch):
    client, send = service
    monkeypatch.setattr(relay, "MAX_BODY", 30)
    assert client.post(relay.PATH, headers=AUTH, json=REQUEST).status_code == 413
    send.assert_not_called()


@pytest.mark.parametrize("stream", [False, True])
def test_chat_and_incremental_tool_output_preserve_content(service, stream):
    client, send = service
    body = {**REQUEST, "stream": stream, "tools": [{"type": "function", "function": {"name": "check"}}]}
    content = b'data: {"choices":[]}\n\ndata: [DONE]\n\n' if stream else b'{"choices":[]}'
    media = "text/event-stream" if stream else "application/json"
    send.side_effect = None
    response = httpx.Response(200, content=content, headers={"content-type": media, "set-cookie": "example=x"})
    send.return_value = response
    out = client.post(relay.PATH, headers={**AUTH, "Cookie": "local=x", "X-Forwarded-Host": "wrong"}, json=body)
    assert out.status_code == 200 and out.content == content and out.headers["content-type"].startswith(media)
    assert "set-cookie" not in out.headers and response.is_closed
    sent, = send.call_args.args
    assert str(sent.url) == "https://example.invalid:8443/v1/chat/completions"
    assert json.loads(sent.content) == body and sent.headers["authorization"] == AUTH["Authorization"]
    assert "cookie" not in sent.headers and "x-forwarded-host" not in sent.headers
    assert send.call_args.kwargs == {"stream": True, "follow_redirects": False}


@pytest.mark.parametrize(("code", "expected"), [(301, 502), (402, 402), (429, 429), (503, 503)])
def test_does_not_echo_upstream_errors_or_redirects(service, code, expected):
    client, send = service
    send.side_effect = None
    send.return_value = httpx.Response(code, text=KEY, headers={"Location": "https://example.invalid/elsewhere"})
    res = client.post(relay.PATH, headers=AUTH, json=REQUEST)
    assert res.status_code == expected and KEY not in res.text and "location" not in res.headers
    assert send.call_count == 1


def test_explicit_fast_mode_keeps_tool_requests(service, monkeypatch):
    client, send = service
    monkeypatch.setattr(relay.app.state, "thinking", "disabled")
    send.side_effect = None
    send.return_value = httpx.Response(200, json={"choices": []})
    data = {**REQUEST, "reasoning_effort": "high", "tools": [{"type": "function", "function": {"name": "logs"}}]}
    assert client.post(relay.PATH, headers=AUTH, json=data).status_code == 200
    sent = json.loads(send.call_args.args[0].content)
    assert sent.pop("thinking") == {"type": "disabled"}
    assert sent == {k: v for k, v in data.items() if k != "reasoning_effort"}


@pytest.mark.parametrize("url", ["http://example.invalid/v1", "https://secret@host/v1",
                                  "https://example.invalid/v1?x=y", "https://example.invalid/v1/not-chat"])
def test_target_must_be_a_fixed_https_base(url):
    with pytest.raises(ValueError):
        relay._target(url)
