"""在本地模拟上游，核对单模型、单密钥、流式工具调用与错误脱敏。"""

import asyncio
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


@pytest.mark.parametrize("suffix", ["", " INV-STREAM-" + "b" * 18, " INV-" + "c" * 16])
def test_replay_shape_only_records_fixed_metadata(service, caplog, suffix):
    client, send = service
    caplog.set_level("INFO", logger="uvicorn.error")
    case = "INV-" + "a" * 16
    message = {"role": "user", "content": case + " evidence_log_ids " + suffix}
    verdict = dict.fromkeys(relay._RESULT_FIELDS, "机密")
    verdict.update(case_id=case, evidence_log_ids=["secret-ref"])
    text = json.dumps(verdict, ensure_ascii=False)
    events = [{"choices": [{"delta": {"content": part, "reasoning_content": KEY}, "finish_reason": reason}]}
              for part, reason in [(text[:12], None), (text[12:], "stop")]]
    raw = b"".join(b"data: " + json.dumps(e, ensure_ascii=False).encode() + b"\r\n\r\n" for e in events)
    raw += b"data: [DONE]\n\n"
    split = raw.index("机".encode()) + 1
    send.side_effect = None
    send.return_value = httpx.Response(200, stream=Parts([raw[:split], raw[split:]]),
                                       headers={"content-type": "text/event-stream"})
    request = {**REQUEST, "stream": True, "messages": [message]}
    reply = client.post(relay.PATH, headers=AUTH, json=request)
    assert reply.content == raw and json.loads(send.call_args.args[0].content) == request
    assert all(t not in caplog.text for t in (case, KEY, "机密", "secret-ref"))
    reports = [json.loads(r.message.removeprefix("MODEL_OUTPUT ")) for r in caplog.records
               if r.message.startswith("MODEL_OUTPUT ")]
    expected = {"case": hashlib.sha256(case.encode()).hexdigest()[:16], "finish": "stop",
                "tool": False, "done": True, "characters": len(text), "shape": "object", "citations": 1}
    assert reports == ([] if suffix else [expected])


def test_output_classification_preserves_ambiguities():
    data = dict.fromkeys(relay._RESULT_FIELDS, True)
    obj = json.dumps(data)
    assert relay._result_shape(obj + obj) == {"shape": "multiple"}
    assert relay._result_shape("prefix" + obj) == {"shape": "wrapped", "citations": -1}
    data.pop("attack_type")
    assert relay._result_shape(json.dumps(data)) == {"shape": "missing_fields", "missing": ["attack_type"]}
    assert relay._result_shape(obj[:-1]) == {"shape": "invalid_json"}
    assert relay._result_shape("  ") == {"shape": "empty"}
    assert relay._result_shape(KEY) == {"shape": "plain_text"}
    event = {"choices": [{"message": {"tool_calls": [{"name": KEY}]}, "finish_reason": KEY}]}
    stats = relay._output_stats(json.dumps(event).encode(), "application/json")
    assert stats["tool"] and stats["finish"] == "unknown" and KEY not in str(stats)


@pytest.mark.parametrize("limit,shape", [(4, "over_limit"), (100, "unreadable")])
def test_output_diagnostics_cannot_break_forwarding(service, caplog, monkeypatch, limit, shape):
    client, send = service
    caplog.set_level("INFO", logger="uvicorn.error")
    monkeypatch.setattr(relay, "OBSERVATION_LIMIT", limit)
    send.side_effect = None
    send.return_value = httpx.Response(200, headers={"content-type": "application/json"}, content=KEY.encode())
    request = dict(REQUEST, messages=[{"role": "user", "content": "INV-0123456789abcdef evidence_log_ids"}])
    assert client.post(relay.PATH, headers=AUTH, json=request).content == KEY.encode()
    assert shape in caplog.text and KEY not in caplog.text


@pytest.mark.parametrize("url", ["http://example.invalid/v1", "https://secret@host/v1",
                                  "https://example.invalid/v1?x=y", "https://example.invalid/v1/not-chat"])
def test_target_must_be_a_fixed_https_base(url):
    with pytest.raises(ValueError):
        relay._target(url)


class Parts(httpx.AsyncByteStream):
    def __init__(self, steps):
        self.steps = steps
        self.closed = False

    async def __aiter__(self):
        for step in self.steps:
            if step is None:
                await asyncio.sleep(2)
            elif isinstance(step, Exception):
                raise step
            else:
                yield step

    async def aclose(self):
        self.closed = True


@pytest.mark.parametrize(("steps", "status", "outcome"), [
    ([], 502, "empty"), ([None], 504, "first_byte_timeout"),
    ([httpx.ReadTimeout(KEY)], 504, "first_byte_timeout"),
    ([httpx.ReadError(KEY)], 502, "connection_error"),
    ([b"data: first\n\n", b"data: [DONE]\n\n"], 200, "complete"),
])
def test_relay_checks_first_chunk_and_only_logs_timing(service, monkeypatch, caplog, steps, status, outcome):
    client, send = service
    caplog.set_level("INFO", logger="uvicorn.error")
    monkeypatch.setattr(relay, "MODEL_WAIT_SECONDS", 0.25)
    stream = Parts(steps)
    send.side_effect = None
    send.return_value = httpx.Response(200, stream=stream, headers={"content-type": "text/event-stream"})
    r = client.post(relay.PATH, headers=AUTH, json={**REQUEST, "stream": True})
    assert r.status_code == status and stream.closed and send.call_count == 1
    if status == 200:
        assert r.content == b"".join(steps)
    metric, = [json.loads(m.message.removeprefix("MODEL_CALL ")) for m in caplog.records
               if m.message.startswith("MODEL_CALL ")]
    assert metric["status"] == status and metric["outcome"] == outcome and metric["headers_ms"] is not None
    assert (metric["first_byte_ms"] is not None) == (status == 200)
    assert metric["bytes"] == (len(r.content) if status == 200 else 0)
    assert KEY not in r.text and all(x not in caplog.text for x in [KEY, "hello", "data: first"])


def test_headers_share_a_single_deadline_with_the_first_chunk(service, monkeypatch, caplog):
    client, send = service
    caplog.set_level("INFO", logger="uvicorn.error")
    monkeypatch.setattr(relay, "MODEL_WAIT_SECONDS", 0.1)

    async def delayed(*args, **kwargs):
        await asyncio.sleep(2)
        pytest.fail("请求应提前结束")

    send.side_effect = delayed
    r = client.post(relay.PATH, headers=AUTH, json=REQUEST)
    assert r.status_code == 504 and "headers_timeout" in caplog.text
    assert send.call_count == 1 and KEY not in caplog.text


def test_body_failure_closes_response_and_does_not_report_success(service, caplog):
    client, send = service
    caplog.set_level("INFO", logger="uvicorn.error")
    stream = Parts([b"data: part\n\n", httpx.ReadTimeout(KEY)])
    send.side_effect = None
    send.return_value = httpx.Response(200, stream=stream, headers={"content-type": "text/event-stream"})
    with pytest.raises((RuntimeError, ExceptionGroup)):
        client.post(relay.PATH, headers=AUTH, json={**REQUEST, "stream": True})
    assert stream.closed and "body_timeout" in caplog.text and KEY not in caplog.text


def test_stream_heartbeats_cannot_extend_total_deadline(service, caplog, monkeypatch):
    client, send = service
    caplog.set_level("INFO", logger="uvicorn.error")
    monkeypatch.setattr(relay, "MODEL_TOTAL_SECONDS", 0.15)

    class Heartbeats(Parts):
        async def __aiter__(self):
            for _ in range(100):
                yield b": keepalive\n\n"
                await asyncio.sleep(0.02)

    stream = Heartbeats([])
    send.side_effect = None
    send.return_value = httpx.Response(200, stream=stream, headers={"content-type": "text/event-stream"})
    with pytest.raises(RuntimeError, match="exceeded deadline"):
        client.post(relay.PATH, headers=AUTH, json={**REQUEST, "stream": True})
    assert stream.closed and "body_deadline" in caplog.text and send.call_count == 1
