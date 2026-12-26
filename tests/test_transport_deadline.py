"""验证恒脑传输截止时间、异常回执和后续请求。只使用回环服务与内存 HTTP 响应。"""

import asyncio
import json
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from functools import partial

import httpx
import pytest

from scripts.ops import hengnao_transport as transport
from scripts.ops import realtime_watch_trigger as watch
from scripts.ops import verify_transport_deadline as probe

CONFIG = {"base_url": "https://fixture.invalid", "app_key": "demo", "app_secret": "test", "agent_id": "fixture"}
REQUEST = {"run_mode": "evaluation", "case_id": "INV-" + "3" * 16}


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    monkeypatch.delenv("SECLOG_SCOPE_DATABASE", raising=False)
    monkeypatch.setenv("no_proxy", "*")
    monkeypatch.setenv("NO_PROXY", "*")


@pytest.mark.parametrize("mode", ["headers", "body"])
def test_dripping_connections_leave_both_slots_for_new_calls(mode):
    result = probe.run(mode)
    assert all(row["late"] and row["status"] == "failed" for row in result["slow"])
    assert all(row["transport"]["phase"] == mode for row in result["slow"])
    assert result["next"]["status"] == "sent" and not result["next"]["late"]
    assert result["next"]["transport"]["phase"] == "complete"
    assert result["server_received"] == [1, 2, 3] and result["closed_before_cleanup"] == [1, 2]


def test_resolver_cannot_hold_an_investigation_worker(monkeypatch):
    entered, release = threading.Event(), threading.Event()

    def resolve(*args, **kwargs):
        entered.set()
        release.wait(5)
        raise socket.gaierror("isolated")

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(watch, "INVESTIGATION_TIMEOUT_SECONDS", 0.7)
    with ThreadPoolExecutor(max_workers=1) as pool:
        task = pool.submit(watch.post_to_hengnao, REQUEST, CONFIG)
        try:
            assert entered.wait(2)
            assert task.result(timeout=2) == {"status": "failed", "error": "TimeoutError"}
        finally:
            release.set()


def test_expired_first_call_cannot_start_during_grace(monkeypatch):
    monkeypatch.setattr(transport, "receive", lambda *a, **kw: pytest.fail("首查截止后不得新建连接"))
    actual = watch.post_to_hengnao(REQUEST, CONFIG, receive_late=True, send_by=time.monotonic() - 1)
    assert actual == {"status": "failed", "error": "TimeoutError"}


def test_dns_budget_expires_without_grace_or_sending(monkeypatch, tmp_path):
    resolving, release = threading.Event(), threading.Event()
    calls = []

    def stuck(*args):
        resolving.set()
        calls.append(1)
        release.wait(5)
        raise socket.gaierror("private marker")

    monkeypatch.setattr(socket, "getaddrinfo", stuck)
    monkeypatch.setattr(transport, "CONNECT_SECONDS", .5)
    monkeypatch.setattr(watch, "INVESTIGATION_TIMEOUT_SECONDS", 3)
    monkeypatch.setattr(watch, "LATE_RECEIVE_SECONDS", 2)
    try:
        answer, seconds, late = probe.stream_recheck.receive(REQUEST, CONFIG, tmp_path, 1, time.monotonic())
        assert resolving.is_set() and calls == [1]
        assert not late and seconds < 2 and answer["error"] == "TimeoutError"
        assert answer["transport"]["phase"] == "connect"
        assert set(answer["transport"]) == {"phase", "connect"}
        assert "private" not in str(answer) and "fixture.invalid" not in str(answer)
    finally:
        release.set()


def test_response_keeps_full_deadline_after_body_started(monkeypatch, tmp_path):
    received = []

    async def slow(request):
        received.append(request.method)
        await asyncio.sleep(0.75)
        return httpx.Response(200, content=probe._payload(REQUEST["case_id"]))

    monkeypatch.setattr(httpx, "AsyncClient", partial(httpx.AsyncClient, transport=httpx.MockTransport(slow)))
    monkeypatch.setattr(transport, "CONNECT_SECONDS", .5)
    monkeypatch.setattr(watch, "INVESTIGATION_TIMEOUT_SECONDS", 3)
    answer, seconds, late = probe.stream_recheck.receive(REQUEST, CONFIG, tmp_path, 1, time.monotonic())
    timing = answer["transport"]
    assert not late and received == ["POST"] and answer["status"] == "sent"
    assert timing["phase"] == "complete" and timing["headers"] >= 0.7
    assert set(timing) == {"phase", "connect", "send", "headers", "body"}
    assert sum(timing[key] for key in timing if key != "phase") <= seconds + .005


class Chunks(httpx.AsyncByteStream):
    def __init__(self, chunks, *, stall=False):
        self.chunks = chunks
        self.stall = stall
        self.closed = threading.Event()

    async def __aiter__(self):
        for chunk in self.chunks:
            yield chunk
        while self.stall:
            await asyncio.sleep(0.03)
            yield b": heartbeat\n"

    async def aclose(self):
        self.closed.set()


def call(monkeypatch, chunks, *, status=200, stream=False, stall=False):
    body = Chunks(chunks, stall=stall)
    calls = []

    def reply(request):
        calls.append(request.url.host)
        assert request.method == "POST" and "sign" in request.headers
        if stream:
            assert request.headers["ext"] == "reason:1"
        assert int(request.headers["content-length"]) == len(request.content)
        assert "transfer-encoding" not in request.headers
        content = json.loads(request.content)
        assert json.loads(content["inputs"]["input"]) == REQUEST
        assert content["stream"] is stream
        headers = {"Content-Type": "text/event-stream" if stream else "application/json"}
        if status == 307:
            headers["Location"] = "https://other.invalid/"
        return httpx.Response(status, headers=headers, stream=body)

    monkeypatch.setattr(httpx, "AsyncClient", partial(httpx.AsyncClient, transport=httpx.MockTransport(reply)))
    answer = watch.post_to_hengnao(REQUEST, CONFIG, stream=stream)
    assert calls == ["fixture.invalid"] and body.closed.wait(2)
    return answer


@pytest.mark.parametrize("status", [307, 403, 504])
def test_http_status_is_preserved_without_redirection_or_retry(monkeypatch, status):
    assert call(monkeypatch, [b"private details"], status=status) == {
        "status": "failed", "error": "http_error", "http_status": status,
    }


@pytest.mark.parametrize("stream", [False, True])
def test_large_or_unterminated_frame_is_rejected(monkeypatch, stream):
    monkeypatch.setattr(transport, "MAX_RESPONSE_BYTES", 32)
    result = call(monkeypatch, [b"data:" + b"x" * 15, b"x" * 15], stream=stream)
    assert result == {"status": "failed", "error": "ResponseTooLarge"}


def test_heartbeats_never_extend_deadline(monkeypatch):
    monkeypatch.setattr(watch, "INVESTIGATION_TIMEOUT_SECONDS", 0.6)
    assert call(monkeypatch, [b": heartbeat\n"], stream=True, stall=True) == {
        "status": "failed", "error": "TimeoutError",
    }


def test_completed_message_does_not_wait_for_server_close(monkeypatch):
    monkeypatch.setattr(watch, "INVESTIGATION_TIMEOUT_SECONDS", 2)
    verdict = json.loads(probe._payload(REQUEST["case_id"]))["data"]["results"]
    verdict["attack_chain_summary"] = "按编号核对访问记录。"
    data = {"from": "execute_result", "message_id": "a", "content": json.dumps(verdict, ensure_ascii=False)}
    line = ("data:" + json.dumps({"code": 0, "data": data}, ensure_ascii=False) + "\r\n").encode()
    split = line.index("核".encode()) + 1
    chunks = [b": heartbeat\r\n", line[:split], line[split:], b"data: [DO", b"NE]\n"]
    assert call(monkeypatch, chunks, stream=True, stall=True) == {"status": "sent", "result": verdict}


@pytest.mark.parametrize("stream", [False, True])
def test_platform_rejection_remains_distinct_from_a_transport_timeout(monkeypatch, stream):
    data = b'{"code":-504,"message":"workflow timeout private"}'
    result = call(monkeypatch, [b"data:" + data + b"\n" if stream else data], stream=stream)
    assert result == {"status": "failed", "error": "platform_rejected", "code": -504, "category": "remote_timeout"}


def frame(**fields):
    event = {"code": 0, "data": {"from": "execute_result", "message_id": "a", **fields}}
    return b"data:" + json.dumps(event, ensure_ascii=False).encode() + b"\r\n"


def test_structured_final_frames_take_precedence_over_display_text(monkeypatch):
    result = json.loads(probe._payload(REQUEST["case_id"]))["data"]["results"]
    final = frame(results=result)
    chunks = [
        frame(reasoning_content="discard"), frame(content="本案调查结束，请核对下列证据。"),
        final[:12], final[12:] + final,
    ]
    assert call(monkeypatch, chunks, stream=True) == {"status": "sent", "result": result}


@pytest.mark.parametrize("change", ["other_message", "conflict", "other_case", "wrong_shape", "missing_field"])
def test_bad_structured_output_cannot_be_replaced_by_a_valid_preview(monkeypatch, change):
    result = json.loads(probe._payload(REQUEST["case_id"]))["data"]["results"]
    chunks = [frame(content=json.dumps(result))]
    if change == "other_message":
        chunks.append(frame(message_id="b", results=result))
    elif change == "conflict":
        chunks += [frame(results=result), frame(results={**result, "unknown_items": "不同的判断"})]
    elif change == "other_case":
        chunks.append(frame(results={**result, "case_id": "INV-" + "4" * 16}))
    elif change == "missing_field":
        chunks.append(frame(results={"case_id": result["case_id"]}))
    else:
        chunks.append(frame(results=["unexpected"]))
    reply = call(monkeypatch, chunks, stream=True)
    assert reply["status"] == "failed" and "result" not in reply


def test_intermediate_result_does_not_end_the_stream(monkeypatch):
    result = json.loads(probe._payload(REQUEST["case_id"]))["data"]["results"]
    reply = call(monkeypatch, [frame(**{"from": "react_observe"}, results=result), frame(content="说明文字")], stream=True)
    assert reply["status"] == "failed" and "result" not in reply
