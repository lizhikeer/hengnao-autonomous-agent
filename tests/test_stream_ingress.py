"""验证公网回访失联时的本地取证、单案恢复与工作台状态。所有网络响应由测试提供。"""

import json
import time
from concurrent.futures import Future, ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from test_stream_jobs import stage

from api import review_console
from scripts.ops import patrol_queue as queue
from scripts.ops import stream_ingress as ingress
from scripts.ops import stream_watch as stream

HEALTH = {"status": "ok", "service": "seclog-tool-service", "mock_mode": False}


@pytest.mark.parametrize(("reply", "state"), [
    (HEALTH, "ok"), ({**HEALTH, "mock_mode": True}, "invalid_response"),
    ({**HEALTH, "service": "other"}, "invalid_response"), ({"status": "ok"}, "invalid_response"),
    (httpx.Response(302, headers={"location": "http://example.invalid"}), "http_error"),
    (httpx.Response(503), "http_error"), (httpx.Response(200, content=b"error"), "invalid_response"),
    (httpx.Response(200, content=b" " * 4200), "invalid_response"),
    (httpx.ConnectTimeout("slow"), "timeout"), (httpx.ConnectError("TLS"), "connection_error"),
])
def test_probe_sends_only_health_request_and_requires_our_service(monkeypatch, reply, state):
    sent = []

    def respond(request):
        sent.append(request)
        if isinstance(reply, Exception):
            raise reply
        return reply if isinstance(reply, httpx.Response) else httpx.Response(200, json=reply)

    transport = Mock(return_value=httpx.MockTransport(respond))
    monkeypatch.setattr(ingress.httpx, "HTTPTransport", transport)
    assert ingress._check_http() == state
    transport.assert_called_once_with(local_address="0.0.0.0", trust_env=False)
    request, = sent
    assert str(request.url) == ingress.URL and request.method == "GET"
    assert not request.content and "authorization" not in request.headers and "cookie" not in request.headers


def test_slow_health_stream_releases_the_probe_thread(monkeypatch):
    clock = SimpleNamespace(now=1.0)
    clock.monotonic = lambda: clock.now
    monkeypatch.setattr(ingress, "time", clock)

    def chunks():
        yield b"{"
        clock.now += ingress.DEADLINE
        yield b" "
        pytest.fail("超过整次时限不能继续等待下一个分片")

    response = httpx.Response(200, stream=httpx.ByteStream(b""))
    response.iter_bytes = chunks
    monkeypatch.setattr(ingress.httpx, "HTTPTransport", lambda **_: httpx.MockTransport(lambda _: response))
    assert ingress._check_http() == "timeout" and response.is_closed


def test_blocked_probe_is_stopped_and_next_check_can_run(tmp_path, monkeypatch):
    helper = tmp_path / "probe.py"
    helper.write_text("import time\ntime.sleep(30)\nprint('ok')", encoding="utf-8")
    monkeypatch.setattr(ingress, "__file__", str(helper))
    monkeypatch.setattr(ingress, "DEADLINE", 0.4)
    monkeypatch.setenv("SECLOG_RESPONSE_SUBMIT_TOKEN", "isolated")
    start = time.monotonic()
    assert ingress.check() == "timeout"
    assert time.monotonic() - start < 5
    helper.write_text("import os\nassert not os.getenv('SECLOG_RESPONSE_SUBMIT_TOKEN')\nprint('ok')", encoding="utf-8")
    monkeypatch.setattr(ingress, "DEADLINE", 5)
    assert ingress.check() == "ok"


@pytest.mark.parametrize(("output", "expected"), [
    ("print('ok'); raise SystemExit(1)", "connection_error"), ("print('ok and unexpected')", "invalid_response"),
    ("print('connection_error')", "connection_error"), ("print('http_error')", "http_error"),
])
def test_probe_accepts_only_clean_exit_and_known_status(tmp_path, monkeypatch, output, expected):
    helper = tmp_path / "probe.py"
    helper.write_text(output, encoding="utf-8")
    monkeypatch.setattr(ingress, "__file__", str(helper))
    assert ingress.check() == expected


@pytest.fixture
def controller(tmp_path, monkeypatch):
    queue.initialize(tmp_path)
    monkeypatch.setenv("SECLOG_STREAM_INGRESS_CHECK", "1")
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(tmp_path / "investigations.sqlite3"))
    monkeypatch.delenv("SECLOG_STREAM_WAKE_FILE", raising=False)
    timer = SimpleNamespace(now=1.0, time=time.time)
    timer.monotonic = lambda: timer.now
    monkeypatch.setattr(ingress, "time", timer)
    submit = Mock(side_effect=lambda check: Future())
    monkeypatch.setattr(ingress, "_pool", SimpleNamespace(submit=submit))
    return timer, submit


def test_check_is_opt_in(controller, tmp_path, monkeypatch):
    monkeypatch.delenv("SECLOG_STREAM_INGRESS_CHECK")
    monitor = ingress.IngressMonitor()
    assert not monitor.tick(tmp_path) and not monitor.waiting
    assert not controller[1].called and review_console._ingress_status() is None


def test_probe_timeout_never_accumulates_checks_or_accepts_a_stale_success(controller, tmp_path):
    clock, submit = controller
    monitor = ingress.IngressMonitor()
    monitor.tick(tmp_path)
    assert monitor.waiting
    clock.now += 12
    monitor.tick(tmp_path)
    assert monitor.waiting and submit.call_count == 1
    assert review_console._ingress_status()["status"] == "timeout"
    monitor.future.set_result("ok")
    assert not monitor.tick(tmp_path) and monitor.waiting
    clock.now += ingress.INTERVAL
    monitor.tick(tmp_path)
    monitor.future.set_result("ok")
    assert monitor.tick(tmp_path) and not monitor.waiting
    assert submit.call_count == 2 and review_console._ingress_status()["status"] == "ok"


def test_no_submission_during_outage_and_one_trial_before_reopening(tmp_path, monkeypatch, controller):
    clock, submit = controller
    jobs = [stage(tmp_path, i) for i in range(1, 4)]
    rows = [row for _, row in jobs]
    calls = []

    def confirmed(seed, *args, **kwargs):
        calls.append(seed["case_id"])
        return {"case_id": seed["case_id"], "input": seed, "registry_verified": True, "status": "needs_review"}

    monkeypatch.setattr(stream, "_run", confirmed)
    monkeypatch.setattr(stream, "_read_only_review", lambda *_: {"verified": True})
    monkeypatch.setattr(stream.stream_response, "submit", lambda *_: pytest.fail("不能提交动作"))
    with ThreadPoolExecutor(2) as pool:
        scheduler = stream.Scheduler(pool)
        scheduler.collect(tmp_path)
        assert scheduler.ingress.future and not scheduler.ingress.future.done()
        for _ in range(3):
            scheduler.dispatch(tmp_path, rows, {}, None)
            for future in scheduler.queued_reviews.values():
                assert future.result(timeout=3)["before_dispatch"]
        assert not calls and submit.call_count == 1 and len(scheduler.queued_reviews) == 3
        scheduler.ingress.future.set_result("connection_error")
        scheduler.collect(tmp_path)
        assert review_console._ingress_status()["status"] == "connection_error"
        assert all(json.loads(j["result"])["attempts"] == 0 for j in queue.active(tmp_path))
        clock.now += ingress.RETRY
        scheduler.dispatch(tmp_path, rows, {}, None)
        assert not calls and submit.call_count == 2
        scheduler.ingress.future.set_result("ok")
        scheduler.dispatch(tmp_path, rows, {}, None)
        assert len(scheduler.running) == 1 and scheduler.platform.probe
        next(iter(scheduler.running.values())).result(timeout=3)
        scheduler.collect(tmp_path)
        scheduler.dispatch(tmp_path, rows, {}, None)
        assert len(scheduler.running) == 2
        for task in scheduler.running.values():
            task.result(timeout=3)
        scheduler.collect(tmp_path)
    assert len(set(calls)) == len(calls) == 3 and not queue.active(tmp_path)


def test_patrol_stays_read_only_and_old_evidence_expires_while_disconnected(tmp_path, monkeypatch, controller):
    seed, row = stage(tmp_path, 1)
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET result=json_set(result,'$.input.patrol',1)")
    monkeypatch.setattr(stream, "_read_only_review", lambda *_: {"verified": True})
    monkeypatch.setattr(stream.stream_investigation, "early_candidate", lambda *_: pytest.fail("抽查不能处置"))
    worker = stream.Scheduler(None)
    worker.dispatch(tmp_path, [row], {}, None)
    worker.queued_reviews[seed["case_id"]].result(timeout=2)
    worker.ingress.future.set_result("timeout")
    worker.collect(tmp_path)
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET started=?", (time.time() - 1850,))
    worker.dispatch(tmp_path, [], {}, None)
    assert not queue.active(tmp_path)
    record = json.loads((tmp_path / (seed["case_id"] + ".json")).read_text(encoding="utf-8"))
    assert record["error"] == "window_elapsed" and record["local_review"]["verified"]


def test_unavailable_entrance_defers_cloud_reviews_without_starting_their_timers(tmp_path, monkeypatch, controller):
    worker = stream.Scheduler(None)
    check = Mock(return_value=None)
    monkeypatch.setattr(stream.stream_effect, "schedule", check)
    monkeypatch.setattr(stream.stream_recheck, "schedule", check)
    stream.poll(lambda _: "", {}, tmp_path, scheduler=worker)
    worker.ingress.future.set_result("timeout")
    stream.poll(lambda _: "", {}, tmp_path, scheduler=worker)
    assert not check.called
    worker.platform.require_trial()
    worker.platform.until = time.monotonic() + 90
    before = worker.platform.until
    controller[0].now += ingress.RETRY
    worker.collect(tmp_path)
    worker.ingress.future.set_result("ok")
    worker.collect(tmp_path)
    assert not worker.ingress.waiting and worker.platform.until == before and worker.cloud_waiting()


def test_source_window_tracks_ingest_not_diagnosis(tmp_path, monkeypatch):
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(tmp_path / "investigations.sqlite3"))
    monkeypatch.setattr(stream.stream_ingest, "asset_registry", lambda: {"one": "10.0.0.1", "two": "10.0.0.2"})
    auth = {"asset_id": "one", "user": "private-name", "log_source": "auth_log",
            "action_or_method": "login_failure", "uri_or_target": "sshd"}
    conn = {"asset_id": "two", "dest_ip": "10.0.0.2", "log_source": "zeek_conn",
            "action_or_method": "TCP", "dest_port": 22}
    rows = [auth, {**auth, "action_or_method": "login_success"}, conn,
            {**auth, "action_or_method": "session_opened"}, {**auth, "uri_or_target": "/signin"},
            {**conn, "action_or_method": "udp"}, {**conn, "dest_port": 443}, {**conn, "dest_ip": "10.0.0.1"},
            {**auth, "asset_id": "unknown"}, {"asset_id": "one", "log_source": "nginx_access"}]
    stream._record_sources(tmp_path, rows)
    result = review_console._source_window()
    assert result == {"checked": result["checked"], "web": 1, "ssh_auth": 2, "ssh_connections": 1, "common_assets": 0}
    assert "private-name" not in (tmp_path / "source_window.json").read_text()
    stream._record_sources(tmp_path, rows + [{**conn, "asset_id": "one", "dest_ip": "10.0.0.1"}])
    assert review_console._source_window()["common_assets"] == 1
    stream._record_sources(tmp_path, [])
    assert review_console._source_window()["ssh_auth"] == 0


def test_poll_records_activity_even_if_there_are_no_alerts(tmp_path, controller, monkeypatch):
    row = {"asset_id": "nas-host-01", "log_source": "auth_log", "uri_or_target": "sshd",
           "action_or_method": "login_success", "src_ip": "192.0.2.60", "log_id": "LOG-20261228-0001"}
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(tmp_path / "investigations.sqlite3"))
    worker = Mock(running=True)
    worker.ingress.status = "ok"
    monkeypatch.setattr(stream, "record_gate_decisions", lambda directory, rows: [])
    monkeypatch.setattr(stream.stream_patrol, "schedule", lambda *a, **kw: None)
    stream.poll(lambda sql: json.dumps(row), {}, tmp_path, scheduler=worker)
    assert review_console._source_window()["ssh_auth"] == 1
    assert not queue.active(tmp_path)


def test_source_window_write_failure_does_not_stop_polling(tmp_path, monkeypatch):
    def fail(*args):
        raise OSError("disk")

    monkeypatch.setattr(stream, "write", fail)
    stream._record_sources(tmp_path, [])
    assert not (tmp_path / "source_window.json").exists()


@pytest.mark.parametrize("change", [
    {"ssh_auth": -1}, {"common_assets": 2}, {"web": True}, {"ssh_connections": "1"},
    {"checked": 1}, {"checked": 1e20}, {"checked": None},
])
def test_stale_or_invalid_source_counts_are_unavailable(tmp_path, monkeypatch, change):
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(tmp_path / "investigations.sqlite3"))
    record = {"checked": time.time(), "web": 1, "ssh_auth": 1, "ssh_connections": 1, "common_assets": 1}
    path = tmp_path / "source_window.json"
    path.write_text(json.dumps({**record, **change}), encoding="utf-8")
    assert review_console._source_window() is None
    path.write_text(json.dumps({**record, "secret": "private"}), encoding="utf-8")
    assert review_console._source_window() == record


@pytest.mark.parametrize("status", ["ok", "private-name", [], None])
def test_console_exposes_only_fresh_known_status_without_url(controller, tmp_path, status):
    file = tmp_path / "ingress.json"
    file.write_text(json.dumps({"status": status, "checked": time.time() - 91, "url": "private"}), encoding="utf-8")
    value = review_console._ingress_status()
    assert (value["status"] == "stale" and "url" not in value) if status == "ok" else value is None
    file.write_text("invalid", encoding="utf-8")
    assert review_console._ingress_status() is None
