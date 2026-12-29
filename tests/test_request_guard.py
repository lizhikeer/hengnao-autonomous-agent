"""入口防护只拒绝当前请求；记录不写入参数、正文或账号凭据。"""

import hashlib
import json
import threading
from http.client import HTTPConnection
from pathlib import Path

import pytest

from operations.lab_target import TargetApp
from scripts.ops import patrol_queue, stream_ingest, verify_guard
from scripts.ops.lab_target_server import make_server
from scripts.ops.verify_guard import verify
from src.ai_engine.investigation import InvestigationSession
from src.detection.from_full_chain import to_normalized
from src.detection.full_chain_rules import detect_supplementary


def access(method, target, body):
    return {
        "log": {"file": {"path": "/logs/access.log"}, "offset": 120},
        "fields": {"asset_id": "web-prod-01", "asset_ip": "10.0.0.15"},
        "message": json.dumps({
            "remote_addr": "192.0.2.24", "time_iso8601": "2026-12-28T00:00:00Z",
            "request": f"{method} {target} HTTP/1.1", "request_body": body, "status": 200,
        }),
    }


@pytest.mark.parametrize(("method", "path", "body"), [
    ("GET", "/search?q=customer_information_schema_v2", ""),
    ("GET", "/search?q=runBenchmark%28%29", ""),
    ("GET", "/search?q=download_file%28%29", ""),
    ("GET", "/search?q=deepSleep%28%29", ""),
    ("POST", "/comment", "validationError=invalid"),
    ("POST", "/comment", "buttonLoad=complete"),
    ("POST", "/comment", "sendAlert()"),
    ("POST", "/comment", "myDocument.cookieCount"),
    ("POST", "/comment", "<scripture>"),
    ("GET", "/docs/darwin.ini", ""),
    ("GET", "/docs/reboot.ini", ""),
    ("POST", "/upload", "retrieval()"),
])
def test_business_names_do_not_trigger_guard_collection_or_review(method, path, body, tmp_path, monkeypatch):
    monkeypatch.delenv("SECLOG_WEB_TOKEN_SINCE", raising=False)
    log = tmp_path / "access.log"
    app = TargetApp(access_log=log, request_guard=True, actions_fn=lambda _: [],
                    on_block=lambda _: pytest.fail("普通标识符不能生成拒绝记录"))
    assert app.handle(method, path, "127.0.0.3", {"Content-Type": "text/plain"}, body.encode())[0] == 200
    parsed = stream_ingest.parse_event(access(method, path, body))
    row = {**parsed["row"], "log_id": "LOG-20261228-0001"}
    assert not row["payload_summary"]
    assert not detect_supplementary([to_normalized(row)])
    original = {**row, "trace_id": "REPLAY", "uri_or_target": path, "payload_summary": body}
    assert not InvestigationSession._request_signals(original)[1]["strong"]


@pytest.mark.parametrize(("method", "path", "body", "rule"), [
    ("GET", "/search?q=INFORMATION_SCHEMA", "", "query"),
    ("POST", "/comment", "validationError=invalid&text=document.cookie", "script"),
    ("GET", "/docs/WIN.INI", "", "path"),
    ("POST", "/upload", "retrieval()\neval(", "upload"),
])
def test_standalone_signal_survives_normal_fields(method, path, body, rule, tmp_path):
    log = tmp_path / "access.log"
    app = TargetApp(access_log=log, request_guard=True, actions_fn=lambda _: [])
    status, headers, _ = app.handle(method, path, "127.0.0.3", {"Content-Type": "text/plain"}, body.encode())
    assert status == 403 and headers["X-SecLog-Guard"] == rule
    row = stream_ingest.parse_event(access(method, path, body))["row"]
    assert detect_supplementary([to_normalized({**row, "log_id": "LOG-20261228-0010"})])
    assert app.handle("GET", "/", "127.0.0.3")[0] == 200
    assert app.handle("GET", "/", "127.0.0.4")[0] == 200


def test_replayed_event_keeps_legacy_feature_summary_across_restarts(monkeypatch):
    event = access("POST", "/comment", "validationError=invalid")
    monkeypatch.setenv("SECLOG_WEB_TOKEN_SINCE", "2026-12-28T08:00:01+08:00")
    prior = stream_ingest.parse_event(event)
    assert json.loads(prior["row"]["payload_summary"]) == {"web_v1": {"正文": ["浏览器脚本或事件属性"]}}
    assert prior == stream_ingest.parse_event(event)
    monkeypatch.setenv("SECLOG_WEB_TOKEN_SINCE", "2026-12-28T08:00:00+08:00")
    current = stream_ingest.parse_event(event)
    assert current["key"] == prior["key"] and current["row"]["payload_summary"] is None


@pytest.mark.parametrize("drift", [None, "seclog-lab-target", "seclog-stream-parser-1", "missing"])
def test_deployment_checks_each_guard_and_consumer(monkeypatch, drift):
    root = Path(__file__).resolve().parents[1]
    seen = set()

    def read_digest(command, *, timeout, text):
        docker, run, name, checksum, *paths = command
        assert (docker, run, checksum) == ("docker", "exec", "sha256sum")
        assert text and timeout > 0 and "/app/src/web_signals.py" in paths
        seen.add(name)
        lines = []
        for path in paths:
            raw = (root / path.removeprefix("/app/")).read_bytes()
            if name == drift and path == "/app/src/web_signals.py":
                raw = b"old guard"
            lines.append(hashlib.sha256(raw).hexdigest() + "  " + path)
        return "\n".join(lines[:-1] if drift == "missing" else lines)

    monkeypatch.setattr(verify_guard.subprocess, "check_output", read_digest)
    if drift == "missing":
        with pytest.raises(RuntimeError, match="未返回全部"):
            verify_guard.deployment(root)
        return
    result = verify_guard.deployment(root)
    assert seen == {"seclog-lab-target", "seclog-patrol", "seclog-stream-parser-1",
                    "seclog-stream-investigate-1", "seclog-api"}
    assert result["mismatch"] == ([drift + "/src/web_signals.py"] if drift else [])


def test_request_only_audit(tmp_path):
    patrol_queue.initialize(tmp_path)
    path = tmp_path / "access.log"
    app = TargetApp(access_log=path, request_guard=True, actions_fn=lambda _: [],
                    on_block=lambda item: patrol_queue.record_block(tmp_path, item))
    with make_server("127.0.0.1", 0, app=app, proxy_protocol=False) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            result = verify(server.server_port)
        finally:
            server.shutdown()
    with patrol_queue.connect(tmp_path) as db:
        rows = db.execute("SELECT case_id,state,result FROM investigations").fetchall()
        assert len(rows) == 4
        assert {row["case_id"] for row in rows} == {item["request_id"] for item in result["rows"]}
        assert all(json.loads(row["result"])["guard"]["status_code"] == 403 for row in rows)
        assert db.execute("SELECT count(*) FROM notifications WHERE status='queued'").fetchone()[0] == 4
    assert not patrol_queue.active(tmp_path)
    assert len(path.read_text().splitlines()) == 12
    assert all(term not in path.read_text() for term in ("information_schema", "document.cookie", "plain text"))


def test_guard_log_and_collector_bind_the_listener_port(tmp_path, monkeypatch):
    path = tmp_path / "access.log"
    app = TargetApp(access_log=path, missing_prefix="/fictional/", request_guard=True, actions_fn=lambda _: [])
    with make_server("127.0.0.1", 0, app=app, proxy_protocol=False) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        conn = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
        try:
            conn.request("GET", "/fictional/page", headers={"Host": "example.invalid:1", "X-Forwarded-Port": "2"})
            assert conn.getresponse().status == 404
        finally:
            conn.close()
            server.shutdown()
    line = path.read_text(encoding="utf-8").strip()
    assert json.loads(line)["server_port"] == server.server_port
    event = {"fields": {"asset_id": "web-prod-01", "asset_ip": "10.0.0.15"},
             "message": line, "log": {"file": {"path": "/lab/access.log"}, "offset": 0}}
    monkeypatch.setenv("SECLOG_WEB_PORT_SINCE", "2020-01-01T00:00:00Z")
    assert stream_ingest.parse_event(event)["row"]["dest_port"] == server.server_port
    monkeypatch.delenv("SECLOG_WEB_PORT_SINCE")
    assert stream_ingest.parse_event(event)["row"]["dest_port"] is None


def test_guard_preserves_health_and_never_saves_upload(tmp_path):
    app = TargetApp(access_log=tmp_path / "access.log", request_guard=True, actions_fn=lambda _: [])
    assert app.handle("GET", "/healthz", "127.0.0.3")[0] == 200
    assert not list(tmp_path.iterdir())
    assert app.handle("POST", "/upload", "127.0.0.3", {"Content-Type": "text/plain"}, b"\x00")[0] == 403
    assert [p.name for p in tmp_path.iterdir()] == ["access.log"]


@pytest.mark.parametrize("target", ["/api/items", "/profile", "/docs/intro.html"])
def test_general_routes_leave_unrelated_or_split_fields_alone(tmp_path, target):
    app = TargetApp(access_log=tmp_path / "access.log", request_guard=True, actions_fn=lambda _: [])
    for fields in ("label=information_schema", "q=union&sort=select", "category=scripture",
                   "q=runBenchmark%28%29", "name=sample.pdf", "q=deepSleep%28%29"):
        assert app.handle("GET", target + "?" + fields, "127.0.0.7")[0] == 200
        assert app.handle("POST", target, "127.0.0.7", {"content-type": "application/x-www-form-urlencoded"},
                          fields.encode())[0] == 200


def test_guard_replay_counts_independent_controls_and_never_hits_network(tmp_path, monkeypatch):
    from scripts.ops import verify_defense_replay as check

    # 读取既有开发样本，不在测试中生成新的网络请求。
    entries = json.loads(check.gate.MANIFEST.read_text(encoding="utf-8"))["cases"]
    logs = [row for e in entries if e["split"] == "dev" for row in check.gate.read_frozen(e, "log")]
    raw = check.replay_web(logs, tmp_path)
    combined = check.replay_web(logs, tmp_path, use_summary=True)
    assert raw["requests"] == combined["requests"] > 0 and raw["summarized"] == 0
    assert combined["summarized"] > 0 and combined["blocked"] > raw["blocked"] > 0
    assert {"query", "path", "upload", "script"} <= combined["rules"].keys()
    assert combined["controls_ok"] == 2 * combined["blocked"]
    monkeypatch.setattr(check.socket, "if_nameindex", lambda: [(1, "lo"), (2, "eth0")])
    with pytest.raises(RuntimeError, match="断网"):
        check.run()


@pytest.mark.parametrize("path", ["/.env", "/.git/config", "/.svn/entries", "/site/.env", "/docs/.git/config"])
def test_configuration_file_access_is_rejected_per_request(tmp_path, path):
    log = tmp_path / "access.log"
    app = TargetApp(access_log=log, request_guard=True, actions_fn=lambda _: [])
    assert app.handle("GET", path, "127.0.0.4")[0] == 403
    blocked = json.loads(log.read_text("utf-8"))
    assert blocked["guard_rule"] == "path" and blocked["guard_id"] and not blocked.get("action_id")
    for allowed in ("/", "/.well-known/security.txt", "/docs/config", "/.env.example", "/docs?file=.env"):
        assert app.handle("GET", allowed, "127.0.0.4")[0] == 200
    assert app.handle("GET", "/healthz", "127.0.0.8")[0] == 200
    assert len(log.read_text("utf-8").splitlines()) == 6
