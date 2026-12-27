"""入口防护只拒绝当前请求；记录不写入参数、正文或账号凭据。"""

import json
import threading
from http.client import HTTPConnection

import pytest

from operations.lab_target import TargetApp
from scripts.ops import patrol_queue, stream_ingest
from scripts.ops.lab_target_server import make_server
from scripts.ops.verify_guard import verify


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
