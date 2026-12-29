"""Issue #82 · W6 亮点：独立隔离靶机的受控 403 / 429 / 200 闭环与后置核验。"""

from __future__ import annotations

import asyncio
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
import struct
import threading
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta, timezone

import pytest

from operations import lab_target
from operations import response_executor as rx
from scripts.ops import lab_target_post_check as post_check
from scripts.ops import lab_target_server as server
from scripts.log_cleaners import normalize_logs

EVIDENCE = ["LOG-20261217-0001"]
CASE = "CASE-W6-LAB-01"
RATE_ATTACKER = "203.0.113.11"
BLOCK_ATTACKER = "203.0.113.12"
NORMAL = "198.51.100.77"


@pytest.fixture(autouse=True)
def _isolated_target(tmp_path, monkeypatch):
    monkeypatch.setenv("SECLOG_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("SMTP_USER", raising=False)
    monkeypatch.delenv("SMTP_PASS", raising=False)
    monkeypatch.delenv("LAB_TARGET_ACCESS_LOG", raising=False)
    rx.reset_cache()
    rx.reset_pending()
    yield
    rx.reset_pending()
    rx.reset_cache()


def _approve_block(attacker: str, moment: datetime) -> dict:
    pending = rx.evaluate_action(
        "block_ip",
        target_type="web",
        target_ip=attacker,
        evidence_log_ids=EVIDENCE,
        case_id=CASE,
        now=moment,
    )
    assert pending["status"] == rx.PENDING_APPROVAL
    order = {
        "case_id": CASE,
        "action": "block_ip",
        "target_ip": attacker,
        "evidence_log_ids": EVIDENCE,
        "expected_effect": "攻击源 403，正常访客 200",
        "rollback_plan": "到期自动解除并复核",
    }
    approved = rx.approve(pending["approval_id"], order, "lizhikeer", now=moment)
    assert approved["status"] == rx.EXECUTED
    return approved


def test_target_returns_403_429_200_and_recovers_after_expiry(tmp_path):
    base = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)
    rate = rx.evaluate_action(
        "rate_limit",
        target_type="web",
        target_ip=RATE_ATTACKER,
        evidence_log_ids=EVIDENCE,
        case_id=CASE,
        now=base,
    )
    assert rate["status"] == rx.EXECUTED
    block = _approve_block(BLOCK_ATTACKER, base)

    clock = {"now": base + timedelta(seconds=10)}
    access_log = tmp_path / "lab_target_access.log"
    app = lab_target.TargetApp(access_log=access_log, now_fn=lambda: clock["now"])

    status, headers, body = app.handle("GET", "/", RATE_ATTACKER)
    text = body.decode("utf-8")
    assert status == 429
    assert "Rate limited by SecLog-Agent" in text
    assert f"Action ID: {rate['action_id']}" in text
    assert "Expires UTC:" in text
    assert headers["Retry-After"] == "60"
    assert headers["X-SecLog-Action-Id"] == rate["action_id"]

    status, headers, body = app.handle("GET", "/.env", BLOCK_ATTACKER)
    text = body.decode("utf-8")
    assert status == 403
    assert "Blocked by SecLog-Agent" in text
    assert f"Action ID: {block['action_id']}" in text
    assert "Expires UTC:" in text
    assert headers["X-SecLog-Action-Id"] == block["action_id"]

    status, _, body = app.handle("GET", "/", NORMAL)
    assert status == 200
    assert "HTTP 200 OK" in body.decode("utf-8")
    status, _, _ = app.handle(
        "GET",
        "/search?id=1%27%20UNION%20SELECT%201,2,3--",
        NORMAL,
        headers={"X-Lab-User": "visitor"},
    )
    assert status == 200

    # 访问日志真实落盘，可被现有日志规范解析
    lines = access_log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4
    parsed = normalize_logs.parse_nginx_line(
        lines[1], "LAB-TARGET", "web-prod-01", dest_ip="10.0.0.15", dest_port=80
    )
    assert parsed is not None and parsed["src_ip"] == BLOCK_ATTACKER
    assert parsed["status_code"] == 403
    assert parsed["uri_or_target"] == "/.env"

    # 后置核验：攻击停止（被 403/429 拒绝）+ 正常业务 200 无 5xx 误伤
    clock["now"] = base + timedelta(seconds=60)
    receipt = post_check.run_target_post_check(
        block["action_id"], log_path=access_log, now=clock["now"]
    )
    assert receipt["passed"] is True
    assert receipt["effect_verification"]["passed"] is True
    assert receipt["business_impact"]["passed"] is True
    assert receipt["blocked_retries"] == 1
    assert receipt["business_impact"]["normal_successes"] == 2
    assert "403" in receipt["summary"]

    # 到期 sweep 后目标立即恢复 200（自动自愈）
    later = base + timedelta(minutes=1441)
    swept = rx.sweep_expired_actions(now=later)
    assert block["action_id"] in {item["action_id"] for item in swept}
    clock["now"] = later
    status, _, body = app.handle("GET", "/", BLOCK_ATTACKER)
    assert status == 200
    assert "Blocked by SecLog-Agent" not in body.decode("utf-8")


def test_healthz_probe_is_silent_and_returns_ok(tmp_path):
    access_log = tmp_path / "lab_target_access.log"
    app = lab_target.TargetApp(access_log=access_log, actions_fn=lambda _: [])

    status, headers, body = app.handle("GET", "/healthz", "127.0.0.1")
    assert status == 200
    assert body == b"ok"
    assert headers["Content-Type"].startswith("text/plain")
    assert not access_log.exists()

    # 带查询串同样走静默探活；业务路径仍正常写访问日志
    status, _, _ = app.handle("GET", "/healthz?probe=1", "127.0.0.1")
    assert status == 200
    assert not access_log.exists()

    status, _, _ = app.handle("GET", "/", RATE_ATTACKER)
    assert status == 200
    assert len(access_log.read_text(encoding="utf-8").splitlines()) == 1


@pytest.mark.parametrize(("marker", "expected"), [("same", 1), ("wrong", 0), ("missing", 0), ("guard", 0)])
def test_same_second_requires_server_action_receipt(tmp_path, marker, expected):
    import json

    base = datetime(2026, 12, 17, 10, 0, 0, tzinfo=UTC)
    rate = rx.evaluate_action("rate_limit", target_type="web", target_ip=RATE_ATTACKER,
                              evidence_log_ids=EVIDENCE, case_id=CASE, now=base)
    path = tmp_path / "access.log"
    event = {"time_iso8601": base.isoformat(), "request": "GET /reports HTTP/1.1", "remote_addr": RATE_ATTACKER,
             "status": 429, "asset_id": "web-prod-01", "action_id": rate["action_id"]}
    if marker == "wrong":
        event["action_id"] = "OTHER"
    elif marker == "missing":
        event.pop("action_id")
    elif marker == "guard":
        event["guard_id"] = "GUARD"
    path.write_text(json.dumps(event) + "\n", encoding="utf-8")
    result = post_check.run_target_post_check(rate["action_id"], log_path=path, now=base + timedelta(seconds=1))
    assert result["blocked_retries"] == expected
    assert not result["passed"]  # 同秒拦截也不能替代正常访客的对照证据。


def test_rate_limit_action_post_check_passes(tmp_path):
    base = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)
    rate = rx.evaluate_action(
        "rate_limit",
        target_type="web",
        target_ip=RATE_ATTACKER,
        evidence_log_ids=EVIDENCE,
        case_id=CASE,
        now=base,
    )
    access_log = tmp_path / "lab_target_access.log"
    clock = {"now": base + timedelta(seconds=5)}
    app = lab_target.TargetApp(access_log=access_log, now_fn=lambda: clock["now"])
    assert app.handle("GET", "/", RATE_ATTACKER)[0] == 429
    assert app.handle("GET", "/", NORMAL)[0] == 200
    receipt = post_check.run_target_post_check(
        rate["action_id"], log_path=access_log, now=base + timedelta(seconds=30)
    )
    assert receipt["passed"] is True
    assert receipt["blocked_retries"] == 1


def test_check_needs_both_visitors_and_excludes_future_and_recovery(tmp_path):
    base = datetime(2026, 12, 17, 10, tzinfo=timezone.utc)
    action = _approve_block(BLOCK_ATTACKER, base)["action_id"]
    path = tmp_path / "visits.log"

    def visit(ip, status, minutes):
        line = lab_target.format_access_log(
            remote_ip=ip, method="GET", target="/", status=status, bytes_sent=12,
            now=base + timedelta(minutes=minutes),
        )
        lab_target.append_access_log(line, path)

    def check(minutes):
        return post_check.run_target_post_check(
            action, log_path=path, now=base + timedelta(minutes=minutes)
        )

    assert not check(1)["passed"]
    visit(BLOCK_ATTACKER, 403, 2)
    visit(NORMAL, 200, 4)
    assert not check(3)["passed"]
    visit(BLOCK_ATTACKER, 200, 1441)
    assert check(1442)["passed"]
    visit(NORMAL, 429, 6)
    assert not check(7)["business_impact"]["passed"]
    visit(BLOCK_ATTACKER, 429, 7)
    assert not check(8)["effect_verification"]["passed"]


def test_service_reconciles_expired_actions_once_on_start(monkeypatch):
    from api import app as api_app
    from api import service

    base = datetime.now(timezone.utc) - timedelta(days=2)
    action = _approve_block(BLOCK_ATTACKER, base)["action_id"]
    notifications = []
    monkeypatch.setattr(api_app, "_safe_notify", lambda event, payload: notifications.append(event))
    assert rx.load_policy()["sweep_seconds"] == 300

    async def run():
        stop = asyncio.Event()
        task = asyncio.create_task(service._sweep_loop(stop, 300))
        try:
            for _ in range(100):
                if notifications:
                    break
                await asyncio.sleep(0.01)
        finally:
            stop.set()
            await asyncio.wait_for(task, 2)

    asyncio.run(run())
    assert notifications == ["revoked"]
    assert api_app.settle_expired().count == 0
    assert rx.list_actions()[0]["action_id"] == action
    assert rx.list_actions()[0]["lifecycle"] == rx.REVOKED


def test_sweep_deadline_uses_earliest_live_order(monkeypatch):
    from api import service

    def stamp(seconds):
        return (datetime.now(UTC) + timedelta(seconds=seconds)).isoformat()

    monkeypatch.setattr(rx, "list_actions", lambda: [
        {"lifecycle": rx.REVOKED, "expires_at": stamp(-1)},
        {"lifecycle": rx.EXECUTED, "expires_at": stamp(90)},
    ])
    monkeypatch.setattr(rx, "list_pending", lambda: [{"deadline": stamp(22)}])
    assert 20 < service._next_check(300) <= 22
    assert service._next_check(10) == 10
    monkeypatch.setattr(rx, "list_pending", list)
    assert 88 < service._next_check(300) <= 90


def test_new_order_interrupts_idle_timer(monkeypatch):
    from api import app as api_app
    from api import service

    ready = threading.Event()
    deadline = []
    settled = threading.Event()

    def pending():
        ready.set()
        return list(deadline)

    def settle():
        if deadline and datetime.now(UTC) >= datetime.fromisoformat(deadline[0]["deadline"]):
            deadline.clear()
            settled.set()

    monkeypatch.setattr(rx, "list_actions", list)
    monkeypatch.setattr(rx, "list_pending", pending)
    monkeypatch.setattr(service, "settle_expired", settle)

    async def run():
        stop, changed = asyncio.Event(), asyncio.Event()
        loop = asyncio.get_running_loop()
        monkeypatch.setattr(api_app.app.state, "expiry_changed", lambda: loop.call_soon_threadsafe(changed.set), raising=False)
        task = asyncio.create_task(service._sweep_loop(stop, 300, changed))
        try:
            assert await asyncio.to_thread(ready.wait, 2)
            deadline.append({"deadline": (datetime.now(UTC) + timedelta(seconds=0.3)).isoformat()})
            await asyncio.to_thread(api_app._expiry_changed)
            assert not settled.is_set()
            assert await asyncio.to_thread(settled.wait, 2)
        finally:
            stop.set()
            changed.set()
            await asyncio.wait_for(task, 2)

    asyncio.run(run())


def test_post_check_fails_if_target_bypasses_enforcement(tmp_path):
    base = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)
    rate = rx.evaluate_action(
        "rate_limit",
        target_type="web",
        target_ip=RATE_ATTACKER,
        evidence_log_ids=EVIDENCE,
        case_id=CASE,
        now=base,
    )
    access_log = tmp_path / "lab_target_access.log"
    # 模拟处置后攻击源仍拿到 200 的漏网证据
    line = lab_target.format_access_log(
        remote_ip=RATE_ATTACKER,
        method="GET",
        target="/admin",
        status=200,
        bytes_sent=120,
        now=base + timedelta(seconds=20),
    )
    lab_target.append_access_log(line, access_log)
    receipt = post_check.run_target_post_check(
        rate["action_id"], log_path=access_log, now=base + timedelta(seconds=30)
    )
    assert receipt["passed"] is False
    assert receipt["effect_verification"]["passed"] is False
    assert receipt["effect_verification"]["bypassed_requests"] == 1


def test_block_priority_over_rate_limit_for_same_ip():
    base = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)
    rx.evaluate_action(
        "rate_limit",
        target_type="web",
        target_ip=BLOCK_ATTACKER,
        evidence_log_ids=EVIDENCE,
        case_id=CASE,
        now=base,
    )
    block = _approve_block(BLOCK_ATTACKER, base)
    decision = lab_target.resolve_decision(BLOCK_ATTACKER, now=base + timedelta(seconds=1))
    assert decision.status == 403
    assert decision.action_id == block["action_id"]


def test_real_http_server_enforces_statuses(tmp_path):
    base = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)
    remote = "127.0.0.2"  # 非白名单回环别名，模拟独立来源地址
    rate = rx.evaluate_action(
        "rate_limit",
        target_type="web",
        target_ip=remote,
        evidence_log_ids=EVIDENCE,
        case_id=CASE,
        now=base,
    )
    clock = {"now": base + timedelta(seconds=15)}
    app = lab_target.TargetApp(
        access_log=tmp_path / "lab_target_access.log",
        now_fn=lambda: clock["now"],
    )
    httpd = server.make_server("127.0.0.1", 0, app=app)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    port = httpd.server_address[1]

    def request(path: str, *, source: tuple[str, int] | None = None) -> tuple[int, dict]:
        conn = http.client.HTTPConnection(
            "127.0.0.1", port, timeout=5, source_address=source
        )
        try:
            conn.request("GET", path, headers={"Host": "lab-target"})
            response = conn.getresponse()
            response.read()
            return response.status, {key.lower(): value for key, value in response.getheaders()}
        finally:
            conn.close()

    try:
        # 先只有限速动作：真实 TCP 来源拿到 429
        status, headers = request("/", source=(remote, 0))
        assert status == 429
        assert headers.get("retry-after") == "60"
        assert headers.get("x-seclog-action-id") == rate["action_id"]

        # 审批封禁后同一来源被 403 拒绝（封禁优先于限速）
        block = _approve_block(remote, base)
        status, headers = request("/", source=(remote, 0))
        assert status == 403
        assert headers.get("x-seclog-action-id") == block["action_id"]

        # 到期 sweep 后同一真实 TCP 来源立即恢复 200
        later = base + timedelta(minutes=1441)
        rx.sweep_expired_actions(now=later)
        clock["now"] = later
        status, _ = request("/", source=(remote, 0))
        assert status == 200
        # 正常访客始终 200
        status, _ = request("/")
        assert status == 200
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=3)


def _proxy_v2_header(src_ip: str, src_port: int = 45678, dst_port: int = 18082) -> bytes:
    """构造 frp 使用的 PROXY protocol v2 TCP 头。"""
    if ":" in src_ip:
        family = 0x21
        addr = socket.inet_pton(socket.AF_INET6, src_ip)
        dst = socket.inet_pton(socket.AF_INET6, "::1")
        payload = addr + dst + struct.pack("!HH", src_port, dst_port)
    else:
        family = 0x11
        addr = socket.inet_pton(socket.AF_INET, src_ip)
        dst = socket.inet_pton(socket.AF_INET, "127.0.0.1")
        payload = addr + dst + struct.pack("!HH", src_port, dst_port)
    return b"\r\n\r\n\x00\r\nQUIT\n" + bytes([0x21, family]) + struct.pack("!H", len(payload)) + payload


def test_proxy_protocol_v2_recovers_real_client_ip(tmp_path):
    base = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)
    real_ip = "203.0.113.88"
    rate = rx.evaluate_action(
        "rate_limit",
        target_type="web",
        target_ip=real_ip,
        evidence_log_ids=EVIDENCE,
        case_id=CASE,
        now=base,
    )
    access_log = tmp_path / "lab_target_access.log"
    app = lab_target.TargetApp(
        access_log=access_log, now_fn=lambda: base + timedelta(seconds=10)
    )
    httpd = server.make_server("127.0.0.1", 0, app=app)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    port = httpd.server_address[1]
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(
                _proxy_v2_header(real_ip)
                + b"GET / HTTP/1.1\r\nHost: lab-target\r\nConnection: close\r\n\r\n"
            )
            response = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
        assert response.startswith(b"HTTP/1.0 429") or response.startswith(b"HTTP/1.1 429")
        assert f"X-SecLog-Action-Id: {rate['action_id']}".encode() in response
        line = access_log.read_text(encoding="utf-8").splitlines()[-1]
        assert line.startswith(real_ip + " ")
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=3)


@pytest.mark.parametrize(
    ("src_ip", "want"),
    [("203.0.113.9", ("203.0.113.9", 45678)), ("2001:db8::7", ("2001:db8::7", 45678))],
)
def test_read_proxy_protocol_v2_parses_ipv4_and_ipv6(src_ip, want):
    left, right = socket.socketpair()
    try:
        left.sendall(_proxy_v2_header(src_ip))
        assert server.read_proxy_protocol_v2(right) == want
    finally:
        left.close()
        right.close()


def test_read_proxy_protocol_v2_ignores_plain_http():
    left, right = socket.socketpair()
    try:
        left.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        assert server.read_proxy_protocol_v2(right) is None
        # 未消费任何字节，后续仍可正常读取 HTTP 请求行
        assert right.recv(64).startswith(b"GET / HTTP/1.1")
    finally:
        left.close()
        right.close()


def test_find_action_missing_raises(tmp_path):
    with pytest.raises(ValueError):
        post_check.run_target_post_check("ACT-NOT-EXIST", log_path=tmp_path / "none.log")


def test_local_tunnel_rewrites_host_and_passes_status_headers(tmp_path):
    from scripts.ops import lab_target_local_tunnel as tunnel

    class UpstreamHandler(BaseHTTPRequestHandler):
        seen_hosts: list[str] = []

        def do_GET(self):
            UpstreamHandler.seen_hosts.append(self.headers.get("Host", ""))
            if self.path == "/blocked":
                body = b"Blocked by SecLog-Agent"
                self.send_response(403)
                self.send_header("X-SecLog-Action-Id", "ACT-TEST-1")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                body = b"HTTP 200 OK"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def log_message(self, fmt, *args):
            return

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), UpstreamHandler)
    upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_thread.start()
    upstream_port = upstream.server_address[1]
    proxy = tunnel.make_server(
        "127.0.0.1", 0, upstream_host="127.0.0.1", upstream_port=upstream_port,
        host_header="frp.9188888.cn:18082",
    )
    proxy_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    proxy_thread.start()
    proxy_port = proxy.server_address[1]
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{proxy_port}/", headers={"Host": "127.0.0.1:18082"})
        with urllib.request.urlopen(req, timeout=5) as response:
            assert response.status == 200
            assert response.read() == b"HTTP 200 OK"
        with pytest.raises(urllib.error.HTTPError) as excinfo:
            urllib.request.urlopen(f"http://127.0.0.1:{proxy_port}/blocked", timeout=5)
        assert excinfo.value.code == 403
        assert excinfo.value.headers.get("X-SecLog-Action-Id") == "ACT-TEST-1"
        assert excinfo.value.read() == b"Blocked by SecLog-Agent"
        assert UpstreamHandler.seen_hosts == ["frp.9188888.cn:18082", "frp.9188888.cn:18082"]
    finally:
        proxy.shutdown()
        proxy.server_close()
        upstream.shutdown()
        upstream.server_close()
        proxy_thread.join(timeout=2)
        upstream_thread.join(timeout=2)


def test_w6_live_flow_select_evidence_and_masked_prefix():
    from scripts.ops import w6_live_flow as flow

    assert flow.masked_prefix_match("203.0.113.0", "203.0.113.45")
    assert not flow.masked_prefix_match("203.0.114.0", "203.0.113.45")
    assert flow.masked_prefix_match("2001:db8:1:2::", "2001:db8:1:2::9")
    items = [
        {"log_id": "LOG-1", "src_ip": "203.0.113.0", "uri_or_target": "/", "payload_summary": "", "status_code": 200},
        {"log_id": "LOG-2", "src_ip": "203.0.113.0", "uri_or_target": "/.env", "payload_summary": "", "status_code": 200},
        {"log_id": "LOG-3", "src_ip": "203.0.113.0", "uri_or_target": "/search",
         "payload_summary": "id=1' UNION SELECT 1,2,3--", "status_code": 200},
    ]
    assert flow.select_evidence(items, "203.0.113.45") == ["LOG-2", "LOG-3"]
