"""隔离 SMTP_SSL 实测。使用临时自签证书、临时账号与回环收件箱，禁止投递到外部地址。"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from email import policy
from email.parser import BytesParser
from pathlib import Path
from unittest.mock import patch

from aiosmtpd.controller import Controller

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from operations import approval_ledger, mail_queue, response_executor
from scripts.ops import patrol_notify, patrol_queue


class Mailbox:
    """第一封邮件模拟服务繁忙。仅在完整收到 DATA 后计数。"""

    def __init__(self):
        self.messages = []
        self.received_at = []

    async def handle_DATA(self, server, session, envelope):
        if envelope.rcpt_tos != ["review@example.invalid"] or not session.authenticated:
            return "550 invalid test recipient"
        self.received_at.append(time.monotonic())
        if len(self.received_at) == 1:
            return "451 temporary test outage"
        self.messages.append(BytesParser(policy=policy.default).parsebytes(envelope.content))
        return "250 accepted"


def _require(condition, message):
    if not condition:
        raise RuntimeError(message)


def check(root, recorded=None):
    openssl = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
    cert, key = root / "cert.pem", root / "private.pem"
    subprocess.run([
        openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
        "-keyout", str(key), "-out", str(cert),
    ], check=True, capture_output=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    mailbox = Mailbox()
    secret = secrets.token_hex(24)
    # 监听端从握手起就是加密连接，因此不会再协商 STARTTLS。
    server = Controller(
        mailbox, hostname="127.0.0.1", port=port, ssl_context=tls, auth_require_tls=False,
        auth_callback=lambda _, user, password: user == b"agent@example.invalid" and password == secret.encode(),
    )
    env = {
        "SMTP_HOST": "127.0.0.1", "SMTP_PORT": str(port), "SSL_CERT_FILE": str(cert),
        "SMTP_USER": "agent@example.invalid", "SMTP_PASS": secret, "ALERT_RECEIVER_EMAIL": "review@example.invalid",
        "SECLOG_STATE_DIR": str(root), "SECLOG_RESPONSE_DB": "", "SECLOG_RESPONSE_OUTBOX": "sqlite",
        "SECLOG_CONSOLE_URL": "https://example.invalid/console",
    }
    server.start()
    try:
        with patch.dict(os.environ, env):
            result = _exercise(root, mailbox, secret)
            if recorded:
                result["stream_copy"] = check_recorded(recorded, mailbox, secret)
            return result
    finally:
        server.stop()


def check_recorded(recorded, mailbox, secret):
    """只用导出的四条演练通知检查实际模板和跳转，不消费线上队列。"""
    events = json.loads(recorded.read_text(encoding="utf-8"))
    routes = {"alert": "stream", "executed": "active", "needs_review": "stream", "revoked": "revoked"}
    _require(set(events) == set(routes), "缺少演练通知")
    case = events["alert"]["case_id"]
    _require(case.startswith("INV-STREAM-"), "非流式调查")
    count = len(mailbox.messages)
    for event, tab in routes.items():
        payload = events[event]
        _require(payload["case_id"] == case and payload["evidence_log_ids"], "通知证据不完整")
        stream = tab == "stream"
        ref = case if stream else payload["action_id"]
        link = f"https://example.invalid/console#{tab}/{ref}"
        result = mail_queue.send(event, payload, patrol=stream)
        _require(result["status"] == "sent", "演练通知投递失败")
        for mode in ("plain", "html"):
            content = mailbox.messages[-1].get_body((mode,)).get_content()
            _require(all(i in content for i in (case, link, payload["evidence_log_ids"][0]))
                     and secret not in content, "演练通知内容不符")
    _require(len(mailbox.messages) - count == len(events), "演练通知数量不符")
    return {"case": case, "events": list(routes), "accepted": len(events), "verified_links": list(routes.values())}


def _exercise(root, mailbox, secret):
    case = "SMTP-TEST-" + secrets.token_hex(4)
    evidence = ["LOG-20261221-1001"]
    target = "192.0.2.18"
    order = response_executor.evaluate_action(
        "block_ip_short_term", "web", target, evidence_log_ids=evidence, case_id=case,
    )
    approval = order["approval_id"]
    db = approval_ledger.database(response_executor.enforcement_log_path())
    _require(mail_queue.dispatch(db) == "queued", "临时故障后没有排队")
    _require(mail_queue.dispatch(db) is None and len(mailbox.received_at) == 1, "提前重试")
    time.sleep(30.1)
    _require(mail_queue.dispatch(db) == "sent", "重试失败")
    elapsed = mailbox.received_at[1] - mailbox.received_at[0]
    _require(elapsed >= 30, "退避时间不足")
    approved = response_executor.approve(approval, {
        "case_id": case, "target_ip": target, "action": order["action"], "evidence_log_ids": evidence,
        "expected_effect": "只限制演练目标", "rollback_plan": "测试后解除",
    }, "fixture")
    _require(mail_queue.dispatch(db) == "sent", "执行通知失败")
    response_executor.revoke_action(approved["action_id"], case_id=case, reviewer="fixture", reason="演练完成")
    _require(mail_queue.dispatch(db) == "sent", "解除通知失败")
    _require(mail_queue.dispatch(db) is None, "重复投递")
    patrol_queue.initialize(root)
    patrol_queue.register(root, {"case_id": case, "diagnosis": "Scan", "source": target},
                          [{"asset_id": "web-prod-01", "log_id": evidence[0]}])
    _require(patrol_notify.dispatch(root) == "sent", "巡检告警发送失败")
    _require(patrol_notify.dispatch(root) is None, "巡检告警重复投递")
    routes = [("pending", approval), ("active", approved["action_id"]), ("revoked", approved["action_id"]),
              ("patrol", case)]
    for message, (tab, identifier) in zip(mailbox.messages, routes, strict=True):
        plain = message.get_body(("plain",)).get_content()
        html = message.get_body(("html",)).get_content()
        link = "https://example.invalid/console#" + tab + "/" + identifier
        for content in (plain, html):
            _require(all(s in content for s in (case, evidence[0], link)) and secret not in content, "邮件内容不符")
        _require(f'href="{link}"' in html, "缺少工作台入口")
    return {
        "time": datetime.now(UTC).isoformat(), "transport": "SMTP_SSL", "loopback": True,
        "first_reply": 451, "retry_seconds": round(elapsed, 2), "accepted": len(mailbox.messages),
        "verified_links": [tab for tab, _ in routes], "duplicates": 0,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--recorded", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        print(json.dumps(check(Path(directory), args.recorded)))
