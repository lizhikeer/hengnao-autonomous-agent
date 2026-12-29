"""验证审批单与通知的提交原子性、过期失效、重启恢复、部分拒收和只读投递状态。"""

import json
import secrets
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta

import pytest

from operations import approval_ledger, mail_queue
from operations import response_executor as rx
from scripts.ops import patrol_queue

CASE = "CASE-MAIL"
EVIDENCE = ["LOG-20261221-0001"]
ORDER = {"case_id": CASE, "action": "block_ip", "target_ip": "192.0.2.10", "evidence_log_ids": EVIDENCE,
         "expected_effect": "拒绝演练来源", "rollback_plan": "演练后立即解除"}


@pytest.fixture(autouse=True)
def database(tmp_path, monkeypatch):
    monkeypatch.setenv("SECLOG_STATE_DIR", str(tmp_path))
    monkeypatch.delenv("SECLOG_RESPONSE_DB", raising=False)
    monkeypatch.setenv("SECLOG_RESPONSE_OUTBOX", "sqlite")
    monkeypatch.setenv("SECLOG_CONSOLE_URL", "https://example.invalid/console")
    monkeypatch.delenv("SMTP_PASS", raising=False)
    return approval_ledger.database(rx.enforcement_log_path())


def submit():
    return rx.evaluate_action("block_ip", "web", ORDER["target_ip"], evidence_log_ids=EVIDENCE, case_id=CASE)


def tasks(path):
    with closing(sqlite3.connect(path)) as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute("SELECT * FROM notifications ORDER BY rowid")]


def test_queue_and_approval_rollback_together(database, monkeypatch):
    def fail(*args):
        raise sqlite3.OperationalError

    with monkeypatch.context() as patch:
        patch.setattr(mail_queue, "enqueue", fail)
        with pytest.raises(sqlite3.OperationalError):
            submit()
    assert not rx.list_pending() and not tasks(database)


def test_stream_mail_links_to_stream_record():
    case = "INV-STREAM-123456789012345678"
    message = mail_queue.message("needs_review", {"case_id": case}, patrol=True)
    assert message["console_url"].endswith("#stream/" + case)
    assert "隔离靶机" not in message["attack_chain_summary"]


def test_late_delivery_suppressed_and_actions_are_distinct(database):
    one = submit()["approval_id"]
    two = submit()["approval_id"]
    executed = rx.approve(one, ORDER, "operator")
    rx.reject(two, "operator")
    rx.revoke_action(executed["action_id"], case_id=CASE, reviewer="operator", reason="演练结束")
    rx.list_pending()
    jobs = tasks(database)
    assert [j["status"] for j in jobs] == ["cancelled", "cancelled", "queued", "queued", "queued"]
    assert [j["event"] for j in jobs[2:]] == ["executed", "rejected", "revoked"]
    assert json.loads(jobs[-1]["payload"])["evidence_log_ids"] == EVIDENCE
    assert mail_queue.dispatch(database) == "unconfigured"
    assert all(j["attempts"] == 0 for j in tasks(database))


def test_expired_order_does_not_request_approval(database):
    submit()
    now = datetime.now(UTC) + timedelta(hours=1)
    assert mail_queue.deliver_one(database, lambda *_: pytest.fail(), approvals=True, now=now.timestamp()) is None
    rx.expire_pending(now)
    assert [(r["event"], r["status"]) for r in tasks(database)] == [
        ("approval_required", "cancelled"), ("expired", "queued"),
    ]


def test_partial_delivery_retries_only_refused_address(database, monkeypatch):
    submit()
    monkeypatch.setenv("ALERT_RECEIVER_EMAIL", "first@example.invalid,second@example.invalid")
    sent = []

    def send(_, *, max_retries, to_email=None):
        assert max_retries == 0
        sent.append(to_email)
        if not to_email:
            return {"status": "partial", "refused_recipients": {"second@example.invalid": (451, b"retry")}}
        return {"status": "sent"}

    monkeypatch.setattr(mail_queue.email_notifier, "send_security_notification", send)
    assert mail_queue.deliver_one(database, mail_queue.send) == "queued"
    job, = tasks(database)
    assert "example.invalid" not in job["payload"]
    assert mail_queue.deliver_one(database, mail_queue.send, now=job["due"]) == "sent"
    assert sent == [None, "second@example.invalid"]


def test_audit_recovery_without_historical_resend(database, monkeypatch):
    monkeypatch.delenv("SECLOG_RESPONSE_OUTBOX")
    rx.append_enforcement_record({"action_id": "ACT-old", "event": "executed", "case_id": CASE})
    monkeypatch.setenv("SECLOG_RESPONSE_OUTBOX", "sqlite")
    pending = submit()
    with monkeypatch.context() as change:
        change.setattr(approval_ledger, "track", lambda *_: (_ for _ in ()).throw(RuntimeError()))
        with pytest.raises(RuntimeError):
            rx.approve(pending["approval_id"], ORDER, "operator")
    assert not rx.list_pending()
    assert [(j["event"], j["status"]) for j in tasks(database)] == [
        ("approval_required", "cancelled"), ("executed", "queued"),
    ]


def test_console_exposes_metadata_only(client, tmp_path, monkeypatch):
    token = secrets.token_hex(24)
    monkeypatch.setenv("SECLOG_RESPONSE_MODE", "enforced")
    monkeypatch.setenv("SECLOG_RESPONSE_AUTH_MODE", "token")
    monkeypatch.setenv("SECLOG_RESPONSE_APPROVAL_TOKENS_JSON", json.dumps({"test": token}))
    monkeypatch.setenv("SECLOG_RESPONSE_SUBMIT_TOKEN", secrets.token_hex(24))
    patrol_queue.initialize(tmp_path)
    patrol_queue.register(tmp_path, {"case_id": "PATROL-test", "source": "127.0.0.2", "diagnosis": "Scan"},
                          [{"asset_id": "lab", "log_id": "LOG-20261221-8990"}])
    monkeypatch.setenv("SECLOG_PATROL_DATABASE", str(tmp_path / "investigations.sqlite3"))
    submit()
    assert client.get("/review/state").status_code == 401
    response = client.get("/review/state", headers={"Authorization": "Bearer " + token})
    records = response.json()["notifications"]
    assert {r["source_kind"] for r in records} == {"patrol", "response"}
    assert {r["event"] for r in records} == {"alert", "approval_required"}
    assert all("payload" not in r and "lease" not in r for r in records)
