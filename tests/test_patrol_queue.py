"""核对巡检任务重启恢复、通知重试和无真值事件的审核隔离。"""

import json
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import patrol_lab as lab
from scripts.ops import patrol_notify
from scripts.ops import patrol_queue as queue


def register(root):
    queue.initialize(root)
    report = {"case_id": "PATROL-a1234567890b", "diagnosis": "insufficient_evidence", "source": lab.CONTROL}
    folder = root / report["case_id"]
    lab.save(folder / "decision.json", report)
    queue.register(root, report, [{"asset_id": lab.ASSET, "log_id": "LOG-20261221-8001"}])
    return folder


def test_resume_and_record_unconfirmed_without_indexing(tmp_path, monkeypatch):
    monkeypatch.setattr(lab, "DATA", tmp_path)
    monkeypatch.delenv("PATROL_EXCHANGE", raising=False)
    folder = register(tmp_path)
    register(tmp_path)
    job, = queue.active(tmp_path)
    lab.advance(None, {}, None, job)
    assert not queue.active(tmp_path)
    result = lab.read(folder / "result.json")
    assert result["status"] == "needs_review" and result["action"] is None
    queue.complete(tmp_path, folder.name, result)
    with queue.connect(tmp_path) as db:
        row = db.execute("SELECT state,result FROM investigations").fetchone()
        assert row["state"] == "needs_review" and json.loads(row["result"]) == result
        assert [r[0] for r in db.execute("SELECT event FROM notifications ORDER BY rowid")] == ["alert", "needs_review"]
    with pytest.raises(ValueError, match="跨案"):
        queue.complete(tmp_path, "unrelated", result)


def test_delivery_backoff_and_lease_recovery(tmp_path):
    register(tmp_path)
    job, = queue.active(tmp_path)
    now = job["started"]
    sent = []

    def fail(event, payload):
        raise ConnectionError("sensitive")

    def send(event, payload):
        sent.append((event, payload["case_id"]))
        return {"status": "sent"}

    assert queue.deliver_one(tmp_path, fail, now=now) == "queued"
    assert queue.deliver_one(tmp_path, send, now=now + 29) is None
    with queue.connect(tmp_path) as db:
        row = db.execute("SELECT * FROM notifications").fetchone()
        assert row["last_error"] == "ConnectionError" and row["attempts"] == 1
        db.execute("UPDATE notifications SET status='sending', lease='stale', due=?", (now + 300,))
    assert queue.deliver_one(tmp_path, send, now=now + 299) is None
    assert queue.deliver_one(tmp_path, send, now=now + 300) == "sent"
    assert queue.deliver_one(tmp_path, send, now=now + 700) is None
    assert sent == [("alert", job["case_id"])]


def test_delivery_stops_after_five_failed_attempts(tmp_path):
    register(tmp_path)
    job, = queue.active(tmp_path)
    for index in range(5):
        status = queue.deliver_one(tmp_path, lambda *_: {"status": "failed"}, now=job["started"] + 500 * index)
        assert status == ("queued" if index < 4 else "failed")
    assert queue.deliver_one(tmp_path, lambda *_: pytest.fail("extra attempt"), now=job["started"] + 3000) is None


def test_missing_receiver_keeps_job_until_smtp_configured(tmp_path, monkeypatch):
    folder = register(tmp_path)
    for key in ("SMTP_USER", "SMTP_PASS"):
        monkeypatch.setenv(key, "test")
    monkeypatch.delenv("ALERT_RECEIVER_EMAIL", raising=False)
    messages = []

    def deliver(data, *, max_retries):
        assert max_retries == 0
        messages.append(data)
        return {"status": "sent"}

    monkeypatch.setattr(patrol_notify.mail_queue.email_notifier, "send_security_notification", deliver)
    assert patrol_notify.dispatch(tmp_path) == "unconfigured"
    assert not messages
    monkeypatch.setenv("ALERT_RECEIVER_EMAIL", "test@example.invalid")
    assert patrol_notify.dispatch(tmp_path) == "sent"
    assert patrol_notify.dispatch(tmp_path) is None
    assert messages[0]["case_id"] == folder.name and not messages[0]["is_malicious"]


def test_probes_resume_without_duplicate_http_requests(tmp_path, monkeypatch):
    start = datetime.now(UTC)
    action = {"executed_at": start.isoformat(), "expires_at": (start + timedelta(seconds=60)).isoformat()}
    report = {"source": lab.SUBJECTS[0], "action": {"record": action}}
    visited = []
    monkeypatch.setattr(lab, "visit", visited.append)
    for delay in (0, 5, 6, 65, 66):
        ready = lab.observe_response(tmp_path, report, {}, start + timedelta(seconds=delay))
        assert ready == (delay == 66)
    assert visited == [lab.SUBJECTS[0], lab.CONTROL] * 2


def test_pending_uses_real_evidence_only(tmp_path, monkeypatch):
    fixture = lab.read(lab.ROOT / "docs/iterations/patrol_lab/effect.json")
    scan = fixture["scan"]
    folder = tmp_path / scan["case_id"]
    lab.save(folder / "evidence.json", fixture["inputs"]["rows"])
    monkeypatch.setattr(lab, "ROOT", tmp_path)
    record = {**scan, "status": "needs_review"}
    lab.draft_pending(folder, record)
    card = lab.read(folder / "pending" / (record["candidate"] + ".json"))
    assert card["review_status"] == "pending"
    assert card["case_details"]["verification"]["method"] == "unverified"
    assert len(card["evidence_refs"]) == 5
    # 写出草稿后进程中断，继续时复用同一候选。
    record.pop("candidate")
    lab.draft_pending(folder, record)
    assert record["candidate"] == card["card_id"]
    record.pop("candidate")
    record["case_id"] = "other"
    with pytest.raises(ValueError, match="不一致"):
        lab.draft_pending(folder, record)
