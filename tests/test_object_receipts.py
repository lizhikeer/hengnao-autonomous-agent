"""验证签名访问与迟到授权回执的逐笔关联、重投和原案隔离。"""

import json
import secrets
from datetime import UTC, datetime, timedelta

import pytest

from api import review_console
from scripts.ops import investigation_order, object_audit, stream_ingest, stream_watch
from scripts.ops import patrol_queue as queue
from src.web_signals import audit_fact, object_windows

START = datetime(2026, 12, 28, tzinfo=UTC)
ASSET = "web-prod-01"


@pytest.fixture
def key(tmp_path, monkeypatch):
    raw = secrets.token_bytes(32)
    file = tmp_path / "key"
    file.write_bytes(raw)
    monkeypatch.setenv("SECLOG_OBJECT_KEY", str(file))
    for var in ("SECLOG_WEB_FOLLOWUP_SINCE", "SECLOG_OBJECT_LINK_SINCE", "SECLOG_WEB_PORT_SINCE"):
        monkeypatch.setenv(var, START.isoformat())
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(tmp_path / "investigations.sqlite3"))
    monkeypatch.delenv("SECLOG_STREAM_PATROL_ASSET", raising=False)
    queue.initialize(tmp_path)
    return raw


def context(n):
    return {"asset": ASSET, "source": "8.8.8.31", "at": START + timedelta(seconds=n * 10), "actor": "private-member",
            "session": "private-session", "method": "GET", "path": "/api/coupon", "port": 443,
            "request_id": f"private-request-{n}", "object_id": str(70300+n), "status": 200}


def event(n, message, *, audit=False):
    path = "/logs/object-audit.log" if audit else "/logs/access.log"
    packet = {"log": {"file": {"path": path}, "offset": n}, "message": message,
              "fields": {"asset_id": ASSET, "asset_ip": "10.0.0.15", "object_audit": audit}}
    return {**stream_ingest.parse_event(packet)["row"], "log_id": f"LOG-20261228-{n:04d}"}


def visit(key, n, **changes):
    return event(n, object_audit.encode_web_visit(key, bytes_out=300, **{**context(n), **changes}))


def audit_row(key, n, **changes):
    kwargs = {**context(n), "resource": "coupon", "owner": "private-owner",
              "permission": "allow", "outcome": "completed", **changes}
    return event(n + 1000, object_audit.encode_access(key, **kwargs), audit=True)


def enroll(directory, rows):
    actor = rows[0]["src_ip"]
    case = "INV-STREAM-" + "3" * 18
    seed = {"case_id": case, "asset_id": ASSET, "src_ip": actor, "evidence_log_ids": [r["log_id"] for r in rows]}
    queue.register(directory, {"case_id": case, "source": actor, "diagnosis": "unknown"}, rows,
                   job={"input": seed, "phase": "ready", "attempts": 0})
    return case


def checks(case):
    return next(r for r in review_console.investigations(stream=True) if r["case_id"] == case)["object_checks"]


@pytest.mark.parametrize("early", [True, False])
def test_signed_operations_reconcile_across_restart_without_changing_original(key, tmp_path, early):
    operations = [{"method": "POST", "path": "/api/coupon/redeem", "object_id": str(70300+n)} for n in (2, 3)]
    rows = [visit(key, i) for i in range(6)]
    rows += [visit(key, i+6, related=("order", 88000+i), **v) for i, v in enumerate(operations)]
    rows.append(visit(key, 8, path="/api/order", object_id="88000"))
    batch, = object_windows((datetime.fromisoformat(r["timestamp"]), r) for r in rows).values()
    assert len(batch["log_ids"]) == 6 and len(batch["operation_ids"]) == 2
    assert batch["followups"] == [{"read_id": rows[2]["log_id"], "operation_id": rows[6]["log_id"],
                                   "followup_id": rows[8]["log_id"]}]
    (seed, _, lead), = investigation_order.rank(stream_watch.cases(rows), {})
    assert lead == "object_followup" and len(seed["evidence_log_ids"]) == 9
    receipts = [audit_row(key, 6, **operations[0]), audit_row(key, 7, permission="deny", **operations[1])]
    if early:
        queue.record_object_receipts(tmp_path, receipts)
    case = enroll(tmp_path, rows)
    original = {"case_id": case, "diagnosis": "insufficient_evidence", "status": "needs_review",
                "error": "object_permission_unknown", "disposition": {"status": "manual_only"}}
    queue.complete(tmp_path, case, original)
    if not early:
        assert all(r["fact"] == "audit_pending" for r in checks(case))
    stream_watch.recover(tmp_path)
    queue.record_object_receipts(tmp_path, [*receipts, *receipts])
    results = checks(case)
    assert len(results) == 9
    assert [(r["visit_id"], r["audit_id"], r["fact"]) for r in results if r["audit_id"]] == [
        (rows[6]["log_id"], receipts[0]["log_id"], "allowed_completed"),
        (rows[7]["log_id"], receipts[1]["log_id"], "denied_completed"),
    ]
    assert not any(t in json.dumps(results) for t in ("private", "70302", "8.8.8.", "request_link"))
    with queue.connect(tmp_path) as db:
        assert json.loads(db.execute("SELECT result FROM investigations").fetchone()[0]) == original
        assert db.execute("SELECT COUNT(*) FROM object_receipts").fetchone()[0] == 2
    # 实际越权仍由原有审计通道独立告警，不给旧案追加模型证据。
    (trigger, records), = stream_watch.cases(receipts)
    assert stream_watch._audit_signal(trigger, records)["audit_violation_ids"] == [receipts[1]["log_id"]]


@pytest.mark.parametrize("changes", [
    {"source": "8.8.8.32"}, {"port": 8443}, {"session": "another"}, {"actor": "other"},
    {"method": "POST", "path": "/api/coupon/use"}, {"request_id": "different"}, {"object_id": "70309"},
    {"at": START + timedelta(seconds=11)}, {"resource": "order", "path": "/api/order"},
    {"session": None, "port": None, "path": None}, {"exercise": True},
])
def test_unmatched_audit_never_certifies_a_visit(tmp_path, key, changes):
    case = enroll(tmp_path, [visit(key, 1)])
    queue.record_object_receipts(tmp_path, [audit_row(key, 1, **changes)])
    assert checks(case)[0]["fact"] == "audit_pending"


@pytest.mark.parametrize("permission", ["allow", "unknown", "deny"])
def test_late_receipt_is_visible_after_visit_leaves_the_window(key, tmp_path, monkeypatch, permission):
    visits = [visit(key, i) for i in range(6)]
    case = enroll(tmp_path, visits)
    queue.complete(tmp_path, case, {"case_id": case, "status": "needs_review", "diagnosis": "insufficient_evidence",
                                    "error": "object_permission_unknown"})
    receipt = audit_row(key, 3, permission=permission)
    monkeypatch.setattr(stream_watch.stream_ingress, "check", lambda: "timeout")
    monkeypatch.setenv("SECLOG_STREAM_INGRESS_CHECK", "1")
    monkeypatch.setattr(stream_watch, "_read_only_review", lambda *_: {"verified": False})
    monkeypatch.setattr(stream_watch.stream_response, "submit", lambda *_: pytest.fail("不能处置"))
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: pytest.fail("不可自动生成案例"))
    scheduler = stream_watch.Scheduler(None)
    for _ in range(2):
        stream_watch.poll(lambda sql: json.dumps(receipt) if "ingest_time >=" in sql else "",
                          {}, tmp_path, scheduler=scheduler)
    for future in scheduler.queued_reviews.values():
        future.result(timeout=2)
    rows = review_console.investigations(stream=True)
    request = next(r for r in rows if r["case_id"] == case)
    assert request["diagnosis"] == "insufficient_evidence"
    assert checks(case)[3]["fact"] == audit_fact(receipt)
    assert sum(bool(r["audit_violation_ids"]) for r in rows) == int(permission == "deny")
    assert all(not r["action"] and not r["candidate"] for r in rows)


def test_receipt_resurfaces_old_case_without_resetting_its_retry_clock(key, tmp_path):
    case = enroll(tmp_path, [visit(key, 1)])
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET started=1,updated=2")
        db.executemany("""INSERT INTO investigations(case_id,source,started,updated,diagnosis,state,evidence)
                          VALUES(?,?,10,20,'none','patrol_clear','[]')""",
                       [(f"INV-STREAM-{n:018x}", "example") for n in range(60)])
        db.execute("INSERT INTO timeout_reviews VALUES(?,5,'review',?)", (case, json.dumps({"status": "manual_only"})))
    assert not any(r["case_id"] == case for r in review_console.investigations(stream=True))
    queue.record_object_receipts(tmp_path, [audit_row(key, 1, permission="deny")])
    record = review_console.investigations(stream=True)[0]
    assert record["case_id"] == case and record["updated"] == 2
    assert record["timeout_review"]["case_id"] == "review"
    assert record["object_checks"][0]["fact"] == "denied_completed"
    assert record["audit_risk"] == "HIGH" and record["model_risk"] is None


@pytest.mark.parametrize("finished", [False, True])
def test_recent_recheck_surfaces_original_without_changing_its_update_time(key, tmp_path, finished):
    case = enroll(tmp_path, [visit(key, 1)])
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET started=1,updated=2")
        db.executemany("""INSERT INTO investigations(case_id,source,started,updated,diagnosis,state,evidence)
                          VALUES(?,?,10,20,'none','patrol_clear','[]')""",
                       [(f"INV-STREAM-{n+150:018x}", "example") for n in range(60)])
        result = json.dumps({"status": "verified", "finished": 41, "case_id": "unexpected"}) if finished else None
        db.execute("INSERT INTO timeout_reviews VALUES(?,?,?,?)", (case, 5 if finished else 40, "review", result))
    record = review_console.investigations(stream=True)[0]
    assert record["case_id"] == case and record["updated"] == 2
    assert record["timeout_review"]["case_id"] == "review"
    assert record["timeout_review"]["started"] == (5 if finished else 40)
    assert record["timeout_review"]["status"] == ("verified" if finished else "running")


def test_verified_records_required_for_both_sides(key, tmp_path):
    valid = visit(key, 1)
    receipt = audit_row(key, 1)
    assert audit_fact(receipt) == "allowed_completed"
    message = json.loads(object_audit.encode_web_visit(key, bytes_out=300, **context(1)))
    message["request_link"] = "0" * 32
    altered = event(2, json.dumps(message, separators=(",", ":"), sort_keys=True))
    assert not altered["session_id"] and "request_link" not in (altered["payload_summary"] or "")
    case = enroll(tmp_path, [valid, altered])
    queue.record_object_receipts(tmp_path, [dict(receipt, trace_id="STREAM-" + "b" * 24)])
    assert len(checks(case)) == 1 and checks(case)[0]["fact"] == "audit_pending"
    queue.record_object_receipts(tmp_path, [receipt, audit_row(key, 1, permission="deny")])
    assert checks(case)[0]["fact"] == "audit_conflict" and checks(case)[0]["audit_id"] is None


@pytest.mark.parametrize("changes", [
    {"request_id": " "}, {"related": ("coupon", "23")}, {"related": ("other", "1")},
    {"related": ("order", True)}, {"object_id": "invalid"}, {"related": ("order", "1&field=2")},
])
def test_malformed_operation_is_rejected(key, changes):
    args = {**context(1), "path": "/api/coupon/use", "method": "POST", **changes}
    with pytest.raises(ValueError):
        object_audit.encode_web_visit(key, bytes_out=300, **args)
