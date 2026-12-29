"""验证同一接口的重复告警如何排队、接续和释放名额，全部使用合成日志。"""

import json
import time
from concurrent.futures import Future
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from scripts.ops import investigation_order as order
from scripts.ops import patrol_queue as queue
from scripts.ops import stream_watch as watch
from src.web_signals import SIGNAL_TYPES

BASE = datetime(2026, 12, 26, 8, tzinfo=UTC)
SOURCE = "192.0.2.37"
ASSET = "web-prod-01"


def event(i, kind="SQL_Injection", **fields):
    tag = next(name for name, code in SIGNAL_TYPES.items() if code == kind)
    payload = json.dumps({"web_v1": {"参数": [tag], "结构": [tag]}}, separators=(",", ":"))
    return {
        "log_source": "nginx_access", "asset_id": ASSET, "src_ip": SOURCE, "dest_ip": "10.0.0.15",
        "dest_port": 443, "action_or_method": "POST", "uri_or_target": "/api/test", "status_code": 200,
        "timestamp": (BASE + timedelta(seconds=i)).isoformat(), "log_id": f"LOG-20261226-{4300 + i:04d}",
        "trace_id": f"STREAM-{i:024x}", "payload_summary": payload, **fields,
    }


def seed_for(rows):
    return {
        "case_id": f"INV-STREAM-{len(rows):018x}", "src_ip": SOURCE, "asset_id": ASSET,
        "run_mode": "evaluation", "time_start": BASE.isoformat(),
        "time_end": (BASE + timedelta(minutes=5)).isoformat(),
        "evidence_log_ids": [r["log_id"] for r in rows],
    }


def register(directory, rows, *, change=None):
    seed = {**seed_for(rows), **(change or {})}
    job = {"phase": "ready", "input": seed, "lead": "response_only", "attempts": 0,
           "pending_series": order.pending_series(seed, rows, "response_only")}
    report = {"source": SOURCE, "case_id": seed["case_id"], "diagnosis": "unknown"}
    queue.register(directory, report, rows, job=job)
    return seed


@pytest.fixture
def root(tmp_path, monkeypatch):
    queue.initialize(tmp_path)
    monkeypatch.delenv("SECLOG_STREAM_WAKE_FILE", raising=False)
    monkeypatch.setattr(watch._local_workers, "submit_check", lambda *args, **kwargs: None)
    return tmp_path


@pytest.mark.parametrize("kind", ["XSS", "SQL_Injection", "Path_Traversal_Privilege"])
def test_queued_series_keeps_all_evidence_and_earliest_wait(root, kind):
    rows = [event(i, kind) for i in range(8)]
    for n in range(1, 9):
        latest = register(root, rows[:n])
        job, = queue.active(root)
        if n == 1:
            started = job["started"]
    watch.recover(root)
    current, = queue.active(root)
    state = json.loads(current["result"])
    assert current["case_id"] == latest["case_id"] and json.loads(current["evidence"]) == latest["evidence_log_ids"]
    assert state["queued_since"] == pytest.approx(started, rel=0, abs=0.0001)
    assert "pending_series" not in state["input"] and state["pending_series"].startswith("web:")
    assert "/api/" not in state["pending_series"] and SOURCE not in state["pending_series"]
    with queue.connect(root) as db:
        assert db.execute("SELECT count(*) FROM investigations WHERE state='merged'").fetchone()[0] == 7
        assert db.execute("SELECT count(*) FROM notifications WHERE status='queued'").fetchone()[0] == 1


@pytest.mark.parametrize("change", [
    {"src_ip": "192.0.2.38"}, {"asset_id": "another"}, {"dest_ip": "10.0.0.24"}, {"dest_port": 8443},
    {"uri_or_target": "/api/other"}, {"action_or_method": "GET"}, {"session_id": "other"}, {"user": "other"},
    {"user_agent": "another"}, {"kind": "XSS"}, {"kind": "Malicious_Upload"}, {"status_code": 403},
    {"log_source": "zeek_http"}, {"capture_id": "a" * 64}, {"timestamp": (BASE + timedelta(seconds=61)).isoformat()},
    {"payload_summary": None},
])
def test_different_activities_never_merge(root, change):
    old = event(0)
    register(root, [old])
    register(root, [old, event(1, **change)])
    assert len(queue.active(root)) == 2


@pytest.mark.parametrize("fields", [
    {"phase": "running"}, {"phase": "cooldown"}, {"phase": "receiving_late"},
    {"phase": "prechecking"}, {"attempts": 1}, {"guard_checked": True}, {"early": {"status": "unknown"}},
])
def test_existing_decisions_and_submissions_stay_separate(root, fields):
    rows = [event(0), event(1)]
    register(root, rows[:1])
    with queue.connect(root) as db:
        prior = json.loads(db.execute("SELECT result FROM investigations").fetchone()[0])
        db.execute("UPDATE investigations SET result=?", (json.dumps({**prior, **fields}),))
        db.execute("UPDATE notifications SET status='sent'")
    register(root, rows)
    assert len(queue.active(root)) == 2
    with queue.connect(root) as db:
        assert db.execute("SELECT count(*) FROM notifications WHERE status='sent'").fetchone()[0] == 1


def test_no_merge_after_address_masking_without_origin_or_on_window_shrink(root):
    rows = [event(i, src_ip="8.8.8.0") for i in range(2)]
    masked = {**seed_for(rows), "src_ip": "8.8.8.0"}
    assert order.pending_series(masked, rows, "response_only") is None
    rows = [event(0), event(1)]
    register(root, rows[:1])
    register(root, rows, change={"time_end": (BASE + timedelta(seconds=30)).isoformat()})
    assert len(queue.active(root)) == 2


@pytest.mark.parametrize("mode", ["other_source", "new_stage", "deadline", "released"])
def test_burst_leaves_room_for_new_evidence_and_has_bounded_wait(root, monkeypatch, mode):
    calls = []

    def submit(fn, seed, *args, **kwargs):
        calls.append(seed)
        return Future()

    scheduler = watch.Scheduler(SimpleNamespace(submit=submit))
    rows = [event(i) for i in range(8)]
    for n in range(1, 9):
        register(root, rows[:n])
        scheduler.dispatch(root, rows[:n], {}, None)
    assert [len(s["evidence_log_ids"]) for s in calls] == [1]
    assert len(queue.active(root)) == 2 and scheduler.followup_due is not None
    if mode in {"other_source", "new_stage"}:
        source = "192.0.2.89" if mode == "other_source" else SOURCE
        extra = event(10, "XSS", src_ip=source)
        register(root, [*rows, extra] if mode == "new_stage" else [extra],
                 change={"case_id": "INV-STREAM-" + "b" * 18, "src_ip": source})
        scheduler.dispatch(root, [*rows, extra], {}, None)
        assert len(calls) == 2 and extra["log_id"] in calls[1]["evidence_log_ids"]
        return
    if mode == "deadline":
        later = time.time() + watch.WEB_FOLLOWUP_SECONDS + 1
        monkeypatch.setattr(watch.time, "time", lambda: later)
    else:
        first = calls[0]["case_id"]
        scheduler.running[first].set_result({"case_id": first, "status": "needs_review"})
        scheduler.collect(root)
    scheduler.dispatch(root, rows, {}, None)
    assert [len(s["evidence_log_ids"]) for s in calls] == [1, 8]
