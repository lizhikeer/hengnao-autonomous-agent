"""验证恒脑时段归属、重复查询计数、计时故障隔离及工作台重启回读。"""

import json
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from types import SimpleNamespace

import pytest

from api import app, review_console, tool_history
from scripts.ops import patrol_queue as queue

CASE = "INV-STREAM-" + "e" * 18
OTHER = "INV-STREAM-" + "d" * 18


@pytest.fixture
def history(tmp_path, monkeypatch):
    path = tmp_path / "metrics.sqlite3"
    monkeypatch.setenv("SECLOG_TOOL_TIMINGS", "1")
    monkeypatch.setenv("SECLOG_TOOL_HISTORY", str(path))
    return path


def insert(stamp, case=CASE, **fields):
    call = {"channel": "mcp", "tool": "query_logs", "ms": 100, "status": 200, "returned": 2,
            "new_log_ids": 0, "payload": "not-for-storage"}
    tool_history.record(case, {**call, **fields}, stamp)


def test_login_detail_only_refines_matching_rejections(history):
    start = time.time() - 10
    for i, value in enumerate(("login_non_auth", "login_other_source", "private", ["unexpected"])):
        insert(start + i, tool="get_context", status=422, parameter_issue="login_scope", login_detail=value)
    insert(start + 5, tool="get_context", status=200, parameter_issue="login_scope", login_detail="login_non_auth")
    insert(start + 6, tool="get_context", status=422, parameter_issue="login_subject", login_detail="login_non_auth")
    rows = tool_history.recent([CASE])[CASE]
    item = tool_history.summarize(rows, {"started": start, "ended": start + 9})
    assert item["parameter_issues"] == {
        "login_non_auth": 1, "login_other_source": 1, "login_scope": 2, "login_subject": 1,
    }
    assert item["failed"] == 5 and "private" not in str(item)


def test_intervals_are_bounded_by_case_and_attempt(history):
    start = time.time() - 30
    insert(start - 1)
    insert(start + 1, channel="api")
    insert(start + 1, OTHER)
    insert(start + 2, ms=3000, new_log_ids=2)
    insert(start + 3, ms=1000)
    insert(start + 6, returned=0)
    insert(start + 7, tool="get_context", status=422)
    insert(start + 8, tool="search_knowledge")
    insert(start + 10)
    calls = tool_history.recent([CASE])[CASE]
    assert len(calls) == 7
    assert tool_history.summarize(calls, {"started": start, "ended": start + 10}) == {
        "calls": 5, "log_queries": 3, "empty": 1, "repeated": 1, "failed": 1,
        "partial": 0, "measured": 3, "rows": 4, "new_ids": 2, "known_rows": 2,
        "first_seconds": 2, "active_seconds": 3.3, "longest_gap": 1, "tail_seconds": 1.9,
    }
    assert not tool_history.summarize(calls, {})
    tick = tool_history.summarize(calls, {"started": start + 2, "ended": start + 2})
    assert tick["calls"] == 1 and tick["active_seconds"] == tick["tail_seconds"] == 0
    assert not tool_history.summarize(calls, {"started": start + 2, "ended": start + 1})
    content = history.read_bytes()
    assert CASE.encode() not in content and b"not-for-storage" not in content


def test_open_interval_includes_current_tick_but_closed_interval_excludes_next_attempt(history, monkeypatch):
    now = time.time()
    monkeypatch.setattr(tool_history.time, "time", lambda: now)
    insert(now, status=422, parameter_issue="capture_missing")
    insert(now + 1)
    calls = tool_history.recent([CASE])[CASE]
    summary = tool_history.summarize(calls, {"started": now - 1})
    assert summary["calls"] == 1 and summary["parameter_issues"] == {"capture_missing": 1}
    assert summary["active_seconds"] == summary["tail_seconds"] == 0
    assert tool_history.summarize(calls, {"started": now - 1, "ended": now}) is None


def test_return_volume_counts_overlapping_ids_without_guessing_missing_counts(history):
    start = time.time() - 30
    insert(start + 1, returned=23, new_log_ids=23)
    insert(start + 2, returned=29, new_log_ids=6)
    insert(start + 3, returned=10, new_log_ids=None)
    insert(start + 4, returned=6, new_log_ids=7)
    insert(start + 5, returned=5, tool="search_knowledge")
    insert(start + 6, channel="api", returned=21)
    insert(start + 7, returned=0)
    result = tool_history.summarize(tool_history.recent([CASE])[CASE], {"started": start})
    assert result["log_queries"] == 5 and result["measured"] == 3
    assert result["partial"] == 1 and result["repeated"] == 0 and result["empty"] == 1
    assert (result["rows"], result["new_ids"], result["known_rows"]) == (52, 29, 23)


def test_no_database_for_non_stream_calls_or_plain_api(history):
    insert(time.time(), case="INV-" + "a" * 16)
    insert(time.time(), channel="api")
    insert(time.time(), tool="verify_results")
    assert not history.exists() and not tool_history.recent([CASE])


def test_history_upgrades_old_records_without_inventing_causes(history):
    start = time.time() - 20
    with closing(sqlite3.connect(history)) as db, db:
        db.execute("""CREATE TABLE calls(
            id INTEGER PRIMARY KEY, tag TEXT NOT NULL, started REAL NOT NULL, ms REAL NOT NULL,
            tool TEXT NOT NULL, status INTEGER NOT NULL, returned INTEGER, fresh INTEGER)""")
        db.execute("INSERT INTO calls(tag,started,ms,tool,status) VALUES(?,?,1,'query_logs',422)",
                   (tool_history._tag(CASE), start + 1))

    def report():
        return tool_history.summarize(tool_history.recent([CASE])[CASE], {"started": start, "ended": start + 15})

    assert "parameter_issues" not in report()
    insert(start + 2, status=422, parameter_issue="capture_missing")
    insert(start + 3, status=422, parameter_issue="capture_missing")
    insert(start + 4, status=422, tool="get_context", parameter_issue="login_evidence")
    insert(start + 5, status=422, parameter_issue="untrusted-private-error")
    insert(start + 6, status=422, tool="get_context", parameter_issue="capture_endpoint")
    insert(start + 7, status=503, parameter_issue="missing_start")
    insert(start + 8, status=422, parameter_issue=["untrusted-private-error"])
    insert(start + 15, status=422, parameter_issue="missing_start")
    insert(start + 2, OTHER, status=422, parameter_issue="outside_case")
    result = report()
    assert result["failed"] == 8
    assert result["parameter_issues"] == {"capture_missing": 2, "login_evidence": 1}
    assert b"untrusted-private-error" not in history.read_bytes()


def test_missing_capture_recorded_only_on_the_live_mcp_call(history):
    from mcp_server.server import seclog_query_logs

    start = time.time() - 1
    log = "LOG-20261221-6853"
    reply = seclog_query_logs(case_id=CASE, capture_log_id=log)
    assert reply["code"] == "invalid_params" and "带 capture_id" in reply["message"]
    assert "省略 capture_log_id" in reply["message"]
    replay = seclog_query_logs(case_id="INV-" + "d" * 16, capture_log_id=log)
    assert replay["code"] == "invalid_params" and "不支持抓包关联" in replay["message"]
    app.query_logs(app.QueryLogsRequest(case_id=CASE, capture_log_id=log))
    data = tool_history.summarize(tool_history.recent([CASE])[CASE], {"started": start})
    assert data["parameter_issues"] == {"capture_missing": 1} and data["calls"] == 1
    assert log.encode() not in history.read_bytes()


def test_rejected_api_result_is_visible_without_changing_tool_counts(history, client):
    start = time.time() - 10
    insert(start + 1)
    rejected = {"channel": "api", "tool": "verify_results", "verified": False,
                "verification_issue": "approval_required"}
    insert(start - 1, **rejected)
    insert(start + 2, OTHER, **rejected)
    insert(start + 3, **dict(rejected, verified=True))
    insert(start + 3, **dict(rejected, verification_issue="missing_private_field"))
    insert(start + 4, **rejected)
    body = {"case_id": CASE, "results": {"case_id": CASE, "evidence_log_ids": ["LOG-20261227-0123"],
                                         "attack_chain_summary": "private-description"}}
    response = client.post("/tools/verify_results", json=body)
    assert response.status_code == 200 and not response.json()["verified"]
    calls = tool_history.recent([CASE])[CASE]
    result = tool_history.summarize(calls, {"started": start})
    assert result["rejections"] == {"approval_required": 1, "unregistered_citations": 1}
    assert result["calls"] == result["log_queries"] == 1 and result["failed"] == 0
    assert result["active_seconds"] == 0.1 and result["longest_gap"] == 0
    assert tool_history.summarize(calls, {"started": start + 3}) == {"rejections": result["rejections"]}
    db = history.read_bytes()
    assert all(term not in db for term in (CASE.encode(), b"private", b"LOG-20261227-0123"))


@pytest.mark.parametrize("status", [
    "running", "manual_only", "legacy", "missing_end", "reversed", "wrong_case", "negative", "invalid", "future",
])
def test_recheck_uses_independent_case_and_interval(history, monkeypatch, status):
    root = history.parent
    queue.initialize(root)
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(root / "investigations.sqlite3"))
    start = time.time() - 60
    with queue.connect(root) as db:
        parent = {"model_timing": {"started": start, "ended": start + 5}}
        db.execute("INSERT INTO investigations VALUES (?,?,?,?,?,NULL,?,?,?)",
                   (CASE, start, start + 5, "source", "unknown", "needs_review", "[]", json.dumps(parent)))
        child = {"status": "manual_only", "error": "platform_rejected", "tool_timing": {"calls": 999}}
        if status in {"legacy", "negative", "invalid", "future"}:
            child["seconds"] = {"legacy": 5, "negative": -5, "invalid": True, "future": 180}[status]
        elif status != "missing_end":
            child["finished"] = start + (9 if status == "reversed" else 15)
        db.execute("INSERT INTO timeout_reviews VALUES (?,?,?,?)", (
            CASE, start + 10, CASE if status == "wrong_case" else OTHER,
            None if status == "running" else json.dumps(child),
        ))
    fields = {"channel": "api", "tool": "verify_results", "verified": False}
    insert(start + 1, **fields, verification_issue="unregistered_citations")
    insert(start + 8, OTHER, **fields, verification_issue="wrong_case")
    insert(start + 11, OTHER)
    insert(start + 14, OTHER, **fields, verification_issue="approval_required")
    insert(start + 15, OTHER, **fields, verification_issue="wrong_asset")
    report, = review_console.investigations(stream=True)
    assert report["tool_timing"] == {"rejections": {"unregistered_citations": 1}}
    review = report["timeout_review"]
    if status in {"missing_end", "reversed", "wrong_case", "negative", "invalid", "future"}:
        assert "tool_timing" not in review
        return
    assert review["tool_timing"]["calls"] == 1 and review["tool_timing"]["repeated"] == 1
    expected = {"approval_required": 1}
    if status == "running":
        expected["wrong_asset"] = 1
    assert review["tool_timing"]["rejections"] == expected


def test_history_retention_and_size_limit(history, monkeypatch):
    monkeypatch.setattr(tool_history, "MAX_EVENTS", 4)
    insert(time.time() - 8 * 86400)
    assert not tool_history.recent([CASE])
    for n in range(8):
        insert(time.time() - n)
    assert len(tool_history.recent([CASE])[CASE]) == 4
    with closing(sqlite3.connect(history)) as db:
        assert db.execute("SELECT count(*) FROM calls").fetchone() == (4,)


def test_tool_response_survives_locked_database_and_recovers(history):
    @app._timed_tool
    def query_logs(req):
        return SimpleNamespace(items=[1])

    token = app.tool_channel.set("mcp")
    try:
        req = SimpleNamespace(case_id=CASE)
        with closing(sqlite3.connect(history)) as db:
            db.execute("BEGIN EXCLUSIVE")
            assert query_logs(req).items == [1]
            assert not tool_history.recent([CASE])
            db.rollback()
        assert query_logs(req).items == [1]
        assert len(tool_history.recent([CASE])[CASE]) == 1
    finally:
        app.tool_channel.reset(token)


def test_scheduler_records_model_time_and_preserves_merged_queue_start(history, tmp_path, monkeypatch):
    from scripts.ops import stream_watch as stream

    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(tmp_path / "investigations.sqlite3"))
    monkeypatch.delenv("SECLOG_LATE_REVIEW", raising=False)
    monkeypatch.setattr(stream, "_read_only_review", lambda *_: {})
    queue.initialize(tmp_path)
    row = {"asset_id": "web-prod-01", "src_ip": "192.0.2.3", "log_id": "LOG-20261226-4101",
           "trace_id": "STREAM-" + "b" * 24, "timestamp": "2026-12-26T01:00:10Z", "log_source": "nginx_access",
           "status_code": 200, "action_or_method": "GET", "uri_or_target": "/"}
    seed = {"case_id": CASE, "asset_id": row["asset_id"], "src_ip": row["src_ip"], "run_mode": "evaluation",
            "time_start": "2026-12-26T01:00:00Z", "time_end": "2026-12-26T01:01:00Z",
            "evidence_log_ids": [row["log_id"]]}
    queue.register(tmp_path, {"case_id": CASE, "source": seed["src_ip"], "diagnosis": "unknown"}, [row],
                   job={"phase": "ready", "input": seed, "queued_since": time.time() - 20, "attempts": 0})

    def send(alert, config):
        assert alert == seed
        insert(time.time())
        return {"status": "failed", "error": "TimeoutError"}

    monkeypatch.setattr(stream.watch, "post_to_hengnao", send)
    with ThreadPoolExecutor(1) as pool:
        scheduler = stream.Scheduler(pool)
        scheduler.dispatch(tmp_path, [row], {}, None)
        scheduler.running[CASE].result(timeout=5)
        scheduler.collect(tmp_path)
    item, = review_console.investigations(stream=True)
    assert item["queue_seconds"] >= 20 and item["model_wait_seconds"] < 5
    assert item["tool_timing"]["calls"] == 1
    assert "not-for-storage" not in json.dumps(item)
