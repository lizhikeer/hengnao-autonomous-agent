"""验证实时规则全窗口处理、故障恢复、认证证据和待发任务接续。"""

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from scripts import detect_clues
from scripts.ops import investigation_order, patrol_queue, stream_evidence, stream_watch
from scripts.ops.stream_detection import Detector
from src.ai_engine.behavior_rules import assess_authentication
from src.ai_engine.investigation import InvestigationSession
from src.detection.from_full_chain import to_normalized

BASE = datetime(2026, 12, 26, 3, tzinfo=UTC)


def event(i, **fields):
    row = {
        "log_id": f"LOG-20261226-{i:04d}", "trace_id": f"STREAM-{i:024x}", "timestamp": (BASE + timedelta(seconds=i)).isoformat(),
        "asset_id": "web-prod-01", "src_ip": "192.0.2.23", "dest_ip": "10.0.0.15", "dest_port": 22,
        "user": "member", "uri_or_target": "sshd", "action_or_method": "login_failure", "log_source": "auth_log",
        "status_code": None, "session_id": None, "user_agent": None, "payload_summary": None,
    }
    return {**row, **fields}


def web(i, **fields):
    default = {"log_source": "nginx_access", "action_or_method": "GET", "uri_or_target": "/login",
               "status_code": 200, "dest_port": 443}
    return event(i, **{**default, **fields})


def test_stream_detects_tail_and_resets_window():
    filler = [web(i, uri_or_target="/", user=None, src_ip="192.0.2.99") for i in range(5000)]
    burst = [event(i) for i in range(5000, 5007)]
    hits = stream_watch.watch.run_detection(filler + burst, stream_watch.ROOT, history=[])
    assert any(h["attack_type"] == "brute_force" and burst[-1]["log_id"] in h["related_event_ids"] for h in hits)
    for _ in range(2):
        assert not stream_watch.watch.run_detection(burst[:3], stream_watch.ROOT, history=[])


def test_detector_restarts_after_deadline_worker_exit_and_invalid_baseline():
    runner = Detector()
    try:
        with pytest.raises(TimeoutError):
            runner.run([event(1)], [], timeout=0)
        assert runner.process is None
        assert not runner.run([event(1)], [])
        runner.process.kill()
        runner.process.join(timeout=4)
        assert not runner.run([event(1)], [])
        with pytest.raises(RuntimeError, match="ValueError"):
            runner.run([event(1)], [event(2)])
        assert not runner.run([event(1)], [])
    finally:
        runner.close()


@pytest.mark.parametrize("row", [
    event(8, action_or_method="session_closed"), event(8, action_or_method="session_opened"),
    event(8, action_or_method="auth_event"), web(8), web(8, action_or_method="POST"),
    web(8, uri_or_target="/", payload_summary="login_success"),
])
def test_session_or_page_response_cannot_prove_login(row):
    assert not detect_clues.detect_rows([row], [])
    auth = assess_authentication([event(i) for i in range(5)] + [row])
    assert auth.brute_force and not auth.compromise
    assert not assess_authentication([event(1), row]).benign_retry


@pytest.mark.parametrize("fields", [
    {"dest_port": 2222}, {"dest_ip": "10.0.0.16"}, {"timestamp": BASE.isoformat()},
    {"src_ip": "192.0.2.20"}, {"user": "other"}, {"asset_id": "db-prod-01"},
])
def test_login_matches_only_the_failed_account_service_and_time(fields):
    rows = [event(i) for i in range(5)]
    login = event(8, action_or_method="login_success")
    assert assess_authentication([*rows, login]).compromise
    assert not assess_authentication([*rows, {**login, **fields}]).compromise


@pytest.mark.parametrize("difference", [
    "matched", "no_login_cookie", "missing", "placeholder", "other_service", "other_session",
    "duplicate_login", "auth_conflict", "after_logout", "export", "read_then_export", "unrelated_export",
    "query_only", "logout_only", "invalid_port", "expired",
])
def test_retry_needs_routine_activity_in_one_web_session(difference):
    success = event(60, action_or_method="login_success")
    login = web(61, timestamp=success["timestamp"], action_or_method="POST", session_id="web")
    page = web(70, session_id="web", uri_or_target="/orders")
    logs = [event(1), success, login, page]
    if difference == "no_login_cookie":
        login["session_id"] = None
    elif difference == "missing":
        logs.remove(login)
    elif difference == "placeholder":
        login["session_id"] = page["session_id"] = "unknown"
    elif difference == "other_service":
        page["dest_port"] = 8443
    elif difference == "other_session":
        page["session_id"] = "other"
    elif difference == "duplicate_login":
        logs.append({**login, "log_id": "other", "session_id": "other"})
    elif difference == "auth_conflict":
        success["session_id"] = "other"
    elif difference == "after_logout":
        logs.append(web(65, session_id="web", uri_or_target="/logout"))
    elif difference == "export":
        page["uri_or_target"] = "/api/%65xport.csv"
    elif difference in ("read_then_export", "unrelated_export"):
        logs.append(web(90, session_id="web" if difference == "read_then_export" else "other",
                        uri_or_target="/admin/download"))
    elif difference == "query_only":
        page["uri_or_target"] = "/search?path=/export"
    elif difference == "logout_only":
        page["uri_or_target"] = "/logout"
    elif difference == "invalid_port":
        page["dest_port"] = login["dest_port"] = 65536
    elif difference == "expired":
        page["timestamp"] = event(961)["timestamp"]
    session = InvestigationSession(case_id="test")
    session.logs = logs
    result = session._benign_retry_pattern(assess_authentication(logs), False, False, [])
    assert result["established"] == (difference in {"matched", "unrelated_export", "query_only"})
    assert bool(result.get("pending_exports")) == (difference in {"read_then_export", "export"})


def test_retry_does_not_explain_another_session_or_asset():
    login = event(60, action_or_method="login_success", session_id="new")
    page = web(90, uri_or_target="/orders", session_id="new")
    session = InvestigationSession(case_id="test")
    for fields in ({}, {"user": "staff"}, {"asset_id": "other"}, {"session_id": "old"},
                   {"timestamp": login["timestamp"]}, {"uri_or_target": "/login"}):
        session.logs = [event(1), login, {**page, **fields}]
        auth = assess_authentication(session.logs)
        assert session._benign_retry_pattern(auth, False, False, [])["established"] == (not fields)


def test_context_and_low_frequency_retries_cannot_exempt_unrelated_alerts():
    local = {"src_ip": "10.1.1.1"}
    rows = [event(1, **local), event(25, **local, action_or_method="login_success"),
            web(28, **local, uri_or_target="/account"), event(32, **local, asset_id="other")]
    logs = [to_normalized(r) for r in rows]
    context = Mock()
    context.build.side_effect = [SimpleNamespace(maintenance_window=i == 0, allowlisted_context=False) for i in range(4)]
    alerts = [SimpleNamespace(related_event_ids=[r["log_id"]], attack_type="account_takeover",
                              reason_codes=["new_source_ip"], risk_level="high", risk_score=66, evidence={})
              for r in rows]
    assert detect_clues.downgrade_exempt(alerts, logs, context) == 2
    assert [a.risk_level for a in alerts] == ["medium", "medium", "high", "high"]


def test_matching_post_is_evidence_but_not_a_second_failure():
    auth = [event(i, uri_or_target="/login", dest_port=443) for i in range(5)]
    posts = [web(i + 10, timestamp=r["timestamp"], action_or_method="POST") for i, r in enumerate(auth)]
    later = event(65, action_or_method="login_success", dest_port=443, uri_or_target="/login")
    rows = [*auth, *posts, later, web(495)]
    triggers = [auth[-1]["log_id"], rows[-1]["log_id"]]
    assert stream_evidence.authentication_evidence(rows, triggers) == {r["log_id"] for r in rows[:-1]}
    assert assess_authentication(rows).attempts == 5
    other = {**posts[0], "log_id": "duplicate"}
    assert not stream_evidence.authentication_evidence(rows + [other], triggers).intersection({"duplicate", posts[0]["log_id"]})


def test_retry_context_stops_at_logout_and_requires_paired_events():
    local = {"src_ip": "10.1.1.1"}
    form = {**local, "uri_or_target": "/admin/login", "action_or_method": "POST"}
    session = {**local, "session_id": "signed-in"}
    records = [
        event(1, **local), web(11, **form, timestamp=event(1)["timestamp"], status_code=401),
        event(31, **local, action_or_method="login_success"),
        web(32, **form, timestamp=event(31)["timestamp"], session_id="signed-in"),
        web(35, **session, uri_or_target="/admin/orders?page=1"),
        web(37, **session, uri_or_target="/admin/logout"),
        web(40, **session, uri_or_target="/admin/orders"),
    ]
    logs = [to_normalized(r) for r in records]
    assert detect_clues._retry_log_ids(logs) == {r.event_id for r in logs[:-1]}
    for partial in (logs[1:], logs[:1] + logs[2:], logs[:4] + logs[5:]):
        assert logs[5].event_id not in detect_clues._retry_log_ids(partial)


def poll(root, records):
    paused = Mock()
    paused.running = {"busy": True}
    data = "\n".join(json.dumps(r) for r in records)
    stream_watch.poll(lambda sql: data if "ingest_time >=" in sql else "", {}, root, scheduler=paused)


def test_login_failure_queue_updates_age_and_evidence_until_success(tmp_path):
    for count in range(5, 10):
        poll(tmp_path, [event(i) for i in range(count)])
        current, = patrol_queue.active(tmp_path)
        if count == 5:
            first = current
        assert len(json.loads(current["evidence"])) == count
    assert investigation_order.queue_order(current) == pytest.approx(
        investigation_order.queue_order(first), rel=0, abs=0.0001)
    with patrol_queue.connect(tmp_path) as db:
        assert db.execute("SELECT count(*) FROM notifications WHERE status='queued'").fetchone()[0] == 1
    poll(tmp_path, [event(i) for i in range(9)] + [event(10, action_or_method="login_success")])
    assert len(patrol_queue.active(tmp_path)) == 2
    assert json.loads(patrol_queue.active(tmp_path)[1]["result"])["lead"] == "login_after_failures"


@pytest.mark.parametrize("change", [
    {"phase": "running"}, {"phase": "cooldown"}, {"phase": "prechecking"}, {"attempts": 1},
    {"guard_checked": True}, {"early": {"status": "unknown"}},
])
def test_pending_updates_keep_accepted_or_guarded_work(tmp_path, change):
    rows = [event(i) for i in range(6)]
    poll(tmp_path, rows[:-1])
    first, = patrol_queue.active(tmp_path)
    with patrol_queue.connect(tmp_path) as db:
        state = {**json.loads(first["result"]), **change}
        db.execute("UPDATE investigations SET result=?", (json.dumps(state),))
    poll(tmp_path, rows)
    assert len(patrol_queue.active(tmp_path)) == 2


@pytest.mark.parametrize("change", [
    {"dest_port": 2022}, {"user": "other"}, {"timestamp": (BASE + timedelta(minutes=6)).isoformat()},
    {"src_ip": "192.0.2.9"}, {"asset_id": "other"}, {"action_or_method": "session_closed"},
])
def test_series_cannot_cross_service_account_time_or_source(change):
    rows = [event(i) for i in range(6)]
    seed = {**rows[0], "evidence_log_ids": [r["log_id"] for r in rows]}
    assert investigation_order.pending_series(seed, rows, "failed_logins") == "login_failures"
    rows[-1].update(change)
    assert investigation_order.pending_series(seed, rows, "failed_logins") is None
