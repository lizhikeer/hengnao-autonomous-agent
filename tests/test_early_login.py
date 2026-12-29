"""核对双端登录记录触发的短时限速、执行前回读以及失败时的处置边界。"""

import json
import secrets
from concurrent.futures import Future
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock
from uuid import uuid4

import pytest

from api import app, datasource, response_http, review_console
from api.schemas import RequestResponseRequest
from scripts.ops import stream_investigation, stream_response, stream_watch
from src import investigation_scope
from src.ai_engine.behavior_rules import assess_authentication
from src.operations.web_evidence import early_login_ids


@pytest.fixture
def attempt(tmp_path, monkeypatch):
    env = {
        "SECLOG_EARLY_RATE_LIMIT": "1", "SECLOG_EARLY_LOGIN_LIMIT": "1", "SECLOG_STREAM_RESPONSE_ASSET": "web-prod-01",
        "SECLOG_STREAM_CONTROL_IP": "127.0.0.8", "SECLOG_SHARED_SOURCES": "127.0.0.11",
        "SECLOG_RESPONSE_AUTH_MODE": "token", "SECLOG_RESPONSE_MODE": "enforced",
        "SECLOG_SCOPE_DATABASE": str(tmp_path / "scope.db"), "SECLOG_RESPONSE_SUBMIT_TOKEN": secrets.token_hex(24),
        "SECLOG_STREAM_DATABASE": str(tmp_path / "investigations.sqlite3"),
    }
    for k, value in env.items():
        monkeypatch.setenv(k, value)
    now = datetime.now(UTC).replace(microsecond=0)
    logs = []
    for n in range(8):
        event = {
            "asset_id": "web-prod-01", "timestamp": (now - timedelta(seconds=10 - n)).isoformat(),
            "src_ip": "127.0.0.4", "src_port": 32100 + n, "dest_ip": "10.0.0.15", "dest_port": 443,
            "uri_or_target": "/signin", "user": None, "session_id": None, "payload_summary": None,
        }
        logs.append({**event, "log_id": f"LOG-20261226-61{n:02}", "trace_id": f"STREAM-{n:024x}",
                     "action_or_method": "POST", "log_source": "nginx_access", "status_code": 200})
        logs.append({**event, "log_id": f"LOG-20261226-62{n:02}", "trace_id": f"STREAM-{10+n:024x}",
                     "action_or_method": "login_failure", "log_source": "auth_log", "status_code": None,
                     "user": "sample"})
    seed = {
        "case_id": "INV-STREAM-" + uuid4().hex[:18], "asset_id": logs[0]["asset_id"], "src_ip": logs[0]["src_ip"],
        "time_start": (now - timedelta(minutes=10)).isoformat(), "time_end": (now + timedelta(minutes=10)).isoformat(),
        "evidence_log_ids": [r["log_id"] for r in logs], "run_mode": "evaluation", "subject_only": True,
    }
    return seed, logs


def changed(rows, **values):
    return {**rows[-1], "log_id": "LOG-20261226-6500", "trace_id": "STREAM-" + "e" * 24, **values}


def older_pair(rows):
    stamp = (datetime.now(UTC) - timedelta(seconds=100)).isoformat()
    return [{**r, "timestamp": stamp, "log_id": f"LOG-20261226-6{i}55", "trace_id": f"STREAM-{100+i:024x}"}
            for i, r in enumerate(rows[:2])]


def test_early_window_keeps_historical_pairs_in_the_main_case(attempt):
    seed, rows = attempt
    old = older_pair(rows)
    complete = old + rows
    seed["evidence_log_ids"] = [r["log_id"] for r in complete]
    now = datetime.now(UTC)
    window = stream_investigation.early_scope(seed, complete, now=now)
    assert window["time_start"] == (now - timedelta(seconds=30)).isoformat()
    assert window["evidence_log_ids"] == [r["log_id"] for r in rows]
    assert len(seed["evidence_log_ids"]) == 18 and seed["time_start"] != window["time_start"]
    assert early_login_ids(window, complete, now=now) == set(window["evidence_log_ids"])
    assert not early_login_ids(seed, complete, now=now)
    assert not stream_investigation.early_candidate(seed, [*complete, changed(rows, action_or_method="login_success")])


@pytest.mark.parametrize("fields", [
    {"user": "different"}, {"dest_port": 22}, {"src_ip": "127.0.0.6"},
    {"action_or_method": "login_success"}, {"payload_summary": "different"}, {"asset_id": "other"},
])
def test_cannot_trim_conflicting_triggers(attempt, fields):
    seed, rows = attempt
    old = older_pair(rows)
    old[1].update(fields)
    seed["evidence_log_ids"] = [r["log_id"] for r in old + rows]
    assert not stream_investigation.early_scope(seed, old + rows)
    assert not stream_investigation.early_scope(seed, rows)


def test_waiting_for_paired_logs_is_bounded_and_service_specific(attempt, monkeypatch, tmp_path):
    _, rows = attempt
    now = datetime.now(UTC)
    assert stream_investigation.awaiting_login_logs(rows[:10], now=now)
    assert not stream_investigation.awaiting_login_logs(rows[:9], now=now)
    assert not stream_investigation.awaiting_login_logs(rows[:10], now=now + timedelta(seconds=10))
    assert not stream_investigation.awaiting_login_logs([*rows[:9], {**rows[9], "dest_port": 80}], now=now)
    assert not stream_investigation.awaiting_login_logs([dict(r, src_ip="127.0.0.8") for r in rows], now=now)
    stream_watch.queue.initialize(tmp_path)
    scheduler = stream_watch.Scheduler(None)
    times = []
    monkeypatch.setattr(stream_watch.time, "sleep", times.append)
    scheduler.dispatch(tmp_path, rows[:14], {}, None)
    scheduler.wait_for_poll(tmp_path)
    monkeypatch.delenv("SECLOG_EARLY_LOGIN_LIMIT")
    scheduler.dispatch(tmp_path, rows, {}, None)
    scheduler.wait_for_poll(tmp_path)
    assert 1.5 < times[0] <= 2 and 9 < times[1] <= 10


def test_waiting_guard_wakes_before_the_model_slots_are_free(attempt, tmp_path, monkeypatch):
    seed, rows = attempt
    stream_watch.queue.initialize(tmp_path)
    other_rows = [dict(r, log_id=r["log_id"].replace("-6", "-7"), src_ip="127.0.0.5") for r in rows]
    other = {**seed, "src_ip": "127.0.0.5", "case_id": "INV-STREAM-" + uuid4().hex[:18],
             "evidence_log_ids": [r["log_id"] for r in other_rows]}
    for batch, records in ((seed, rows), (other, other_rows)):
        stream_watch.queue.register(
            tmp_path, {"case_id": batch["case_id"], "source": batch["src_ip"], "diagnosis": "unknown"},
            records, job={"phase": "ready", "input": batch, "attempts": 0, "lead": "failed_logins"},
        )
    monkeypatch.setattr(stream_watch, "_early_check", lambda *_: (None, None))
    scheduler = stream_watch.Scheduler(None)
    scheduler.running = {"one": Future(), "two": Future()}
    scheduler.dispatch(tmp_path, rows + other_rows, {}, None)
    assert scheduler.guard_waiting and len(scheduler.guards) == 1
    first = next(iter(scheduler.guards))
    scheduler.guards[first][0].result(timeout=3)
    wait = Mock(wraps=stream_watch.wait)
    monkeypatch.setattr(stream_watch, "wait", wait)
    scheduler.wait_for_poll(tmp_path, interval=0.5)
    wait.assert_called_once()
    assert not scheduler.guards and not any(f.done() for f in scheduler.running.values())
    scheduler.dispatch(tmp_path, rows + other_rows, {}, None)
    second, = scheduler.guards
    assert first != second and not scheduler.guard_waiting
    scheduler.guards[second][0].result(timeout=3)


@pytest.mark.parametrize("late", [0, 1])
@pytest.mark.parametrize("started", [False, True])
def test_delayed_pair_only_replaces_unsent_login_batch(attempt, tmp_path, late, started):
    _, rows = attempt
    for row in rows[::2]:
        row["status_code"] = 401
    paused = Mock()

    def poll(items):
        batch = "\n".join(json.dumps(r) for r in items)
        stream_watch.poll(lambda sql: batch if "ingest_time >=" in sql else "", {}, tmp_path, scheduler=paused)

    poll(rows[:-2] + [rows[-1 - late]])
    pending, = stream_watch.queue.active(tmp_path)
    assert json.loads(pending["result"])["pending_series"] == "waiting_login_pair"
    if started:
        with stream_watch.queue.connect(tmp_path) as db:
            db.execute("UPDATE investigations SET result=json_set(result,'$.phase','running','$.attempts',1)")
    poll(rows)
    active = stream_watch.queue.active(tmp_path)
    assert len(active) == (2 if started else 1)
    assert set(json.loads(active[-1]["evidence"])) == {r["log_id"] for r in rows}
    if not started:
        assert json.loads(active[0]["result"])["queued_since"] == pytest.approx(pending["started"], abs=0.0001)


def test_partial_updates_and_success_cannot_replace_each_other(attempt, tmp_path):
    _, rows = attempt
    for row in rows[::2]:
        row["status_code"] = 401
    for items in (rows[:13], rows[:15], [*rows, changed(rows, action_or_method="login_success")]):
        data = "\n".join(json.dumps(r) for r in items)
        stream_watch.poll(lambda sql, batch=data: batch if "ingest_time >=" in sql else "", {}, tmp_path, scheduler=Mock())
    assert len(stream_watch.queue.active(tmp_path)) == 3


def test_one_success_receipt_keeps_only_latest_queued_update(attempt, tmp_path):
    _, rows = attempt
    for row in rows[::2]:
        row["status_code"] = 401
    success = changed(rows, action_or_method="login_success", src_port=33001)

    def stage(events):
        batch = "\n".join(json.dumps(r) for r in events)
        stream_watch.poll(lambda sql: batch if "ingest_time >=" in sql else "", {}, tmp_path, scheduler=Mock())
        return stream_watch.queue.active(tmp_path)

    first, = stage([*rows[:-2], rows[-1], success])
    later, = stage([*rows, success])
    assert json.loads(later["result"])["pending_series"] == "login_result"
    assert set(json.loads(first["evidence"])) < set(json.loads(later["evidence"]))
    assert not stream_investigation.early_candidate(json.loads(later["result"])["input"], [*rows, success])
    second = {**success, "log_id": "LOG-20261226-6800", "trace_id": "STREAM-" + "d" * 24}
    assert len(stage([*rows, success, second])) == 2


@pytest.mark.parametrize("code", [401, 200])
def test_paired_failures_count_once_and_waiting_model_never_extends_limit(attempt, monkeypatch, tmp_path, code):
    seed, rows = attempt
    for row in rows[::2]:
        row["status_code"] = code
    assert assess_authentication(rows).attempts == 8 and stream_investigation.early_candidate(seed, rows)
    orders = []

    def tools(tool, args, *, token=None):
        if tool == "query_logs":
            return {"items": rows, "meta": {"data_source": "clickhouse", "total": len(rows)}}
        if tool == "get_context":
            return {"meta": {}, "asset_context": {"asset_id": seed["asset_id"], "ip": "10.0.0.15", "role": "web",
                                                  "whitelisted": False, "in_maintenance_window": False}}
        if tool == "search_knowledge":
            return {"meta": {"total": 1, "retrieval_mode": "hybrid", "degraded": False},
                    "items": [{"card_id": "KB-TEST", "version": 1}]}
        if tool == "verify_results":
            if args["case_id"] != seed["case_id"]:
                assert "账号爆破 8 次" in args["results"]["attack_chain_summary"]
            return {"verified": True}
        assert tool == "request_response" and token and args["provisional"] and args["action"] == "rate_limit"
        assert set(args["evidence_log_ids"]) == set(seed["evidence_log_ids"])
        assert args["case_id"] != seed["case_id"]
        orders.append(args)
        return {"status": "executed", "action_id": "ACT-1", "executed": True}

    def respond(request, config):
        assert len(orders) == 1
        return {"status": "sent", "result": {
            "case_id": seed["case_id"], "is_malicious": True, "attack_type": "Brute_Force",
            "attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"], "risk_level": "MEDIUM",
            "attack_chain_summary": "同一账号连续认证失败。", "evidence_log_ids": seed["evidence_log_ids"],
            "recommended_action": "rate_limit", "requires_human_approval": False, "unknown_items": "核实授权。",
        }}

    monkeypatch.setattr(stream_response, "call_api", tools)
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", respond)
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: None)
    stream_watch.queue.initialize(tmp_path)
    record = stream_watch._run(seed, rows, {}, tmp_path, None)
    assert record["early_agreement"] and len(orders) == 1
    assert record["local_review"]["paired_failures"] == 8 and record["action"]["action_id"] == "ACT-1"
    assert json.loads((tmp_path / seed["case_id"] / "disposition.json").read_text("utf-8"))["local_case_id"]
    stream_watch._finish(tmp_path, seed["case_id"], record)
    visible, = review_console.investigations(stream=True)
    assert visible["local_login_pairs"] == 8 and len(visible["local_evidence"]) == 16


@pytest.mark.parametrize("scenario", [
    "short", "ssh", "different_user", "different_port", "missing_port", "shared", "control", "outside",
    "success", "normal", "duplicate", "stale", "same_second", "future", "payload", "disabled", "network",
])
def test_unrelated_or_incomplete_evidence_does_not_trigger_protection(attempt, monkeypatch, scenario):
    seed, rows = attempt
    now = datetime.now(UTC)
    if scenario == "short":
        rows = rows[:-2]
        seed["evidence_log_ids"] = [r["log_id"] for r in rows]
    elif scenario == "ssh":
        for r in rows:
            r.update(dest_port=22, uri_or_target="sshd")
    elif scenario == "different_user":
        rows[1]["user"] = "other"
    elif scenario == "different_port":
        rows[0]["src_port"] = 33088
    elif scenario == "missing_port":
        rows[0]["dest_port"] = None
    elif scenario in {"shared", "control", "outside"}:
        source = {"shared": "127.0.0.11", "control": "127.0.0.8", "outside": "192.0.2.20"}[scenario]
        seed["src_ip"] = source
        for r in rows:
            r["src_ip"] = source
    elif scenario == "success":
        rows.append(changed(rows, action_or_method="login_success"))
    elif scenario == "normal":
        rows.append(changed(rows, action_or_method="GET", log_source="nginx_access", status_code=200))
    elif scenario == "duplicate":
        rows[0]["trace_id"] = rows[1]["trace_id"]
    elif scenario == "stale":
        now += timedelta(seconds=22)
    elif scenario == "same_second":
        rows[0]["timestamp"] = rows[1]["timestamp"] = rows[2]["timestamp"]
    elif scenario == "future":
        now -= timedelta(seconds=6)
    elif scenario == "payload":
        rows[0]["payload_summary"] = "other_signal"
    elif scenario == "network":
        seed["network_support"] = {"pairs": 8}
    else:
        monkeypatch.delenv("SECLOG_EARLY_LOGIN_LIMIT")
    assert not early_login_ids(seed, rows, now=now)
    assert not stream_investigation.early_candidate(seed, rows, now=now)


@pytest.mark.parametrize("scenario", [
    "valid", "arriving_success", "other_visit", "short_page", "unavailable", "outdated", "changed_receipt",
    "removed_post", "incomplete_order", "foreign_order", "non_direct", "maintenance", "not_enforced", "disabled",
])
def test_api_checks_current_full_window_before_authorizing(attempt, monkeypatch, client, scenario):
    seed, rows = attempt
    if scenario == "non_direct":
        seed["subject_only"] = False
    investigation_scope.bind(seed)
    backend = datasource.ClickHouseLogSource()
    queries = []

    def query(q):
        queries.append(q)
        data = [dict(r) for r in rows]
        if len(queries) > 1:
            assert q.subject_only and q.src_ip == seed["src_ip"] and q.scope_asset == seed["asset_id"]
            assert not q.trigger_ids and q.log_source == "all" and q.start_time.tzinfo
            if scenario == "arriving_success":
                data.append(changed(rows, action_or_method="login_success"))
            elif scenario == "other_visit":
                data.append(changed(rows, action_or_method="GET", log_source="nginx_access", status_code=200))
            elif scenario == "unavailable":
                raise OSError("unavailable")
            elif scenario == "changed_receipt":
                data[1]["src_port"] = data[0]["src_port"] = 31234
            elif scenario == "outdated":
                data[0]["timestamp"] = data[1]["timestamp"] = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
            elif scenario == "removed_post":
                data.pop(0)
        total = len(data) + int(len(queries) > 1 and scenario == "short_page")
        return datasource.LogQueryResult(items=data, total=total, data_source="clickhouse")

    monkeypatch.setattr(backend, "query", query)
    monkeypatch.setattr(app, "_log_source", lambda: backend)
    monkeypatch.setattr(response_http.asset_context, "get_asset_context", lambda *a, **kw: {
        "asset_id": seed["asset_id"], "role": "web", "whitelisted": False, "ip": "10.0.0.15",
        "in_maintenance_window": scenario == "maintenance" and kw.get("at_time") == rows[3]["timestamp"],
    })
    result = client.post("/tools/query_logs", json={k: seed[k] for k in ("case_id", "src_ip", "time_start", "time_end")})
    assert result.status_code == 200, result.text
    refs = list(seed["evidence_log_ids"])
    case = seed["case_id"]
    if scenario == "not_enforced":
        monkeypatch.setenv("SECLOG_RESPONSE_MODE", "simulation")
    elif scenario == "disabled":
        monkeypatch.delenv("SECLOG_EARLY_LOGIN_LIMIT")
    elif scenario == "incomplete_order":
        refs = refs[1::2]
    elif scenario == "foreign_order":
        case = "INV-STREAM-" + uuid4().hex[:18]
    order = RequestResponseRequest(
        case_id=case, request_ref=uuid4().hex, asset_id=seed["asset_id"], target_ip=seed["src_ip"],
        action="rate_limit", provisional=True, evidence_log_ids=refs, reason="核实登录失败与提交记录",
    )
    assert bool(response_http.bound_target(order)) == (scenario == "valid")
    if scenario == "valid":
        assert len(queries) == 2
        assert not response_http.bound_target(order.model_copy(update={"request_ref": None}))
        assert not response_http.bound_target(order.model_copy(update={"action": "block_ip"}))
