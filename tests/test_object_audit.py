"""验证应用审计的来源、跨资产隔离、独立研判和处置边界。"""

import json
import secrets
import sqlite3
from concurrent.futures import Future
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import (
    investigation_order,
    object_audit,
    stream_evidence,
    stream_ingest,
    stream_recheck,
    stream_response,
    stream_watch,
)
from src.ai_engine.investigation import InvestigationSession
from src.web_signals import audit_fact, blocked_object_attempts


@pytest.fixture
def access(tmp_path, monkeypatch):
    key = secrets.token_bytes(32)
    path = tmp_path / "key"
    path.write_bytes(key)
    monkeypatch.setenv("SECLOG_OBJECT_KEY", str(path))
    monkeypatch.setenv("SECLOG_STREAM_RESPONSE_ASSET", "web-prod-01")

    def make(i=1, **changes):
        args = {
            "asset": "web-prod-01", "at": datetime.now(UTC), "resource": "order", "method": "POST",
            "status": 200, "source": "192.0.2.51", "actor": "test_customer", "owner": "other_owner",
            "object_id": "private-object", "request_id": f"private-request-{i}",
            "permission": "deny", "outcome": "completed", **changes,
        }
        event = {
            "log": {"file": {"path": "/logs/object-audit.log"}, "offset": i},
            "fields": {"asset_id": args["asset"], "asset_ip": "10.0.0.15", "object_audit": True},
            "message": object_audit.encode_access(key, **args),
        }
        parsed = stream_ingest.parse_event(event)
        row = {**parsed["row"], "log_id": f"LOG-20261222-{i:04d}"}
        return event, parsed, row

    return make


def investigate(rows):
    session = InvestigationSession(case_id="demo", tools={}, seed_asset_id="web-prod-01",
                                   seed_src_ip=rows[0]["src_ip"])
    session.logs = rows
    session.evidence_ids = [r["log_id"] for r in rows]
    return session.build_results().model_dump()


def denied(access, n=5, **last):
    first = datetime(2026, 12, 26, 8, tzinfo=UTC)
    rows = []
    for i in range(n):
        fields = {"object_id": f"item-{i}", "status": 403, "outcome": "blocked",
                  "at": first + timedelta(seconds=10 * i)}
        rows.append(access(i, **(fields | (last if i == n - 1 else {})))[2])
    return rows


@pytest.mark.parametrize("last", [
    {"actor": "other"}, {"object_id": "item-0"}, {"request_id": "private-request-0"},
    {"source": "192.0.2.88"}, {"method": "GET"}, {"method": "DELETE"}, {"resource": "coupon"},
    {"exercise": True}, {"owner": None}, {"owner": "test_customer"}, {"permission": "allow"},
    {"permission": "unknown"}, {"outcome": "failed"}, {"status": 401},
    {"at": datetime(2026, 12, 26, 8, 5, 1, tzinfo=UTC)},
])
def test_denied_writes_require_the_same_actor_and_five_distinct_other_objects(access, last):
    rows = denied(access, **last)
    assert not blocked_object_attempts(rows + rows)
    assert not investigate(rows)["is_malicious"]


def test_blocked_attempts_remain_distinct_from_executed_writes(access):
    rows = denied(access, at=datetime(2026, 12, 26, 8, 5, tzinfo=UTC))
    ids = [r["log_id"] for r in rows]
    batch, = blocked_object_attempts(rows[::-1] + rows)
    assert batch["log_ids"] == ids
    assert not blocked_object_attempts(rows[:-1])
    result = investigate(rows)
    assert result["is_malicious"] and result["risk_level"] == "MEDIUM"
    assert result["recommended_action"] == "none" and "应用已拦截" in result["attack_chain_summary"]
    assert "执行完成" not in result["attack_chain_summary"]
    reason, timeline = stream_evidence.review(result, rows)
    assert not reason and timeline["stages"][0]["observation"] == "denied_attempts"
    assert stream_evidence.conflict({**result, "recommended_action": "block_ip"}, rows) == "audit_ip_action"
    escalated = investigate([*rows, access(9, at=datetime(2026, 12, 26, 8, 6, tzinfo=UTC))[2]])
    assert escalated["risk_level"] == "HIGH" and len(escalated["evidence_log_ids"]) == 6
    assert "1 次操作" in escalated["attack_chain_summary"] and escalated["recommended_action"] == "none"


@pytest.mark.parametrize("mode", ["ok", "timeout", "omit", "miss", "block", "cooldown"])
def test_blocked_attempts_survive_disagreement_without_enforcement_or_learning(access, tmp_path, monkeypatch, mode):
    rows = denied(access)
    root = tmp_path / "audit"
    root.mkdir()
    stream_watch.queue.initialize(root)
    seed, _, lead = next(iter(investigation_order.rank(stream_watch.cases(rows), {})))
    assert lead == "denied_attempts"
    signal = stream_watch._audit_signal(seed, rows)
    assert signal["audit_attempt_ids"] == [r["log_id"] for r in rows]
    assert not stream_watch._audit_signal({**seed, "src_ip": "192.0.2.8"}, rows)
    verdict = {**investigate(rows), "case_id": seed["case_id"]}
    response = {"status": "sent", "result": verdict}
    if mode == "timeout":
        response = {"status": "failed", "error": "TimeoutError"}
    if mode == "cooldown":
        response = {"status": "failed", "error": "platform_rejected", "code": -301}
    if mode == "omit":
        verdict["evidence_log_ids"] = verdict["evidence_log_ids"][:-1]
    if mode == "miss":
        verdict.update(is_malicious=False, attack_type="none", requires_human_approval=False)
    if mode == "block":
        verdict["recommended_action"] = "block_ip"
    monkeypatch.delenv("SECLOG_LATE_REVIEW", raising=False)
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: response)
    monkeypatch.setattr(stream_watch, "_read_only_review", lambda *_: {})
    monkeypatch.setattr(stream_response, "call_api", lambda tool, *_: {"verified": tool == "verify_results"})
    monkeypatch.setattr(stream_response, "submit", lambda *_: pytest.fail("已拦截，不能再次处置"))
    record = stream_watch._run(seed, rows, {}, root, None, can_defer=mode == "cooldown")
    assert record["diagnosis"] == "Path_Traversal_Privilege" and record["audit_attempt_ids"] == signal["audit_attempt_ids"]
    assert not any(record.get(k) for k in ("action", "candidate", "audit_violation_ids", "correction_digest"))
    if mode == "cooldown":
        assert record["phase"] == "cooldown"
    else:
        assert record["disposition"]["status"] == "manual_only"
        assert record.get("error") == {"timeout": "TimeoutError", "omit": "audit_missed", "miss": "audit_missed",
                                      "block": "audit_ip_action"}.get(mode)


def _read_args(i):
    return {
        "asset": "web-prod-01", "at": datetime(2026, 12, 28, 8, tzinfo=UTC) + timedelta(seconds=i),
        "resource": "coupon", "method": "GET", "source": "8.8.8.31", "actor": "private-actor",
        "owner": "owner", "object_id": str(72000 + i), "request_id": f"private-request-{i}",
        "port": 443, "session": "private-session", "path": "/api/coupon",
    }


@pytest.mark.parametrize(("decision", "value", "status", "fact"), [
    ("deny", b"secret", 403, "denied_blocked"),
    ("unknown", b"secret", 503, "audit_uncertain"),
    ("allow", b"secret", 200, "allowed_completed"),
    ("allow", None, 404, "audit_uncertain"),
])
def test_object_read_checks_permission_before_fetch_and_journals_before_response(decision, value, status, fact):
    key = secrets.token_bytes(32)
    reads, records = [], []
    code, content = object_audit.guarded_read(
        key, **_read_args(1), permission=decision,
        read=lambda obj: reads.append(obj) or value, journal=records.append,
    )
    assert (code, content) == (status, value if status == 200 else None)
    assert reads == (["72001"] if decision == "allow" else [])
    line, = records
    assert all(field not in line for field in ("private-", "72001", "secret", "8.8.8.31"))
    _, row = object_audit.decode_access(key, line, "web-prod-01")
    assert audit_fact(row) == fact


def test_read_never_releases_data_on_invalid_authorization_or_missing_journal():
    key = secrets.token_bytes(32)
    for changed in ({"method": "POST"}, {"session": None}, {"port": None}, {"path": "/api/order"},
                    {"request_id": ""}, {"permission": "invalid"}):
        with pytest.raises(ValueError):
            object_audit.guarded_read(
                key, **{**_read_args(1), "permission": "allow", **changed},
                read=lambda _: pytest.fail("无效上下文不能读对象"), journal=lambda _: pytest.fail("无效回执"),
            )
    with pytest.raises(RuntimeError):
        object_audit.guarded_read(key, **_read_args(1), permission="allow",
                                  read=lambda _: b"body", journal=lambda _: False)
    with pytest.raises(TypeError):
        object_audit.guarded_read(key, **_read_args(1), permission="allow",
                                  read=lambda _: iter(()), journal=lambda _: pytest.fail("不允许延迟读取"))


def _read_denials(access, **last):
    return [access(**{**_read_args(i), "permission": "deny", "status": 403, "outcome": "blocked",
                      "i": i, **(last if i == 5 else {})})[2] for i in range(1, 6)]


@pytest.mark.parametrize("change", [
    {"actor": "another"}, {"session": "other"}, {"source": "8.8.8.32"}, {"port": 8443},
    {"owner": "private-actor"}, {"owner": None}, {"exercise": True}, {"object_id": "72001"},
    {"request_id": "private-request-1"}, {"permission": "unknown"}, {"status": 401},
    {"port": None, "path": None, "session": None}, {"method": "POST", "path": "/api/coupon/use"},
    {"at": _read_args(302)["at"]},
])
def test_blocked_reads_exclude_mixed_sessions_retries_and_unconfirmed_denials(access, change):
    rows = _read_denials(access, **change)
    assert not blocked_object_attempts(rows + rows)
    assert not investigate(rows)["is_malicious"]


def test_five_distinct_denied_reads_trigger_review_without_claiming_exposure(access, tmp_path, monkeypatch):
    rows = _read_denials(access, at=_read_args(301)["at"])
    ids = [row["log_id"] for row in rows]
    batch, = blocked_object_attempts(rows[::-1] + rows)
    assert batch["log_ids"] == ids and not blocked_object_attempts(rows[:-1])
    result = investigate(rows)
    assert result["attack_type"] == "Path_Traversal_Privilege" and result["risk_level"] == "MEDIUM"
    assert "越权读取" in result["attack_chain_summary"] and "应用已拦截" in result["attack_chain_summary"]
    assert result["recommended_action"] == "none" and set(result["evidence_log_ids"]) == set(ids)
    assert not stream_evidence.review(result, rows)[0]
    (seed, _, lead), = investigation_order.rank(stream_watch.cases(rows), {})
    assert lead == "denied_attempts" and "read_scope" in seed["alert_summary"]
    assert stream_watch._audit_signal(seed, rows)["audit_attempt_ids"] == ids
    queue = stream_watch.queue
    queue.initialize(tmp_path)
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "failed", "error": "TimeoutError"})
    monkeypatch.setattr(stream_watch, "_read_only_review", lambda *_: {})
    monkeypatch.setattr(stream_response, "submit", lambda *_: pytest.fail("被拒读取不能授权网络处置"))
    record = stream_watch._run(seed, rows, {}, tmp_path, None)
    assert record["diagnosis"] == "Path_Traversal_Privilege" and record["error"] == "TimeoutError"
    assert not record.get("action") and not record.get("candidate")
    breach = access(10, **_read_args(10))[2]
    summary = investigate([breach])["attack_chain_summary"]
    assert "暴露范围" in summary and "撤销" not in summary


def test_other_visitors_cannot_inflate_rejected_read_count(access):
    rows = _read_denials(access)
    other = [access(i + 10, **{**_read_args(i + 10), "source": "192.0.2.18", "status": 403,
                                "outcome": "blocked", "session": "other"})[2] for i in range(5)]
    record = investigate(rows + other)
    assert "5 次操作" in record["attack_chain_summary"]
    assert set(record["evidence_log_ids"]) == {r["log_id"] for r in rows}


@pytest.mark.parametrize("kind", ["blocked", "executed", "both", "timeout", "exercise"])
def test_audit_risk_in_early_alert_and_review_is_separate_from_model(access, tmp_path, monkeypatch, kind):
    from api import review_console
    from src.operations import mail_queue

    queue = stream_watch.queue
    queue.initialize(tmp_path)
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(tmp_path / "investigations.sqlite3"))
    rows = [] if kind == "executed" else denied(access)
    if kind in {"both", "executed"}:
        rows.append(access(10, at=datetime(2026, 12, 26, 8, 1, tzinfo=UTC))[2])
    if kind == "exercise":
        rows = [access(i, object_id=f"other-{i}", exercise=True, outcome="blocked", status=403)[2] for i in range(5)]
    seed, _ = next(stream_watch.cases(rows))
    case = seed["case_id"]
    signal = stream_watch._audit_signal(seed, rows)
    job = {"input": seed, "phase": "ready", **signal}
    queue.register(tmp_path, {"case_id": case, "source": seed["src_ip"], "diagnosis": signal["diagnosis"]},
                   rows, job=job)
    expected = "HIGH" if kind in {"both", "executed"} else "MEDIUM"
    first, = review_console.investigations(stream=True)
    assert first["audit_risk"] == expected and first["model_risk"] is None
    verdict = {**investigate(rows), "case_id": case, "risk_level": "LOW"}
    queue.complete(tmp_path, case, {"case_id": case, "status": "needs_review", "input": seed,
                                   "registry_verified": kind != "timeout", "result": verdict, **signal})
    final, = review_console.investigations(stream=True)
    assert final["audit_risk"] == expected
    assert final["model_risk"] == (None if kind == "timeout" else "LOW")
    with queue.connect(tmp_path) as db:
        alerts = list(db.execute("SELECT event,payload FROM notifications"))
    assert len(alerts) == 2
    for event, payload in alerts:
        message = mail_queue.message(event, json.loads(payload), patrol=True)
        assert message["risk_level"] == expected and message["is_malicious"]
        assert ("审计演练" in message["attack_chain_summary"]) == (kind == "exercise")
        assert ("拒绝后仍执行" if expected == "HIGH" else "已被应用拦截") in message["attack_chain_summary"]


def test_guarded_write_and_journal_share_one_transaction():
    db = sqlite3.connect(":memory:")
    db.executescript("CREATE TABLE orders (id TEXT,done INTEGER); INSERT INTO orders VALUES ('abc',0);"
                     "CREATE TABLE journal (receipt TEXT UNIQUE);")
    key = secrets.token_bytes(32)
    details = {"asset": "web-prod-01", "at": datetime.now(UTC), "resource": "order", "method": "POST",
               "source": "192.0.2.45", "actor": "delegate", "owner": "buyer", "object_id": "abc"}

    def write(obj):
        return db.execute("UPDATE orders SET done=done+1 WHERE id=?", (obj,)).rowcount == 1

    def run(permission):
        with db:
            return object_audit.guarded_write(
                key, permission=permission, request_id=permission, **details, write=write,
                journal=lambda receipt: db.execute("INSERT INTO journal VALUES (?)", (receipt,)),
            )

    assert [run(p) for p in ("deny", "unknown", "allow")] == [403, 503, 200]
    with pytest.raises(sqlite3.IntegrityError):
        run("allow")
    assert db.execute("SELECT done FROM orders").fetchone()[0] == 1
    receipts = [json.loads(row[0])["access"] for row in db.execute("SELECT receipt FROM journal")]
    assert [r["outcome"] for r in receipts] == ["blocked", "blocked", "completed"]
    db.close()


def test_blocked_attempt_ids_visible_during_model_wait_and_on_worker_error(access, tmp_path):
    rows = denied(access)
    seed, _, lead = next(iter(investigation_order.rank(stream_watch.cases(rows), {})))
    stream_watch.queue.initialize(tmp_path)
    audit = stream_watch._audit_signal(seed, rows)
    case = seed["case_id"]
    stream_watch.queue.register(
        tmp_path, {"case_id": case, "source": seed["src_ip"], "diagnosis": audit["diagnosis"]}, rows,
        job={"phase": "ready", "input": seed, "attempts": 0, "lead": lead, **audit},
    )
    future = Future()
    pool = type("Pool", (), {"submit": lambda *_args, **_kwargs: future})()
    scheduler = stream_watch.Scheduler(pool)
    scheduler.dispatch(tmp_path, rows, {}, None)
    running = json.loads(stream_watch.queue.active(tmp_path)[0]["result"])
    assert running["phase"] == "running" and running["audit_attempt_ids"] == audit["audit_attempt_ids"]
    future.set_exception(RuntimeError("worker stopped"))
    scheduler.collect(tmp_path)
    result = json.loads((tmp_path / (case + ".json")).read_text("utf-8"))
    assert result["audit_attempt_ids"] == audit["audit_attempt_ids"] and result["error"] == "RuntimeError"
    assert result["input"] == seed
    with stream_watch.queue.connect(tmp_path) as db:
        notice, = db.execute("SELECT payload FROM notifications WHERE event='needs_review'").fetchone()
    assert json.loads(notice)["risk_level"] == "MEDIUM" and json.loads(notice)["asset_id"] == seed["asset_id"]


def test_signed_records_and_rotation(access, monkeypatch):
    event, parsed, row = access()
    assert not any(word in json.dumps(event) for word in ("private", "test_customer", "other_owner"))
    event["log"]["offset"] += 23
    assert stream_ingest.parse_event(event) == parsed
    assert audit_fact(row) == "denied_completed"
    assert not audit_fact({**row, "trace_id": "STREAM-" + "a" * 24})
    assert not audit_fact({**row, "asset_id": "other"})
    event["message"] = event["message"].replace("deny", "allow")
    assert "invalid_record" in stream_ingest.parse_message(json.dumps(event))
    event = access()[0]
    event["fields"]["asset_id"] = "unregistered"
    assert "invalid_record" in stream_ingest.parse_message(json.dumps(event))
    event = access()[0]
    event["fields"]["object_audit"] = False
    assert "invalid_record" in stream_ingest.parse_message(json.dumps(event))
    event = access()[0]
    event["log"]["file"]["path"] = "/logs/access.log"
    assert "invalid_record" in stream_ingest.parse_message(json.dumps(event))
    event = access()[0]
    monkeypatch.delenv("SECLOG_OBJECT_KEY")
    assert "invalid_record" in stream_ingest.parse_message(json.dumps(event))


def test_audit_is_queryable_but_cannot_authorize_network_actions(access, client, monkeypatch):
    from api import app, datasource, response_http
    from api.schemas import RequestResponseRequest

    row = access()[2]
    backend = datasource.ClickHouseLogSource()
    monkeypatch.setattr(backend, "query", lambda _: datasource.LogQueryResult(items=[row], total=1, data_source="clickhouse"))
    monkeypatch.setattr(app, "_log_source", lambda: backend)
    case = "INV-STREAM-" + "b" * 18
    result = client.post("/tools/query_logs", json={"case_id": case, "log_source": "nginx_access"})
    result.raise_for_status()
    assert audit_fact(result.json()["items"][0]) == "denied_completed"
    for action in ("block_ip_short_term", "block_ip", "rate_limit"):
        order = RequestResponseRequest(case_id=case, action=action, asset_id=row["asset_id"],
                                       target_ip=row["src_ip"], evidence_log_ids=[row["log_id"]], reason="测试审计记录的授权边界")
        assert response_http.bound_target(order) is None


def test_compact_audit_preserves_all_context_for_mixed_investigations(access):
    row = access()[2]
    original = stream_watch.watch.investigation_input({
        "case_id": "INV-STREAM-" + "3" * 18, "attacker_ip": row["src_ip"],
        "victim_asset": row["asset_id"], "evidence_log_ids": [row["log_id"]],
    }, [row])
    original["patrol"] = True
    seed = original.copy()
    stream_recheck.focus_audit(seed, [row])
    assert seed["dest_ip"] == row["dest_ip"] and seed["case_id"] == original["case_id"] and seed["patrol"]
    assert seed["evidence_log_ids"] == original["evidence_log_ids"]
    start, end = (datetime.fromisoformat(seed[k]) for k in ("time_start", "time_end"))
    assert (end - start).total_seconds() == 2
    for extra in ({"payload_summary": None}, {"dest_ip": "192.0.2.42"}):
        mixed = original.copy()
        stream_recheck.focus_audit(mixed, [row, {**access(2)[2], **extra}])
        assert mixed == original


@pytest.mark.parametrize(("changes", "fact", "diagnosis"), [
    ({}, "denied_completed", "Path_Traversal_Privilege"),
    ({"permission": "allow"}, "allowed_completed", "none"),
    ({"permission": "unknown"}, "audit_uncertain", "insufficient_evidence"),
    ({"outcome": "blocked", "status": 403}, "denied_blocked", "insufficient_evidence"),
    ({"outcome": "failed", "status": 500}, "audit_uncertain", "insufficient_evidence"),
    ({"outcome": "completed", "status": 403}, "audit_uncertain", "insufficient_evidence"),
])
def test_independent_authorization_verdict(access, changes, fact, diagnosis):
    _, _, row = access(**changes)
    result = investigate([row])
    assert result["attack_type"] == diagnosis and result["recommended_action"] == "none"
    reason, details = stream_evidence.review(result, [row])
    assert reason is None and details["object_audits"] == {row["log_id"]: fact}
    if fact == "denied_completed":
        assert details["stages"][0]["observation"] == fact
    forged = {**result, "attack_type": "Path_Traversal_Privilege", "is_malicious": True,
              "recommended_action": "block_ip", "requires_human_approval": True}
    assert stream_evidence.conflict(forged, [row]) in {"audit_mismatch", "audit_ip_action"}
    seed = stream_watch.watch.investigation_input(forged, [row])
    assert stream_response.proposal(seed, forged, [row], now=datetime.now(UTC))[0] is None


@pytest.mark.parametrize("mode", ["ok", "miss", "timeout", "omit", "block"])
def test_violation_survives_missing_or_conflicting_model(access, tmp_path, monkeypatch, mode):
    root = tmp_path / "cases"
    root.mkdir()
    stream_watch.queue.initialize(root)
    rows = [access(i, exercise=True)[2] for i in (1, 2)]
    (seed, _, lead), = investigation_order.rank(stream_watch.cases(rows), {})
    assert lead == "denied_completed" and "object_audit_v1" in seed["alert_summary"]
    result = {**investigate(rows), "case_id": seed["case_id"]}
    if mode == "miss":
        result.update(is_malicious=False, attack_type="none", requires_human_approval=False)
    if mode == "omit":
        result["evidence_log_ids"] = [rows[0]["log_id"]]
    if mode == "block":
        result.update(recommended_action="block_ip", requires_human_approval=True)
    receipt = {"status": "failed", "error": "TimeoutError"} if mode == "timeout" else {"status": "sent", "result": result}
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: receipt)
    monkeypatch.setattr(stream_watch, "_read_only_review", lambda *_: {})
    monkeypatch.setattr(stream_response, "call_api", lambda tool, *_: {"verified": tool == "verify_results"})
    monkeypatch.setattr(stream_response, "submit", lambda *_: pytest.fail("演练记录禁止处置"))
    record = stream_watch._run(seed, rows, {}, root, None)
    assert record["diagnosis"] == "Path_Traversal_Privilege"
    assert record["audit_violation_ids"] == sorted(r["log_id"] for r in rows)
    assert record.get("error") == {"timeout": "TimeoutError", "miss": "audit_missed", "omit": "audit_missed",
                                  "block": "audit_ip_action"}.get(mode)
    assert not record.get("candidate") and not record.get("action")
    assert record["status"] == "needs_review"
