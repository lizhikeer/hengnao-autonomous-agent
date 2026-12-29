"""用离线网站日志验证批量读取、提交、关联回查的时间、来源、引用和授权边界。"""

import json
import secrets
import threading
from datetime import UTC, datetime, timedelta

import pytest

from api import review_console
from scripts.ops import (
    investigation_order,
    stream_evidence,
    stream_ingest,
    stream_investigation,
    stream_response,
    stream_watch,
)
from src.ai_engine.behavior_rules import detect_parameter_enumeration
from src.ai_engine.investigation import InvestigationSession
from src.web_signals import object_evidence

BASE = datetime(2026, 12, 27, 10, tzinfo=UTC)


@pytest.fixture(autouse=True)
def enable(tmp_path, monkeypatch):
    key = tmp_path / "audit.key"
    key.write_bytes(secrets.token_bytes(32))
    monkeypatch.setenv("SECLOG_OBJECT_KEY", str(key))
    monkeypatch.setenv("SECLOG_OBJECT_LINK_SINCE", BASE.isoformat())


def request(n, uri, *, body="", source="8.8.8.31", seconds=None, asset="web-prod-01"):
    timestamp = BASE + timedelta(seconds=n * 12 if seconds is None else seconds)
    message = {"remote_addr": source, "time_iso8601": timestamp.isoformat(), "status": 200,
               "request": f"{'POST' if body else 'GET'} {uri} HTTP/1.1", "request_body": body}
    event = {"fields": {"asset_id": asset, "asset_ip": "10.0.0.15"}, "message": json.dumps(message),
             "log": {"file": {"path": "/logs/site/access.log"}, "offset": n}}
    return {**stream_ingest.parse_event(event)["row"], "log_id": f"LOG-20261227-{7000 + n:04d}"}


def sequence():
    reads = [request(i, f"/api/coupon?id={801220+i}") for i in range(6)]
    return [*reads, request(6, "/api/coupon/redeem", body="coupon_id=801222&order_id=916746&note=private"),
            request(7, "/api/coupon/redeem", body="coupon_id=801223&order_id=916747"),
            request(8, "/api/order?id=916746", seconds=1260)]


def test_later_related_object_opens_one_new_investigation(tmp_path):
    rows = sequence()
    assert all(raw not in json.dumps(rows) for raw in ("801222", "916746", "private", "8.8.8.31"))
    batch, = detect_parameter_enumeration(rows[::-1])
    link, = batch["followups"]
    assert link == {"read_id": rows[2]["log_id"], "operation_id": rows[6]["log_id"], "followup_id": rows[8]["log_id"]}
    assert object_evidence(batch) == [r["log_id"] for r in rows]
    read_again = request(9, "/api/order?id=916746", seconds=1300)
    same, = detect_parameter_enumeration(rows + [read_again])
    assert object_evidence(same) == object_evidence(batch)
    previous, = investigation_order.rank(stream_watch.cases(rows[:-1]), {})
    current, = investigation_order.rank(stream_watch.cases(rows), {})
    assert previous[2] == "object_operation" and current[2] == "object_followup"
    seed = current[0]
    assert set(seed["evidence_log_ids"]) == set(object_evidence(batch))
    assert "回查" in seed["alert_summary"] and "916746" not in str(seed)
    assert datetime.fromisoformat(seed["time_end"]) > datetime.fromisoformat(rows[-1]["timestamp"])
    stream_watch.queue.initialize(tmp_path)
    stream_watch.queue.register(tmp_path, {"case_id": previous[0]["case_id"], "source": previous[0]["src_ip"],
                                          "diagnosis": "unknown"}, rows[:-1], job={"phase": "ready", "input": previous[0]})
    assert not stream_watch.covered_by_previous(tmp_path, seed)


def test_object_followup_is_neither_permission_nor_proof_of_execution():
    rows = sequence()
    session = InvestigationSession(case_id="demo", tools={}, seed_asset_id="web-prod-01", seed_src_ip=rows[0]["src_ip"])
    session.logs = rows
    session.evidence_ids = [r["log_id"] for r in rows]
    original = session.build_results().model_dump()
    assert original["attack_type"] == "insufficient_evidence" and original["recommended_action"] == "none"
    assert set(original["evidence_log_ids"]) == set(session.evidence_ids)
    assert "事务结果" in original["unknown_items"] and "6 个不同对象" in original["attack_chain_summary"]
    for kind in ("none", "Path_Traversal_Privilege"):
        verdict = {**original, "is_malicious": kind != "none", "attack_type": kind}
        reason, timeline = stream_evidence.review(verdict, rows)
        assert reason == "object_permission_unknown"
        assert timeline["object_access"][0]["followups"] and not timeline["stages"]
    for index in [2, 6, 8]:
        refs = [r["log_id"] for n, r in enumerate(rows) if n != index]
        timeline = stream_evidence.stage_review({**original, "evidence_log_ids": refs}, rows)
        assert not any(b["followups"] for b in timeline["object_access"])


@pytest.mark.parametrize("field,value", [
    ("user", "other"), ("session_id", "elsewhere"), ("dest_ip", "10.0.0.66"), ("dest_port", 8443),
    ("asset_id", "other"), ("log_source", "zeek_http"), ("action_or_method", "POST"), ("status_code", 403),
    ("timestamp", (BASE + timedelta(seconds=72)).isoformat()),
    ("timestamp", (BASE + timedelta(seconds=1873)).isoformat()),
])
def test_unrelated_last_request_does_not_extend_the_batch(field, value):
    rows = sequence()
    rows[-1][field] = value
    batch, = detect_parameter_enumeration(rows)
    assert not batch.get("followups")


@pytest.mark.parametrize("uri", ["/api/user?id=916746", "/api/order?id=916748", "/api/order?user_id=916746",
                                 "/api/order?id=916746&id=916747"])
def test_matching_number_does_not_cross_object_types_or_duplicate_fields(uri):
    rows = sequence()
    rows[-1] = request(8, uri, seconds=1260)
    batch, = detect_parameter_enumeration(rows)
    assert not batch.get("followups")


def test_ambiguous_operations_do_not_claim_followup():
    rows = sequence()
    for body in ("coupon_id=801222&order_id=916746&order_id=916747",
                 "coupon_id=801222&account_id=12345&order_id=916746"):
        ambiguous = request(6, "/api/coupon/redeem", body=body)
        batch, = detect_parameter_enumeration([*rows[:6], ambiguous, *rows[7:]])
        assert not batch.get("followups")
    rows[7] = request(7, "/api/coupon/redeem", body="coupon_id=801223&order_id=916746")
    batch, = detect_parameter_enumeration(rows)
    assert not batch.get("followups")


@pytest.mark.parametrize("seconds", [1, 75, 800, 1260])
def test_other_submission_even_outside_the_read_batch_disqualifies_link(seconds):
    rows = sequence()
    seed, _, _ = investigation_order.rank(stream_watch.cases(rows), {})[0]
    other = request(10, "/api/coupon/redeem", body="coupon_id=801999&order_id=916746", seconds=seconds)
    scope = [*rows, other]
    batch, = detect_parameter_enumeration(scope)
    assert not batch.get("followups")
    assert investigation_order.rank([(seed, scope)], {})[0][2] == "object_operation"
    # 恒脑可能只引用第一笔提交。未引用的竞争记录只能排除关联，不能补作证据。
    verdict = {"victim_asset": seed["asset_id"], "attacker_ip": seed["src_ip"],
               "evidence_log_ids": seed["evidence_log_ids"], "attack_type": "insufficient_evidence"}
    timeline = stream_evidence.stage_review(verdict, scope)
    assert timeline["object_access"][0]["followups"] == []


@pytest.fixture
def object_case(tmp_path, monkeypatch):
    rows = sequence()
    seed, _, lead = investigation_order.rank(stream_watch.cases(rows), {})[0]
    assert lead == "object_followup"
    stream_watch.queue.initialize(tmp_path)
    monkeypatch.setenv("SECLOG_SCOPE_DATABASE", str(tmp_path / "scope.sqlite3"))
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(tmp_path / "investigations.sqlite3"))
    monkeypatch.delenv("SECLOG_LATE_REVIEW", raising=False)
    monkeypatch.setattr(stream_watch, "_early_check", lambda *_: (None, None))
    monkeypatch.setattr(stream_response, "submit", lambda *_: pytest.fail("权限未知时禁止申请处置"))
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: pytest.fail("未核实的批量访问不能生成案例"))
    context = {"asset_id": seed["asset_id"], "role": "web", "ip": "10.0.0.15",
               "whitelisted": False, "in_maintenance_window": False}
    query = {"meta": {"data_source": "clickhouse", "total": len(rows)}, "items": rows}

    def api(name, args, **_):
        if name == "query_logs":
            return query
        if name == "get_context":
            return {"asset_context": context}
        if name == "search_knowledge":
            return {"meta": {"total": 1, "retrieval_mode": "hybrid", "degraded": False},
                    "items": [{"card_id": "KB-FIXTURE", "version": 1}]}
        assert name == "verify_results"
        return {"verified": True}

    monkeypatch.setattr(stream_response, "call_api", api)
    return seed, rows, query, context


@pytest.mark.parametrize("mode", [
    "valid", "single", "truncated", "maintenance", "unknown", "whitelisted", "changed", "duplicate", "foreign", "missing",
])
def test_object_notice_requires_complete_registered_window(object_case, mode):
    seed, rows, query, context = object_case
    if mode == "single":
        rows.pop(7)
        query["meta"]["total"] = len(rows)
        seed["evidence_log_ids"] = [r["log_id"] for r in rows]
    if mode == "truncated":
        query["meta"]["total"] += 1
    if mode == "maintenance":
        context["in_maintenance_window"] = True
    if mode == "unknown":
        context.pop("whitelisted")
    if mode == "whitelisted":
        context["whitelisted_ips"] = [seed["src_ip"]]
    review = stream_investigation.examine(seed, rows)
    if mode == "missing":
        review["alert"].pop("risk")
    if mode == "changed":
        rows[-1]["user"] = "changed"
    if mode == "foreign":
        seed["case_id"] += "-other"
    if mode == "duplicate":
        rows.append(request(10, "/api/coupon/redeem", body="coupon_id=801999&order_id=916746", seconds=100))
    signal = stream_investigation.current_alert(seed, review, rows)
    if mode != "valid":
        assert signal is None
        return
    assert signal and signal["diagnosis"] == review["diagnosis"] == "insufficient_evidence"
    assert signal["operations"] == 2 and signal["reads"] == 6 and len(signal["followups"]) == 1
    assert set(signal["log_ids"]) == set(seed["evidence_log_ids"]) and not review.get("proposal")
    assert "key" not in signal and "916746" not in json.dumps(signal)


@pytest.mark.parametrize("kind", ["TimeoutError", "none", "insufficient_evidence", "Path_Traversal_Privilege"])
def test_early_object_notice_does_not_confirm_breach_or_trigger_action(object_case, tmp_path, monkeypatch, kind):
    seed, rows, _, _ = object_case
    stream_watch.queue.register(tmp_path, {"case_id": seed["case_id"], "source": seed["src_ip"],
                                "diagnosis": "unknown"}, rows,
                                job={"phase": "running", "input": seed, "lead": "object_followup", "attempts": 1})
    monkeypatch.setattr(stream_watch, "LOCAL_REVIEW_DELAY", 60)

    progress = threading.Event()

    def model(*_):
        for _ in range(100):
            item, = review_console.investigations(stream=True)
            if item["local_alert"]:
                break
            progress.wait(0.02)
        assert item["local_alert"]["observation"] == "object_followup" and not item["registry_verified"]
        if kind == "TimeoutError":
            return {"status": "failed", "error": kind}
        return {"status": "sent", "result": {
            "case_id": seed["case_id"], "is_malicious": kind == "Path_Traversal_Privilege",
            "risk_level": "MEDIUM" if kind == "Path_Traversal_Privilege" else "LOW", "recommended_action": "none",
            "attack_type": kind, "attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"],
            "requires_human_approval": kind != "none", "evidence_log_ids": seed["evidence_log_ids"],
            "attack_chain_summary": "批量读取后提交并回查。", "unknown_items": "核实授权。",
        }}

    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", model)
    record = stream_watch._run(seed, rows, {}, tmp_path, None, can_defer=True, lead="object_followup")
    assert record["diagnosis"] == "insufficient_evidence" and record["disposition"]["status"] == "manual_only"
    assert record["error"] in {"TimeoutError", "object_permission_unknown", "unexplained_activity"}
    assert record["registry_verified"] == (kind != "TimeoutError")
    assert record["local_alert"]["observation"] == "object_followup" and not record.get("candidate")


def test_same_subnet_not_the_same_visitor():
    rows = [request(i, f"/api/coupon?id={801220+i}", source=f"8.8.8.{10+i}") for i in range(7)]
    assert len({r["src_ip"] for r in rows}) == 1 and not detect_parameter_enumeration(rows)
    rows = sequence()
    rows[-1] = request(8, "/api/order?id=916746", source="8.8.8.44", seconds=1260)
    batch, = detect_parameter_enumeration(rows)
    assert not batch.get("followups")
    rows[6] = request(6, "/api/coupon/redeem", body="coupon_id=801222&order_id=916746", source="8.8.8.44")
    batch, = detect_parameter_enumeration(rows)
    assert batch["operation_ids"] == [rows[7]["log_id"]] and not batch.get("followups")


def test_origin_tag_is_daily_and_activation_preserves_replayed_records(monkeypatch):
    uri = "/api/order?id=916746"
    current = request(1, uri)
    assert request(1, uri) == current
    tomorrow = request(1, uri, seconds=86412)
    assert current["payload_summary"] != tomorrow["payload_summary"]
    old = request(1, uri, seconds=-10)
    monkeypatch.delenv("SECLOG_OBJECT_LINK_SINCE")
    assert old == request(1, uri, seconds=-10)
    assert not detect_parameter_enumeration(sequence())


def test_explicit_primary_key_and_query_id_match():
    rows = sequence()
    rows[2] = request(2, "/api/coupon?coupon_id=801222")
    rows[-1] = request(8, "/api/order?order_id=916746", seconds=1260)
    batch, = detect_parameter_enumeration(rows)
    assert batch["followups"][0]["read_id"] == rows[2]["log_id"]


def test_object_queue_preserves_the_whole_batch_and_original_wait(tmp_path):
    rows = sequence()
    stream_watch.queue.initialize(tmp_path)
    for end in range(5, len(rows) + 1):
        seed, _, lead = investigation_order.rank(stream_watch.cases(rows[:end]), {})[0]
        series = investigation_order.pending_series(seed, rows[:end], lead)
        assert series == "object_access"
        stream_watch.queue.register(
            tmp_path, {"case_id": seed["case_id"], "source": seed["src_ip"], "diagnosis": "unknown"}, rows[:end],
            job={"input": seed, "lead": lead, "phase": "ready", "attempts": 0, "pending_series": series},
        )
        current, = stream_watch.queue.active(tmp_path)
        if end == 5:
            first = current
    state = json.loads(current["result"])
    assert state["queued_since"] == pytest.approx(first["started"], rel=0, abs=0.0001)
    assert state["lead"] == "object_followup" and len(state["input"]["evidence_log_ids"]) == 9
    changed = {**rows[-1], "session_id": "different"}
    assert investigation_order.pending_series(seed, [*rows[:-1], changed], lead) is None
