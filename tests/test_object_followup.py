"""用离线网站日志验证批量读取、提交、关联回查的时间、来源、引用和授权边界。"""

import json
import secrets
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import (
    investigation_order,
    stream_evidence,
    stream_ingest,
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
