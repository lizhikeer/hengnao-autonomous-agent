"""核对巡检申请时长、回执恢复和案例可复用的动作。"""

import json
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from scripts.ops import stream_evidence, stream_response
from src.operations import case_feedback, response_executor

NOW = datetime(2026, 12, 26, 12, tzinfo=UTC)
ASSET = "web-prod-01"
SOURCE = "192.0.2.79"


@pytest.fixture
def incident(monkeypatch):
    monkeypatch.setenv("SECLOG_STREAM_RESPONSE_ASSET", ASSET)
    marker = "上级目录或系统文件引用"
    row = {
        "log_id": "LOG-20261226-6901", "src_ip": SOURCE, "dest_ip": "10.0.0.15", "dest_port": 443,
        "asset_id": ASSET, "trace_id": "STREAM-" + "4" * 24, "timestamp": NOW.isoformat(),
        "log_source": "nginx_access", "uri_or_target": "/download", "status_code": 200, "action_or_method": "GET",
        "payload_summary": json.dumps({"web_v1": {"参数": [marker], "结构": [marker]}}, separators=(",", ":")),
    }
    seed = {"case_id": "INV-STREAM-" + "6" * 18, "src_ip": SOURCE, "asset_id": ASSET,
            "evidence_log_ids": [row["log_id"]]}
    verdict = {"case_id": seed["case_id"], "attack_type": "Path_Traversal_Privilege", "is_malicious": True,
               "attacker_ip": SOURCE, "victim_asset": ASSET, "evidence_log_ids": seed["evidence_log_ids"],
               "recommended_action": "block_ip", "requires_human_approval": True}
    return seed, verdict, [row]


@pytest.mark.parametrize("status", [200, 403, 404])
def test_web_attempts_do_not_depend_on_long_or_short_suggestion(incident, status):
    seed, verdict, rows = incident
    rows[0]["status_code"] = status
    for original in ("block_ip", "block_ip_short_term"):
        request = {**verdict, "recommended_action": original}
        body, gap = stream_response.proposal(seed, request, rows, now=NOW)
        assert not gap and body["action"] == "block_ip_short_term"
        assert body["target_ip"] == SOURCE and body["evidence_log_ids"] == seed["evidence_log_ids"]
        assert request["recommended_action"] == original
    for change in ({"requires_human_approval": False}, {"recommended_action": "none"}, {"is_malicious": False}):
        assert not stream_response.proposal(seed, {**verdict, **change}, rows, now=NOW)[0]


def test_distinct_impact_evidence_not_treated_as_request_only(incident):
    seed, verdict, rows = incident
    rows.append({**rows[0], "log_id": "LOG-20261226-6902", "uri_or_target": "/export", "bytes_out": 60000,
                 "trace_id": "STREAM-" + "5" * 24, "payload_summary": None,
                 "timestamp": (NOW + timedelta(seconds=1)).isoformat()})
    seed["evidence_log_ids"].append(rows[-1]["log_id"])
    timeline = stream_evidence.stage_review(verdict, rows)
    assert timeline["web_followups"]["exports"]
    assert stream_response.block_request(verdict, timeline) == "block_ip"


@pytest.mark.parametrize("change", [
    {"auto_execute": True}, {"requires_evidence": False}, {"max_duration_minutes": 2000},
    {"max_duration_minutes": 0}, {"risk": "low"}, {"target_types": ["host"]},
])
def test_shorter_action_must_still_pass_policy(incident, monkeypatch, change):
    seed, verdict, rows = incident
    config = deepcopy(response_executor._load_cached())
    config["actions"]["block_ip_short_term"].update(change)
    monkeypatch.setattr(response_executor, "_load_cached", lambda: config)
    assert stream_response.proposal(seed, verdict, rows, now=NOW) == (None, "blocked_by_policy")


def test_lost_receipt_matches_actual_request_and_keeps_original(incident, monkeypatch, tmp_path):
    seed, verdict, rows = incident
    rows[0]["timestamp"] = datetime.now(UTC).isoformat()
    monkeypatch.setenv("SECLOG_RESPONSE_SUBMIT_TOKEN", "fixture")
    calls = []

    def call(name, body, **options):
        if name == "request_response":
            calls.append(body)
            return {}
        assert name == "response_receipt"
        return {**body, "status": "approval_required", "action": calls[0]["action"], "asset_id": ASSET,
                "target": SOURCE, "approval_id": "fixture"}

    monkeypatch.setattr(stream_response, "call_api", call)
    item = stream_response.submit(tmp_path, seed, verdict, rows)
    assert item["status"] == "unknown" and item["shortened"] == "web_request_only"
    record = {"input": seed, "case_id": seed["case_id"], "result": verdict, "disposition": item}
    assert stream_response.refresh(record)
    assert not record["disposition"].get("lookup_conflict")
    assert record["disposition"]["action"] == "block_ip_short_term" and record["disposition"]["recovered"]
    assert record["result"]["recommended_action"] == "block_ip" and len(calls) == 1


def action_record(approved=5, seconds=2):
    action = {
        "status": "revoked", "action_id": "first", "approval_id": "order", "action": "block_ip_short_term",
        "asset_id": ASSET, "target": SOURCE, "duration_minutes": approved, "requested_duration_minutes": 240,
        "executed_at": NOW.isoformat(), "expires_at": (NOW + timedelta(minutes=approved)).isoformat(),
        "revoked_at": (NOW + timedelta(seconds=seconds)).isoformat(),
    }
    return {"input": {"src_ip": SOURCE, "asset_id": ASSET}, "action": action, "disposition": action.copy(),
            "approval_id": "order"}


@pytest.mark.parametrize(("minutes", "seconds", "expected"), [
    (5, 2, "none"), (5, 300, "none"), (240, 100, "none"), (240, 14401, "block_ip_short_term"),
])
def test_case_does_not_recommend_unverified_duration(minutes, seconds, expected):
    receipt = case_feedback._block_history(action_record(minutes, seconds))
    assert receipt["active_seconds"] == min(seconds, minutes * 60)
    snapshot = {"executed": True, "effect": True, "recovery": "restored", "recommended": "block_ip",
                "executed_action": "block_ip_short_term", "block_history": receipt}
    feedback = SimpleNamespace(response="correct", outcome="confirmed_attack")
    recommendation, summary = case_feedback._reviewed_response(snapshot, feedback)
    assert recommendation == expected and f"{minutes} 分钟" in summary
    assert case_feedback._reviewed_response({**snapshot, "effect": False}, feedback)[0] == "none"


@pytest.mark.parametrize("change", [
    {"duration_minutes": 0}, {"duration_minutes": 12}, {"duration_minutes": True}, {"requested_duration_minutes": 4},
    {"target": "192.0.2.77"}, {"asset_id": "other"}, {"approval_id": "someone-else"},
    {"action_id": "another"}, {"revoked_at": (NOW - timedelta(seconds=1)).isoformat()}, {"expires_at": None},
])
def test_incomplete_or_unbound_receipts_do_not_prove_duration(change):
    record = action_record()
    record["action"].update(change)
    assert case_feedback._block_history(record) is None


def test_approval_receipt_may_not_be_replaced_with_another_duration():
    record = action_record()
    record["action"] = action_record(240, 14400)["action"]
    assert case_feedback._block_history(record) is None
