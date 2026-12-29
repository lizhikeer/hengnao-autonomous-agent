"""核对巡检申请时长、回执恢复和案例可复用的动作。"""

import json
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from scripts.ops import stream_benchmark, stream_evidence, stream_response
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


def test_script_image_conflict_with_no_revisit_can_only_request_short_approval(incident):
    seed, verdict, rows = incident
    verdict.update(attack_type="Malicious_Upload")
    rows[0].update(uri_or_target="/upload.php", action_or_method="POST",
                   payload_summary=json.dumps({"web_v1": {"上传文件摘要": "a" * 32, "脚本文件声明为图片": True}},
                                              ensure_ascii=False, separators=(",", ":")))
    body, gap = stream_response.proposal(seed, verdict, rows, now=NOW)
    assert not gap and body["action"] == "block_ip_short_term"
    assert verdict["recommended_action"] == "block_ip"
    assert not stream_response.proposal(seed, {**verdict, "requires_human_approval": False}, rows, now=NOW)[0]


@pytest.mark.parametrize(("identity", "action"), [
    ({"user": "owner", "session_id": "visit-1"}, "block_ip"),
    ({}, "block_ip_short_term"),
    ({"user": "owner"}, "block_ip_short_term"),
    ({"session_id": "visit-1"}, "block_ip_short_term"),
    ({"user": "owner", "session_id": " UNKNOWN "}, "block_ip_short_term"),
    ({"user": "anonymous", "session_id": "visit-1"}, "block_ip_short_term"),
    ({"user": "-", "session_id": "visit-1"}, "block_ip_short_term"),
    ({"user": "owner", "session_id": "visit-1", "dest_port": None}, "block_ip_short_term"),
])
def test_only_identified_export_can_support_a_long_block(incident, identity, action):
    seed, verdict, rows = incident
    rows[0].update(identity)
    rows.append({**rows[0], "log_id": "LOG-20261226-6902", "uri_or_target": "/export", "bytes_out": 60000,
                 "trace_id": "STREAM-" + "5" * 24, "payload_summary": None,
                 "timestamp": (NOW + timedelta(seconds=1)).isoformat()})
    seed["evidence_log_ids"].append(rows[-1]["log_id"])
    timeline = stream_evidence.stage_review(verdict, rows)
    link, = timeline["web_followups"]["exports"]
    assert link["same_session"] == (action == "block_ip")
    assert stream_response.block_request(verdict, timeline) == action
    body, reason = stream_response.proposal(seed, verdict, rows, now=NOW + timedelta(seconds=5))
    assert reason is None and body["action"] == action and verdict["recommended_action"] == "block_ip"
    assert body["evidence_log_ids"] == [r["log_id"] for r in rows]
    # 旧版时间线没有身份核验结果时，保留时序线索，审批上限按请求证据计算。
    link.pop("same_session")
    assert stream_response.block_request(verdict, timeline) == "block_ip_short_term"


def test_duration_audit_does_not_copy_reference_evidence_or_upgrade_short_suggestion(incident, monkeypatch):
    seed, truth, rows = incident
    result = {**truth, "recommended_action": "block_ip_short_term"}
    truth = {**truth, "evidence_log_ids": [*result["evidence_log_ids"], "not-in-this-investigation"]}
    before = deepcopy((result, truth))
    monkeypatch.setattr(stream_response, "submit", lambda *_: pytest.fail("评测不能发起申请"))
    timeline = stream_evidence.stage_review(result, rows)
    report = stream_benchmark.block_audit(seed, result, truth, timeline, conflict=None, permission=None,
                                          reference_conflict=None)
    assert report["reference"] == "block_ip" and report["suggestion"] == "block_ip_short_term"
    assert report["reference_duration"] == report["suggestion_duration"] == "block_ip_short_term"
    assert report["reference_reason"] == "web_request_only" and report["suggestion_reason"] is None
    assert (result, truth) == before


@pytest.mark.parametrize(("change", "reason"), [
    ("network", "network_review_only"), ("target", "scope_mismatch"), ("approval", "requires_review"),
    ("conflict", "unverified_chain"), ("protected", "allowlist_ip"), ("unknown", "no_attack_basis"),
])
def test_duration_audit_explains_other_constraints_before_comparing_terms(incident, change, reason):
    seed, truth, rows = incident
    result = dict(truth, recommended_action="none")
    if change == "network":
        seed["network_support"] = {"references": ["other"]}
    if change == "target":
        truth = dict(truth, attacker_ip="192.0.2.20")
    if change == "approval":
        truth = dict(truth, requires_human_approval=False)
    if change == "unknown":
        result.update(attack_type="insufficient_evidence", is_malicious=False)
    report = stream_benchmark.block_audit(
        seed, result, truth, stream_evidence.stage_review(result, rows),
        conflict="unverified_chain" if change == "conflict" else None, permission=None,
        reference_conflict="allowlist_ip" if change == "protected" else None,
    )
    assert report["reference_duration"] is None and report["reference_reason"] == reason
    assert report["suggestion"] == "none" and report["suggestion_duration"] is None


def test_export_after_another_request_does_not_extend_block(incident):
    seed, verdict, rows = incident
    name = "SQL 语句结构"
    other = {**rows[0], "log_id": "LOG-20261226-6902", "trace_id": "STREAM-" + "5" * 24,
             "uri_or_target": "/catalog", "session_id": "other", "user": "customer",
             "payload_summary": json.dumps({"web_v1": {"参数": [name], "结构": [name]}}, separators=(",", ":")),
             "timestamp": (NOW + timedelta(seconds=5)).isoformat()}
    export = {**other, "log_id": "LOG-20261226-6903", "trace_id": "STREAM-" + "6" * 24,
              "uri_or_target": "/export", "bytes_out": 60000, "payload_summary": None,
              "timestamp": (NOW + timedelta(seconds=12)).isoformat()}
    rows.extend([other, export])
    verdict["evidence_log_ids"] = [r["log_id"] for r in rows]
    timeline = stream_evidence.stage_review(verdict, rows)
    assert timeline["web_followups"]["exports"][0]["request_id"] == other["log_id"]
    assert stream_response.block_request(verdict, timeline) == "block_ip_short_term"
    result, gap = stream_response.proposal(seed, verdict, rows, now=NOW + timedelta(seconds=15))
    assert not gap and result["action"] == "block_ip_short_term" and verdict["recommended_action"] == "block_ip"


@pytest.mark.parametrize(("port", "expected"), [
    (443, "block_ip"), (None, "block_ip_short_term"), (0, "block_ip_short_term"),
    (-1, "block_ip_short_term"), (65536, "block_ip_short_term"), (True, "block_ip_short_term"),
])
def test_session_switch_requires_known_web_service_for_extended_request(incident, port, expected):
    seed, verdict, rows = incident
    marker = "浏览器脚本或事件属性"
    rows[0].update(dest_port=port, action_or_method="POST", uri_or_target="/comment",
                   payload_summary=json.dumps({"web_v1": {"正文": [marker], "结构": [marker]}}, separators=(",", ":")))
    for i, (src, path) in enumerate([("192.0.2.80", "/comment"), (SOURCE, "/profile"), (SOURCE, "/export")], 1):
        rows.append({**rows[0], "log_id": f"LOG-20261226-70{i:02d}", "src_ip": src, "uri_or_target": path,
                     "action_or_method": "GET", "user": "person", "session_id": "session", "payload_summary": None,
                     "trace_id": "STREAM-" + str(i) * 24, "timestamp": (NOW + timedelta(seconds=i)).isoformat(),
                     "bytes_out": 80000 if i == 3 else 300})
    verdict.update(attack_type="XSS", evidence_log_ids=[r["log_id"] for r in rows])
    timeline = stream_evidence.stage_review(verdict, rows)
    assert timeline["web_followups"]["sessions"][0]["view_id"] == rows[1]["log_id"]
    assert bool(timeline["session_service_views"]) == (expected == "block_ip")
    timeline.pop("session_service_views")
    assert stream_response.block_request(verdict, timeline) == "block_ip_short_term"
    body, reason = stream_response.proposal(seed, verdict, rows, now=NOW + timedelta(seconds=5))
    assert not reason and body["action"] == expected and body["target_ip"] == SOURCE
    assert verdict["recommended_action"] == "block_ip"


def test_delayed_export_does_not_refresh_attack_time(incident):
    seed, verdict, rows = incident
    export = {**rows[0], "log_id": "LOG-20261226-6902", "uri_or_target": "/export", "bytes_out": 70000,
              "trace_id": "STREAM-" + "5" * 24, "payload_summary": None,
              "timestamp": (NOW + timedelta(minutes=6)).isoformat()}
    rows.append(export)
    verdict["evidence_log_ids"] = [r["log_id"] for r in rows]
    seed["export_followup"] = True
    assert stream_evidence.stage_review(verdict, rows)["web_followups"]["exports"]
    assert stream_response.proposal(seed, verdict, rows, now=NOW + timedelta(minutes=7)) == (None, "stale")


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
                "executed_action": "block_ip_short_term", "block_history": receipt, "paired_recovery": True}
    feedback = SimpleNamespace(response="correct", outcome="confirmed_attack")
    recommendation, summary = case_feedback._reviewed_response(snapshot, feedback)
    assert recommendation == expected and f"{minutes} 分钟" in summary
    assert case_feedback._reviewed_response({**snapshot, "effect": False}, feedback)[0] == "none"
    assert case_feedback._reviewed_response({**snapshot, "paired_recovery": False}, feedback)[0] == "none"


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


def rate_record(minutes=30, seconds=1800, *, provisional=False):
    end = NOW + timedelta(seconds=seconds)
    visit = {"at": (end + timedelta(seconds=1)).isoformat(), "status": 200}
    check = {"passed": True, "blocked": 2, "control_ok": 1, "recovery": {
        "paired": True, "state": "restored", "ended_at": end.isoformat(), "target": visit, "control": dict(visit),
    }}
    item = {"status": "revoked", "case_id": "local" if provisional else "parent", "action_id": "first",
            "action": "rate_limit", "duration_minutes": minutes, "provisional": provisional,
            "asset_id": ASSET, "target": SOURCE, "executed_at": NOW.isoformat(), "revoked_at": end.isoformat(),
            "expires_at": (NOW + timedelta(minutes=minutes)).isoformat(), "post_check": check}
    if provisional:
        item["local_case_id"] = "local"
    return {"case_id": "parent", "input": {"src_ip": SOURCE, "asset_id": ASSET}, "action": item,
            "disposition": deepcopy(item), "post_check": deepcopy(check)}


@pytest.mark.parametrize(("minutes", "seconds", "provisional", "expected"), [
    (30, 1800, False, "rate_limit"), (30, 2, False, "none"), (2, 120, True, "none"), (2, 1, True, "none"),
])
def test_rate_limit_reuse_depends_on_actual_scope_and_duration(minutes, seconds, provisional, expected):
    result = rate_record(minutes, seconds, provisional=provisional)
    snapshot = {"executed": True, "effect": True, "recovery": "restored", "recommended": "rate_limit",
                "executed_action": "rate_limit", "rate_history": case_feedback._rate_history(result),
                "paired_recovery": case_feedback._paired_recovery(result)}
    feedback = SimpleNamespace(response="correct", outcome="confirmed_attack", diagnosis="correct", evidence="correct")
    recommendation, summary = case_feedback._reviewed_response(snapshot, feedback)
    assert recommendation == expected and f"{seconds} 秒" in summary
    assert ("先行限速" in summary) == provisional
    for change in ({"rate_history": None}, {"paired_recovery": False}, {"effect": False}, {"recommended": "none"}):
        assert case_feedback._reviewed_response({**snapshot, **change}, feedback)[0] == "none"
    feedback.evidence = "incorrect"
    assert case_feedback._reviewed_response(snapshot, feedback)[0] == "none"


@pytest.mark.parametrize("change", [
    {"case_id": "other"}, {"action_id": "other"}, {"target": "192.0.2.8"}, {"asset_id": "other"},
    {"provisional": True}, {"duration_minutes": True}, {"revoked_at": None}, {"expires_at": NOW.isoformat()},
])
def test_foreign_or_incomplete_limit_receipts_are_not_reusable(change):
    result = rate_record()
    result["action"].update(change)
    assert case_feedback._rate_history(result) is None
    assert not case_feedback._paired_recovery(result)


@pytest.mark.parametrize("change", [{"status": 429}, {"at": NOW.isoformat()}, {"at": None},
                                     {"at": (NOW + timedelta(hours=1)).isoformat()}])
def test_both_revisits_must_be_successful_and_inside_recovery_window(change):
    record = rate_record()
    for obj in (record, record["action"], record["disposition"]):
        obj["post_check"]["recovery"]["control"].update(change)
    assert not case_feedback._paired_recovery(record)


@pytest.mark.parametrize("change", [
    {"case_id": "other"}, {"approval_id": "other"}, {"approval_id": None}, {"action_id": "unexpected"},
    {"target": "192.0.2.81"}, {"action": "rate_limit"}, {"asset_id": "other"},
])
def test_rejected_approval_cannot_close_an_unrelated_order(monkeypatch, change):
    record = {"input": {"src_ip": SOURCE, "asset_id": ASSET}, "case_id": "case",
              "disposition": {"status": "approval_required", "approval_id": "expected", "action": "block_ip"}}
    reply = {"case_id": "case", "approval_id": "expected", "action": "block_ip", "status": "rejected",
             "asset_id": ASSET, "target": SOURCE}
    monkeypatch.setenv("SECLOG_RESPONSE_SUBMIT_TOKEN", "fixture")
    monkeypatch.setattr(stream_response, "call_api", lambda *_a, **_k: reply | change)
    assert not stream_response.refresh(record) and record["disposition"]["status"] == "approval_required"
    monkeypatch.setattr(stream_response, "call_api", lambda *_a, **_k: reply)
    assert stream_response.refresh(record) and record["disposition"]["status"] == "rejected"
