"""分阶段核对只采用本案引用及同源事实。覆盖时间顺序、证据缺口和误关闭。"""

import json
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import stream_evidence, stream_response, stream_watch
from scripts.ops.score_detection import action_audit


def event(number, **values):
    return {
        "log_id": f"LOG-20261222-{number:04d}", "trace_id": f"STREAM-{number:024x}",
        "log_source": "nginx_access", "action_or_method": "GET", "status_code": 404,
        "uri_or_target": f"/demo/{number}", "src_ip": "192.0.2.42", "dest_ip": "10.0.0.15",
        "asset_id": "web-prod-01", "timestamp": (datetime(2026, 12, 22, tzinfo=UTC)
                                                  + timedelta(seconds=number)).isoformat(),
        **values,
    }


def verdict(rows, kind):
    return {
        "case_id": "INV-STREAM-" + "a" * 18, "attacker_ip": "192.0.2.42", "victim_asset": "web-prod-01",
        "is_malicious": kind != "none", "attack_type": kind, "evidence_log_ids": [r["log_id"] for r in rows],
        "risk_level": "LOW" if kind == "none" else "HIGH", "recommended_action": "none",
        "requires_human_approval": False, "unknown_items": "待核查应用审计。",
        "attack_chain_summary": "按证据时间检查访问响应。",
    }


def test_chronology_uses_first_supported_event_and_preserves_contrary_evidence():
    signal = {"正文": ["SQL 语句结构"], "结构": ["SQL 语句结构"]}
    payload = json.dumps({"web_v1": signal}, separators=(",", ":"))
    rows = [event(i) for i in range(5)] + [event(6, status_code=200, payload_summary=payload)]
    actual = stream_evidence.stage_review(verdict(rows, "SQL_Injection_After_Scan"), rows[::-1])
    assert not actual["unsupported"] and not actual["order_conflict"] and not actual["omitted"]
    assert [s["kind"] for s in actual["stages"]] == ["Scan", "SQL_Injection"]
    assert actual["stages"][1]["observation"] == "response_only"
    assert stream_evidence.stage_review(verdict(rows, "Scan_After_SQL_Injection"), rows)["order_conflict"]
    assert stream_evidence.stage_review(verdict(rows, "SQL_Injection"), rows)["omitted"] == ["Scan"]
    assert stream_evidence.stage_review(verdict(rows[1:], "SQL_Injection_After_Scan"), rows)["unsupported"] == ["Scan"]
    reason, review = stream_evidence.review(verdict(rows[1:], "SQL_Injection_After_Scan"), rows)
    assert reason == "unverified_chain" and review["supported_primary"] == "SQL_Injection"
    reason, review = stream_evidence.review(verdict(rows, "Scan_After_SQL_Injection"), rows)
    assert reason == "unverified_chain" and "supported_primary" not in review
    for field in ("src_ip", "asset_id"):
        altered = [{**rows[0], field: "other"}, *rows[1:]]
        assert stream_evidence.stage_review(verdict(rows, "Scan"), altered)["unsupported"] == ["Scan"]


def test_scan_must_have_reached_threshold_before_the_next_stage():
    signal = {"正文": ["SQL 语句结构"], "结构": ["SQL 语句结构"]}
    attack = event(7, status_code=200, payload_summary=json.dumps({"web_v1": signal}, separators=(",", ":")))
    early = [event(i) for i in range(4)]
    for last in (7, 8):
        rows = [*early, event(last + 20, timestamp=event(last)["timestamp"]), attack]
        reason, stages = stream_evidence.review(verdict(rows, "SQL_Injection_After_Scan"), rows)
        assert reason == "unverified_chain" and stages["order_conflict"]
    # 后续另一次探测不影响已经由早期证据独立证实的阶段。
    rows = [*early, event(6), attack, *(event(i) for i in range(500, 505))]
    reason, stages = stream_evidence.review(verdict(rows, "SQL_Injection_After_Scan"), rows)
    assert not reason and not stages["order_conflict"]


def test_same_file_requires_both_refs():
    upload = event(1, status_code=200, trace_id="historical", action_or_method="POST", payload_summary="filename=demo.jsp")
    read = event(9, status_code=200, uri_or_target="/uploads/demo.jsp")
    result = verdict([upload, read], "Malicious_Upload")
    stage, = stream_evidence.stage_review(result, [upload, read])["stages"]
    assert stage["observation"] == "same_file_accessed" and stage["log_ids"] == result["evidence_log_ids"]
    assert not stream_evidence.stage_review(result, [upload])["stages"]


def test_controlled_login_failure_and_unrelated_success_are_separate():
    attempts = [event(i, log_source="auth_log", action_or_method="login_failure", user="one") for i in range(6)]
    attempts.append(event(7, log_source="auth_log", user="other", action_or_method="login_success"))
    info = stream_evidence.stage_review(verdict(attempts, "Brute_Force"), attempts)
    stage, = info["stages"]
    assert stage["observation"] == "failed_logins"
    assert attempts[-1]["log_id"] not in stage["log_ids"]
    attempts[-1]["user"] = "one"
    stage, = stream_evidence.stage_review(verdict(attempts, "Brute_Force"), attempts)["stages"]
    assert stage["observation"] == "login_after_failures"


@pytest.mark.parametrize(("kind", "error"), [
    ("none", "unexplained_activity"), ("Scan_After_Brute_Force", "unverified_chain"),
])
def test_false_clear_or_unsupported_chain_is_never_for_action(tmp_path, monkeypatch, kind, error):
    rows = [event(i) for i in range(5)]
    answer = verdict(rows, kind)
    seed = {**stream_watch.watch.investigation_input(answer, rows), "patrol": True}
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *a: {"status": "sent", "result": answer})
    monkeypatch.setattr(stream_response, "call_api", lambda *a: {"verified": True})
    monkeypatch.setattr(stream_response, "submit", lambda *a: pytest.fail("禁止处置"))
    monkeypatch.setattr(stream_watch, "_candidate", lambda *a: pytest.fail("禁止发布"))
    stream_watch.queue.initialize(tmp_path)
    record = stream_watch._run(seed, rows, {}, tmp_path, None)
    assert record["registry_verified"] and record["error"] == error
    assert record["status"] == "needs_review" and record["disposition"]["status"] == "manual_only"


def test_receipt_for_different_site_cannot_update_state(monkeypatch):
    monkeypatch.setenv("SECLOG_RESPONSE_SUBMIT_TOKEN", "test")
    item = {"case_id": "A", "input": event(1), "disposition": {"action": "rate_limit", "status": "executed",
                                                               "action_id": "sample"}}
    monkeypatch.setattr(stream_response, "call_api", lambda *a, **kw: {
        "action_id": "sample", "asset_id": "other", "status": "revoked", "action": "rate_limit",
        "target": item["input"]["src_ip"],
    })
    assert not stream_response.refresh(item)
    assert item["disposition"]["status"] == "executed"


def test_action_audit_does_not_turn_forbidden_reference_into_credit():
    reference = {**verdict([event(1)], "Scan"), "victim_asset": "db-core-01", "recommended_action": "block_ip"}
    original = reference.copy()
    score = action_audit(reference, {**reference, "recommended_action": "none"}, {"db-core-01": "database"})
    assert reference == original
    assert score["reference_conflict"] == "target_type_not_allowed"
    assert not score["expected_allowed"] and not score["action_match"]
    assert score["action_allowed"] and score["asset_match"]


def test_action_audit_separates_approval_target_and_duration():
    reference = {**verdict([event(1)], "Malicious_Upload"), "recommended_action": "block_ip"}
    change = {**reference, "recommended_action": "block_ip_short_term", "attacker_ip": "192.0.2.23"}
    score = action_audit(reference, change, {"web-prod-01": "web"})
    assert score["expected_allowed"] and score["action_allowed"]
    assert not score["action_match"] and not score["actor_match"] and not score["approval_ok"]
    assert score["asset_match"]


def test_action_audit_preserves_abstention_and_missing_response_distinction():
    ref = {**verdict([event(1)], "none"), "attack_type": "insufficient_evidence", "requires_human_approval": True}
    assert action_audit(ref, ref, {})["correct_abstention"]
    assert "correct_abstention" not in action_audit(ref, None, {})
