"""验证恒脑等待、超时、拒收与服务重启时的独立本地告警及权限边界。"""

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest

from api import review_console
from scripts.ops import patrol_queue as queue
from scripts.ops import stream_investigation as local
from scripts.ops import stream_response, stream_watch


@pytest.fixture
def incident(tmp_path, monkeypatch):
    now = datetime.now(UTC).replace(microsecond=0)
    logs = [{
        "timestamp": (now - timedelta(seconds=i + 1)).isoformat(), "asset_id": "web-prod-01",
        "log_id": f"LOG-20261226-4{i:03d}", "trace_id": f"STREAM-{i:024x}", "src_ip": "192.0.2.74",
        "dest_ip": "10.0.0.15", "dest_port": 443, "status_code": 404, "log_source": "nginx_access",
        "action_or_method": "GET", "uri_or_target": f"/fictional/{i}",
    } for i in range(5)]
    seed = {
        "case_id": "INV-STREAM-" + "c" * 18, "asset_id": logs[0]["asset_id"], "src_ip": logs[0]["src_ip"],
        "time_start": (now - timedelta(minutes=10)).isoformat(), "time_end": now.isoformat(),
        "run_mode": "evaluation", "evidence_log_ids": [r["log_id"] for r in logs],
    }
    queue.initialize(tmp_path)
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(tmp_path / "investigations.sqlite3"))
    monkeypatch.setenv("SECLOG_SCOPE_DATABASE", str(tmp_path / "scope.sqlite3"))
    monkeypatch.delenv("SECLOG_LATE_REVIEW", raising=False)
    monkeypatch.setattr(stream_watch, "_early_check", lambda *_: (None, None))
    monkeypatch.setattr(stream_response, "submit", lambda *_a, **_k: pytest.fail("本地告警不能创建处置"))
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: pytest.fail("本地告警不能生成案例"))

    def api(name, args, **_):
        if name == "query_logs":
            return {"meta": {"data_source": "clickhouse", "total": len(logs)}, "items": logs}
        if name == "get_context":
            return {"asset_context": {"asset_id": seed["asset_id"], "role": "web", "ip": "10.0.0.15"}}
        if name == "search_knowledge":
            return {"meta": {"total": 1, "retrieval_mode": "hybrid", "degraded": False},
                    "items": [{"card_id": "KB-FIXTURE", "version": 1}]}
        assert name == "verify_results"
        return {"verified": True}

    monkeypatch.setattr(stream_response, "call_api", api)
    return seed, logs


def staged(root, seed, logs):
    queue.register(root, {"case_id": seed["case_id"], "source": seed["src_ip"], "diagnosis": "unknown"}, logs,
                   job={"input": seed, "attempts": 0, "lead": "distinct_probes", "phase": "ready"})


def test_urgent_review_visible_before_model_timeout(incident, tmp_path, monkeypatch):
    seed, logs = incident
    staged(tmp_path, seed, logs)
    release = threading.Event()
    monkeypatch.setattr(stream_watch, "LOCAL_REVIEW_DELAY", 60)

    def delay(*_):
        release.wait(6)
        return {"status": "failed", "error": "TimeoutError"}

    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", delay)
    with ThreadPoolExecutor(2) as pool:
        scheduler = stream_watch.Scheduler(pool)
        scheduler.dispatch(tmp_path, logs, {}, None)
        try:
            for _ in range(100):
                item, = review_console.investigations(stream=True)
                if item["local_alert"]:
                    break
                release.wait(0.025)
            assert item["state"] == "investigating" and item["phase"] == "running"
            assert item["local_alert"] == {"diagnosis": "Scan", "risk": "MEDIUM", "log_ids": seed["evidence_log_ids"]}
            assert not item["registry_verified"] and not item["candidate"]
        finally:
            release.set()
        scheduler.running[seed["case_id"]].result(timeout=6)
        scheduler.collect(tmp_path)
    final, = review_console.investigations(stream=True)
    assert final["diagnosis"] == "Scan" and final["diagnosis_source"] == "local"
    assert not final["registry_verified"] and not final["model_diagnosis"]
    assert final["model_malicious"] is None
    assert final["disposition"] == "manual_only" and final["stream_error"] == "TimeoutError"


@pytest.mark.parametrize("change", [
    "source", "asset", "time", "case", "duplicate", "event", "reference", "trigger", "unverified",
    "failure", "unavailable", "mismatch", "registry", "severity", "type", "profile",
])
def test_reused_evidence_requires_original_scope_and_content(incident, change):
    seed, logs = incident
    review = local.examine(seed, logs)
    assert local.current_alert(seed, review, logs[::-1])["diagnosis"] == "Scan"
    if change == "source":
        logs[0]["src_ip"] = "192.0.2.88"
    elif change == "asset":
        seed["asset_id"] = "other"
    elif change == "time":
        seed["time_start"] = seed["time_end"]
    elif change == "case":
        seed["case_id"] = "INV-STREAM-" + "b" * 18
    elif change == "duplicate":
        logs.append(logs[0])
    elif change == "event":
        logs[2]["status_code"] = 200
    elif change == "reference":
        review["alert"]["log_ids"].pop()
    elif change == "trigger":
        seed["evidence_log_ids"] = ["other"]
    elif change == "unverified":
        review["verified"] = False
    elif change == "failure":
        review["failures"] = ["get_context"]
    elif change == "unavailable":
        review["retrieval"] = "degraded"
    elif change == "mismatch":
        review["evidence_gap"] = "unconfirmed_scan"
    elif change == "registry":
        review["case_id"] = seed["case_id"]
    elif change == "severity":
        review["alert"]["risk"] = "CRITICAL"
    elif change == "type":
        review["alert"]["diagnosis"] = "SQL_Injection"
    else:
        seed["profile_only"] = True
    assert local.current_alert(seed, review, logs) is None


@pytest.mark.parametrize(("reason", "category"), [
    ("未能解析唯一完整的结构化调查结果。", "ambiguous_output"),
    ("本案未取得可引用的日志证据。", "empty_citations"),
    ("本案未取得可引用的日志证据。另有未经核验的说明。", None),
])
def test_empty_receipt_reports_only_known_node_reasons(incident, tmp_path, monkeypatch, reason, category):
    seed, logs = incident
    review = local.examine(seed, logs)
    verdict = {
        "case_id": seed["case_id"], "is_malicious": False, "risk_level": "LOW", "recommended_action": "none",
        "attack_type": "insufficient_evidence", "attacker_ip": "unknown", "victim_asset": "unknown",
        "requires_human_approval": True, "evidence_log_ids": [], "attack_chain_summary": "待复核。",
        "unknown_items": reason,
    }
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    record = stream_watch._run(seed, logs, {}, tmp_path, None, previous_review=review, can_defer=True)
    assert record["error"] == "invalid_evidence" and record["evidence_gap"] == "empty_platform_result"
    assert record["platform_category"] == category and reason not in json.dumps(record, ensure_ascii=False)
    assert record["diagnosis_source"] == "local" and record["diagnosis"] == "Scan"
    assert not record["registry_verified"] and record["result"] is None
    assert record["disposition"]["status"] == "manual_only"


@pytest.mark.parametrize("kind", ["none", "insufficient_evidence", "contradiction", "invalid"])
def test_local_evidence_cannot_become_cloud_receipt(incident, tmp_path, monkeypatch, kind):
    seed, logs = incident
    review = local.examine(seed, logs)
    verdict = {
        "case_id": seed["case_id"], "is_malicious": False, "risk_level": "LOW", "recommended_action": "none",
        "attack_type": kind if kind != "invalid" else "none", "attacker_ip": seed["src_ip"],
        "victim_asset": seed["asset_id"], "requires_human_approval": kind == "insufficient_evidence",
        "evidence_log_ids": [logs[0]["log_id"]] if kind != "invalid" else ["LOG-20261226-9999"],
        "attack_chain_summary": "未确认攻击。", "unknown_items": "尚需核对授权。",
    }
    if kind == "contradiction":
        verdict.update(attack_type="insufficient_evidence", is_malicious=True, requires_human_approval=True)
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    result = stream_watch._run(seed, logs, {}, tmp_path, None, previous_review=review, can_defer=True)
    if kind == "contradiction":
        assert result["error"] == "unverified_chain"
    assert result["diagnosis_source"] == "local" and result["diagnosis"] == "Scan"
    assert result["status"] == "needs_review" and result["disposition"]["status"] == "manual_only"
    assert not any(result.get(k) for k in ("action", "approval_id", "candidate", "correction_digest"))
    if kind == "invalid":
        assert not result["registry_verified"] and result["result"] is None
    else:
        assert result["registry_verified"] and result["result"] == verdict
        assert result["local_alert"]["log_ids"] != verdict["evidence_log_ids"]
        queue.register(tmp_path, {"case_id": seed["case_id"], "source": seed["src_ip"], "diagnosis": "unknown"},
                       logs, job={"phase": "running", "input": seed})
        stream_watch._finish(tmp_path, seed["case_id"], result)
        item, = review_console.investigations(stream=True)
        assert item["model_malicious"] is verdict["is_malicious"]
        assert item["model_diagnosis"] == verdict["attack_type"] and item["diagnosis"] == "Scan"


@pytest.mark.parametrize(("kind", "feature"), [
    ("XSS", "浏览器脚本或事件属性"), ("SQL_Injection", "SQL 语句结构"),
])
@pytest.mark.parametrize("change", ["shared", "other_request", "stale", "unverified", "other_kind"])
def test_missing_privilege_evidence_preserves_only_independent_request(
    incident, tmp_path, monkeypatch, kind, feature, change,
):
    seed, rows = incident
    del rows[2:]
    for row in rows:
        row.update(status_code=200, uri_or_target="/comment")
    rows[0].update(action_or_method="POST", payload_summary=json.dumps(
        {"web_v1": {"正文": [feature], "结构": [feature]}}, ensure_ascii=False, separators=(",", ":"),
    ))
    seed["evidence_log_ids"] = [r["log_id"] for r in rows]
    review = local.examine(seed, rows)
    assert local.current_alert(seed, review, rows)["diagnosis"] == kind
    cited = seed["evidence_log_ids"]
    if change == "other_request":
        cited = cited[1:]
    elif change == "stale":
        rows[0]["dest_port"] = 8443
    elif change == "unverified":
        review["verified"] = False
    elif change == "other_kind":
        kind = "XSS" if kind != "XSS" else "SQL_Injection"
    verdict = {
        "case_id": seed["case_id"], "is_malicious": True, "risk_level": "HIGH", "recommended_action": "block_ip",
        "attack_type": "Path_Traversal_Privilege_After_" + kind, "attacker_ip": seed["src_ip"],
        "victim_asset": seed["asset_id"], "requires_human_approval": True, "evidence_log_ids": cited,
        "attack_chain_summary": "请求后另有越权行为。", "unknown_items": "尚需核对授权。",
    }
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    record = stream_watch._run(seed, rows, {}, tmp_path, None, previous_review=review, can_defer=True)
    assert record["error"] == "unconfirmed_web_signal" and record["result"] == verdict
    assert record["disposition"]["status"] == "manual_only" and not record.get("candidate")
    timeline = record["stage_review"]
    assert "Path_Traversal_Privilege" in timeline["unsupported"] and "supported_primary" not in timeline
    if change == "shared":
        assert timeline["shared_request_ids"] == [rows[0]["log_id"]]
        assert record["diagnosis"] == kind and record["diagnosis_source"] == "local"
        assert not record.get("correction_digest")
    else:
        assert record["diagnosis"] == "insufficient_evidence" and "shared_request_ids" not in timeline


@pytest.mark.parametrize("change", [
    "unseen", "malformed", "unverified", "stale", "different_kind", "missing_reference",
    "known_endpoint", "different_service", "different_user", "missing_approval", "profile",
])
def test_unknown_model_source_can_only_preserve_a_verified_local_alert(incident, tmp_path, monkeypatch, change):
    seed, rows = incident
    marker = "SQL 语句结构"
    for row in rows[:2]:
        row.update(status_code=200, user="demo", uri_or_target="/catalog",
                   payload_summary=json.dumps({"web_v1": {"参数": [marker], "结构": [marker]}}))
    del rows[2:]
    if change == "different_service":
        rows[1]["dest_port"] = 8443
    if change == "different_user":
        rows[1]["user"] = "other"
    seed["evidence_log_ids"] = [r["log_id"] for r in rows]
    review = local.examine(seed, rows)
    assert local.current_alert(seed, review, rows)["diagnosis"] == "SQL_Injection"
    verdict = {
        "case_id": seed["case_id"], "attack_type": "SQL_Injection", "attacker_ip": "192.0.2.201",
        "victim_asset": seed["asset_id"], "is_malicious": True, "risk_level": "HIGH",
        "requires_human_approval": True, "recommended_action": "block_ip_short_term",
        "evidence_log_ids": list(seed["evidence_log_ids"]), "unknown_items": "来源待核实。",
        "attack_chain_summary": "两条异常请求。",
    }
    if change == "malformed":
        verdict["attacker_ip"] = "unresolved-source"
    if change == "unverified":
        review["verified"] = False
    if change == "stale":
        rows[1]["trace_id"] = "changed"
    if change == "different_kind":
        verdict["attack_type"] = "XSS"
    if change == "missing_reference":
        verdict["evidence_log_ids"].pop()
    if change == "known_endpoint":
        rows.append(dict(rows[0], src_ip=verdict["attacker_ip"], log_id="LOG-20261226-9801"))
    if change == "missing_approval":
        verdict.update(recommended_action="none", requires_human_approval=False)
    if change == "profile":
        seed["profile_only"] = True
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: pytest.fail("不能收录来源存疑的原判"))
    record = stream_watch._run(seed, rows, {}, tmp_path, None, previous_review=review, queued_guard={})
    assert record["error"] == "missing_web_evidence" and record["result"] == verdict
    assert record["status"] == "needs_review" and record["disposition"]["status"] == "manual_only"
    assert not any(record.get(k) for k in ("action", "approval_id", "candidate"))
    if change in {"unseen", "malformed"}:
        assert record["diagnosis"] == "SQL_Injection" and record["diagnosis_source"] == "local"
        assert set(record["stage_review"]["local_source_ids"]) == set(seed["evidence_log_ids"])
        assert not record.get("correction_digest")
    else:
        assert record["diagnosis"] == "insufficient_evidence" and "local_source_ids" not in record["stage_review"]


@pytest.mark.parametrize("change", ["shared", "stale", "unverified", "partial", "bookends", "one_endpoint"])
def test_unconfirmed_scan_preserves_only_independently_verified_stages(incident, tmp_path, monkeypatch, change):
    seed, rows = incident
    rows.reverse()
    for row in rows:
        row.update(status_code=401, action_or_method="POST", uri_or_target="/login", user="member")
    rows.append({**rows[-1], "log_id": "LOG-20261226-5001", "user": None, "status_code": 200,
                 "timestamp": seed["time_end"], "uri_or_target": "/catalog", "action_or_method": "GET",
                 "payload_summary": json.dumps({"web_v1": {"参数": ["SQL 语句结构"], "结构": ["SQL 语句结构"]}})})
    seed["time_end"] = (datetime.fromisoformat(seed["time_end"]) + timedelta(seconds=1)).isoformat()
    ids = seed["evidence_log_ids"] = [r["log_id"] for r in rows]
    review = local.examine(seed, rows)
    chain = "SQL_Injection_After_Brute_Force"
    assert local.current_alert(seed, review, rows)["diagnosis"] == chain
    if change == "stale":
        rows[0]["session_id"] = "changed"
    if change == "unverified":
        review["verified"] = False
    verdict = {
        "case_id": seed["case_id"], "is_malicious": True, "risk_level": "HIGH", "recommended_action": "block_ip",
        "attack_type": chain + "_After_Scan", "attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"],
        "requires_human_approval": True, "evidence_log_ids": ids[1:] if change == "partial" else ids,
        "attack_chain_summary": "登录失败后出现异常查询。", "unknown_items": "待核实前置探测。",
    }
    if change in {"bookends", "one_endpoint"}:
        verdict.update(attack_type=chain, evidence_log_ids=ids[:1] + (ids[-2:] if change == "bookends" else ids[-1:]))
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    record = stream_watch._run(seed, rows, {}, tmp_path, None, previous_review=review, can_defer=True)
    assert record["error"] == "unverified_chain" and record["result"] == verdict
    assert record["disposition"]["status"] == "manual_only" and record["status"] == "needs_review"
    assert not any(record.get(k) for k in ("action", "approval_id", "candidate", "correction_digest"))
    if change == "bookends":
        assert record["diagnosis_source"] == "joint_web_review" and record["diagnosis"] == chain
        assert record["stage_review"]["shared_chain_ids"] == verdict["evidence_log_ids"]
        assert record["stage_review"]["local_login_ids"] == ids[1:4]
        assert record["stage_review"]["unsupported"] == ["Brute_Force"]
    elif change == "shared":
        assert record["diagnosis_source"] == "joint_web_review" and record["diagnosis"] == chain
        assert record["stage_review"]["shared_chain_ids"] == ids
        assert record["stage_review"]["unsupported"] == ["Scan"]
    else:
        assert record["diagnosis"] == "SQL_Injection" and "shared_chain_ids" not in record["stage_review"]


@pytest.mark.parametrize("change", ["confirmed", "stale", "missing_citation", "other_visit"])
def test_unconfirmed_egress_keeps_only_the_verified_upload(incident, tmp_path, monkeypatch, change):
    seed, rows = incident
    del rows[2:]
    rows.reverse()
    rows[0].update(trace_id="historical", action_or_method="POST", uri_or_target="/submit",
                   payload_summary="filename=sample.jsp", status_code=200)
    rows[1].update(uri_or_target="/uploads/sample.jsp", status_code=200)
    ids = seed["evidence_log_ids"] = [r["log_id"] for r in rows]
    review = local.examine(seed, rows)
    assert local.current_alert(seed, review, rows)["diagnosis"] == "Malicious_Upload"
    if change == "stale":
        review["verified"] = False
    if change == "other_visit":
        rows[1]["uri_or_target"] = "/uploads/other.jsp"
    verdict = {
        "case_id": seed["case_id"], "is_malicious": True, "risk_level": "HIGH", "recommended_action": "block_ip",
        "attack_type": "C2_Exfiltration_After_Malicious_Upload", "attacker_ip": seed["src_ip"],
        "victim_asset": seed["asset_id"], "requires_human_approval": True,
        "evidence_log_ids": ids[:1] if change == "missing_citation" else ids,
        "attack_chain_summary": "上传后有外连。", "unknown_items": "外连对端待核实。",
    }
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    record = stream_watch._run(seed, rows, {}, tmp_path, None, previous_review=review, queued_guard={})
    assert record["error"] == "unconfirmed_remote_endpoint" and record["result"] == verdict
    assert record["status"] == "needs_review" and record["disposition"]["status"] == "manual_only"
    assert not any(record.get(k) for k in ("action", "approval_id", "candidate", "correction_digest"))
    if change == "confirmed":
        assert record["diagnosis"] == "Malicious_Upload" and record["diagnosis_source"] == "joint_web_review"
        assert set(record["stage_review"]["shared_chain_ids"]) == set(ids)
    else:
        assert record["diagnosis"] == "insufficient_evidence"


@pytest.mark.parametrize("evidence", ["independent", "missing", "unverified", "unrelated"])
def test_non_malicious_flag_cannot_authorize_a_named_attack(incident, tmp_path, monkeypatch, evidence):
    seed, rows = incident
    review = None if evidence == "missing" else local.examine(seed, rows)
    if evidence == "unverified":
        review["verified"] = False
    verdict = {
        "case_id": seed["case_id"], "is_malicious": False, "risk_level": "MEDIUM",
        "recommended_action": "rate_limit", "requires_human_approval": True,
        "attack_type": "Brute_Force" if evidence == "unrelated" else "Scan",
        "attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"],
        "evidence_log_ids": seed["evidence_log_ids"], "attack_chain_summary": "异常访问。", "unknown_items": "待核实。",
    }
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    result = stream_watch._run(seed, rows, {}, tmp_path, None, previous_review=review, queued_guard={})
    assert result["result"] == verdict and result["error"] == "contradictory_diagnosis"
    assert result["disposition"]["status"] == "manual_only" and result["policy_restriction"] == "no_attack_basis"
    assert not any(result.get(k) for k in ("action", "approval_id", "candidate", "correction_digest"))
    if evidence == "independent":
        assert result["diagnosis"] == "Scan" and result["diagnosis_source"] == "local"
    else:
        assert result["diagnosis"] == "insufficient_evidence"


def test_recovery_preserves_independent_alert_without_publishing(incident, tmp_path):
    seed, logs = incident
    review = local.examine(seed, logs)
    alert = local.current_alert(seed, review, logs)
    queue.register(tmp_path, {"case_id": seed["case_id"], "source": seed["src_ip"], "diagnosis": "unknown"}, logs,
                   job={"phase": "running", "input": seed, "local_alert": alert, "local_review": review})
    stream_watch.recover(tmp_path)
    item, = review_console.investigations(stream=True)
    assert item["stream_error"] == "interrupted" and item["diagnosis_source"] == "local"
    assert item["diagnosis"] == "Scan" and not item["candidate"] and not item["registry_verified"]
