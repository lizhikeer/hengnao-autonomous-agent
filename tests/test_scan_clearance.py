"""用独立查询和临时台账复核扫描任务。覆盖撤销授权、引用缺失、状态恢复和通知。"""

import json
from datetime import UTC, datetime, timedelta

import pytest
import yaml

from scripts.ops import (
    patrol_queue,
    stream_investigation,
    stream_response,
    stream_watch,
)


@pytest.fixture
def scan(tmp_path, monkeypatch):
    start = datetime(2026, 11, 5, 6, 1, tzinfo=UTC)
    rows = [{
        "log_id": f"LOG-20261105-{i:04d}", "trace_id": f"STREAM-{i:024x}",
        "timestamp": (start + timedelta(seconds=i)).isoformat(), "asset_id": "web-prod-01",
        "src_ip": "192.0.2.25", "dest_ip": "10.0.0.15", "dest_port": 443,
        "log_source": "nginx_access", "action_or_method": "GET", "status_code": 404,
        "uri_or_target": f"/fixture/{i}", "user_agent": "Nessus",
    } for i in range(5)]
    ids = [r["log_id"] for r in rows]
    seed = {"case_id": "INV-STREAM-" + "d" * 18, "asset_id": rows[0]["asset_id"], "src_ip": rows[0]["src_ip"],
            "time_start": start.isoformat(), "time_end": (start + timedelta(minutes=2)).isoformat(),
            "evidence_log_ids": ids, "run_mode": "evaluation"}
    verdict = {
        "case_id": seed["case_id"], "attack_type": "none", "risk_level": "LOW", "is_malicious": False,
        "attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"], "evidence_log_ids": ids,
        "recommended_action": "none", "requires_human_approval": False,
        "attack_chain_summary": "授权探测。", "unknown_items": "仅覆盖该时段。",
    }
    window = {"asset_id": seed["asset_id"], "authorized_src_ips": [seed["src_ip"]],
              "allowed_actions": ["vuln_scan"], "days": ["thu"], "start": "14:00", "end": "14:30",
              "never_exempt": ["malicious_upload", "webshell_access"]}
    policy = tmp_path / "maintenance-windows.yaml"
    policy.write_text(yaml.safe_dump({"timezone": "Asia/Shanghai", "windows": [window]}), encoding="utf-8")
    monkeypatch.setattr(stream_response.response_executor, "config_path", lambda: tmp_path)
    monkeypatch.setenv("SECLOG_SCOPE_DATABASE", str(tmp_path / "scopes.sqlite3"))
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(tmp_path / "investigations.sqlite3"))
    monkeypatch.delenv("SECLOG_LATE_REVIEW", raising=False)
    patrol_queue.initialize(tmp_path)

    def api(tool, args, **kwargs):
        if tool == "get_context":
            return {"meta": {"total": 1}, "asset_context": {
                "role": "web", "asset_id": seed["asset_id"], "ip": rows[0]["dest_ip"],
                "timezone": "Asia/Shanghai", "maintenance_windows": [window], "in_maintenance_window": True,
            }}
        if tool == "query_logs":
            return {"meta": {"data_source": "clickhouse", "total": len(rows)}, "items": rows}
        if tool == "search_knowledge":
            return {"meta": {"total": 1, "retrieval_mode": "hybrid", "degraded": False},
                    "items": [{"card_id": "KB-TEST", "version": 1}]}
        assert tool == "verify_results"
        return {"verified": True}

    monkeypatch.setattr(stream_response, "call_api", api)
    monkeypatch.setattr(stream_response, "submit", lambda *_: pytest.fail("不能提交动作"))
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: pytest.fail("不能写入记忆"))
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    return seed, rows, verdict, policy


@pytest.mark.parametrize("patrol", [True, False])
@pytest.mark.parametrize("change", [
    "intact", "missing_reference", "revoked", "window_changed", "bad_config", "changed_request",
    "different_case", "partial_local", "manual", "high_risk", "unverified", "failed_query", "extra_row",
])
def test_scan_requires_consistent_queries_and_current_authorization(tmp_path, scan, patrol, change):
    seed, rows, verdict, policy = scan
    if patrol:
        seed["patrol"] = True
    patrol_queue.register(tmp_path, {"case_id": seed["case_id"], "source": seed["src_ip"], "diagnosis": "unknown"},
                          rows, job={"input": seed, "phase": "running", "attempts": 1})
    local = stream_investigation.examine(seed, rows)
    assert local.get("scan_key") and local["diagnosis"] == "none"
    if change == "missing_reference":
        verdict["evidence_log_ids"] = verdict["evidence_log_ids"][:-1]
    elif change == "revoked":
        policy.write_text("windows: []", encoding="utf-8")
    elif change == "window_changed":
        policy.write_text(policy.read_text(encoding="utf-8").replace("14:30", "14:25"), encoding="utf-8")
    elif change == "bad_config":
        policy.write_text("bad: [", encoding="utf-8")
    elif change == "changed_request":
        rows[0]["uri_or_target"] = "/changed"
    elif change == "different_case":
        local["case_id"] = seed["case_id"]
    elif change == "partial_local":
        local["evidence_log_ids"] = local["evidence_log_ids"][:-1]
    elif change == "manual":
        verdict["requires_human_approval"] = True
    elif change == "high_risk":
        verdict["risk_level"] = "HIGH"
    elif change == "unverified":
        local["verified"] = False
    elif change == "failed_query":
        local["failures"] = ["query_logs"]
    elif change == "extra_row":
        rows.append({**rows[0], "log_id": "LOG-20261105-0300"})
    record = stream_watch._run(seed, rows, {}, tmp_path, None, previous_review=local, queued_guard={})
    stream_watch._finish(tmp_path, seed["case_id"], record)
    saved = json.loads((tmp_path / (seed["case_id"] + ".json")).read_text(encoding="utf-8"))
    with patrol_queue.connect(tmp_path) as db:
        events = [tuple(r) for r in db.execute("SELECT event,status FROM notifications ORDER BY rowid")]
    assert saved["result"] == verdict
    assert not any(saved.get(k) for k in ("candidate", "approval_id", "action"))
    if change == "intact":
        assert saved["status"] == "patrol_clear" and saved["diagnosis_source"] == "authorized_scan"
        assert saved["disposition"]["status"] == "no_action"
        assert events == ([] if patrol else [("alert", "cancelled")])
    else:
        assert saved["status"] == "needs_review" and saved["disposition"]["status"] == "manual_only"
        assert events == ([] if patrol else [("alert", "queued")]) + [("needs_review", "queued")]


@pytest.mark.parametrize("status", ["queued", "sending", "sent"])
def test_authorized_scan_does_not_change_attempted_notifications(tmp_path, scan, status):
    seed, rows, _, _ = scan
    local = stream_investigation.examine(seed, rows)
    record = stream_watch._run(seed, rows, {}, tmp_path, None, previous_review=local, queued_guard={})
    with patrol_queue.connect(tmp_path) as db:
        db.execute("UPDATE notifications SET status=?,attempts=1 WHERE event='alert'", (status,))
    stream_watch._finish(tmp_path, seed["case_id"], record)
    assert record["diagnosis_source"] == "authorized_scan"
    with patrol_queue.connect(tmp_path) as db:
        assert [r[0] for r in db.execute("SELECT status FROM notifications")] == [status]
