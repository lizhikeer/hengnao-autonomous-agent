"""将画布补丁应用到归档的原节点，验证探测判定、授权覆盖和限速建议。"""

import runpy
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
NODE = Path("design/hengnao_workflows/platform_nodes/v3_code_evidence_review.py")
BASE = "3453cc03397d77f869d3b1a8f33f38ab6cc5419e"
SOURCE = "192.0.2.78"


@pytest.fixture(scope="module")
def scanner(tmp_path_factory):
    # 当前分支只维护平台差异，避免复制整份历史节点或依赖在线服务。
    git = shutil.which("git")
    if not git:
        pytest.skip("验证平台补丁需要 Git")
    blob = subprocess.run([git, "show", f"{BASE}:{NODE.as_posix()}"], cwd=ROOT, capture_output=True, check=False)
    if blob.returncode:
        pytest.skip(f"浅克隆未包含恒脑节点基线 {BASE}")
    work = tmp_path_factory.mktemp("scanner")
    target = work / NODE
    target.parent.mkdir(parents=True)
    target.write_bytes(blob.stdout)
    subprocess.run([git, "apply", str(ROOT / NODE.with_suffix(".patch"))], cwd=work, check=True)
    module = runpy.run_path(str(target))
    return module["_scanner"]


@pytest.mark.parametrize(("kind", "action", "expected"), [
    ("insufficient_evidence", "none", True), ("Scan", "rate_limit", False), ("none", "none", False),
    ("SQL_Injection", "block_ip_short_term", True), ("XSS", "block_ip", True),
])
def test_review_window_applies_approval_to_final_verdict(scanner, monkeypatch, kind, action, expected):
    module = scanner.__globals__
    seed = {"case_id": "test", "asset_id": "web", "src_ip": SOURCE}
    _, rows, _ = batch()
    result = {"case_id": "test", "victim_asset": "web", "attack_type": "none", "recommended_action": "none",
              "evidence_log_ids": [rows[0]["log_id"]], "requires_human_approval": False}
    final = {**result, "attack_type": kind, "recommended_action": action}

    def post(path, body):
        if path == "/tools/get_context":
            return {"asset_context": {"asset_id": "web"}, "meta": {
                "data_source": "asset_context", "mock": False, "backend_available": True}}
        assert path == "/tools/verify_results"
        assert body["results"] == {**final, "requires_human_approval": expected}
        return {"verified": True, "triage": body["results"]}

    monkeypatch.setitem(module, "_review", lambda *a: final)
    monkeypatch.setitem(module, "_post_json", post)
    response = module["_review_window"](seed, result, rows)
    assert response["result_key"] == {**final, "requires_human_approval": expected}
    assert final["requires_human_approval"] is False


def batch(*, weekday=7, times=(0, 4, 9, 15, 19), protected=True):
    start = datetime(2026, 11, weekday, 6, tzinfo=UTC)
    rows = [{
        "log_id": f"sample-{i}", "timestamp": (start + timedelta(seconds=t)).isoformat(),
        "src_ip": SOURCE, "dest_ip": "10.0.0.15", "dest_port": 443, "log_source": "nginx_access",
        "user_agent": "scanner", "uri_or_target": f"/fictional/{i}", "status_code": 404,
        "action_or_method": "GET",
    } for i, t in enumerate(times)]
    window = {"asset_id": "web", "authorized_src_ips": [SOURCE], "allowed_actions": ["vuln_scan", "probe"],
              "days": ["thu"], "start": "14:00", "end": "14:30", "never_exempt": ["malicious_upload"]}
    asset = {"asset_id": "web", "timezone": "Asia/Shanghai", "maintenance_windows": [window],
             "whitelisted": False, "whitelisted_ips": [SOURCE] if protected else []}
    result = {"attacker_ip": SOURCE, "victim_asset": "web", "attack_type": "Scan", "is_malicious": True,
              "recommended_action": "rate_limit", "requires_human_approval": False,
              "evidence_log_ids": [rows[0]["log_id"]]}
    return result, rows, asset


def test_outside_scan_is_an_alert_without_a_protected_address_action(scanner):
    result, rows, asset = batch()
    scanner(result, rows, asset)
    assert result["attack_type"] == "Scan" and result["is_malicious"] is True
    assert result["recommended_action"] == "none" and result["requires_human_approval"] is True
    assert set(result["evidence_log_ids"]) == {r["log_id"] for r in rows}


@pytest.mark.parametrize("change", [
    "within_rate_window", "too_slow", "other_port", "other_service", "same_path", "denied", "no_previous_action",
    "review_requested", "protected_asset", "missing_scope", "not_malicious", "missing_path",
])
def test_review_cannot_create_or_escalate_a_rate_request(scanner, change):
    result, rows, asset = batch(protected=False, times=(0, 4, 8, 12, 31 if change == "too_slow" else 30))
    if change == "other_port":
        rows[-1]["dest_port"] = 80
    if change == "other_service":
        rows[-1]["dest_ip"] = "10.0.0.16"
    if change == "same_path":
        rows[-1]["uri_or_target"] = rows[0]["uri_or_target"] + "?another=1"
    if change == "denied":
        rows[-1]["status_code"] = 403
    if change == "no_previous_action":
        result["recommended_action"] = "none"
    if change == "review_requested":
        result["requires_human_approval"] = True
    if change == "protected_asset":
        asset["whitelisted"] = True
    if change == "missing_scope":
        asset.pop("whitelisted_ips")
    if change == "not_malicious":
        result["is_malicious"] = False
    if change == "missing_path":
        rows[-1]["uri_or_target"] = None
    scanner(result, rows[::-1], asset)
    assert (result["recommended_action"] == "rate_limit") == (change == "within_rate_window")
    assert result["requires_human_approval"] == (change != "within_rate_window")


def test_inside_and_crossing_windows_preserve_distinct_dispositions(scanner):
    result, rows, asset = batch(weekday=5)
    scanner(result, rows, asset)
    assert not result["is_malicious"] and result["attack_type"] == result["recommended_action"] == "none"
    result, rows, asset = batch(weekday=5, times=(-1, 0, 1, 2, 3), protected=False)
    scanner(result, rows, asset)
    assert result["attack_type"] == "Scan" and result["recommended_action"] == "none"
    assert result["requires_human_approval"] is True
