"""验证资产和访客共同限定动作范围，入口拒绝与执行器动作须能独立追溯。"""

import json
import secrets
from datetime import UTC, datetime, timedelta

import pytest

from operations import lab_target
from operations import response_executor as rx
from scripts.ops import lab_target_post_check as checks
from scripts.ops import stream_ingest, stream_watch, verify_asset_scope


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("SECLOG_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("LAB_TARGET_REQUIRE_ASSET", "1")
    for key in ("SECLOG_RESPONSE_DB", "SECLOG_CONFIG_DIR", "SECLOG_OPA_BINARY"):
        monkeypatch.delenv(key, raising=False)
    rx.reset_cache()
    yield
    rx.reset_cache()


def test_real_http_isolated_by_asset_and_approval():
    report = verify_asset_scope.exercise()
    assert report["wrong_asset_rejected"]
    assert [item["status"] for item in report["actions"]] == [429, 403]
    assert all(item["neighbor"] == item["control"] == 200 for item in report["actions"])
    assert report["request_guard"]["notifications"] == 1


def test_wrong_role_and_unknown_asset_cannot_enter_ledger():
    for asset in ("db-core-01", "unknown", "another-web"):
        result = rx.evaluate_action("rate_limit", "web", "192.0.2.27", evidence_log_ids=["E"], asset_id=asset)
        assert result["status"] == rx.BLOCKED
    assert not rx.list_actions()


def test_target_requires_bound_asset():
    action = {"lifecycle": rx.EXECUTED, "action": "rate_limit", "target": "192.0.2.27", "target_type": "web"}
    for wrong in ({}, {"asset_id": "other"}, {"asset_id": "web-prod-01", "target_type": "host"}):
        status = lab_target.resolve_decision(action["target"], actions=[{**action, **wrong}])
        assert status.status == 200


def test_wrong_receipt_does_not_prove_effect(tmp_path):
    now = datetime.now(UTC).replace(microsecond=0)
    asset = "web-prod-01"
    target = "192.0.2.27"
    result = rx.evaluate_action("rate_limit", "web", target, evidence_log_ids=["L1"], now=now, asset_id=asset)
    log = tmp_path / "access.log"
    row = {"time_iso8601": (now + timedelta(seconds=1)).isoformat(), "remote_addr": target,
           "request": "GET / HTTP/1.1", "asset_id": asset, "status": 429, "action_id": result["action_id"]}
    for change in ({"action_id": "other"}, {"guard_id": "request-only"}, {"asset_id": "other"}, {"action_id": ""}):
        log.write_text(json.dumps({**row, **change}), encoding="utf-8")
        receipt = checks.run_target_post_check(result["action_id"], log_path=log, now=now + timedelta(seconds=3))
        assert receipt["blocked_retries"] == 0 and not receipt["passed"]
    with pytest.raises(ValueError, match="资产不一致"):
        checks.run_target_post_check(result["action_id"], asset_id="other", log_path=log)


@pytest.mark.parametrize(("scenario", "expected", "reason"), [
    ("ok", True, None), ("independent_guard", True, None),
    ("miss", False, "target_unblocked"), ("denied", False, "control_denied"),
    ("bad_guard", False, "control_denied"), ("server", False, "control_server_error"),
    ("wrong_id", None, "unmatched_rejection"), ("no_target", None, "missing_target_receipt"),
    ("missing_status", None, "unmatched_rejection"),
    *[(change, None, "missing_control_receipt") for change in
      ("wrong_path", "wrong_method", "wrong_port", "missing_port", "unknown_port", "foreign", "no_control")],
])
def test_receipt_distinguishes_missing_proof_from_observed_failures(tmp_path, monkeypatch, scenario, expected, reason):
    from api import review_console as console

    case = "INV-STREAM-" + "a" * 18
    token = secrets.token_urlsafe(32)
    log = tmp_path / "visits.log"
    for name, value in {
        "SECLOG_RESPONSE_MODE": "enforced", "SECLOG_RESPONSE_AUTH_MODE": "token",
        "SECLOG_RESPONSE_SUBMIT_TOKEN": token, "LAB_TARGET_ACCESS_LOG": str(log),
        "SECLOG_RESPONSE_APPROVAL_TOKENS_JSON": json.dumps({"test": secrets.token_urlsafe(32)}),
        "LAB_TARGET_ASSET_ID": "web-prod-01",
    }.items():
        monkeypatch.setenv(name, value)
    start = datetime.now(UTC).replace(microsecond=0) - timedelta(seconds=10)
    result = rx.evaluate_action("rate_limit", "web", "192.0.2.27", case_id=case, evidence_log_ids=["L1"],
                                now=start, asset_id="web-prod-01", authenticated=True)
    action = result["action_id"]
    target = {"time_iso8601": (start + timedelta(seconds=1)).isoformat(), "remote_addr": "192.0.2.27",
              "request": "GET /reports HTTP/1.1", "asset_id": "web-prod-01", "server_port": 8080,
              "status": 429, "action_id": action}
    control = {**target, "remote_addr": "192.0.2.28", "status": 200, "action_id": ""}
    rows = [target, control]
    if scenario == "miss":
        target.update(status=200, action_id="")
    if scenario == "denied":
        control.update(status=429)
    if scenario == "server":
        control.update(status=503)
    if scenario in {"independent_guard", "bad_guard"}:
        rows.append({**control, "status": 403, "guard_id": "GUARD-" + "b" * 18 if scenario == "independent_guard" else "bad"})
    if scenario == "wrong_id":
        target.update(action_id="another")
    if scenario == "missing_status":
        target.pop("status")
    if scenario == "wrong_path":
        control.update(request="GET /other HTTP/1.1")
    if scenario == "wrong_method":
        control.update(request="POST /reports HTTP/1.1")
    if scenario == "wrong_port":
        control.update(server_port=8090)
    if scenario == "missing_port":
        control.pop("server_port")
    if scenario == "unknown_port":
        control.update(server_port=-1)
        target.update(server_port=-1)
    if scenario == "foreign":
        control.update(action_id="another")
    if scenario == "no_target":
        rows.remove(target)
    if scenario == "no_control":
        rows.remove(control)
    log.write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
    receipt = console.response_receipt(console.ReceiptQuery(case_id=case, action_id=action),
                                       console.HTTPAuthorizationCredentials(scheme="Bearer", credentials=token))
    check = receipt["post_check"]
    assert check["passed"] is expected and check["reason"] == reason
    if expected:
        assert check["blocked"] == check["control_ok"] == 1
    if expected is None:
        assert check["control_ok"] == 0


def test_only_bound_lab_source_can_supply_guard_identifier(tmp_path):
    receipt = {
        "time_iso8601": datetime.now(UTC).isoformat(), "remote_addr": "192.0.2.27", "request": "GET / HTTP/1.1",
        "status": 403, "asset_id": "web-prod-01", "guard_id": "GUARD-" + "a" * 18, "guard_rule": "path",
    }
    event = {"fields": {"asset_id": "web-prod-01", "asset_ip": "10.0.0.15"},
             "log": {"file": {"path": "/logs/access.log"}, "offset": 0}, "message": json.dumps(receipt)}
    assert not stream_ingest.parse_event(event)["row"]["payload_summary"]
    event["log"]["file"]["path"] = "/lab/access.log"
    row = {**stream_ingest.parse_event(event)["row"], "log_id": "LOG-20261222-0100"}
    stream_watch.queue.initialize(tmp_path)
    assert not stream_watch.record_gate_decisions(tmp_path, [row, row])
    with stream_watch.queue.connect(tmp_path) as db:
        item, = db.execute("SELECT case_id, evidence FROM investigations").fetchall()
        assert item["case_id"] == receipt["guard_id"]
        assert json.loads(item["evidence"]) == [row["log_id"]]
    for change in ({"guard_id": "untrusted"}, {"asset_id": "other"}, {"action_id": "other"}, {"guard_rule": "unknown"}):
        with pytest.raises(ValueError):
            stream_ingest.parse_event({**event, "message": json.dumps({**receipt, **change})})
