"""用独立台账验证封禁去重、审批时长约束、审核身份和重启后恢复。"""

import json
import os
import secrets
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import uuid4

import pytest

from api.evidence_check import registry
from operations import approval_ledger
from operations import response_executor as executor
from scripts.ops import stream_response, stream_watch
from src import investigation_scope


@pytest.fixture
def order(tmp_path, monkeypatch):
    for key in ("SECLOG_OPA_BINARY", "SECLOG_RESPONSE_DB", "SECLOG_STREAM_CONTROL_IP", "SECLOG_SHARED_SOURCES"):
        monkeypatch.delenv(key, raising=False)
    for key, value in {
        "SECLOG_STATE_DIR": str(tmp_path / "audit"), "SECLOG_RESPONSE_MODE": "enforced",
        "SECLOG_RESPONSE_OUTBOX": "sqlite", "SECLOG_RESPONSE_AUTH_MODE": "token",
        "SECLOG_RESPONSE_SUBMIT_TOKEN": secrets.token_hex(24), "SECLOG_STREAM_RESPONSE_ASSET": "web-prod-01",
        "SECLOG_RESPONSE_APPROVAL_TOKENS_JSON": json.dumps({"fixture": secrets.token_hex(24)}),
        "SECLOG_SCOPE_DATABASE": str(tmp_path / "scope.sqlite3"),
    }.items():
        monkeypatch.setenv(key, value)
    return {
        "case_id": "INV-STREAM-" + uuid4().hex[:18], "asset_id": "web-prod-01", "target_type": "web",
        "target_ip": "127.0.0.4", "evidence_log_ids": ["LOG-20261227-4001", "LOG-20261227-4002"],
        "action": "block_ip_short_term", "authenticated": True, "request_ref": uuid4().hex,
    }


def another(order, **fields):
    return {**order, "case_id": "INV-STREAM-" + uuid4().hex[:18], "request_ref": uuid4().hex, **fields}


def approve(result, **changes):
    pending = executor.get_pending(result["approval_id"])
    body = {k: pending[k] for k in ("case_id", "asset_id", "target_ip", "action", "evidence_log_ids")}
    body.update(expected_effect="仅限制测试来源", rollback_plan="核对回访后解除", **changes)
    return executor.approve(result["approval_id"], body, "reviewer", authenticated=True)


def test_parallel_different_references_and_block_durations_have_one_order(order):
    barrier = Barrier(8)
    refs = order["evidence_log_ids"]

    def submit(i):
        action = "block_ip" if i % 2 else "block_ip_short_term"
        body = another(order, action=action, evidence_log_ids=refs if i % 3 else [*refs[::-1], refs[0]])
        barrier.wait(timeout=5)
        return executor.evaluate_action(**body)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(submit, range(8)))
    accepted, = [r for r in results if r["status"] == executor.PENDING_APPROVAL]
    assert [r["policy_reason"] for r in results].count("BLOCKED_BY_POLICY:duplicate_pending_block") == 7
    assert all("approval_id" not in r for r in results if r["status"] == executor.BLOCKED)
    pending, = executor.list_pending()
    decision = approve(accepted, duration_minutes=5)
    duplicate = executor.evaluate_action(**another(order, evidence_log_ids=refs[:1]))
    assert duplicate["policy_reason"] == "BLOCKED_BY_POLICY:duplicate_active_block"
    assert not executor.list_pending() and len(executor.list_actions()) == 1
    executor.revoke_action(decision["action_id"], case_id=pending["case_id"], reviewer="reviewer", reason="恢复测试")
    assert [r["lifecycle"] for r in executor.list_actions()] == [executor.REVOKED]


def test_new_evidence_asset_or_target_keeps_separate_approval(order):
    a, b = order["evidence_log_ids"]
    for body in (another(order, evidence_log_ids=[a]), another(order, evidence_log_ids=[b]),
                 another(order), another(order, asset_id="nas-host-01", target_type="host"),
                 another(order, target_ip="127.0.0.9")):
        assert executor.evaluate_action(**body)["status"] == executor.PENDING_APPROVAL
    assert len(executor.list_pending()) == 5
    assert not executor.list_actions()


@pytest.mark.parametrize("state", ["rejected", "expired", "revoked", "elapsed"])
def test_inactive_orders_do_not_block_new_investigations(order, state):
    now = datetime.now(UTC).replace(microsecond=0)
    first = executor.evaluate_action(**order, now=now)
    if state == "rejected":
        executor.reject(first["approval_id"], "reviewer", reason="重新核对")
    elif state in {"elapsed", "revoked"}:
        act = approve(first, duration_minutes=3)
        if state == "revoked":
            executor.revoke_action(act["action_id"], case_id=order["case_id"], reviewer="reviewer", reason="解除")
        else:
            now += timedelta(minutes=5)
    else:
        now += timedelta(hours=1)
    assert executor.evaluate_action(**another(order), now=now)["status"] == executor.PENDING_APPROVAL


def test_policy_recheck_does_not_extend_duration(order, monkeypatch):
    initial = executor.evaluate_action(**order)
    config = deepcopy(executor._load_cached())
    monkeypatch.setattr(executor, "_load_cached", lambda: config)
    rule = config["actions"]["block_ip_short_term"]
    rule["max_duration_minutes"] = 480
    with pytest.raises(executor.ApprovalError, match="时长"):
        approve(initial, duration_minutes=241)
    assert approve(initial)["record"]["max_duration_minutes"] == 240
    second = executor.evaluate_action(**another(order, target_ip="127.0.0.13"))
    rule["max_duration_minutes"] = 30
    assert approve(second)["record"]["max_duration_minutes"] == 30
    assert executor.get_pending(second["approval_id"])["duration_minutes"] == 30


def test_approve_rechecks_older_pending_order_before_side_effect(order):
    short = executor.evaluate_action(**order)
    larger = executor.evaluate_action(**another(order, evidence_log_ids=[*order["evidence_log_ids"], "LOG-20261227-4003"]))
    approve(larger)
    with pytest.raises(executor.ApprovalError, match="不能重复执行"):
        approve(short)
    assert len(executor.list_actions()) == 1


def test_recovered_approval_keeps_duration_and_prevents_duplicate(order, monkeypatch):
    pending = executor.evaluate_action(**order, block_basis=order["evidence_log_ids"][:1])

    def interrupt(*args, **kwargs):
        raise RuntimeError("interrupted")

    with monkeypatch.context() as scoped:
        scoped.setattr(approval_ledger, "track", interrupt)
        with pytest.raises(RuntimeError, match="interrupted"):
            approve(pending, duration_minutes=4)
    recovered = executor.get_pending(pending["approval_id"])
    assert recovered["status"] == executor.APPROVED and recovered["duration_minutes"] == 4
    assert recovered["block_basis"] == order["evidence_log_ids"][:1]
    assert executor.evaluate_action(**another(order), block_basis=recovered["block_basis"])["status"] == executor.BLOCKED
    assert len(executor.read_enforcement_records()) == 1


def bind_case(order, anchor):
    now = datetime.now(UTC)
    investigation_scope.bind({
        "run_mode": "evaluation", "case_id": order["case_id"], "asset_id": order["asset_id"],
        "src_ip": order["target_ip"], "evidence_log_ids": [anchor],
        "time_start": (now - timedelta(minutes=1)).isoformat(), "time_end": (now + timedelta(minutes=1)).isoformat(),
    })
    refs = order["evidence_log_ids"]
    registry.register(refs, case_id=order["case_id"], query_params={"data_source": "clickhouse"},
                      facts={k: (order["asset_id"], (order["target_ip"], "10.0.0.15"), None) for k in refs},
                      scope_anchors=set(refs), stream_ids=set(refs))


def send(client, order):
    body = {k: v for k, v in order.items() if k not in {"target_type", "authenticated"}}
    return client.post("/tools/request_response", json={**body, "reason": "核对同一批入站请求"},
                       headers={"Authorization": "Bearer " + os.environ["SECLOG_RESPONSE_SUBMIT_TOKEN"]}).json()


@pytest.mark.parametrize(("identity", "followup_action"), [
    ({}, "block_ip_short_term"),
    ({"user": "fixture-user", "session_id": "fixture-visit"}, "block_ip"),
])
def test_export_review_keeps_original_approval_and_freshness_window(order, client, identity, followup_action):
    now = datetime.now(UTC).replace(microsecond=0)
    marker = "SQL 语句结构"
    initial = {"log_id": order["evidence_log_ids"][0], "trace_id": "STREAM-" + "a" * 24,
               "asset_id": order["asset_id"], "src_ip": order["target_ip"], "dest_ip": "10.0.0.15", "dest_port": 443,
               "log_source": "nginx_access", "action_or_method": "GET", "uri_or_target": "/catalog", "status_code": 200,
               "timestamp": (now - timedelta(seconds=40)).isoformat(),
               "payload_summary": json.dumps({"web_v1": {"结构": [marker], "参数": [marker]}}), **identity}
    later = {**initial, "log_id": order["evidence_log_ids"][1], "trace_id": "STREAM-" + "b" * 24,
             "timestamp": now.isoformat(), "uri_or_target": "/reports/export", "bytes_out": 90000, "payload_summary": None}

    def request(rows):
        (seed, _), = stream_watch.cases(rows)
        investigation_scope.bind(seed)
        ids = [r["log_id"] for r in rows]
        registry.register(ids, case_id=seed["case_id"], query_params={"data_source": "dataset_replay"},
                          facts={k: (seed["asset_id"], (seed["src_ip"], initial["dest_ip"]), None) for k in ids},
                          scope_anchors=set(ids), stream_ids=set(ids))
        verdict = {"case_id": seed["case_id"], "attack_type": "SQL_Injection", "is_malicious": True,
                   "attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"], "evidence_log_ids": ids,
                   "requires_human_approval": True, "recommended_action": "block_ip"}
        body, reason = stream_response.proposal(seed, verdict, rows, now=now)
        assert body and not reason
        return seed, verdict, body

    first, _, first_body = request([initial])
    followup, verdict, next_body = request([initial, later])
    assert first["case_id"] != followup["case_id"] and followup["export_followup"]
    assert first["evidence_log_ids"] == followup["evidence_log_ids"] == [initial["log_id"]]
    assert first_body["action"] == "block_ip_short_term" and next_body["action"] == followup_action
    pending = send(client, first_body)
    assert pending["status"] == "approval_required"
    assert send(client, next_body)["policy_reason"] == "BLOCKED_BY_POLICY:duplicate_pending_block"
    original, = executor.list_pending()
    assert original["requested_duration_minutes"] == 240
    approve(pending, duration_minutes=5)
    assert send(client, next_body)["policy_reason"] == "BLOCKED_BY_POLICY:duplicate_active_block"
    assert stream_response.proposal(followup, verdict, [initial, later], now=now + timedelta(seconds=270)) == (
        None, "stale",
    )


def test_approval_uses_registered_anchors_and_enforces_selected_duration(order, client):
    first, context = order["evidence_log_ids"]
    bind_case(order, first)
    response = send(client, order)
    assert response["status"] == "approval_required"
    second = another(order, action="block_ip", evidence_log_ids=["LOG-20261227-5555", first])
    bind_case(second, first)
    denied = send(client, second)
    assert denied["policy_reason"] == "BLOCKED_BY_POLICY:duplicate_pending_block"
    assert not denied.get("approval_id") and response["approval_id"] not in str(denied)
    unbound = another(order, evidence_log_ids=[context])
    bind_case(unbound, first)
    assert send(client, unbound)["policy_reason"] == "BLOCKED_BY_POLICY:missing_block_basis"
    token = json.loads(os.environ["SECLOG_RESPONSE_APPROVAL_TOKENS_JSON"])["fixture"]
    headers = {"Authorization": "Bearer " + token}
    pending, = client.get("/review/state", headers=headers).json()["pending"]
    assert pending["requested_duration_minutes"] == 240 and pending["block_basis"] == [first]
    assert pending["evidence_log_ids"] == [first, context]
    body = {"case_id": order["case_id"], "approval_id": response["approval_id"], "decision": "approve",
            "reason": "测试受控审批", "expected_effect": "仅阻止测试来源", "rollback_plan": "到期解除"}
    for value in (True, 0, -1, 1.1, "15", 241):
        assert client.post("/tools/approve_response", json={**body, "duration_minutes": value}, headers=headers).status_code == 422
    assert not executor.list_actions()
    result = client.post("/tools/approve_response", json={**body, "duration_minutes": 5}, headers=headers).json()
    assert result["executed"] and result["status"] == "executed"
    item, = executor.list_actions()
    assert datetime.fromisoformat(item["expires_at"]) - datetime.fromisoformat(item["executed_at"]) == timedelta(minutes=5)
    third = another(order, evidence_log_ids=[first])
    bind_case(third, first)
    assert send(client, third)["policy_reason"] == "BLOCKED_BY_POLICY:duplicate_active_block"


@pytest.mark.parametrize("label", ["duplicate_pending_block", "duplicate_active_block"])
def test_duplicate_preserves_verdict_but_cannot_create_memory(order, label, tmp_path, monkeypatch):
    root = tmp_path / "patrol"
    root.mkdir()
    stream_watch.queue.initialize(root)
    monkeypatch.delenv("SECLOG_SCOPE_DATABASE")
    now = datetime.now(UTC).replace(microsecond=0)
    rows = [{
        "log_id": f"LOG-20261227-5{i:03d}", "trace_id": f"STREAM-{i:024x}", "asset_id": order["asset_id"],
        "src_ip": order["target_ip"], "dest_ip": "10.0.0.15", "log_source": "nginx_access",
        "status_code": 404, "uri_or_target": f"/fictional/{i}", "action_or_method": "GET",
        "timestamp": (now - timedelta(seconds=i)).isoformat(),
    } for i in range(5)]
    seed, _ = next(stream_watch.cases(rows))
    result = {"case_id": seed["case_id"], "victim_asset": seed["asset_id"], "attacker_ip": seed["src_ip"],
              "attack_type": "Scan", "risk_level": "HIGH", "is_malicious": True, "requires_human_approval": True,
              "recommended_action": "block_ip_short_term", "evidence_log_ids": seed["evidence_log_ids"],
              "attack_chain_summary": "同一来源短时间请求不同路径。", "unknown_items": "检查扫描授权。"}

    def tools(name, *args, **kwargs):
        if name == "verify_results":
            return {"verified": True}
        assert name == "request_response"
        return {"status": "blocked_by_policy", "policy_reason": "BLOCKED_BY_POLICY:" + label}

    monkeypatch.setattr(stream_response, "call_api", tools)
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": result})
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: pytest.fail("重复申请不能触发学习"))
    r = stream_watch._run(seed, rows, {}, root, None)
    assert r["disposition"]["status"] == label and not r.get("candidate") and not r.get("action")
    assert json.loads((root / seed["case_id"] / "hengnao.json").read_text("utf-8")) == result
