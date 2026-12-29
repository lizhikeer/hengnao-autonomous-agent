"""Week 5 后端高优隐患清零与演前巡检回归测试（Issue #61）。

覆盖四类改动：
1. ``isolate_account`` 审批单按动作类型校验 ``target_user``（打通执行器 / enforced / simulation / 邮件模板）；
2. ``enforced`` 模式写端点 Bearer Token 鉴权开关（``SECLOG_RESPONSE_AUTH_MODE=off|token``）与 fail-closed；
3. ``scripts/ingest_clickhouse.py --verify-counts --trace-prefix`` 范围过滤；
4. ``scripts/ops/pre_demo_check.py`` 演前健康巡检与演练台账备份复原。
"""

from __future__ import annotations

import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from api import app as api_app
from api.evidence_check import registry
from api.schemas import RequestResponseRequest
from operations import email_notifier, response_executor as rx, response_step

REPO = Path(__file__).resolve().parents[1]
EVIDENCE = ["LOG-W5-0001", "LOG-W5-0002"]
ATTACKER_IP = "198.51.100.88"
CASE_ID = "CASE-W5-HARDENING"

SUBMIT_TOKEN = "w5-submit-token-at-least-24-chars-ok"
REVIEW_TOKEN = "w5-review-token-at-least-24-chars-ok"
ADMIN_TOKEN = "w5-admin-token-at-least-24-chars-ok1"


def _load_script(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, REPO / rel_path)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)
    return module


@pytest.fixture(autouse=True)
def _isolated_state(tmp_path, monkeypatch):
    monkeypatch.setenv("SECLOG_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("SECLOG_RESPONSE_DB", raising=False)
    monkeypatch.delenv("SECLOG_RESPONSE_AUTH_MODE", raising=False)
    monkeypatch.delenv("SECLOG_RESPONSE_SUBMIT_TOKEN", raising=False)
    monkeypatch.delenv("SECLOG_RESPONSE_APPROVAL_TOKENS_JSON", raising=False)
    monkeypatch.delenv("SECLOG_RESPONSE_ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("SMTP_USER", raising=False)
    monkeypatch.delenv("SMTP_PASS", raising=False)
    rx.reset_cache()
    rx.reset_pending()
    yield
    rx.reset_pending()
    rx.reset_cache()


# ---------------------------------------------------------------------------
# 1. isolate_account 审批单必填字段与全链路闭环
# ---------------------------------------------------------------------------
def test_isolate_account_approval_uses_target_user_without_target_ip():
    pending = rx.evaluate_action(
        "isolate_account",
        target_type="host",
        target_user="compromised_bob",
        evidence_log_ids=EVIDENCE,
        case_id=CASE_ID,
    )
    assert pending["status"] == rx.PENDING_APPROVAL
    stored = rx.get_pending(pending["approval_id"])
    assert stored is not None
    assert "target_user" in stored["required_fields"]
    assert "target_ip" not in stored["required_fields"]

    # 缺少 target_user 必须拒绝
    bad_missing = {
        "case_id": CASE_ID,
        "action": "isolate_account",
        "evidence_log_ids": list(EVIDENCE),
        "expected_effect": "阻断异常账号登录",
        "rollback_plan": "24 小时后自动解除或人工恢复",
    }
    with pytest.raises(rx.ApprovalError, match="target_user"):
        rx.approve(pending["approval_id"], bad_missing, "ops_zhang")

    # 目标账号不一致必须拒绝（防止批 A 执行 B）
    bad_mismatch = {**bad_missing, "target_user": "another_user"}
    with pytest.raises(rx.ApprovalError, match="不一致"):
        rx.approve(pending["approval_id"], bad_mismatch, "ops_zhang")

    # 正确审批单无需 target_ip，审批通过并落盘
    good = {**bad_missing, "target_user": "compromised_bob"}
    approved = rx.approve(pending["approval_id"], good, "ops_zhang")
    assert approved["status"] == rx.EXECUTED
    assert approved["record"]["target"] == "compromised_bob"
    assert approved["record"]["approved_by"] == "ops_zhang"


def test_isolate_account_enforced_http_end_to_end(monkeypatch):
    monkeypatch.setenv("SECLOG_RESPONSE_MODE", "enforced")
    registry.register(EVIDENCE, case_id=CASE_ID, query_params={"data_source": "dataset_replay"},
                      facts={k: ("web-prod-01", (ATTACKER_IP, "10.0.0.15"), "compromised_bob") for k in EVIDENCE})

    with TestClient(api_app.app) as client:
        submit_resp = client.post(
            "/tools/request_response",
            json={
                "case_id": CASE_ID,
                "action": "isolate_account",
                "target_user": "compromised_bob",
                "asset_id": "web-prod-01",
                "evidence_log_ids": EVIDENCE,
                "reason": "检测到被盗账号异地异常操作，申请隔离",
            },
        )
        assert submit_resp.status_code == 200
        body = submit_resp.json()
        assert body["status"] == "approval_required"
        approval_id = body["approval_id"]

        approve_resp = client.post(
            "/tools/approve_response",
            json={
                "approval_id": approval_id,
                "decision": "approve",
                "reviewer": "ops_zhang",
                "reason": "确认账号被盗，批准隔离",
                "expected_effect": "阻断 compromised_bob 会话",
                "rollback_plan": "到期自动恢复或人工解冻",
            },
        )
        assert approve_resp.status_code == 200
        assert approve_resp.json()["status"] == "executed"
        action_id = approve_resp.json()["action_id"]

        status_resp = client.get("/tools/response_status").json()
        matched = [item for item in status_resp["active"] if item["action_id"] == action_id]
        assert len(matched) == 1
        assert matched[0]["action"] == "isolate_account"
        assert matched[0]["target"] == "compromised_bob"


def test_isolate_account_simulation_http_end_to_end(monkeypatch):
    monkeypatch.setenv("SECLOG_RESPONSE_MODE", "simulation")
    monkeypatch.setenv("SECLOG_RESPONSE_SUBMIT_TOKEN", SUBMIT_TOKEN)
    monkeypatch.setenv("SECLOG_RESPONSE_APPROVAL_TOKENS_JSON", json.dumps({"sec_reviewer": REVIEW_TOKEN}))
    monkeypatch.setenv("SECLOG_DATA_SOURCE", "dataset_replay")

    with TestClient(api_app.app) as client:
        q = client.post(
            "/tools/query_logs",
            json={"case_id": "CASE-W5-SIM-ACCT", "trace_id": "CHAIN-CASE-01", "limit": 50},
        )
        assert q.status_code == 200
        row = next(
            item
            for item in q.json()["items"]
            if item.get("asset_id") == "web-prod-01"
            and item.get("user")
            and not str(item.get("user")).startswith("ops")
        )
        pending = client.post(
            "/tools/request_response",
            headers={"Authorization": f"Bearer {SUBMIT_TOKEN}"},
            json={
                "case_id": "CASE-W5-SIM-ACCT",
                "action": "isolate_account",
                "target_user": row["user"],
                "asset_id": row["asset_id"],
                "evidence_log_ids": [row["log_id"]],
                "reason": "simulation 模式下账号隔离审批验证",
            },
        )
        assert pending.status_code == 200
        pbody = pending.json()
        assert pbody["status"] == "approval_required"

        settled = client.post(
            "/tools/approve_response",
            headers={"Authorization": f"Bearer {REVIEW_TOKEN}"},
            json={
                "case_id": "CASE-W5-SIM-ACCT",
                "approval_id": pbody["approval_id"],
                "decision": "approve",
                "expected_effect": "隔离该账号模拟审计落盘",
                "rollback_plan": "到期自动恢复",
            },
        )
        assert settled.status_code == 200
        assert settled.json()["status"] == "EXECUTED"
        assert settled.json()["simulation"] is True


def test_response_step_and_email_template_support_isolate_account():
    req = response_step.DispositionRequest(
        case_id=CASE_ID,
        action="isolate_account",
        target_user="compromised_bob",
        target_type="host",
        evidence_log_ids=list(EVIDENCE),
    )
    pending = response_step.submit(req)
    assert pending.status == response_step.APPROVAL_REQUIRED
    order = req.approval_order("ops_zhang")
    assert order["target_user"] == "compromised_bob"

    receipt = response_step.resolve_approval(
        pending.approval_id, decision="approve", reviewed_by="ops_zhang", order=order
    )
    assert receipt.status == response_step.EXECUTED
    assert receipt.target == "compromised_bob"

    html_body = email_notifier.render_approval_request_html({**order, "approval_id": pending.approval_id})
    assert "target_user（目标账号）" in html_body
    assert "compromised_bob" in html_body


# ---------------------------------------------------------------------------
# 2. enforced 模式公网处置写端点 Bearer Token 鉴权
# ---------------------------------------------------------------------------
def test_enforced_auth_mode_invalid_or_missing_tokens_fail_closed(monkeypatch):
    monkeypatch.setenv("SECLOG_RESPONSE_MODE", "enforced")
    registry.register(EVIDENCE, case_id=CASE_ID, query_params={"data_source": "dataset_replay"})

    payload = {
        "case_id": CASE_ID,
        "action": "block_ip",
        "target_ip": ATTACKER_IP,
        "asset_id": "web-prod-01",
        "evidence_log_ids": EVIDENCE,
        "reason": "鉴权 fail-closed 测试",
    }
    with TestClient(api_app.app) as client:
        # 未知鉴权模式 → 503
        monkeypatch.setenv("SECLOG_RESPONSE_AUTH_MODE", "typo_mode")
        r = client.post("/tools/request_response", json=payload)
        assert r.status_code == 503
        assert r.json()["code"] == "auth_config_invalid"

        # token 模式但未配置凭据 → 503
        monkeypatch.setenv("SECLOG_RESPONSE_AUTH_MODE", "token")
        r = client.post("/tools/request_response", json=payload)
        assert r.status_code == 503
        assert r.json()["code"] == "auth_not_configured"

        # submit 与 approval 凭据碰撞 → 503（职责分离）
        monkeypatch.setenv("SECLOG_RESPONSE_SUBMIT_TOKEN", SUBMIT_TOKEN)
        monkeypatch.setenv("SECLOG_RESPONSE_APPROVAL_TOKENS_JSON", json.dumps({"ops_zhang": SUBMIT_TOKEN}))
        r = client.post("/tools/request_response", json=payload, headers={"Authorization": f"Bearer {SUBMIT_TOKEN}"})
        assert r.status_code == 503


def test_enforced_token_auth_separates_submit_approve_sweep_and_keeps_status_open(monkeypatch):
    monkeypatch.setenv("SECLOG_RESPONSE_MODE", "enforced")
    monkeypatch.setenv("SECLOG_RESPONSE_AUTH_MODE", "token")
    monkeypatch.setenv("SECLOG_RESPONSE_SUBMIT_TOKEN", SUBMIT_TOKEN)
    monkeypatch.setenv("SECLOG_RESPONSE_APPROVAL_TOKENS_JSON", json.dumps({"ops_zhang": REVIEW_TOKEN}))
    monkeypatch.setenv("SECLOG_RESPONSE_ADMIN_TOKEN", ADMIN_TOKEN)
    registry.register(EVIDENCE, case_id=CASE_ID, query_params={"data_source": "dataset_replay"},
                      facts={k: ("web-prod-01", (ATTACKER_IP, "10.0.0.15"), None) for k in EVIDENCE})

    submit_payload = {
        "case_id": CASE_ID,
        "action": "block_ip",
        "target_ip": ATTACKER_IP,
        "asset_id": "web-prod-01",
        "evidence_log_ids": EVIDENCE,
        "reason": "enforced token 模式全链路鉴权测试",
    }

    # 直接内部调用（例如 /mcp/ 绕过）在 token 模式下必须被拦
    with pytest.raises(HTTPException) as exc:
        api_app.request_response(RequestResponseRequest(**submit_payload))
    assert exc.value.status_code == 401

    with TestClient(api_app.app) as client:
        # 1) /tools/request_response：无凭据或拿错凭据 → 401
        assert client.post("/tools/request_response", json=submit_payload).status_code == 401
        assert (
            client.post(
                "/tools/request_response",
                json=submit_payload,
                headers={"Authorization": f"Bearer {REVIEW_TOKEN}"},
            ).status_code
            == 401
        )
        ok_submit = client.post(
            "/tools/request_response",
            json=submit_payload,
            headers={"Authorization": f"Bearer {SUBMIT_TOKEN}"},
        )
        assert ok_submit.status_code == 200
        approval_id = ok_submit.json()["approval_id"]

        # 2) /tools/approve_response：提交凭据不能自批（401）；冒充他人 reviewer（403）
        approve_body = {
            "approval_id": approval_id,
            "decision": "approve",
            "expected_effect": "阻断攻击源 IP",
            "rollback_plan": "到期自动解除",
        }
        assert (
            client.post(
                "/tools/approve_response",
                json=approve_body,
                headers={"Authorization": f"Bearer {SUBMIT_TOKEN}"},
            ).status_code
            == 401
        )
        mismatch = client.post(
            "/tools/approve_response",
            json={**approve_body, "reviewer": "impostor_li"},
            headers={"Authorization": f"Bearer {REVIEW_TOKEN}"},
        )
        assert mismatch.status_code == 403
        assert mismatch.json()["code"] == "reviewer_mismatch"

        # 省略 reviewer 时自动绑定凭据身份 ops_zhang
        ok_approve = client.post(
            "/tools/approve_response",
            json=approve_body,
            headers={"Authorization": f"Bearer {REVIEW_TOKEN}"},
        )
        assert ok_approve.status_code == 200
        assert ok_approve.json()["status"] == "executed"
        assert "ops_zhang" in ok_approve.json()["detail"]

        # 3) /tools/sweep_expired：无凭据 / 提交凭据 → 401；admin 或 reviewer 凭据 → 200
        assert client.post("/tools/sweep_expired").status_code == 401
        assert (
            client.post("/tools/sweep_expired", headers={"Authorization": f"Bearer {SUBMIT_TOKEN}"}).status_code
            == 401
        )
        assert (
            client.post("/tools/sweep_expired", headers={"Authorization": f"Bearer {ADMIN_TOKEN}"}).status_code
            == 200
        )
        assert (
            client.post("/tools/sweep_expired", headers={"Authorization": f"Bearer {REVIEW_TOKEN}"}).status_code
            == 200
        )

        # 4) /tools/response_status：只读答辩台账保持开放，无需 Bearer 凭据
        status_resp = client.get("/tools/response_status")
        assert status_resp.status_code == 200
        assert status_resp.json()["total_executed"] == 1


# ---------------------------------------------------------------------------
# 3. ingest_clickhouse.py --verify-counts --trace-prefix
# ---------------------------------------------------------------------------
def test_verify_counts_supports_trace_prefix_filter(tmp_path, monkeypatch):
    ingest = _load_script("ingest_clickhouse_w5", "scripts/ingest_clickhouse.py")
    log_dir = tmp_path / "data" / "full_chain_logs"
    log_dir.mkdir(parents=True)
    (log_dir / "case1.json").write_text(
        json.dumps([{"log_id": "L1", "trace_id": "CHAIN-CASE-01"}]),
        encoding="utf-8",
    )

    seen_sqls: list[str] = []

    def _fake_query(_env, sql):
        seen_sqls.append(sql)
        if "GROUP BY trace_id" in sql:
            rows = [{"trace_id": "CHAIN-CASE-01", "n": 1}]
            if "startsWith(trace_id, 'CHAIN-CASE-')" not in sql:
                rows.append({"trace_id": "CHAIN-001", "n": 61})
            return "\n".join(json.dumps(r) for r in rows) + "\n"
        if "v_session_summary" in sql or "v_attack_chain_timeline" in sql:
            return json.dumps({"n": 1}) + "\n"
        return ""

    monkeypatch.setattr(ingest, "ch_query", _fake_query)
    # 全表核验暴露残留的 CHAIN-001
    assert ingest.verify_counts({}, "log_ai.full_chain_logs", tmp_path) == 1
    # 指定前缀核验 CHAIN-CASE- 全绿
    assert ingest.verify_counts({}, "log_ai.full_chain_logs", tmp_path, trace_prefix="CHAIN-CASE-") == 0
    assert any("startsWith(trace_id, 'CHAIN-CASE-')" in s for s in seen_sqls)


# ---------------------------------------------------------------------------
# 4. scripts/ops/pre_demo_check.py 台账备份重置与健康巡检
# ---------------------------------------------------------------------------
def test_pre_demo_reset_state_dir_backs_up_and_clears(tmp_path):
    pre_demo = _load_script("pre_demo_check_w5", "scripts/ops/pre_demo_check.py")
    state = tmp_path / "state"
    state.mkdir()
    (state / "executed_enforcements.jsonl").write_text('{"action_id":"ACT-1"}\n', encoding="utf-8")
    (state / "notification_outbox.jsonl").write_text('{"event":"executed"}\n', encoding="utf-8")

    fixed_now = datetime(2026, 12, 6, 15, 0, 0, tzinfo=timezone.utc)
    res = pre_demo.reset_state_dir(state, now=fixed_now)
    assert res["backup_dir"] == str(state / "backups" / "20261206T150000Z")
    assert len(res["backed_up"]) == 2
    assert (state / "backups" / "20261206T150000Z" / "executed_enforcements.jsonl").read_text(encoding="utf-8").strip()
    assert (state / "executed_enforcements.jsonl").read_text(encoding="utf-8") == ""
    assert (state / "notification_outbox.jsonl").read_text(encoding="utf-8") == ""

    # 再次重置空台账：不生成多余备份目录
    res2 = pre_demo.reset_state_dir(state, now=fixed_now)
    assert res2["backup_dir"] is None


def test_pre_demo_http_checks_pass_and_flag_dirty_ledger(monkeypatch):
    pre_demo = _load_script("pre_demo_check_http_w5", "scripts/ops/pre_demo_check.py")

    def _fake_http(method, url, payload=None, *, headers=None, timeout=30):
        if url.endswith("/health"):
            return 200, {"status": "ok", "version": "0.3.0", "mock_mode": False}
        if url.endswith("/tools/query_logs"):
            return 200, {"meta": {"data_source": "clickhouse", "mock": False, "total": 22}, "items": [{"log_id": "L1"}]}
        if url.endswith("/tools/search_knowledge"):
            return 200, {
                "meta": {"data_source": "hybrid_search", "mock": False, "degraded": False, "retrieval_mode": "hybrid"},
                "items": [{"card_id": "MEM-DEV-002"}],
            }
        if url.endswith("/tools/response_status"):
            return 200, {
                "mode": "enforced",
                "pending": [],
                "active": [{"action_id": "ACT-1", "expired": True}],
                "revoked": [],
            }
        if url.endswith("/mcp/") or url.endswith("/investigation/"):
            return 200, {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05"}}
        raise AssertionError(f"unexpected url: {url}")

    monkeypatch.setattr(pre_demo, "_http_json", _fake_http)
    report = pre_demo.run_http_checks("https://seclog.example:18443", check_mcp=True)
    assert report["ok"] is True
    assert len(report["checks"]) == 7
    assert any("已到期未结算" in w for w in report["warnings"])
