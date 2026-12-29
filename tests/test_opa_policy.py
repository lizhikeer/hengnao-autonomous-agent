"""验证策略输入来自已鉴权的请求，并单独覆盖 OPA 拒绝、服务不可用和撤销路径。"""

import json
import subprocess
from types import SimpleNamespace

import pytest

from operations import opa_policy
from operations import response_executor as rx


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("SECLOG_OPA_BINARY", str(tmp_path / "opa"))
    monkeypatch.setenv("SECLOG_STATE_DIR", str(tmp_path))
    monkeypatch.delenv("SECLOG_RESPONSE_DB", raising=False)


def request(action, **kwargs):
    return rx.evaluate_action(action, "web", "192.0.2.22", evidence_log_ids=["E-1"], case_id="C-1", **kwargs)


def test_no_authorization_without_verified_identity(monkeypatch):
    monkeypatch.setattr(opa_policy.subprocess, "run", lambda *_a, **_kw: pytest.fail("不应执行"))
    assert request("rate_limit")["status"] == rx.BLOCKED
    assert not rx.list_actions()


def test_unavailable_policy_blocks_actions_but_not_expiry(monkeypatch):
    assert request("rate_limit", authenticated=True)["status"] == rx.BLOCKED
    monkeypatch.setattr(opa_policy.subprocess, "run", lambda *_a, **_kw: SimpleNamespace(stdout=b"true\n"))
    item = request("rate_limit", authenticated=True)
    assert item["status"] == rx.EXECUTED
    monkeypatch.setattr(opa_policy.subprocess, "run", lambda *_a, **_kw: SimpleNamespace(stdout=b"undefined"))
    assert request("rate_limit", authenticated=True)["status"] == rx.BLOCKED
    assert rx.revoke_action(item["action_id"], case_id="C-1", reviewer="test", reason="test")["lifecycle"] == rx.REVOKED


def test_request_and_approval_both_check_policy(monkeypatch):
    calls = []

    def run(args, **kwargs):
        assert "--stdin-input" in args and "--fail" in args
        assert set(kwargs["env"]) == {"HOME"}
        payload = json.loads(kwargs["input"])
        assert "E-1" not in str(payload) and "192.0.2.22" not in str(payload)
        assert payload["authenticated"] is True
        calls.append((payload["decision"], payload["actor"], payload["approval_bound"]))
        if len(calls) == 2:
            raise subprocess.TimeoutExpired(args, 2)
        return SimpleNamespace(stdout=b"true\n")

    monkeypatch.setattr(opa_policy.subprocess, "run", run)
    pending = request("block_ip", authenticated=True)
    assert pending["status"] == rx.PENDING_APPROVAL
    order = {"action": "block_ip", "case_id": "C-1", "target_ip": "192.0.2.22",
             "evidence_log_ids": ["E-1"], "expected_effect": "测试", "rollback_plan": "测试后解除"}
    with pytest.raises(rx.ApprovalError, match="OPA"):
        rx.approve(pending["approval_id"], order, "reviewer", authenticated=True)
    assert not rx.list_actions() and len(rx.list_pending()) == 1
    rx.approve(pending["approval_id"], order, "reviewer", authenticated=True)
    assert calls == [("request", "agent", False), ("approve", "reviewer", True), ("approve", "reviewer", True)]


def test_rego_decision_matrix():
    regopy = pytest.importorskip("regopy")
    interpreter = regopy.Interpreter()
    interpreter.add_module("response.rego", opa_policy.POLICY.read_text(encoding="utf-8"))
    rules = rx.load_policy()["actions"]

    def allowed(action, **changes):
        data = {
            "action": action, "actor": "agent", "decision": "execute", "authenticated": True,
            "abac": True, "target_kind": "ip", "asset_type": "web", "duration_minutes": 1,
            "evidence_count": 1, "approval_bound": False, "rule": rules[action], **changes,
        }
        interpreter.set_input(data)
        result = json.loads(str(interpreter.query("answer = data.seclog.response.allow")))
        return result["bindings"]["answer"]

    assert allowed("rate_limit")
    for change in ({"abac": False}, {"authenticated": False}, {"asset_type": "database"},
                   {"duration_minutes": 0}, {"duration_minutes": 31}, {"evidence_count": 0}):
        assert not allowed("rate_limit", **change)
    for action in ("block_ip_short_term", "block_ip", "isolate_account"):
        kind = "account" if action == "isolate_account" else "ip"
        assert not allowed(action, target_kind=kind)
        assert allowed(action, decision="request", target_kind=kind)
        assert not allowed(action, decision="approve", target_kind=kind, approval_bound=True)
        assert not allowed(action, decision="approve", target_kind=kind, actor="reviewer")
        assert allowed(action, decision="approve", target_kind=kind, actor="reviewer", approval_bound=True)
