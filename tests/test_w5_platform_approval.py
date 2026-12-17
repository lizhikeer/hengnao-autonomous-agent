"""Week 5 platform adapter against both authenticated mock response modes."""

import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from urllib.error import HTTPError

import pytest
from fastapi.testclient import TestClient

from api import app as api_app
from operations import response_executor

from test_w3_response_http import approval_api, _request


NODE_PATH = Path(__file__).resolve().parents[1] / "design/hengnao_workflows/platform_nodes"
SUBMIT_TOKEN = "submit-token-used-only-in-tests"
REVIEW_TOKEN = "review-token-used-only-in-tests"
DEMO_SERVICE = "https://seclog-demo.example.test"
PUBLIC_SERVICE = "https://seclog.91666.icu:18443"


@pytest.fixture
def node(monkeypatch):
    monkeypatch.setitem(sys.modules, "runtime", SimpleNamespace(Args=object))
    return _load_node("v3_code_response")


def _load_node(name):
    spec = importlib.util.spec_from_file_location(name, NODE_PATH / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(node, **inputs):
    return node.handler(SimpleNamespace(input=SimpleNamespace(**inputs)))["result_key"]


def _stage(node, triage, *, run_mode=None, **config):
    seed = {"case_id": triage["case_id"]}
    if run_mode is not None:
        seed["run_mode"] = run_mode
    return _run(node, phase="prepare", triage=triage, seed=seed, **config)


@pytest.fixture
def triage():
    return {
        "case_id": "CASE-W5-HTTP", "attacker_ip": "198.51.100.23",
        "victim_asset": "web-prod-01", "evidence_log_ids": ["LOG-1"],
        "attack_chain_summary": "已核验告警证据",
        "recommended_action": "block_ip", "is_malicious": True,
        "requires_human_approval": True,
    }


@pytest.mark.parametrize("run_mode", [None, "evaluation"])
def test_zero_intervention_keeps_triage_and_never_submits(node, monkeypatch, triage, run_mode):
    monkeypatch.setattr(node, "_post", lambda *args: pytest.fail("read-only run called response API"))
    staged = _stage(node, triage, run_mode=run_mode, demo_service=PUBLIC_SERVICE, submit_token=SUBMIT_TOKEN)
    assert _run(node, phase="resolve", staged=staged, answer="A",
                demo_service=PUBLIC_SERVICE, approval_token=REVIEW_TOKEN) == staged
    assert staged["results"] == triage
    assert staged["receipt"]["status"] == "evaluation_only"
    assert staged["receipt"]["executed"] is False
    assert staged["show_approval"] is False


@pytest.mark.parametrize(
    ("fields", "status"),
    [
        ({"is_malicious": False, "recommended_action": "none", "requires_human_approval": False}, "no_action"),
        ({"recommended_action": "none"}, "manual_review"),
        ({"is_malicious": False}, "manual_review"),
        ({"recommended_action": "rate_limit"}, "manual_review"),
        ({"recommended_action": "isolate_account"}, "manual_review"),
        ({"evidence_log_ids": []}, "manual_review"),
        ({}, "response_unavailable"),
    ],
)
def test_triage_and_configuration_guards(node, monkeypatch, triage, fields, status):
    monkeypatch.setattr(node, "_post", lambda *args: pytest.fail("guard failed to stop a request"))
    staged = _stage(node, {**triage, **fields}, run_mode="approval_demo")
    assert staged["receipt"]["status"] == status
    assert staged["show_approval"] is False


@pytest.mark.parametrize(("answer", "status", "reviewer"), [
    ("A", "EXECUTED", True),
    ("B", "REJECTED", True),
    ("A", "approval_required", False),
    ("B", "approval_required", False),
    ("approved A", "approval_required", True),
])
def test_week5_approval_round_trip(node, monkeypatch, approval_api, triage, answer, status, reviewer):
    client, audit = approval_api
    query_result = _request(client, triage["case_id"])
    triage["evidence_log_ids"] = query_result["evidence_log_ids"]
    calls = []

    def post(service, path, token, body):
        assert service == DEMO_SERVICE
        calls.append(path)
        response = client.post(path, headers={"Authorization": f"Bearer {token}"}, json=body)
        assert response.status_code == 200, response.text
        return response.json()

    monkeypatch.setattr(node, "_post", post)
    staged = _stage(node, triage, run_mode="approval_demo",
                    demo_service=DEMO_SERVICE, submit_token=SUBMIT_TOKEN)
    assert staged["show_approval"] is True
    pending = staged["receipt"]
    assert pending["approval_id"] and pending["deadline"]
    assert pending["status"] == "approval_required" and not audit.exists()

    result = _run(node, phase="resolve", staged=staged, answer=answer,
                  demo_service=DEMO_SERVICE, approval_token=REVIEW_TOKEN if reviewer else None,
                  expected_effect="核验演练审计", rollback_plan="仅清理演练台账")
    receipt = result["receipt"]
    assert receipt["status"] == status
    assert receipt["deadline"] == pending["deadline"]
    assert receipt["approval_id"] == pending["approval_id"]
    assert receipt["executed"] is False and receipt["simulation"] is True
    assert audit.exists() == (status == "EXECUTED")
    assert len(calls) == (2 if reviewer and answer in {"A", "B"} else 1)


def test_incomplete_or_non_simulated_pending_receipt_is_not_approval(node, monkeypatch, triage):
    monkeypatch.setattr(node, "_post", lambda *args: {
        "status": "approval_required", "approval_id": "APR-INVALID", "executed": False,
    })
    staged = _stage(node, triage, run_mode="approval_demo",
                    demo_service=DEMO_SERVICE, submit_token=SUBMIT_TOKEN)
    assert staged["receipt"]["status"] == "response_unavailable"
    assert staged["show_approval"] is False


@pytest.mark.parametrize(("service", "token"), [
    (PUBLIC_SERVICE, None),
    (PUBLIC_SERVICE, "short-token"),
    (PUBLIC_SERVICE, SUBMIT_TOKEN + " "),
    (PUBLIC_SERVICE, SUBMIT_TOKEN + "测"),
    ("http://seclog.91666.icu:18443", SUBMIT_TOKEN),
    ("https://user@seclog.91666.icu:18443", SUBMIT_TOKEN),
    (PUBLIC_SERVICE + "/tools", SUBMIT_TOKEN),
    (PUBLIC_SERVICE + "?redirect=1", SUBMIT_TOKEN),
    (PUBLIC_SERVICE + "#fragment", SUBMIT_TOKEN),
])
def test_response_credentials_reject_invalid_inputs(node, monkeypatch, triage, service, token):
    monkeypatch.setattr(node, "_post", lambda *args: pytest.fail("invalid configuration called response API"))
    staged = _stage(node, triage, run_mode="approval_demo", demo_service=service, submit_token=token)
    assert staged["receipt"]["status"] == "response_unavailable"
    assert staged["show_approval"] is False


@pytest.fixture
def enforced_api(node, monkeypatch, tmp_path, replay_backend):
    monkeypatch.setenv("SECLOG_RESPONSE_MODE", "enforced")
    monkeypatch.setenv("SECLOG_RESPONSE_AUTH_MODE", "token")
    monkeypatch.setenv("SECLOG_RESPONSE_SUBMIT_TOKEN", SUBMIT_TOKEN)
    monkeypatch.setenv("SECLOG_RESPONSE_APPROVAL_TOKENS_JSON", json.dumps({"test-reviewer": REVIEW_TOKEN}))
    monkeypatch.setenv("SECLOG_STATE_DIR", str(tmp_path))
    monkeypatch.delenv("SECLOG_RESPONSE_DB", raising=False)
    monkeypatch.delenv("SECLOG_RESPONSE_ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("SMTP_USER", raising=False)
    monkeypatch.delenv("SMTP_PASS", raising=False)
    response_executor.reset_pending()
    response_executor.reset_cache()

    with TestClient(api_app.app) as client:
        def post(service, path, token, body):
            assert service == PUBLIC_SERVICE
            assert "reviewer" not in body
            response = client.post(path, headers={"Authorization": f"Bearer {token}"}, json=body)
            if response.is_error:
                raise HTTPError(service + path, response.status_code, response.reason_phrase, None, None)
            return response.json()

        monkeypatch.setattr(node, "_post", post)
        yield client

    response_executor.reset_pending()
    response_executor.reset_cache()


def _stage_enforced(node, triage, client):
    triage["evidence_log_ids"] = _request(client, triage["case_id"])["evidence_log_ids"]
    return _stage(node, triage, run_mode="approval_demo", demo_service=PUBLIC_SERVICE, submit_token=SUBMIT_TOKEN)


def _resolve_enforced(node, staged, answer, token=REVIEW_TOKEN):
    return _run(node, phase="resolve", staged=staged, answer=answer, demo_service=PUBLIC_SERVICE,
                approval_token=token, expected_effect="核验演练审计", rollback_plan="按台账到期解除")


@pytest.mark.parametrize(("answer", "expected_status"), [
    ("A", "EXECUTED"),
    ("B", "REJECTED"),
    ({"A": "A"}, "EXECUTED"),
    ({"B": "B"}, "REJECTED"),
])
def test_enforced_token_approval_round_trip(node, enforced_api, triage, answer, expected_status):
    staged = _stage_enforced(node, triage, enforced_api)
    pending = staged["receipt"]
    assert staged["show_approval"] is True
    assert pending["status"] == "approval_required"
    assert pending["approval_id"] and pending["deadline"]
    assert pending["mock"] is True and pending["simulation"] is False

    result = _resolve_enforced(node, staged, answer)
    receipt = result["receipt"]
    assert result["show_approval"] is False
    assert receipt["status"] == expected_status
    assert receipt["approval_id"] == pending["approval_id"]
    assert receipt["deadline"] == pending["deadline"]
    assert receipt["mock"] is True and receipt["simulation"] is False
    assert receipt["executed"] is False
    ledger = enforced_api.get("/tools/response_status").json()
    assert ledger["pending"] == []
    if expected_status == "EXECUTED":
        assert receipt["action_id"] and receipt["expires_at"]
        assert len(ledger["active"]) == 1
        assert ledger["active"][0]["case_id"] == triage["case_id"]
        assert ledger["active"][0]["action_id"] == receipt["action_id"]
        assert ledger["active"][0]["expires_at"] == receipt["expires_at"]
        assert "test-reviewer" in receipt["detail"]
    else:
        assert receipt["action_id"] is None and receipt["expires_at"] is None
        assert ledger["active"] == []


def test_enforced_ambiguous_interaction_answer_leaves_order_pending(node, enforced_api, triage):
    staged = _stage_enforced(node, triage, enforced_api)
    assert staged["show_approval"] is True
    result = _resolve_enforced(node, staged, {"A": "A", "B": "B"})
    assert result["receipt"]["status"] == "approval_required"
    ledger = enforced_api.get("/tools/response_status").json()
    assert len(ledger["pending"]) == 1
    assert ledger["active"] == []


def test_enforced_submit_token_cannot_settle_approval(node, enforced_api, triage):
    staged = _stage_enforced(node, triage, enforced_api)
    assert staged["show_approval"] is True
    result = _resolve_enforced(node, staged, "A", token=SUBMIT_TOKEN)
    assert result["receipt"]["status"] == "response_unavailable"
    ledger = enforced_api.get("/tools/response_status").json()
    assert ledger["pending"][0]["approval_id"] == staged["receipt"]["approval_id"]
    assert ledger["active"] == []


def test_enforced_policy_block_does_not_open_approval(node, enforced_api, triage):
    staged = _stage_enforced(node, {**triage, "victim_asset": "db-core-01"}, enforced_api)
    assert staged["receipt"]["status"] == "BLOCKED_BY_POLICY"
    assert staged["receipt"]["policy_reason"]
    assert staged["receipt"]["mock"] is True
    assert staged["show_approval"] is False
    ledger = enforced_api.get("/tools/response_status").json()
    assert ledger["pending"] == []
    assert ledger["active"] == []


def test_enforced_evidence_rejection_retains_backend_detail(node, enforced_api, triage):
    staged = _stage(node, triage, run_mode="approval_demo", demo_service=PUBLIC_SERVICE, submit_token=SUBMIT_TOKEN)
    assert staged["receipt"]["status"] == "BLOCKED_BY_POLICY"
    assert "证据校验未通过" in staged["receipt"]["detail"]
    assert staged["show_approval"] is False


def test_enforced_timeout_receipt_is_not_execution(node, enforced_api, monkeypatch, triage):
    staged = _stage_enforced(node, triage, enforced_api)
    assert staged["show_approval"] is True
    pending = staged["receipt"]
    # Supply the aligned HTTP timeout body while main still returns HTTP 422 for expired approvals.
    monkeypatch.setattr(node, "_post", lambda *args: {
        "status": "APPROVAL_TIMEOUT", "approval_id": pending["approval_id"],
        "deadline": pending["deadline"], "mock": True, "simulation": False, "executed": False,
    })

    result = _resolve_enforced(node, staged, "A")
    receipt = result["receipt"]
    assert receipt["status"] == "APPROVAL_TIMEOUT"
    assert receipt["approval_id"] == pending["approval_id"]
    assert receipt["deadline"] == pending["deadline"]
    assert receipt["mock"] is True and receipt["executed"] is False
    assert receipt["action_id"] is None and receipt["expires_at"] is None
    assert result["show_approval"] is False


def test_report_renders_approval_and_expiry(node, triage):
    receipt = {
        "status": "EXECUTED", "mock": True, "approval_id": "APR-TEST", "action_id": "ACT-TEST",
        "deadline": "2026-12-09T01:00:00Z", "expires_at": "2026-12-09T02:00:00Z",
        "detail": "处置状态机已写入模拟台账。",
    }
    result = _run(_load_node("code_report"), input={**triage, "unknown_items": "无"}, receipt=receipt)
    report = result["report"]
    assert "处置回执：EXECUTED（模拟回执）" in report
    assert "审批单号：APR-TEST" in report
    assert "审批截止（UTC）：2026-12-09T01:00:00Z" in report
    assert "处置动作单号：ACT-TEST" in report
    assert "自动解封时间（UTC）：2026-12-09T02:00:00Z" in report
    assert receipt["detail"] in report
