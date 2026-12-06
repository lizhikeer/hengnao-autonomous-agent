"""Week 5 platform adapter against the existing authenticated simulator."""

import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from test_w3_response_http import approval_api, _request


NODE_PATH = Path(__file__).resolve().parents[1] / "design/hengnao_workflows/platform_nodes"
SUBMIT_TOKEN = "submit-token-used-only-in-tests"
REVIEW_TOKEN = "review-token-used-only-in-tests"
DEMO_SERVICE = "https://seclog-demo.example.test"


@pytest.fixture
def node(monkeypatch):
    monkeypatch.setitem(sys.modules, "runtime", SimpleNamespace(Args=object))
    spec = importlib.util.spec_from_file_location("w5_response", NODE_PATH / "v3_code_response.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(node, **inputs):
    return node.handler(SimpleNamespace(input=SimpleNamespace(**inputs)))["result_key"]


def _stage(node, triage, *, run_mode="evaluation", **config):
    return _run(node, phase="prepare", triage=triage,
                seed={"case_id": triage["case_id"], "run_mode": run_mode}, **config)


@pytest.fixture
def triage():
    return {
        "case_id": "CASE-W5-HTTP", "attacker_ip": "198.51.100.23",
        "victim_asset": "web-prod-01", "evidence_log_ids": ["LOG-1"],
        "attack_chain_summary": "已核验告警证据",
        "recommended_action": "block_ip", "is_malicious": True,
        "requires_human_approval": True,
    }


def test_zero_intervention_keeps_triage_and_never_submits(node, monkeypatch, triage):
    monkeypatch.setattr(node, "_post", lambda *args: pytest.fail("read-only run called response API"))
    staged = _stage(node, triage, demo_service=DEMO_SERVICE, submit_token=SUBMIT_TOKEN)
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


def test_current_enforced_public_endpoint_is_never_used_for_simulation(node, monkeypatch, triage):
    monkeypatch.setattr(node, "_post", lambda *args: pytest.fail("enforced public gateway called"))
    staged = _stage(node, triage, run_mode="approval_demo",
                    demo_service="https://seclog.91666.icu:18443", submit_token=SUBMIT_TOKEN)
    assert staged["receipt"]["status"] == "response_unavailable"
    assert staged["show_approval"] is False
