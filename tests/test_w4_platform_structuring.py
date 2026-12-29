import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


NODE = Path(__file__).resolve().parents[1] / "design/hengnao_workflows/platform_nodes/v3_code_normalize_verify.py"


@pytest.fixture
def platform_node(monkeypatch):
    monkeypatch.setitem(sys.modules, "runtime", SimpleNamespace(Args=object))
    spec = importlib.util.spec_from_file_location("v3_code_normalize_verify", NODE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def result(case, **changes):
    data = {
        "case_id": case,
        "is_malicious": True,
        "attack_type": "Brute_Force",
        "risk_level": "HIGH",
        "attacker_ip": "198.51.100.23",
        "victim_asset": "nas-host-01",
        "evidence_log_ids": ["LOG-20261104-0613"],
        "attack_chain_summary": "反复认证失败后同源登录。",
        "recommended_action": "block_ip_short_term",
        "requires_human_approval": True,
        "unknown_items": "",
    }
    return {**data, **changes}


def args_for(data):
    return SimpleNamespace(input=SimpleNamespace(
        seed=json.dumps({
            "case_id": data["case_id"], "trace_id": data["case_id"],
            "time_start": "2026-11-04T02:10:00Z", "time_end": "2026-11-04T02:35:00Z",
        }),
        input="调查完成。\n```json\n" + json.dumps(data) + "\n```",
    ))


def test_preserves_confirmed_scan_then_injection(platform_node, monkeypatch):
    original = result("CHAIN-CASE-12", attack_type="SQL_Injection_After_Scan")
    calls = []

    def post(path, body):
        calls.append(path)
        return {"verified": True, "triage": body["results"]}

    monkeypatch.setattr(platform_node, "_post_json", post)
    out = platform_node.handler(args_for(original))["result_key"]
    assert out == original
    assert calls == ["/tools/verify_results"]


def test_collapses_repeated_stage_and_restores_only_proven_citation(platform_node, monkeypatch):
    original = result(
        "CHAIN-CASE-06",
        attack_type="Brute_Force_After_Brute_Force",
        attack_chain_summary="同源登录后建立会话（LOG-0615），另有待确认 LOG-9999。",
    )
    requests = []

    def post(path, body):
        requests.append((path, body))
        if path == "/tools/query_logs":
            return {
                "meta": {"data_source": "clickhouse", "time_base": "absolute", "total": 2},
                "items": [
                    {"trace_id": "CHAIN-CASE-06", "log_id": "LOG-20261104-0615"},
                    {"trace_id": "CHAIN-CASE-99", "log_id": "LOG-20261104-9999"},
                ],
            }
        return {"verified": True, "triage": body["results"]}

    monkeypatch.setattr(platform_node, "_post_json", post)
    out = platform_node.handler(args_for(original))["result_key"]
    assert out["attack_type"] == "Brute_Force"
    assert out["evidence_log_ids"] == ["LOG-20261104-0613", "LOG-20261104-0615"]
    assert requests[0][1]["case_id"] == requests[0][1]["trace_id"] == "CHAIN-CASE-06"
    assert requests[0][1]["time_start"] == "2026-11-04T02:10:00Z"
    assert "time_window" not in requests[0][1]


def test_rejects_mismatched_case_before_request(platform_node, monkeypatch):
    args = args_for(result("CHAIN-CASE-06"))
    args.input.seed = '{"case_id":"CHAIN-CASE-12"}'

    def post(*args):
        pytest.fail("cross-case result must be rejected before calling the backend")

    monkeypatch.setattr(platform_node, "_post_json", post)
    with pytest.raises(ValueError, match="case_id"):
        platform_node.handler(args)

def _schema_verifier(path, body):
    from ai_engine.results_schema import AgentResults
    from ai_engine.verify import verify_triage

    assert path == "/tools/verify_results"
    data = body["results"]
    contract = verify_triage(data, case_id=body["case_id"], evidence_log_ids=["LOG-20261104-0613"])
    assert contract.ok, contract.problems
    AgentResults.model_validate(data)
    return {"verified": True, "triage": data}


def test_unreadable_planner_output_is_verified_as_abstention(platform_node, monkeypatch):
    args = args_for(result("DEV-STRUCTURE"))
    args.input.input = "调查结论尚未按要求输出。"
    monkeypatch.setattr(platform_node, "_post_json", _schema_verifier)

    out = platform_node.handler(args)["result_key"]

    assert out["case_id"] == "DEV-STRUCTURE"
    assert out["attack_type"] == "insufficient_evidence"
    assert out["recommended_action"] == "none"
    assert out["requires_human_approval"] is True
    assert out["evidence_log_ids"] == []
    assert "结构化" in out["unknown_items"]


@pytest.mark.parametrize("include_blank", [True, False])
def test_benign_unknown_address_keeps_verified_evidence(platform_node, monkeypatch, include_blank):
    data = result("DEV-STRUCTURE", is_malicious=False, attack_type="none", risk_level="LOW",
                  recommended_action="none", requires_human_approval=False)
    data.pop("attacker_ip")
    if include_blank:
        data["attacker_ip"] = " "
    monkeypatch.setattr(platform_node, "_post_json", _schema_verifier)

    out = platform_node.handler(args_for(data))["result_key"]

    assert out["attacker_ip"] == "unknown"
    assert out["attack_type"] == "none"
    assert out["evidence_log_ids"] == ["LOG-20261104-0613"]


def test_abstention_with_citations_always_requests_review(platform_node, monkeypatch):
    data = result("DEV-STRUCTURE", is_malicious=False, attack_type="insufficient_evidence",
                  risk_level="LOW", recommended_action="none", requires_human_approval=False)
    monkeypatch.setattr(platform_node, "_post_json", _schema_verifier)
    assert platform_node.handler(args_for(data))["result_key"] == {**data, "requires_human_approval": True}


def test_unknown_address_cannot_keep_ip_block_recommendation(platform_node, monkeypatch):
    data = result("DEV-STRUCTURE", attacker_ip=None)
    monkeypatch.setattr(platform_node, "_post_json", _schema_verifier)

    out = platform_node.handler(args_for(data))["result_key"]

    assert out["recommended_action"] == "none"
    assert out["requires_human_approval"] is True
