"""Dev-only evidence review: use the frozen verdict as input, never the truth card."""
import copy
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from design.hengnao_workflows.platform_nodes import v3_code_evidence_review as review
from ai_engine.results_schema import validate_results
from api.asset_context import get_asset_context
from scripts.build_v3_review_node import build

ROOT = Path(__file__).resolve().parents[1]
FROZEN = ROOT / "data/agent_traces/v3/platform/2026-12-09/week5-final"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture
def run(monkeypatch):
    def call(number, change=None):
        case_id = f"CHAIN-CASE-{number:02d}"
        manifest = load(ROOT / "data/full_chain_logs/dataset_manifest.json")
        card = next(c for c in manifest["cases"] if c["case_id"] == case_id and c["split"] == "dev")
        result = load(FROZEN / f"{case_id}.json")
        seed = load(FROZEN / f"{case_id}.trace.json")["input"]
        rows = load(ROOT / card["log_file"])
        context = copy.deepcopy(get_asset_context(result["victim_asset"], at_time=seed["time_start"]))
        if change:
            change(result, rows, context)
        seed["case_id"] = result["case_id"] = "REPLAY-DEV"
        original = copy.deepcopy(result)

        def post(path, payload):
            if path == "/tools/query_logs":
                assert payload["trace_id"] == case_id and payload["case_id"] == "REPLAY-DEV"
                assert payload["time_start"] == seed["time_start"]
                assert payload["time_end"] == seed["time_end"] and "time_window" not in payload
                return {"items": list(reversed(rows)), "meta": {
                    "time_base": "absolute", "data_source": "clickhouse", "mock": False,
                    "total": len(rows), "backend_available": True, "degraded": False,
                }}
            if path == "/tools/get_context":
                return {"asset_context": context, "meta": {
                    "data_source": "asset_context", "mock": False, "backend_available": True,
                }}
            assert path == "/tools/verify_results"
            validate_results(payload["results"])
            return {"verified": True, "triage": payload["results"]}

        monkeypatch.setattr(review, "_post_json", post)
        args = SimpleNamespace(input=SimpleNamespace(seed=seed, triage=result))
        out = review.handler(args)["result_key"]
        assert result == original
        assert set(out["evidence_log_ids"]) <= {r["log_id"] for r in rows}
        return out
    return call


def test_scanner_requires_matching_scope_and_time(run):
    assert run(9)["attack_type"] == "none"
    late = run(29)
    assert late["is_malicious"] and late["attack_type"] == "Scan"
    assert late["recommended_action"] == "rate_limit"


@pytest.mark.parametrize("change", [
    lambda a, r, c: c["maintenance_windows"].clear(),
    lambda a, r, c: c["maintenance_windows"][1].update(authorized_src_ips=[]),
    lambda a, r, c: c["maintenance_windows"][1].update(allowed_actions=["backup"]),
    lambda a, r, c: c["maintenance_windows"][1].update(never_exempt=["sql_injection"]),
    lambda a, r, c: r[0].update(user_agent="unrelated browser"),
    lambda a, r, c: r[0].update(action_or_method="PUT", status_code=201),
])
def test_no_blanket_scan_exemption(run, change):
    assert run(9, change)["attack_type"] != "none"


def test_retry_needs_success_and_same_session_business(run):
    normal = run(10)
    assert not normal["is_malicious"] and normal["recommended_action"] == "none"
    assert run(10, lambda a, r, c: r[4].update(session_id=None))["is_malicious"]
    assert run(10, lambda a, r, c: r[1].update(user="someone-else"))["is_malicious"]


def test_failed_only_activity_still_alerts_for_review(run):
    out = run(30)
    assert out["attack_type"] == "insufficient_evidence"
    assert out["requires_human_approval"] and out["recommended_action"] == "none"
    for i in (6, 11, 25):
        assert run(i)["attack_type"] == "Brute_Force"


def test_session_and_followup_are_distinct_stages(run):
    assert run(4)["attack_type"] == "XSS"
    assert run(22)["attack_type"] == "Path_Traversal_Privilege_After_XSS"
    missing = run(4, lambda a, r, c: [x.update(session_id=None) for x in r])
    assert missing["attack_type"] != "XSS"


def test_direction_requires_consistent_outbound_evidence(run):
    assert run(8)["attacker_ip"] == "91.219.236.7"
    assert run(2)["attacker_ip"] == "203.0.113.45"
    assert run(8, lambda a, r, c: r[7].update(status_code=403))["attacker_ip"] != "91.219.236.7"


@pytest.mark.parametrize("i", [26, 27, 28])
def test_benign_subject_supported_by_cited_traffic(run, i):
    out = run(i)
    assert out["attacker_ip"] != "unknown" and out["recommended_action"] == "none"
    assert run(i, lambda a, r, c: a.update(attack_chain_summary="无可定位来源。"))["attacker_ip"] == "unknown"


def test_business_enumeration_needs_correlated_operations(run):
    assert run(23)["attack_type"] == "Path_Traversal_Privilege"
    assert run(23, lambda a, r, c: r[6].update(status_code=403))["attack_type"] == "insufficient_evidence"


def test_foreign_or_invalid_evidence_is_not_accepted(run):
    with pytest.raises(ValueError):
        run(9, lambda a, r, c: r[0].update(trace_id="different"))
    with pytest.raises(ValueError):
        run(10, lambda a, r, c: a["evidence_log_ids"].append("LOG-19990101-0001"))


def test_never_exempt_cannot_be_hidden_by_incomplete_model_label(run):
    def change(a, rows, ctx):
        a.update(attack_type="Scan")
        ctx["maintenance_windows"][1].update(never_exempt=["xss"])
    assert run(9, change)["attack_type"] != "none"


def test_same_session_does_not_excuse_a_sensitive_followup(run):
    out = run(10, lambda a, rows, c: rows[6].update(uri_or_target="/admin/export"))
    assert out["is_malicious"]


def test_alert_with_unresolved_origin_never_targets_the_server(run):
    out = run(8, lambda a, r, c: r[7].update(status_code=403))
    assert out["recommended_action"] == "none" and out["requires_human_approval"]


def test_incomplete_window_cannot_clear_a_scan(run):
    def change(a, rows, ctx):
        ctx["maintenance_windows"][1].pop("never_exempt")
    assert run(9, change)["attack_type"] != "none"


def test_out_of_window_rows_fail_closed(run):
    with pytest.raises(ValueError):
        run(9, lambda a, rows, c: rows[0].update(timestamp="2026-01-01T00:00:00Z"))


def test_platform_bundle_rechecks_the_original_model_output(monkeypatch):
    """Exercise the exact node text installed on the independent canvas."""
    monkeypatch.setitem(sys.modules, "runtime", SimpleNamespace(Args=object))
    namespace = {}
    exec(compile(build(), "<node2>", "exec"), namespace)
    cid = "CHAIN-CASE-10"
    seed = load(FROZEN / f"{cid}.trace.json")["input"]
    raw = load(FROZEN / f"{cid}.json")
    manifest = load(ROOT / "data/full_chain_logs/dataset_manifest.json")
    card = next(c for c in manifest["cases"] if c["case_id"] == cid and c["split"] == "dev")
    rows = load(ROOT / card["log_file"])
    verdicts = []

    def post(path, payload):
        meta = {"mock": False, "backend_available": True, "degraded": False}
        if path == "/tools/query_logs":
            meta.update(data_source="clickhouse", time_base="absolute", total=len(rows))
            return {"meta": meta, "items": rows}
        if path == "/tools/get_context":
            meta.update(data_source="asset_context")
            return {"meta": meta, "asset_context": get_asset_context(payload["asset_id"])}
        assert path == "/tools/verify_results"
        validate_results(payload["results"])
        verdicts.append(payload["results"]["attack_type"])
        return {"verified": True, "triage": payload["results"]}

    namespace["_post_json"] = post
    args = SimpleNamespace(input=SimpleNamespace(seed=json.dumps(seed), input=json.dumps(raw)))
    out = namespace["handler"](args)["result_key"]
    assert verdicts == ["Brute_Force", "none"]
    assert not out["is_malicious"] and out["recommended_action"] == "none"
