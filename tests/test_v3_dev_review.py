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
from scripts.replay_v3_dev_review import eligible_format_retries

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


@pytest.fixture
def bundle(monkeypatch):
    """Exercise the exact code generated for node2."""
    monkeypatch.setitem(sys.modules, "runtime", SimpleNamespace(Args=object))
    namespace = {}
    exec(compile(build(), "<node2>", "exec"), namespace)
    manifest = load(ROOT / "data/full_chain_logs/dataset_manifest.json")
    rows, verdicts = [], []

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
    def invoke(cid, raw, **seed_overrides):
        seed = load(FROZEN / f"{cid}.trace.json")["input"]
        seed.update(seed_overrides)
        card = next(c for c in manifest["cases"] if c["case_id"] == cid and c["split"] == "dev")
        rows[:] = load(ROOT / card["log_file"])
        args = SimpleNamespace(input=SimpleNamespace(seed=json.dumps(seed), input=raw))
        return namespace["handler"](args), verdicts

    return invoke


def test_node2_approval_mode_keeps_case_separate_from_trace(bundle):
    raw = load(FROZEN / "CHAIN-CASE-21.json")
    raw["case_id"] = "DEMO-APPROVAL"
    result, checks = bundle("CHAIN-CASE-21", raw, case_id=raw["case_id"], run_mode="approval_demo")
    assert result["result_key"] == raw
    assert checks == [raw["attack_type"]] * 2


def test_approval_mode_missing_json_never_opens_approval(bundle):
    response, _ = bundle("CHAIN-CASE-21", "调查完成", run_mode="approval_demo")
    assert "invalid_json" in response["format_audit"]
    out = response["result_key"]
    assert out["attack_type"] == "insufficient_evidence" and out["recommended_action"] == "none"


def test_single_syntax_repair_preserves_strings_and_checks_alias(bundle):
    raw = load(FROZEN / "CHAIN-CASE-08.json")
    raw.update(attack_type="Data_Exfiltration", unknown_items='comma,} and "quotes",]')
    text = json.dumps(raw)[:-1] + ", }"
    response, checks = bundle(raw["case_id"], text)
    assert response["result_key"]["unknown_items"] == raw["unknown_items"]
    assert checks == ["C2_Exfiltration"] * 2
    assert response["format_audit"] == ["trailing_comma", "attack_type_alias"]


def test_repair_never_bypasses_evidence_or_ambiguity_checks(bundle):
    raw = load(FROZEN / "CHAIN-CASE-08.json")
    raw.update(attack_type="Data_Exfiltration", evidence_log_ids=["LOG-19991231-0001"])
    text = json.dumps(raw)[:-1] + ",}"
    with pytest.raises(ValueError):
        bundle(raw["case_id"], text)
    result, _ = bundle(raw["case_id"], text + json.dumps(raw))
    assert result["result_key"]["attack_type"] == "insufficient_evidence"


def test_platform_bundle_rechecks_the_original_model_output(bundle):
    cid = "CHAIN-CASE-10"
    raw = load(FROZEN / f"{cid}.json")
    response, verdicts = bundle(cid, json.dumps(raw))
    out = response["result_key"]
    assert verdicts == ["Brute_Force", "none"]
    assert not out["is_malicious"] and out["recommended_action"] == "none"


@pytest.mark.parametrize("value", [None, "  "])
def test_missing_summary_uses_only_verified_citations(bundle, value):
    cid = "CHAIN-CASE-11"
    raw = load(FROZEN / f"{cid}.json")
    raw.pop("attack_chain_summary")
    if value is not None:
        raw["attack_chain_summary"] = value
    response, verdicts = bundle(cid, json.dumps(raw))
    out = response["result_key"]
    assert verdicts == ["Brute_Force", "Brute_Force"]
    assert len(out) == 11 and out["requires_human_approval"]
    assert "summary_from_evidence" in response["format_audit"]
    assert raw["evidence_log_ids"][0] in out["attack_chain_summary"]
    assert "auth_log" in out["attack_chain_summary"] and "zeek_conn" not in out["attack_chain_summary"]


def test_fenced_result_with_structured_notes(bundle):
    cid = "CHAIN-CASE-11"
    raw = load(FROZEN / f"{cid}.json")
    raw["unknown_items"] = ["缺少审计", "影响待核实"]
    text = "```json\n" + json.dumps({"result_key": json.dumps(raw)}) + "\n```"
    response, _ = bundle(cid, text)
    assert response["result_key"]["unknown_items"] == "缺少审计。影响待核实"


@pytest.mark.parametrize("fault", ["ambiguous", "duplicate", "missing", "empty", "broken"])
def test_no_guessing_when_decision_or_evidence_is_missing(bundle, fault):
    cid = "CHAIN-CASE-11"
    raw = load(FROZEN / f"{cid}.json")
    text = json.dumps(raw)
    if fault == "ambiguous":
        text += "\n" + json.dumps({k: v for k, v in raw.items() if k != "attack_chain_summary"})
    elif fault == "duplicate":
        text = '{"is_malicious":false,' + text[1:]
    elif fault == "missing":
        del raw["requires_human_approval"]
        text = json.dumps(raw)
    elif fault == "empty":
        raw.update(evidence_log_ids=[], attack_chain_summary="")
        text = json.dumps(raw)
    else:
        text = text[:-1]
    response, _ = bundle(cid, text)
    out = response["result_key"]
    assert out["attack_type"] == "insufficient_evidence" and out["requires_human_approval"]
    assert out["recommended_action"] == "none" and response["format_audit"]


@pytest.mark.parametrize("override", [{"case_id": "other"}, {"evidence_log_ids": ["LOG-19991231-0001"]}])
def test_no_reconstruction_from_foreign_data(bundle, override):
    raw = load(FROZEN / "CHAIN-CASE-11.json")
    raw.pop("attack_chain_summary")
    raw.update(override)
    with pytest.raises(ValueError):
        bundle("CHAIN-CASE-11", raw)


def test_format_retry_only_for_absent_object_once(tmp_path):
    cid = "CHAIN-CASE-11"
    seed = load(FROZEN / f"{cid}.trace.json")["input"]
    result = load(FROZEN / f"{cid}.json")
    result.update(attack_type="insufficient_evidence", is_malicious=False, recommended_action="none",
                  evidence_log_ids=[], requires_human_approval=True, risk_level="LOW")
    trace = dict(input=seed, case_id=cid, split="dev", attempts=1, format_audit=["invalid_json"],
                 model_output_observation={"contains_open_brace": False})

    def eligible():
        (tmp_path / f"{cid}.json").write_text(json.dumps(result), encoding="utf-8")
        (tmp_path / f"{cid}.trace.json").write_text(json.dumps(trace), encoding="utf-8")
        return eligible_format_retries(tmp_path, [{"case_id": cid}])

    assert eligible() == {cid: seed}
    trace["attempts"] = 2
    assert not eligible()
    trace["attempts"] = 1
    trace["model_output_observation"]["contains_open_brace"] = True
    assert not eligible()
    trace["model_output_observation"]["contains_open_brace"] = False
    result["evidence_log_ids"] = ["LOG-20261117-1102"]
    assert not eligible()
