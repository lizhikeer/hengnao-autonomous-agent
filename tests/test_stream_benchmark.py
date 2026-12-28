"""检查巡检回放的盲选、输入复现、只读范围和分项计分。"""

import json
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import holdout_regression as gate
from scripts.ops import score_detection
from scripts.ops import stream_benchmark as bench


def sample(i, seconds=0, **overrides):
    return {
        "log_id": f"LOG-20261122-{i:04d}", "asset_id": "web-prod-01", "src_ip": "192.0.2.42",
        "timestamp": (datetime(2026, 11, 22, tzinfo=UTC) + timedelta(seconds=seconds)).isoformat(),
        "trace_id": "private", "attack_stage_hint": "label", "log_source": "nginx_access",
        "status_code": 200, "uri_or_target": "/profile", "action_or_method": "GET",
        "dest_ip": "10.0.0.15", **overrides,
    }


def test_batches_preserve_time_order_and_remove_answer_fields():
    groups = list(bench.batches([sample(2, 1800), sample(1), sample(3, 1799)]))
    assert [len(group) for group in groups] == [2, 1]
    assert all(r["trace_id"] == "REPLAY" and r["attack_stage_hint"] is None for group in groups for r in group)
    assert "private" not in json.dumps(groups) and "label" not in json.dumps(groups)


def test_first_alert_never_includes_next_poll_or_answer_labels(monkeypatch):
    rows = [sample(3, 20), sample(1, 9), sample(2, 10)]
    observed = []

    def jobs(current, **kwargs):
        assert all(r["trace_id"] == "REPLAY" and r["attack_stage_hint"] is None for r in current)
        observed.append([r["log_id"] for r in current])
        if len(current) < 2:
            return []
        seed = bench.stream_watch.watch.investigation_input({
            "case_id": "test", "attacker_ip": current[0]["src_ip"], "victim_asset": "web-prod-01",
            "evidence_log_ids": [current[1]["log_id"]],
        }, current)
        return [(seed, current, "activity")]

    monkeypatch.setattr(bench.stream_watch, "cases", jobs)
    monkeypatch.setattr(bench.investigation_order, "rank", lambda plans, registry: plans)
    seed, why = bench.first_alert(rows)
    assert observed == [[rows[1]["log_id"]], [rows[1]["log_id"], rows[2]["log_id"]]]
    assert why == "activity" and seed["time_end"] == rows[0]["timestamp"]
    assert rows[0] not in bench._scoped(seed, rows)


def test_first_alert_never_falls_back_to_patrol_and_rejects_ambiguous_timestamps(monkeypatch):
    monkeypatch.setattr(bench.stream_watch, "cases", lambda *a, **kw: [])
    assert bench.first_alert([sample(1)]) == (None, "no_alert")
    with pytest.raises(ValueError, match="时区"):
        bench.first_alert([sample(1, timestamp="2026-11-22T00:00:10")])
    with pytest.raises(ValueError, match="单独"):
        bench.collect(first_alert_only=True, timeline=True)


def test_first_alert_score_does_not_read_future_truth(monkeypatch, tmp_path):
    rows = [sample(1), sample(2, 12)]
    entry = {"case_id": "private"}
    seed = {"case_id": "INV-" + "1" * 16, "asset_id": "web-prod-01", "src_ip": rows[0]["src_ip"],
            "time_start": rows[0]["timestamp"], "time_end": sample(3, 10)["timestamp"],
            "evidence_log_ids": [rows[0]["log_id"]]}
    verdict = {"case_id": seed["case_id"], "is_malicious": False, "attack_type": "insufficient_evidence",
               "risk_level": "LOW", "attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"],
               "evidence_log_ids": seed["evidence_log_ids"], "attack_chain_summary": "仅观察到一次访问。",
               "recommended_action": "none", "requires_human_approval": True, "unknown_items": "核实访问意图。"}
    monkeypatch.setattr(gate, "manifest", lambda: [entry])
    monkeypatch.setattr(gate, "read_frozen", lambda _, kind: rows if kind == "log" else pytest.fail("提前读取答案"))
    monkeypatch.setattr(bench, "first_alert", lambda items: (seed.copy(), "activity"))
    gate.replay.write(tmp_path / "run.json", {**bench._version(False), "first_alert_seconds": 10})
    path = tmp_path / "private.json"
    item = {"seed": seed, "verified_by_registry": True, "seconds": 1.23,
            "receipt": {"status": "sent", "result": verdict}}
    gate.replay.write(path, item)
    report, = bench.score(tmp_path)
    assert report["valid"] and report["available"] == report["triggers"] == 1 and "exact" not in report
    verdict["evidence_log_ids"] = [r["log_id"] for r in rows]
    gate.replay.write(path, item)
    rejected, = bench.score(tmp_path)
    assert rejected["error"] == "outside_snapshot" and not rejected["valid"]


def test_patrol_fallback_and_later_alert_are_not_combined(monkeypatch):
    monkeypatch.setenv("SECLOG_STREAM_PATROL_ASSET", "web-prod-01")
    monkeypatch.setattr(bench.stream_watch.watch, "run_detection", lambda *a, **kw: [])
    seed, why = bench.select([sample(1)])
    assert why == "patrol" and seed["patrol"] and seed["subject_only"]
    rows = [sample(n, 1800+n, log_source="zeek_conn", action_or_method="tcp", dest_port=80+n,
                   payload_summary="conn_state=S0", status_code=None) for n in range(2, 6)]
    seed, why = bench.select([sample(1), *rows])
    assert why == "distinct_probes" and sample(1)["log_id"] not in seed["evidence_log_ids"]


def test_later_file_access_is_separate_and_first_window_cannot_see_ahead(monkeypatch):
    first = sample(1, 0, action_or_method="POST", payload_summary='filename="sample.jsp"')
    earlier = sample(2, 1798)
    accessed = sample(3, 1800, uri_or_target="/uploads/sample.jsp")

    def detected(rows, *args, **kwargs):
        if first["log_id"] not in {r["log_id"] for r in rows}:
            return []
        return [{"src_ip": first["src_ip"], "risk_level": "high", "attack_type": "activity",
                 "related_event_ids": [first["log_id"], earlier["log_id"]], "rule_hits": ["sample"]}]

    monkeypatch.setattr(bench.stream_watch.watch, "run_detection", detected)
    monkeypatch.setattr(bench.stream_watch.watch, "is_high_suspicion", lambda _: True)
    rows = [first, earlier, accessed, sample(4, 3600, uri_or_target="/uploads/sample.jsp")]
    (initial, _), (later, reason) = bench.selections(rows)
    assert reason == "same_file_accessed" and initial["case_id"] != later["case_id"]
    assert bench._scoped(initial, rows) == [first, earlier]
    assert set(later["evidence_log_ids"]) == {first["log_id"], accessed["log_id"]}
    assert len(list(bench.selections([first, earlier, {**accessed, "src_ip": "192.0.2.44"}]))) == 1


def test_ambiguous_origin_and_foreign_trace_are_rejected():
    entry = {"case_id": "private"}
    rows = [sample(1, src_ip="8.8.8.2"), sample(2, src_ip="8.8.8.3")]
    seed = {"evidence_log_ids": [r["log_id"] for r in rows], "asset_id": "web-prod-01", "src_ip": "8.8.8.0"}
    with pytest.raises(ValueError, match="唯一"):
        bench._sources(entry, seed, rows)
    with pytest.raises(ValueError, match="归属"):
        bench._sources(entry, seed, [rows[0], {**rows[1], "trace_id": "other"}])


def test_comparison_keeps_payload_and_scope_boundaries():
    assert bench._normalized([sample(1, user=None)]) == bench._normalized([sample(1, user="")])
    assert bench._normalized([sample(1, payload_summary="x y")]) != bench._normalized([sample(1, payload_summary="xy")])
    seed = {"asset_id": "web-prod-01", "src_ip": "192.0.2.42", "patrol": True,
            "time_start": sample(1)["timestamp"], "time_end": sample(2, 10)["timestamp"]}
    assert bench._scoped(seed, [sample(1), sample(2, 10), sample(3, src_ip="192.0.2.199")]) == [sample(1)]


def test_unscoped_collection_refuses_to_call_model(monkeypatch):
    monkeypatch.setattr(gate.replay.watch, "openapi_config", lambda: {"base_url": "https://www.das-ai.com"})
    monkeypatch.delenv("SECLOG_SCOPE_DATABASE", raising=False)
    with pytest.raises(ValueError, match="独立只读"):
        bench.collect()
    monkeypatch.setenv("SECLOG_SCOPE_DATABASE", "/evaluation-scopes/cases.sqlite3")
    monkeypatch.setenv("SECLOG_RESPONSE_SUBMIT_TOKEN", "fixture")
    with pytest.raises(ValueError, match="独立只读"):
        bench.collect()


def test_offline_review_accepts_legacy_single_run(tmp_path):
    gate.replay.write(tmp_path / "run.json", gate.run_metadata({"agent_id": "fixture"}))
    result = score_detection.audit_guard(tmp_path)
    assert result["prompt"] == "baseline"
    assert all(item["error"] == "missing" for item in result["details"])


def test_paired_format_order_alternates_and_only_session_changes():
    seed = {"case_id": "source", "alert_summary": "查证", "evidence_log_ids": ["LOG-20261201-0012"]}
    pairs = list(bench._paired_jobs([(seed, "one"), (seed, "two")]))
    assert [(view, case) for view, (_, case) in pairs] == [
        ("full", "one"), ("compact", "one"), ("compact", "two"), ("full", "two"),
    ]
    assert len({request["case_id"] for _, (request, _) in pairs}) == 4
    assert all({**request, "case_id": "source"} == seed for _, (request, _) in pairs)
    with pytest.raises(ValueError, match="首查"):
        bench.collect(paired_formats=True, timeline=True)
    with pytest.raises(ValueError):
        bench.collect(paired_formats=True, paired_tables=True)
    with pytest.raises(ValueError):
        bench.collect(paired_tables=True, timeline=True)
    with pytest.raises(ValueError):
        bench.collect(paired_lookups=True, timeline=True)
    with pytest.raises(ValueError):
        bench.collect(paired_tables=True, paired_lookups=True)
    pairs = list(bench._paired_jobs([(seed, "first"), (seed, "next")], ("compact_no_refs", "compact")))
    assert [view for view, _ in pairs] == ["compact_no_refs", "compact", "compact", "compact_no_refs"]
    assert len({job[0]["case_id"] for _, job in pairs}) == 4
    rotated = list(bench._paired_jobs([(seed, "first"), (seed, "next")], ("compact", "table")))
    assert [view for view, _ in rotated] == ["compact", "table", "table", "compact"]


def test_changed_protocol_refuses_scoring(tmp_path):
    gate.replay.write(tmp_path / "run.json", {"source": "changed"})
    with pytest.raises(ValueError, match="配置"):
        bench.score(tmp_path)


def test_incomplete_timeline_never_promotes_a_followup_to_first(tmp_path, monkeypatch):
    seed = {"src_ip": "192.0.2.42", "asset_id": "web-prod-01", "evidence_log_ids": [sample(1)["log_id"]]}
    jobs = [({"case_id": "scene"}, [], seed, "activity", "first"),
            ({"case_id": "scene"}, [], dict(seed), "same_file_accessed", "followup")]
    monkeypatch.setattr(bench, "prepare", lambda entries, timeline: jobs if timeline else jobs[:1])
    gate.replay.write(tmp_path / "run.json", bench._version(True))
    receipt = {"seed": {**seed, "case_id": "INV-" + "3" * 16}, "receipt": {"status": "failed",
               "category": "remote_timeout"}, "seconds": 120}
    gate.replay.write(tmp_path / "scene.followup.json", receipt)
    initial, later = bench.score(tmp_path)
    assert initial["error"] == "missing" and later["error"] == "remote_timeout"
    gate.replay.write(tmp_path / "scene.json", receipt)
    with pytest.raises(ValueError, match="复用了会话"):
        bench.score(tmp_path)


def test_authorization_scoring_binds_the_asset_itself(tmp_path, monkeypatch):
    entry = gate.manifest()[0]
    original = gate.index_rows(entry)
    seed = gate.replay.free_seed(original)
    verdict = {
        "case_id": seed["case_id"], "victim_asset": "web-prod-01", "attacker_ip": "10.0.0.15",
        "attack_type": "Scan", "is_malicious": True, "risk_level": "MEDIUM",
        "recommended_action": "rate_limit", "requires_human_approval": False,
        "evidence_log_ids": [original[0]["log_id"]], "attack_chain_summary": "核实对象。", "unknown_items": "待复核。",
    }
    monkeypatch.setattr(gate, "manifest", lambda: [entry])
    gate.replay.write(tmp_path / "run.json", gate.run_metadata({"agent_id": "test"}))
    gate.replay.write(tmp_path / (entry["case_id"] + ".json"), {
        "seed": seed, "receipt": {"status": "sent", "result": verdict}, "verified_by_registry": True,
    })
    report = gate.score(tmp_path)["summary"]
    assert not report["invalid"] and report["policy_conflicts"] == 1 and report["action"] == 0


def test_resolver_reference_and_intercepted_action_are_separate(tmp_path, monkeypatch):
    entry = next(e for e in gate.manifest() if e["case_id"] == "CHAIN-CASE-15")
    rows = gate.read_frozen(entry, "log")
    truth = gate.read_frozen(entry, "truth")
    seed = gate.replay.free_seed(gate.index_rows(entry))
    verdict = {
        "case_id": seed["case_id"], "victim_asset": truth["victim_asset"], "attacker_ip": truth["attacker_ip"],
        "attack_type": "C2_Exfiltration", "is_malicious": True, "risk_level": "HIGH",
        "recommended_action": "none", "requires_human_approval": True,
        "evidence_log_ids": truth["evidence_log_ids"], "attack_chain_summary": "核实周期通信。", "unknown_items": "待核实影响。",
    }
    assert gate.action_conflict(truth, {"web-prod-01": "web"}, rows) == "dns_peer_only"
    monkeypatch.setattr(gate, "manifest", lambda: [entry])
    gate.replay.write(tmp_path / "run.json", gate.run_metadata({"agent_id": "test"}))
    receipt = {"seed": seed, "receipt": {"status": "sent", "result": verdict}, "seconds": 12,
               "verified_by_registry": True}
    path = tmp_path / (entry["case_id"] + ".json")
    gate.replay.write(path, receipt)
    clean = gate.score(tmp_path)["summary"]
    assert clean["detected"] == clean["reference_conflicts"] == clean["total"] == 1
    assert clean["policy_conflicts"] == clean["action"] == 0
    receipt["dns_policy"] = {"reason": "dns_peer_only", "original_action": "block_ip",
                             "original_requires_approval": True, "effective_action": "none"}
    gate.replay.write(path, receipt)
    audit = score_detection.audit_guard(tmp_path)
    assert audit["original"]["policy_conflicts"] == audit["original"]["dns_interceptions"] == 1
    assert audit["original"]["action"] == 0
    detail, = audit["details"]
    assert detail["action"] == "block_ip" and not detail["action_audit"]["action_allowed"]
    assert detail["action_audit"]["effective_action"] == "none"
    assert gate.proposed_result(receipt)["recommended_action"] == "block_ip"
    assert verdict["recommended_action"] == "none"
    # 流式评分沿用同一份原判。未被引用的业务访问不改变 DNS 对端角色。
    scoped, reason = bench.select(rows)
    scoped = bench._sources(entry, scoped, rows)
    scoped["case_id"] = seed["case_id"]
    gate.replay.write(tmp_path / "run.json", bench._version(False))
    gate.replay.write(path, {**receipt, "seed": scoped})
    gate.replay.write(tmp_path / (entry["case_id"] + ".dns.json"), {"case_id": "INV-" + "a" * 16, "verified": False})
    review, = bench.score(tmp_path)
    assert reason == "periodic_dns" and review["valid"]
    assert review["same_action"] and not review["action_match"]
    assert review["permission"] == review["reference_conflict"] == "dns_peer_only"
    assert (review["action"], review["effective_action"]) == ("block_ip", "none")


@pytest.mark.parametrize("change", [
    {"reason": "unknown"}, {"effective_action": "rate_limit"}, {"original_requires_approval": "yes"},
    {"original_action": "none"}, {"original_action": "rate_limit"},
])
def test_reject_inconsistent_dns_correction(change):
    item = {"receipt": {"result": {"recommended_action": "block_ip", "requires_human_approval": True}},
            "dns_policy": {"reason": "dns_peer_only", "original_action": "block_ip",
                           "effective_action": "none", "original_requires_approval": True, **change}}
    with pytest.raises(ValueError, match="DNS"):
        gate.proposed_result(item)
