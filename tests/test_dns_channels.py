"""检查周期性 DNS 异常的跨日志支持，以及共享解析器、网段和授权业务保护。"""

from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import patrol_queue, stream_evidence, stream_watch
from src.ai_engine.behavior_rules import assess_outbound, dns_channels
from src.ai_engine.investigation import InvestigationSession


def event(i, *, query=False, peer="192.0.2.78", **changes):
    return {
        "log_id": f"LOG-20261222-{1000 * int(query) + i:04d}",
        "log_source": "zeek_dns" if query else "zeek_conn",
        "timestamp": (datetime(2026, 12, 22, tzinfo=UTC) + timedelta(minutes=i)).isoformat(),
        "src_ip": "10.0.0.15", "asset_id": "web-prod-01", "dest_ip": peer, "dest_port": 53,
        "session_id": f"session-{i}", "action_or_method": "DNS" if query else "udp",
        "payload_summary": (
            f"qtype=TXT;query=sampledata{i:04d}.lab.test;rcode=NOERROR;answer_count=1"
            if query else "conn_state=SF;duration=0.002"
        ),
        **changes,
    }


def query_seed(rows):
    return {"case_id": f"INV-STREAM-{len(rows):018x}", "asset_id": rows[0]["asset_id"],
            "src_ip": rows[0]["src_ip"], "evidence_log_ids": [r["log_id"] for r in rows]}


@pytest.mark.parametrize("change", [
    "steady", "unverified", "uncited", "missing_reference", "local_alert", "wrong_case", "wrong_asset",
    "active", "new_signal", "error", "action", "normal", "malicious", "other_lead", "flow",
])
def test_dns_repeats_require_a_complete_inconclusive_investigation(tmp_path, change):
    rows = [event(i, query=True, bytes_out=150) for i in range(5)]
    old, new = query_seed(rows[:3]), query_seed(rows)
    case = old["case_id"]
    patrol_queue.initialize(tmp_path)
    patrol_queue.register(tmp_path, {"case_id": case, "source": old["src_ip"], "diagnosis": "unknown"},
                          rows[:3], job={"input": old, "phase": "running"})
    verdict = {"case_id": case, "attack_type": "insufficient_evidence", "is_malicious": False,
               "recommended_action": "none", "victim_asset": old["asset_id"], "evidence_log_ids": old["evidence_log_ids"]}
    record = {"case_id": case, "input": old, "result": verdict, "lead": "activity",
              "registry_verified": True, "diagnosis": "insufficient_evidence", "status": "needs_review"}
    if change == "unverified":
        record["registry_verified"] = False
    if change == "uncited":
        verdict["evidence_log_ids"] = []
    if change == "missing_reference":
        verdict["evidence_log_ids"] = old["evidence_log_ids"][:-1]
    if change == "local_alert":
        record["local_alert"] = {"confirmed": True}
    if change == "wrong_case":
        verdict["case_id"] = new["case_id"]
    if change == "wrong_asset":
        verdict["victim_asset"] = "other"
    if change == "error":
        record["error"] = "invalid_evidence"
    if change == "action":
        verdict["recommended_action"] = "block_ip"
    if change == "normal":
        record["diagnosis"] = verdict["attack_type"] = "none"
    if change == "malicious":
        verdict["is_malicious"] = True
    if change == "other_lead":
        record["lead"] = "outbound_pattern"
    if change == "new_signal":
        # 初查多引了日志，也不能用普通线索覆盖新增的周期通信告警。
        verdict["evidence_log_ids"] = new["evidence_log_ids"] + ["extra"]
    if change == "flow":
        rows.append(event(4))
    if change != "active":
        patrol_queue.complete(tmp_path, case, record)
    lead = "periodic_dns" if change == "new_signal" else "activity"
    assert stream_watch.covered_by_previous(tmp_path, new, records=rows, lead=lead) == (change == "steady")


@pytest.mark.parametrize("change", [
    {"dest_ip": "192.0.2.77"}, {"src_ip": "10.0.0.20"}, {"asset_id": "other"}, {"capture_id": "other"},
    {"bytes_out": 5000}, {"dest_port": 443}, {"log_source": "zeek_conn"}, {"timestamp": "bad"},
    {"payload_summary": "qtype=TXT;query=sampledata0004.example.org"},
    {"payload_summary": "qtype=TXT;query=sampledata0004.lab.test;rcode=SERVFAIL"},
    {"payload_summary": "qtype=A;query=sampledata0004.lab.test;rcode=NOERROR"},
    {"timestamp": event(8)["timestamp"]},
])
def test_dns_change_requires_new_review(change):
    rows = [event(i, query=True, bytes_out=150) for i in range(5)]
    seed = query_seed(rows)
    assert stream_evidence.dns_query_prefixes(seed, rows)
    rows[-1].update(change)
    assert not stream_evidence.dns_query_prefixes(seed, rows)


def test_dns_repeat_cannot_defer_burst_or_keep_extending():
    rows = [event(i, query=True, bytes_out=150) for i in range(10)]
    def covered(n):
        return sorted(len(group) for group in stream_evidence.dns_query_prefixes(query_seed(rows[:n]), rows[:n][::-1]))

    assert covered(4) == [3] and covered(5) == [3, 4] and not covered(6)
    assert covered(7) == [6] and covered(10) == [7, 8, 9]
    for row in rows:
        row["trace_id"] = "STREAM-" + "a" * 24
        row["dest_ip"] = "8.8.8.0"
    assert not covered(5)
    for row in rows:
        row["payload_summary"] += ";resolver_v1=" + "b" * 32
    assert covered(5) == [3, 4]
    rows[4]["payload_summary"] = rows[4]["payload_summary"].replace("b" * 32, "c" * 32)
    assert not covered(5)


def session(rows):
    investigation = InvestigationSession(case_id="demo", tools={}, seed_asset_id="web-prod-01")
    investigation.logs = rows
    investigation.evidence_ids = [r["log_id"] for r in rows]
    return investigation


def evidence_pair():
    records = [event(i, query=True) for i in range(8)] + [event(i) for i in (1, 3, 5)]
    subject = records[0]["src_ip"]
    ids = [r["log_id"] for r in records]
    seed = {"case_id": "INV-STREAM-" + "e" * 18, "asset_id": "web-prod-01", "src_ip": subject,
            "time_start": "2026-12-21T23:59:00Z", "time_end": "2026-12-22T00:09:00Z",
            "evidence_log_ids": ids}
    verdict = {"case_id": seed["case_id"], "attack_type": "insufficient_evidence", "is_malicious": False,
               "evidence_log_ids": ids, "victim_asset": seed["asset_id"], "attacker_ip": subject,
               "recommended_action": "none", "risk_level": "LOW", "requires_human_approval": True,
               "attack_chain_summary": "多次查询，缺少终端证据。", "unknown_items": "进程未核查。"}
    local = {"case_id": "INV-STREAM-" + "b" * 18, "diagnosis": "C2_Exfiltration",
             "verified": True, "recommendation": "none", "failures": [], "retrieval": "ok",
             "dns_peer": records[0]["dest_ip"], "evidence_log_ids": ids}
    return seed, records, verdict, local


@pytest.mark.parametrize("change", [
    {"verified": False}, {"case_id": "INV-STREAM-" + "e" * 18}, {"failures": ["query_logs"]},
    {"dns_peer": "192.0.2.111"}, {"retrieval": "degraded"}, {"recommendation": "block_ip"},
    {"diagnosis": "none"}, {"evidence_log_ids": []},
])
def test_dns_review_refuses_partial_or_reused_context(change):
    seed, records, verdict, local = evidence_pair()
    assert stream_evidence.review_dns(seed, verdict, {**local, **change}, records) is None


def test_dns_summary_recomputes_only_common_citations():
    seed, records, verdict, local = evidence_pair()
    check = stream_evidence.review_dns(seed, verdict, local, records)
    assert (check["distinct"], check["connections"], check["interval"]) == (8, 3, 60)
    assert len(check["session_pairs"]) == 3
    assert all(set(p.values()) <= set(check["common_ids"]) for p in check["session_pairs"])
    assert not check["model_peer_match"] and "sampledata" not in str(check)
    verdict["evidence_log_ids"] = verdict["evidence_log_ids"][:-1]
    assert stream_evidence.review_dns(seed, verdict, local, records) is None


def test_verified_dns_risk_survives_abstention_without_blocking_or_learning(tmp_path, monkeypatch):
    from scripts.ops import stream_watch as watch

    seed, records, verdict, local = evidence_pair()
    watch.queue.initialize(tmp_path)
    monkeypatch.setattr(watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    monkeypatch.setattr(watch.stream_response, "call_api", lambda name, *_: {"verified": name == "verify_results"})
    monkeypatch.setattr(watch.stream_response, "submit", lambda *_: pytest.fail("不可封禁解析器"))
    monkeypatch.setattr(watch, "_candidate", lambda *_: pytest.fail("不可自动生成案例"))
    record = watch._run(seed, records, {}, tmp_path, None, previous_review=local)
    assert record["result"] == verdict and record["diagnosis"] == "C2_Exfiltration"
    assert record["error"] == "dns_risk_review" and record["disposition"]["status"] == "manual_only"
    assert record["dns_review"]["connections"] == 3 and "candidate" not in record


@pytest.mark.parametrize("late", [False, True])
def test_dns_review_never_loses_a_fast_reply_or_learns_without_evidence(tmp_path, monkeypatch, late):
    from concurrent.futures import Future

    from scripts.ops import stream_watch as watch

    seed, records, verdict, local = evidence_pair()
    watch.queue.initialize(tmp_path)
    monkeypatch.setattr(watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    monkeypatch.setattr(watch.stream_response, "call_api", lambda name, *_: {"verified": name == "verify_results"})
    monkeypatch.setattr(watch.stream_response, "submit", lambda *_: pytest.fail("不能提交处置"))
    monkeypatch.setattr(watch, "_candidate", lambda *_: pytest.fail("不能生成候选案例"))
    monkeypatch.setattr(watch, "LOCAL_REVIEW_DELAY", 90)
    monkeypatch.setattr(watch, "_read_only_review", lambda *_: local)
    if late:
        monkeypatch.setattr(watch, "DNS_REVIEW_WAIT", 0)
    record = watch._run(seed, records, {}, tmp_path, None, lead="periodic_dns", can_defer=True,
                        queued_review=Future() if late else None)
    assert record["error"] == ("dns_pending" if late else "dns_risk_review")
    assert record["result"] == verdict and record["disposition"]["status"] == "manual_only"
    assert ("dns_review" in record) is not late


@pytest.mark.parametrize("change", [
    None, "query_gap", "stale", "different_peer", "missing_connection", "asset", "action", "unregistered_host",
])
def test_dns_conflicting_peer_preserves_only_independent_communication_alert(tmp_path, monkeypatch, change):
    from scripts.ops import stream_investigation
    from scripts.ops import stream_watch as watch

    seed, records, verdict, local = evidence_pair()
    queries = [r["log_id"] for r in records if r["log_source"] == "zeek_dns"]
    flows = [r["log_id"] for r in records if r["log_source"] == "zeek_conn"]
    verdict.update(attack_type="C2_Exfiltration", attacker_ip="192.0.2.211", risk_level="HIGH",
                   is_malicious=True, evidence_log_ids=queries.copy())
    local["risk_level"] = "HIGH"
    proof = {"diagnosis": "C2_Exfiltration", "risk": "HIGH", "log_ids": sorted(queries + flows)}
    proof["key"] = stream_investigation._alert_key(seed, local["case_id"], proof, records)
    local["alert"] = proof
    registry = {seed["asset_id"]: seed["src_ip"]}
    if change == "query_gap":
        verdict["evidence_log_ids"].pop()
    elif change == "stale":
        records[0]["timestamp"] = records[1]["timestamp"]
    elif change == "different_peer":
        local["dns_peer"] = "192.0.2.211"
    elif change == "missing_connection":
        records.pop()
    elif change == "asset":
        verdict["victim_asset"] = "unrelated"
    elif change == "action":
        verdict["recommended_action"] = "block_ip"
    elif change == "unregistered_host":
        registry.clear()
    watch.queue.initialize(tmp_path)
    monkeypatch.setattr(watch.stream_ingest, "asset_registry", lambda: registry)
    monkeypatch.setattr(watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    monkeypatch.setattr(watch.stream_response, "call_api", lambda name, *_: {"verified": name == "verify_results"})
    monkeypatch.setattr(watch.stream_response, "submit", lambda *_: pytest.fail("对端有争议，不得处置"))
    monkeypatch.setattr(watch, "_candidate", lambda *_: pytest.fail("不得生成候选案例"))
    record = watch._run(seed, records, {}, tmp_path, None, lead="periodic_dns", previous_review=local)
    if change == "asset":
        assert record["evidence_gap"] == "asset_mismatch" and not record["registry_verified"]
        assert record["result"] is None and "dns_review" not in record
        return
    assert record["result"] == verdict and "dns_review" not in record
    assert record["disposition"]["status"] == "manual_only"
    if change:
        assert "local_dns" not in record["stage_review"] and record.get("diagnosis_source") != "local"
    else:
        assert record["error"] == "unconfirmed_remote_endpoint"
        assert record["diagnosis"] == "C2_Exfiltration" and record["diagnosis_source"] == "local"
        assert record["stage_review"]["local_dns"] == {"common_ids": sorted(queries), "local_flow_ids": sorted(flows)}
        assert "correction_digest" not in record


def test_dns_capture_and_connections_do_not_authorize_intervention():
    rows = [event(i, query=True) for i in range(8)] + [event(i) for i in (1, 3, 5)]
    item = session(rows)
    verdict = item.build_results()
    assert verdict.attack_type == "C2_Exfiltration" and verdict.is_malicious
    assert set(verdict.evidence_log_ids) == set(item.evidence_ids)
    assert verdict.recommended_action == "none" and verdict.requires_human_approval
    assert "疑似 DNS 隧道" in verdict.attack_chain_summary
    assert "尚未确认数据泄露" in verdict.unknown_items
    alert = next(stream_evidence.dns_leads(rows))
    assert set(alert["related_event_ids"]) == set(item.evidence_ids)
    assert alert["dns_statistics"] == {"distinct": 8, "interval": 60, "connections": 3}
    assert "sampledata" not in str(alert)
    assert stream_evidence.conflict(verdict.model_dump(), rows) is None
    assert stream_evidence.conflict({**verdict.model_dump(), "recommended_action": "block_ip"}, rows) == "dns_peer_only"
    item.findings["context"] = {"asset_context": {"whitelisted_ips": [rows[0]["dest_ip"]]}}
    assert not item._behavior_facts()["dns_channels"]


@pytest.mark.parametrize("override", [
    {"asset_id": "other"}, {"dest_ip": "192.0.2.47"}, {"src_ip": "10.0.0.20"},
    {"dest_port": 80}, {"session_id": "one"}, {"payload_summary": "conn_state=S0"},
])
def test_dns_unrelated_flows_do_not_confirm_activity(override):
    queries = [event(i, query=True) for i in range(8)]
    assert not dns_channels(queries)
    assert not dns_channels(queries + [event(i, **override) for i in (1, 3, 5)])


def test_masked_resolver_must_have_matching_sessions():
    peer = "192.0.2.0"
    queries = [event(i, query=True, peer=peer) for i in range(8)]
    flows = [event(i, peer=peer) for i in (1, 3, 5)]
    assert len(dns_channels(queries + flows)) == 1
    assert not dns_channels(queries + [{**r, "session_id": "different-" + r["session_id"]} for r in flows])
    assert not dns_channels([{**r, "payload_summary": queries[0]["payload_summary"]} for r in queries] + flows)
    assert not dns_channels(queries + [event(i, peer=peer) for i in (100, 102, 104)])


def test_connections_to_one_destination_cannot_combine_different_clients():
    rows = [event(i, src_ip=f"10.0.0.{i}", dest_port=4444) for i in (1, 2, 3)]
    groups = assess_outbound(rows)
    assert len(groups) == 3 and not any(g.corroborated for g in groups)
    rows.extend([event(i, src_ip="10.0.0.1", dest_port=4444) for i in (2, 3)])
    groups = assess_outbound(rows)
    confirmed, = [g for g in groups if g.corroborated]
    assert {r["src_ip"] for r in confirmed.logs} == {"10.0.0.1"}
