"""对照常用 Web 端口的周期请求、长连接、发送方向及调用方会话，防止仅凭监控或备份节奏定性。"""

from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import (
    patrol_queue,
    stream_evidence,
    stream_investigation,
    stream_watch,
)
from src.ai_engine.behavior_rules import assess_outbound
from src.ai_engine.investigation import InvestigationSession

BASE = datetime(2026, 12, 26, 9, tzinfo=UTC)
HOST = "10.0.0.15"
ASSET = "web-prod-01"
PEER = "192.0.2.85"


def event(i, seconds, method, *, port=443, path="/service", session=None, sent=90, received=128):
    flow = method == "TCP"
    return {
        "timestamp": (BASE + timedelta(seconds=seconds)).isoformat(), "log_id": f"LOG-20261226-{i:04d}",
        "trace_id": f"STREAM-{i:024x}", "asset_id": ASSET, "src_ip": HOST,
        "dest_ip": PEER, "dest_port": port, "src_port": 51000 + i,
        "log_source": "zeek_conn" if flow else "zeek_http", "action_or_method": method,
        "status_code": None if flow else 200, "uri_or_target": f"{PEER}:{port}" if flow else path,
        "session_id": session, "bytes_out": received,
        "payload_summary": f"conn_state=SF;duration=180;orig_bytes={sent}" if flow else f"request_body_len={sent}",
    }


def records(mode):
    reads = [event(i, i * 90, "GET", session=f"r{i}") for i in range(1, 5)]
    flows = [event(i + 10, i * 90 - 1, "TCP", session=f"r{i}") for i in range(1, 5)]
    post = event(20, 400, "POST", path="/submit", session="p")
    if mode == "monitor":
        return reads
    if mode == "long":
        return flows
    if mode == "telemetry":
        return [event(i, i * 90, "POST") for i in range(1, 5)]
    if mode == "backup":
        return [event(i, i * 90, "TCP", sent=2_000_000) for i in range(1, 5)]
    if mode in {"surge", "download", "unknown", "late", "other_port"}:
        last = event(25, 900 if mode == "late" else 420, "TCP", session="final",
                     sent=100 if mode == "download" else 2_000_000, received=5_000_000,
                     port=80 if mode == "other_port" else 443)
        if mode == "unknown":
            last["payload_summary"] = "conn_state=SF;duration=230;resp_bytes=5000000"
        return [*flows, last]
    if mode == "no_post":
        return [*reads, *flows]
    if mode == "no_flow":
        return [*reads, post]
    if mode == "mismatch":
        for r in flows:
            r["session_id"] = "different-" + r["session_id"]
    if mode == "delayed_post":
        post["timestamp"] = (BASE + timedelta(seconds=1600)).isoformat()
    if mode == "empty_post":
        post["payload_summary"] = "request_body_len=0"
    if mode == "same_endpoint":
        post["uri_or_target"] = "/service"
    if mode == "other_peer":
        post["dest_ip"] = "192.0.2.86"
    if mode == "untagged":
        for r in [*reads, *flows, post]:
            r["session_id"] = None
    return sorted([*reads, *flows, post], key=lambda r: r["timestamp"])


def investigate(rows):
    session = InvestigationSession(case_id="test", seed_asset_id=ASSET, seed_src_ip=HOST, tools={})
    session.logs = rows
    session.evidence_ids = [r["log_id"] for r in rows]
    return session.build_results()


def seed_for(rows):
    return {"asset_id": ASSET, "src_ip": HOST, "time_start": BASE.isoformat(),
            "time_end": (BASE + timedelta(minutes=30)).isoformat(), "evidence_log_ids": [r["log_id"] for r in rows]}


@pytest.mark.parametrize("change", [
    "complete", "inbound", "monitor", "no_flow", "transfer", "incomplete", "untrusted", "two_peers", "mismatch",
])
def test_query_identifies_registered_connections_and_requests_separately(change, monkeypatch, tmp_path):
    from api import app, datasource
    from api.evidence_check import EvidenceRegistry
    from mcp_server.server import seclog_query_logs
    from src import investigation_scope

    rows = records({"monitor": "monitor", "no_flow": "no_flow", "transfer": "surge", "mismatch": "mismatch"}
                   .get(change, "combined"))
    if change == "untrusted":
        rows[0]["log_id"] = "untrusted"
    if change == "two_peers":
        rows.extend(dict(r, dest_ip="192.0.2.88", log_id=f"LOG-20261226-{i + 101:04d}")
                    for i, r in enumerate(records("combined")))
    if change == "inbound":
        for row in rows:
            row.update(src_ip=PEER, dest_ip=HOST)
    case = "INV-STREAM-" + "d" * 18
    seed = {**seed_for(rows), "src_ip": rows[0]["src_ip"], "case_id": case, "run_mode": "evaluation"}
    # 模拟一次无初筛编号的范围查询，仅检验工具返回的编号。
    seed.pop("evidence_log_ids")
    monkeypatch.setenv("SECLOG_SCOPE_DATABASE", str(tmp_path / "scope.sqlite3"))
    investigation_scope.bind(seed)
    monkeypatch.setattr(app, "registry", EvidenceRegistry())
    source = datasource.ClickHouseLogSource()
    monkeypatch.setattr(app, "_log_source", lambda: source)
    monkeypatch.setattr(source, "query", lambda _: datasource.LogQueryResult(
        items=rows, total=len(rows) + (change == "incomplete"), data_source="clickhouse",
    ))
    result = seclog_query_logs(case_id=case, src_ip=seed["src_ip"])
    hints = [text for text in result["meta"]["notes"] if "周期 GET" in text]
    assert len(hints) == int(change == "complete")
    if hints:
        assert all(hints[0].count(row["log_id"]) == 1 for row in rows)
        assert all(term not in hints[0] for term in (HOST, PEER, "/submit", "conn_state", "request_body_len"))


@pytest.mark.parametrize("mode", [
    "monitor", "long", "telemetry", "backup", "no_post", "no_flow", "mismatch", "delayed_post",
    "empty_post", "same_endpoint", "other_peer", "download", "unknown", "late", "other_port",
])
def test_single_or_unrelated_indicators_do_not_authorize_action(mode):
    rows = records(mode)
    assert not any(g.corroborated for g in assess_outbound(rows))
    assert not stream_evidence.outbound_lead(ASSET, rows, {ASSET: HOST})
    verdict = investigate(rows)
    assert not verdict.is_malicious and verdict.recommended_action == "none"
    assert not stream_evidence.outbound_note(seed_for(rows), rows, {ASSET: HOST})
    cloud = {**verdict.model_dump(), "is_malicious": True, "attacker_ip": PEER,
             "attack_type": "C2_Exfiltration", "evidence_log_ids": [r["log_id"] for r in rows]}
    reason, timeline = stream_evidence.review(cloud, rows)
    assert reason and "C2_Exfiltration" in timeline["unsupported"]


@pytest.mark.parametrize("mode", ["combined", "untagged", "surge"])
def test_egress_observation_uses_only_returned_flow_and_request_evidence(mode):
    rows = records(mode)[::-1]
    answer = investigate(rows)
    assert answer.is_malicious and answer.attack_type == "C2_Exfiltration"
    assert answer.attacker_ip == PEER and answer.victim_asset == ASSET
    assert "尚未确认数据泄露" in answer.unknown_items
    seed = seed_for(rows)
    endpoint, kind, sequence = stream_evidence.outbound_sequence(seed, rows)
    assert endpoint == PEER and sequence["interval"] == 90
    assert set(sequence["connections"]) <= set(answer.evidence_log_ids)
    reason, timeline = stream_evidence.review(answer.model_dump(), rows)
    assert not reason and timeline["stages"][0][kind] == sequence
    if mode == "surge":
        assert sequence["sent"] == 2_000_000 and sequence["transfer"] == rows[0]["log_id"]
        assert "2000000 字节" in answer.attack_chain_summary
    else:
        assert len(sequence["reads"]) == 4 and sequence["post"] == rows[0]["log_id"]
        assert sequence["matched_sessions"] == (4 if mode == "combined" else 0)
        assert "主动外连" in answer.attack_chain_summary and "4 次 GET" in answer.attack_chain_summary
    note = stream_evidence.outbound_note(seed, rows, {ASSET: HOST})
    assert "90 秒" in note and not any(value in note for value in ("/service", "/submit", HOST, PEER, "LOG-"))
    partial = {**answer.model_dump(), "evidence_log_ids": [r["log_id"] for r in rows[1:]]}
    assert stream_evidence.review(partial, rows)[1]["unsupported"] == ["C2_Exfiltration"]


@pytest.mark.parametrize("mode", ["combined", "untagged", "surge"])
def test_trigger_includes_each_observed_phase_before_cloud_review(mode, monkeypatch):
    rows = records(mode)
    earlier = event(100, 10, "GET", path="/unrelated")
    background = dict(event(101, 20, "TCP"), dest_ip="192.0.2.90")
    # 关闭其他初筛规则，确认不依赖既有连接告警或模型返回才发现整组通信。
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *_a, **_kw: [])
    monkeypatch.setattr(stream_watch.stream_ingest, "asset_registry", lambda: {ASSET: HOST})
    (seed, _), = stream_watch.cases([*rows[::-1], earlier, background])
    assert set(seed["evidence_log_ids"]) == {r["log_id"] for r in rows}
    assert seed["src_ip"] == HOST and seed["asset_id"] == ASSET
    assert not any(value in seed["alert_summary"] for value in (PEER, "/service", "LOG-", "/submit"))
    if mode != "surge":
        assert "周期 GET" in seed["alert_summary"] and "POST" in seed["alert_summary"]
    assert "candidate" not in seed and "recommended_action" not in seed


@pytest.mark.parametrize("change", ["foreign", "duplicate", "shared_host", "protected", "ambiguous", "wrong_asset"])
def test_outbound_trigger_rejects_unattributable_evidence(change):
    rows = records("combined")
    registry = {ASSET: HOST}
    if change == "foreign":
        rows[-1]["src_ip"] = "10.0.0.88"
    if change == "duplicate":
        rows.append(dict(rows[-1]))
    if change == "shared_host":
        registry["other"] = HOST
    if change == "protected":
        registry["other"] = PEER
    if change == "ambiguous":
        rows.extend(dict(r, log_id=r["log_id"] + "-other", dest_ip="192.0.2.90") for r in list(rows))
    if change == "wrong_asset":
        rows[-1]["asset_id"] = "web-prod-02"
    assert not stream_evidence.outbound_lead(ASSET, rows, registry)


@pytest.mark.parametrize("change", ["account", "duplicate", "scope", "trigger", "registry", "order", "port"])
def test_egress_summary_is_scoped_and_not_transferred_to_other_alerts(change):
    rows = records("combined")
    seed = seed_for(rows)
    registry = {ASSET: HOST}
    if change == "account":
        seed["src_ip"] = "10.0.0.77"
    if change == "duplicate":
        rows.append(rows[0])
    if change == "scope":
        seed["time_end"] = rows[-1]["timestamp"]
    if change == "trigger":
        seed["evidence_log_ids"] = ["other"]
    if change == "registry":
        registry["other"] = PEER
    if change == "order":
        rows[-1]["timestamp"] = BASE.isoformat()
    if change == "port":
        rows[-1]["dest_port"] = 80
    assert not stream_evidence.outbound_note(seed, rows, registry)


def partial_exchange(mode="combined"):
    rows = records(mode)
    if mode == "one_missing":
        # 保留两条不同的长连接。恒脑引用全部请求和第一条连接，本地引用完整序列。
        rows = [r for r in rows if r["log_source"] != "zeek_conn" or r["session_id"] in {"r1", "r3"}]
    seed = seed_for(rows)
    peer, name, facts = stream_evidence.outbound_sequence(seed, rows)
    signal = {"diagnosis": "C2_Exfiltration", "log_ids": list(seed["evidence_log_ids"]), name: facts}
    ids = [*facts.get("reads", [])[:2], *facts["connections"][:2], facts.get("post") or facts.get("transfer")]
    if mode == "one_missing":
        ids = [*facts["reads"], facts["connections"][0], facts["post"]]
    verdict = {**investigate(rows).model_dump(), "attacker_ip": peer, "recommended_action": "none",
               "requires_human_approval": True, "evidence_log_ids": ids}
    return seed, verdict, signal, rows, {ASSET: HOST}


@pytest.mark.parametrize("mode", ["combined", "untagged", "surge", "one_missing"])
@pytest.mark.parametrize("conflict", ["unverified_chain", "contradictory_diagnosis"])
def test_local_outbound_notice_survives_disputed_receipt(mode, conflict, tmp_path, monkeypatch):
    seed, verdict, signal, rows, registry = partial_exchange(mode)
    if conflict == "contradictory_diagnosis":
        verdict.update(is_malicious=False, evidence_log_ids=signal["log_ids"])
    seed.update(case_id="INV-STREAM-" + "a" * 18, run_mode="evaluation")
    verdict["case_id"] = seed["case_id"]
    patrol_queue.initialize(tmp_path)
    monkeypatch.setenv("SECLOG_SCOPE_DATABASE", str(tmp_path / "scope.sqlite3"))
    monkeypatch.setattr(stream_watch.stream_ingest, "asset_registry", lambda: registry)
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    monkeypatch.setattr(stream_watch.stream_response, "submit", lambda *_: pytest.fail("不能创建处置"))
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: pytest.fail("不能写入案例"))

    def api(name, args, **_):
        if name == "query_logs":
            return {"meta": {"data_source": "clickhouse", "total": len(rows)}, "items": rows}
        if name == "get_context":
            return {"asset_context": {"asset_id": ASSET, "role": "web", "ip": HOST}}
        if name == "search_knowledge":
            return {"meta": {"total": 1, "retrieval_mode": "hybrid", "degraded": False},
                    "items": [{"card_id": "KB-FIXTURE", "version": 1}]}
        assert name == "verify_results"
        return {"verified": True}

    monkeypatch.setattr(stream_watch.stream_response, "call_api", api)
    local = stream_investigation.examine(seed, rows)
    record = stream_watch._run(seed, rows, {}, tmp_path, None, previous_review=local, queued_guard={})
    assert record["status"] == "needs_review" and record["error"] == conflict
    assert record["result"] == verdict and record["diagnosis_source"] == "local"
    assert record["diagnosis"] == signal["diagnosis"]
    assert record["stage_review"]["shared_outbound_ids"] == sorted(verdict["evidence_log_ids"])
    if mode == "one_missing" and conflict == "unverified_chain":
        missed = signal["web_exchange"]["connections"][1]
        assert record["stage_review"]["local_outbound_ids"] == [missed]
        assert missed not in record["result"]["evidence_log_ids"]
    assert record["disposition"]["status"] == "manual_only"
    assert not any(record.get(k) for k in ("action", "approval_id", "candidate", "correction_digest"))


@pytest.mark.parametrize("change", ["partial", "source_as_attacker", "unapproved", "request_block"])
def test_contradictory_outbound_requires_full_sequence_and_correct_direction(change):
    seed, verdict, signal, rows, registry = partial_exchange()
    verdict["is_malicious"] = False
    if change != "partial":
        verdict["evidence_log_ids"] = signal["log_ids"]
    if change == "source_as_attacker":
        verdict["attacker_ip"] = HOST
    if change == "unapproved":
        verdict["requires_human_approval"] = False
    if change == "request_block":
        verdict["recommended_action"] = "block_ip"
    assert not stream_evidence.shared_outbound(seed, verdict, signal, rows, registry)


@pytest.mark.parametrize("change", [
    "missing_read", "no_connections", "not_triggered", "partial_local", "unmatched_local",
    "other_source", "duplicate", "transfer_only", "request_block", "contradiction", "unapproved",
])
def test_one_missing_connection_needs_the_rest_of_the_local_sequence(change):
    seed, verdict, signal, rows, registry = partial_exchange("one_missing")
    omitted = signal["web_exchange"]["connections"][1]
    if change == "missing_read":
        verdict["evidence_log_ids"].pop(0)
    if change == "no_connections":
        verdict["evidence_log_ids"].remove(signal["web_exchange"]["connections"][0])
    if change == "not_triggered":
        seed["evidence_log_ids"].remove(omitted)
    if change == "partial_local":
        signal["log_ids"].remove(omitted)
    if change == "unmatched_local":
        signal["log_ids"].append("unrelated")
    if change == "other_source":
        next(r for r in rows if r["log_id"] == omitted)["src_ip"] = "10.0.0.17"
    if change == "duplicate":
        verdict["evidence_log_ids"].append(verdict["evidence_log_ids"][0])
    if change == "transfer_only":
        seed, verdict, signal, rows, registry = partial_exchange("surge")
        verdict["evidence_log_ids"].pop(0)
    if change == "request_block":
        verdict["recommended_action"] = "block_ip"
    if change == "contradiction":
        verdict["is_malicious"] = False
    if change == "unapproved":
        verdict["requires_human_approval"] = False
    assert not stream_evidence.shared_outbound(seed, verdict, signal, rows, registry)


@pytest.mark.parametrize("background", ["unrelated", "trigger", "other_transfer", "different_host"])
def test_unrelated_connection_cannot_contribute_to_a_confirmed_exchange(background):
    seed, verdict, signal, rows, registry = partial_exchange()
    expected = sorted(verdict["evidence_log_ids"])
    extra = records("surge") if background == "other_transfer" else [event(70, 300, "TCP")]
    for row in extra:
        row.update(log_id=row["log_id"] + "-extra", dest_ip="192.0.2.108")
        if background == "different_host":
            row["src_ip"] = "10.0.0.19"
        if background == "trigger":
            seed["evidence_log_ids"].append(row["log_id"])
        verdict["evidence_log_ids"].append(row["log_id"])
    shared = stream_evidence.shared_outbound(seed, verdict, signal, rows + extra, registry)
    assert shared == (expected if background == "unrelated" else [])


@pytest.mark.parametrize("change", [
    "unverified", "wrong_peer", "protected", "different_host", "scope", "partial_local", "partial_remote",
    "no_post", "no_flow", "duplicate", "mismatch", "another_group", "shared", "other_service", "action", "order",
])
def test_joint_outbound_review_requires_one_matching_exchange(change, monkeypatch):
    seed, verdict, signal, rows, registry = partial_exchange()
    if change == "unverified":
        signal = None
    if change == "wrong_peer":
        verdict["attacker_ip"] = "192.0.2.86"
    if change == "protected":
        registry["other"] = PEER
    if change == "different_host":
        registry[ASSET] = "10.0.0.17"
    if change == "scope":
        seed["time_end"] = rows[-1]["timestamp"]
    if change == "partial_local":
        signal["log_ids"].remove(signal["web_exchange"]["reads"][-1])
    if change == "partial_remote":
        verdict["evidence_log_ids"].pop(0)
    if change == "no_post":
        verdict["evidence_log_ids"].pop()
    if change == "no_flow":
        verdict["evidence_log_ids"].pop(2)
    if change == "duplicate":
        verdict["evidence_log_ids"].append(verdict["evidence_log_ids"][0])
    if change == "mismatch":
        signal["web_exchange"]["interval"] = 120
    if change == "another_group":
        extra = [dict(row, log_id=row["log_id"] + "-2", dest_ip="192.0.2.86") for row in rows]
        rows.extend(extra)
        seed["evidence_log_ids"].extend(row["log_id"] for row in extra)
    if change == "shared":
        monkeypatch.setenv("SECLOG_SHARED_SOURCES", PEER)
    if change == "other_service":
        row = event(90, 230, "TCP", port=80)
        rows.append(row)
        signal["log_ids"].append(row["log_id"])
        verdict["evidence_log_ids"].append(row["log_id"])
    if change == "action":
        verdict["recommended_action"] = "block_ip"
    if change == "order":
        rows[-1]["timestamp"] = BASE.isoformat()
    assert not stream_evidence.shared_outbound(seed, verdict, signal, rows, registry)
