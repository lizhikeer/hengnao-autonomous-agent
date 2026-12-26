"""对照常用 Web 端口的周期请求、长连接、发送方向及调用方会话，防止仅凭监控或备份节奏定性。"""

from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import stream_evidence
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


@pytest.mark.parametrize("mode", [
    "monitor", "long", "telemetry", "backup", "no_post", "no_flow", "mismatch", "delayed_post",
    "empty_post", "same_endpoint", "other_peer", "download", "unknown", "late", "other_port",
])
def test_single_or_unrelated_indicators_do_not_authorize_action(mode):
    rows = records(mode)
    assert not any(g.corroborated for g in assess_outbound(rows))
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
