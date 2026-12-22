"""检查周期性 DNS 异常的跨日志支持，以及共享解析器、网段和授权业务保护。"""

from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import stream_evidence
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


def session(rows):
    investigation = InvestigationSession(case_id="demo", tools={}, seed_asset_id="web-prod-01")
    investigation.logs = rows
    investigation.evidence_ids = [r["log_id"] for r in rows]
    return investigation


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
