"""验证同网段 DNS 解析器在采集、巡检和共同引用复核中保持独立。"""

import json
import secrets
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import stream_evidence, stream_ingest
from src.ai_engine.behavior_rules import dns_channels, dns_resolver
from src.operations import dns_policy

START = datetime(2026, 12, 27, 10, tzinfo=UTC)
HOST = "10.0.0.15"
ASSET = "web-prod-01"
A, B = "8.8.8.11", "8.8.8.12"


@pytest.fixture(autouse=True)
def enable(tmp_path, monkeypatch):
    key = tmp_path / "key"
    key.write_bytes(secrets.token_bytes(32))
    monkeypatch.setenv("SECLOG_OBJECT_KEY", str(key))
    monkeypatch.setenv("SECLOG_DNS_LINK_SINCE", START.isoformat())
    monkeypatch.setenv("SECLOG_EGRESS_LINK_SINCE", START.isoformat())


def records(peers, start=START):
    """在内存里构造 Zeek 日志。每个查询有独立会话和同一时刻的连接。"""
    rows = []
    for i, peer in enumerate(peers):
        host = {"ts": (start + timedelta(minutes=i)).timestamp(), "id.orig_h": HOST, "id.orig_p": 18000 + i,
                "id.resp_h": peer, "id.resp_p": 53, "proto": "udp", "uid": f"example{i}"}
        pair = {
            "dns": {"qtype_name": "TXT", "query": f"sampledata{i:04d}.lab.test", "rcode_name": "NOERROR",
                    "answer_count": 1},
            "conn": {"conn_state": "SF", "duration": 0.03, "orig_bytes": 62, "resp_bytes": 40},
        }
        for kind, fields in pair.items():
            event = {"fields": {"asset_id": ASSET, "asset_ip": HOST}, "message": json.dumps({**host, **fields}),
                     "log": {"file": {"path": f"/logs/{kind}.log"}, "offset": i}}
            row = stream_ingest.parse_event(event)["row"]
            rows.append({**row, "log_id": f"LOG-20261227-{len(rows) + 1:04d}"})
    return rows


@pytest.mark.parametrize(("first", "second"), [(A, B), ("2606:4700:4700::1111", "2606:4700:4700::2222")])
def test_masked_resolvers_cannot_supply_each_others_queries_or_flows(first, second):
    rows = records([first, second] * 3)
    assert len({r["dest_ip"] for r in rows}) == 1
    assert first not in json.dumps(rows) and second not in json.dumps(rows)
    assert len({dns_resolver(r) for r in rows}) == 2
    assert not dns_channels(rows) and not list(stream_evidence.dns_leads(rows))
    # 同端口、同会话、同时间仍须核对解析器。只替换连接侧的真实对端。
    queries = records([first] * 6)[::2]
    flows = records([second] * 6)[1::2]
    assert not dns_channels(queries + flows)


def test_two_real_series_remain_separate_and_keep_dns_protection():
    rows = records([A, B] * 6)
    groups = dns_channels(rows)
    assert len(groups) == 2 and dns_channels(rows[::-1]) == groups
    leads = list(stream_evidence.dns_leads(rows))
    assert len(leads) == 2
    assert {frozenset(c["related_event_ids"]) for c in leads} == {
        frozenset(g["query_ids"] + g["flow_ids"]) for g in groups
    }
    for lead in leads:
        selected = [r for r in rows if r["log_id"] in lead["related_event_ids"]]
        assert len(selected) == 12 and lead["dns_matches"] == 6
        tag, = {dns_resolver(r) for r in selected}
        assert tag and tag not in json.dumps(lead)
        claim = {"victim_asset": ASSET, "recommended_action": "block_ip", "attacker_ip": selected[0]["dest_ip"],
                 "evidence_log_ids": lead["related_event_ids"]}
        assert dns_policy.cited_restriction(claim, rows) == "dns_peer_only"


def test_joint_review_needs_one_resolver_even_with_a_common_masked_address():
    rows = records([A, B] * 6)
    ids = [row["log_id"] for row in rows]
    seed = {"case_id": "initial", "asset_id": ASSET, "src_ip": HOST, "evidence_log_ids": ids}
    verdict = {"case_id": "initial", "attack_type": "insufficient_evidence",
               "victim_asset": ASSET, "attacker_ip": HOST, "evidence_log_ids": ids}
    local = {"case_id": "independent", "verified": True, "diagnosis": "C2_Exfiltration", "retrieval": "ok",
             "recommendation": "none", "dns_peer": rows[0]["dest_ip"], "evidence_log_ids": ids}
    assert stream_evidence.review_dns(seed, verdict, local, rows) is None
    # 只采纳两份回执都引用、且能归属于同一解析器的记录。
    one = [r["log_id"] for r in rows if dns_resolver(r) == dns_resolver(rows[0])]
    verdict["evidence_log_ids"] = one
    verified = stream_evidence.review_dns(seed, verdict, local, rows)
    assert verified["common_ids"] == sorted(one) and len(verified["session_pairs"]) == 6
    local["evidence_log_ids"] = sorted(set(ids) - set(one))
    assert stream_evidence.review_dns(seed, verdict, local, rows) is None


def test_daily_rotation_never_combines_three_queries_from_each_day():
    midnight = START.replace(hour=0) + timedelta(days=1)
    rows = records([A] * 6, midnight - timedelta(minutes=3))
    assert len({dns_resolver(row) for row in rows}) == 2
    assert not dns_channels(rows) and not list(stream_evidence.dns_leads(rows))


def test_web_traffic_skips_resolver_lookup_but_duplicate_connections_are_checked(monkeypatch):
    from src.ai_engine import behavior_rules

    rows = records([A] * 6)
    web = [{**row, "log_source": "nginx_access", "log_id": f"web-{i}"} for i, row in enumerate(rows)]
    extra = [{**row, "log_id": f"extra-{i}"} for i, row in enumerate(rows) if row["log_source"] == "zeek_conn"]

    def checked(row):
        assert row["log_source"] in {"zeek_dns", "zeek_conn"}
        return dns_resolver(row)

    monkeypatch.setattr(behavior_rules, "dns_resolver", checked)
    assert dns_channels(rows, context=web) == dns_channels(rows)
    assert not dns_channels(rows, context=web + extra)


def test_tag_rotation_and_old_replays(monkeypatch):
    row = records([A])[0]
    assert row == records([A])[0]
    tag = dns_resolver(row)
    assert tag and tag != dns_resolver(records([A], START + timedelta(days=1))[0])
    other = {**row, "asset_id": "another", "payload_summary": ""}
    stream_ingest._bind_outbound_peer(other, A, HOST)
    assert dns_resolver(other) != tag
    egress = {**row, "log_source": "zeek_conn", "dest_port": 443, "payload_summary": ""}
    stream_ingest._bind_outbound_peer(egress, A, HOST)
    assert "peer_v1=" in egress["payload_summary"] and tag not in egress["payload_summary"]
    before = START - timedelta(hours=1)
    old = records([A] * 6, before)
    monkeypatch.delenv("SECLOG_DNS_LINK_SINCE")
    assert old == records([A] * 6, before)
    assert not dns_channels(old)
    lead, = stream_evidence.dns_leads(old)
    assert lead["dns_statistics"] is None and "待核实" in lead["rule_hits"][0]


@pytest.mark.parametrize("issue", ["invalid", "missing", "repeated", "untrusted_trace"])
def test_incomplete_tags_cannot_prove_a_channel(issue):
    rows = records([A] * 6)
    for row in rows:
        payload, _, value = row["payload_summary"].partition(";resolver_v1=")
        if issue == "untrusted_trace":
            row["trace_id"] = "STREAM-bad"
        else:
            row["payload_summary"] = payload + {
                "missing": "", "invalid": ";resolver_v1=bad", "repeated": ";resolver_v1=" + value + ";resolver_v1=" + value,
            }[issue]
    assert all(dns_resolver(r) is None for r in rows)
    assert not dns_channels(rows)
    assert all(not c["dns_statistics"] for c in stream_evidence.dns_leads(rows))
