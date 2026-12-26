"""内存回放 DNS 查询和连接记录，分别检查巡检入口、周期判断和处置建议，不发送网络请求。"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from scripts.ops import stream_evidence
from src.ai_engine.behavior_rules import dns_channels
from src.ai_engine.investigation import InvestigationSession


def observations(times, *, peer="192.0.2.78", same_label=False, wrong_session=False, state="SF"):
    rows = []
    for i, seconds in enumerate(times):
        label = f"sampledata{0 if same_label else i:04d}"
        row = {
            "log_id": f"LOG-20261226-{i + 1:04d}", "asset_id": "web-prod-01", "src_ip": "10.0.0.15",
            "timestamp": (datetime(2026, 12, 26, tzinfo=UTC) + timedelta(seconds=seconds)).isoformat(),
            "log_source": "zeek_dns", "session_id": f"q{i}", "dest_ip": peer, "dest_port": 53,
            "action_or_method": "DNS",
            "payload_summary": f"qtype=TXT;query={label}.lab.test;rcode=NOERROR;answer_count=1",
        }
        rows.append(row)
        if i % 2 == 0:
            rows.append({**row, "log_id": f"LOG-20261226-{i + 1001:04d}", "log_source": "zeek_conn",
                         "session_id": f"other{i}" if wrong_session else row["session_id"],
                         "action_or_method": "udp", "payload_summary": "conn_state=" + state})
    return rows


def scenarios():
    regular = list(range(0, 540, 90))
    yield "six_observations", observations(regular), True
    yield "seven_observations", observations(range(0, 840, 120)), True
    yield "long_window", observations(range(0, 2040, 60)), True
    yield "separated_tail", observations([*regular, 4000]), True
    yield "masked_peer", observations(regular, peer="192.0.2.0"), True
    yield "batch", observations([0, 0, 90, 90, 180, 180]), False
    yield "retries", observations(regular, same_label=True), False
    yield "unrelated_sessions", observations(regular, peer="192.0.2.0", wrong_session=True), False
    yield "failed_connections", observations(regular, state="S0"), False
    yield "insufficient_times", observations(regular[:5]), False
    yield "irregular", observations([0, 2, 52, 242, 253, 670]), False
    yield "queries_only", [r for r in observations(regular) if r["log_source"] == "zeek_dns"], False
    rows = observations(regular)
    yield "other_asset", [{**r, "asset_id": "other"} if r["log_source"] == "zeek_conn" else r for r in rows], False


def session_scenarios():
    """固定 TXT 查询序列，只改变连接归属、采样时刻或应答，检查是否会拼接无关记录。"""
    queries = [dict(r, src_port=40000 + i) for i, r in enumerate(
        row for row in observations(range(0, 480, 60)) if row["log_source"] == "zeek_dns"
    )]

    def flow(i):
        return {**queries[i], "log_source": "zeek_conn", "action_or_method": "udp",
                "log_id": f"LOG-20261226-{1000 + i:04d}", "payload_summary": "conn_state=SF;duration=0.03"}

    flows = [flow(i) for i in (0, 2, 4, 6)]
    other = [dict(r, session_id=f"other{i}") for i, r in enumerate(flows)]
    extra = [{**r, "log_id": f"LOG-20261226-{3000 + i:04d}", "log_source": "zeek_dns",
              "action_or_method": "DNS", "payload_summary": "qtype=A;query=status.lab.test;rcode=NOERROR;answer_count=1"}
             for i, r in enumerate(other)]
    yield "matched", queries + flows, True
    yield "sparse_matches", queries + [flow(i) for i in (0, 1, 6)], True
    background = [dict(r, session_id="bg" + r["session_id"]) for r in (flow(1), flow(3), flow(5))]
    yield "mixed_connections", queries + flows[:3] + background, True
    yield "same_capture", [dict(r, capture_id="a" * 64) for r in queries + flows], True
    yield "other_query_type", queries + other + extra, False
    yield "other_domain", queries + other + [
        dict(r, payload_summary="qtype=TXT;query=stable.other.test;rcode=NOERROR") for r in extra
    ], False
    yield "port_conflict", queries + [dict(r, src_port=41111) for r in flows], False
    yield "time_conflict", queries + [
        dict(r, timestamp=(datetime.fromisoformat(r["timestamp"]) + timedelta(seconds=15)).isoformat()) for r in flows
    ], False
    yield "capture_conflict", ([dict(r, capture_id="a" * 64) for r in queries]
                               + [dict(r, capture_id="b" * 64) for r in flows]), False
    yield "unrelated_in_capture", [dict(r, capture_id="a" * 64) for r in queries + other], False
    yield "ambiguous_connection", queries + flows + [
        dict(r, log_id=f"LOG-20261226-{5000+i:04d}", src_port=40900 + i) for i, r in enumerate(flows)
    ], False
    yield "shared_masked_service", [dict(r, dest_ip="192.0.2.0") for r in queries + other], False
    yield "fixed_service_name", [dict(r, payload_summary="qtype=TXT;query=same-service-name.lab.test;rcode=NOERROR")
                                 for r in queries] + flows, False
    yield "unanswered_txt", [dict(r, payload_summary=r["payload_summary"].replace("NOERROR", "NXDOMAIN"))
                             for r in queries] + flows, False


def report():
    results = []
    for name, rows, expected in (*scenarios(), *session_scenarios()):
        events = list(stream_evidence.dns_leads(rows))
        channels = dns_channels(rows)
        session = InvestigationSession(case_id="fixture", tools={}, seed_asset_id=rows[0]["asset_id"])
        session.logs = rows
        session.evidence_ids = [r["log_id"] for r in rows]
        verdict = session.build_results()
        results.append({
            "sample": name, "expected_periodic": expected, "leads": len(events),
            "corroborated_leads": sum(bool(item.get("dns_statistics")) for item in events),
            "matched_sessions": sum(len(group["session_pairs"]) for group in channels),
            "channels": len(channels), "diagnosis": verdict.attack_type, "action": verdict.recommended_action,
        })
    return results


if __name__ == "__main__":
    print(json.dumps(report()))
