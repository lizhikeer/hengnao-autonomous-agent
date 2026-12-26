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


def report():
    results = []
    for name, rows, expected in scenarios():
        events = list(stream_evidence.dns_leads(rows))
        channels = dns_channels(rows)
        session = InvestigationSession(case_id="fixture", tools={}, seed_asset_id=rows[0]["asset_id"])
        session.logs = rows
        session.evidence_ids = [r["log_id"] for r in rows]
        verdict = session.build_results()
        results.append({
            "sample": name, "expected_periodic": expected, "leads": len(events),
            "corroborated_leads": sum(bool(item.get("dns_statistics")) for item in events),
            "channels": len(channels), "diagnosis": verdict.attack_type, "action": verdict.recommended_action,
        })
    return results


if __name__ == "__main__":
    print(json.dumps(report()))
