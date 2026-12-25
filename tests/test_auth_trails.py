"""核对网络连接与登录失败的时间、端点和授权边界，测试不向任何主机发起登录。"""

from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import stream_evidence, stream_watch
from src.ai_engine.behavior_rules import authentication_trails, dns_channels
from src.ai_engine.investigation import InvestigationSession

ASSET = "nas-host-01"
DEST = "10.0.0.20"
REGISTRY = {ASSET: DEST}
START = datetime(2026, 12, 24, tzinfo=UTC)


def event(i, seconds, **changes):
    return {
        "log_id": f"LOG-20261224-{i:04d}", "timestamp": (START + timedelta(seconds=seconds)).isoformat(),
        "asset_id": ASSET, "src_ip": "192.0.2.188", "dest_ip": DEST, "src_port": 31000 + i,
        "dest_port": 22, "log_source": "zeek_conn", "action_or_method": "tcp", "payload_summary": "conn_state=S0",
        "trace_id": f"STREAM-{i:024x}", "status_code": None, "uri_or_target": None, **changes,
    }


def series(interval=2400, count=6):
    rows = []
    for i in range(count):
        rows.append(event(i, 120 + interval * i))
        rows.append(event(20 + i, 122 + interval * i, src_port=31000 + i, user=f"member-{i}",
                          log_source="auth_log", action_or_method="login_failure", dest_ip=ASSET,
                          payload_summary=None, uri_or_target="sshd"))
    return rows


def investigate(rows):
    session = InvestigationSession(case_id="test", tools={})
    session.logs = rows
    session.evidence_ids = [r["log_id"] for r in rows]
    session.findings["context"] = {"asset_context": {"asset_id": ASSET, "ip": DEST, "role": "host"}}
    return session.build_results().model_dump()


def test_slow_auth_requires_independent_connections(monkeypatch):
    rows = series()
    verdict = investigate(rows[::-1])
    assert verdict["attack_type"] == "Brute_Force" and verdict["victim_asset"] == ASSET
    assert verdict["recommended_action"] == "block_ip_short_term" and verdict["requires_human_approval"]
    assert set(verdict["evidence_log_ids"]) == {r["log_id"] for r in rows}
    assert stream_evidence.review(verdict, rows)[0] is None
    assert stream_evidence.conflict(verdict, rows[1:]) == "unconfirmed_auth_pattern"
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *a, **kw: [])
    (seed, records), = stream_watch.cases(rows[-2:], failures=rows[:-2])
    assert {r["log_id"] for r in records} == set(verdict["evidence_log_ids"]) == set(seed["evidence_log_ids"])
    assert "6条认证失败" in seed["alert_summary"] and "member-" not in seed["alert_summary"]


@pytest.mark.parametrize("change", [
    {"src_port": None}, {"dest_port": 80}, {"dest_ip": "10.0.0.31"}, {"src_ip": "192.0.2.1"},
    {"action_or_method": "udp"}, {"payload_summary": "conn_state=REJ"},
    {"timestamp": START.isoformat()}, {"timestamp": (START + timedelta(seconds=130)).isoformat()},
    {"asset_id": "unknown"},
])
def test_wrong_connection_cannot_fill_gap(change):
    rows = series()
    rows[0].update(change)
    assert not authentication_trails(rows, REGISTRY)


def test_retries_duplicates_and_shared_network_are_not_distinct_visitors():
    rows = series()
    assert not authentication_trails(rows + rows[:1], REGISTRY)
    assert not authentication_trails(rows + [{**rows[0], "log_id": "LOG-20261224-1001"}], REGISTRY)
    assert not authentication_trails([{**r, "src_ip": "8.8.8.0"} for r in rows], REGISTRY)
    assert not authentication_trails([{**r, "user": "same"} for r in rows], REGISTRY)
    assert not authentication_trails(rows, {ASSET: "10.0.0.22"})
    assert not authentication_trails(series(interval=18000), REGISTRY)


def test_unpaired_multi_user_failures_remain_a_lead():
    rows = series(interval=15)[1::2]
    result = investigate(rows)
    assert result["attack_type"] == "insufficient_evidence" and result["recommended_action"] == "none"
    assert len(result["evidence_log_ids"]) == 6
    assert list(stream_evidence.authentication_leads(rows))
    claimed = {**result, "is_malicious": True, "attack_type": "Brute_Force"}
    assert stream_evidence.conflict(claimed, rows) == "unconfirmed_auth_pattern"


def test_cross_asset_probe_links_timeline_without_granting_execution(monkeypatch):
    network = [event(60+i, i*10, dest_port=p, asset_id="web-prod-01") for i, p in enumerate([22, 80, 443, 8080])]
    attempts = series(interval=40, count=3)
    for row in attempts[::2]:
        row["asset_id"] = "web-prod-01"
    other = event(90, 260, user="different", log_source="auth_log", action_or_method="login_success")
    rows = [*network, *attempts, other]
    result = investigate(rows)
    assert result["attack_type"] == "Brute_Force_After_Scan" and result["victim_asset"] == ASSET
    assert other["log_id"] in result["evidence_log_ids"] and "登录结果无法证明" not in result["unknown_items"]
    assert stream_evidence.conflict(result, rows) == "unconfirmed_auth_pattern"
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *a, **kw: [])
    seed, logs = next((s, rs) for s, rs in stream_watch.cases(rows) if s["asset_id"] == ASSET)
    assert all(r["asset_id"] == ASSET for r in logs)
    assert set(seed["evidence_log_ids"]).isdisjoint(r["log_id"] for r in network)
    assert not authentication_trails([*network[1:], *attempts], REGISTRY)


def test_dns_evidence_reconstructs_window_with_repeated_tail():
    rows = [event(i, i * 60, log_source="zeek_dns", src_ip=DEST, dest_ip="192.0.2.31", dest_port=53,
                  session_id=f"q-{i}", payload_summary=f"qtype=TXT;query=exampledata{i%6:04d}.lab.test")
            for i in range(8)]
    rows += [event(i + 30, i * 60, src_ip=DEST, dest_ip="192.0.2.31", dest_port=53,
                   session_id=f"s-{i}", payload_summary="conn_state=SF") for i in (1, 4, 7)]
    group, = dns_channels(rows)
    assert group["distinct"] == 6
    retained = set(group["query_ids"] + group["flow_ids"])
    assert dns_channels([r for r in rows if r["log_id"] in retained]) == [group]


def test_browser_name_alone_does_not_confirm_a_scan():
    record = event(1, 1, user_agent="Nmap", log_source="nginx_access", status_code=200,
                   uri_or_target="/help", payload_summary=None, action_or_method="GET")
    result = investigate([record])
    assert not result["is_malicious"] and result["recommended_action"] == "none"
