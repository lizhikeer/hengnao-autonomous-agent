"""验证采集、初筛、调查、复核和限速使用相同的访客及服务边界。"""

import json
import secrets
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import stream_evidence, stream_ingest, stream_response, stream_watch
from src.ai_engine.investigation import InvestigationSession
from src.detection.from_full_chain import to_normalized
from src.detection.full_chain_rules import detect_supplementary
from src.operations import rate_evidence
from src.web_signals import probe_subject

BASE = datetime(2026, 12, 27, 1, tzinfo=UTC)
ASSET = "web-prod-01"
SOURCE = "8.8.8.14"


@pytest.fixture(autouse=True)
def enable(tmp_path, monkeypatch):
    key = tmp_path / "origin.key"
    key.write_bytes(secrets.token_bytes(32))
    monkeypatch.setenv("SECLOG_OBJECT_KEY", str(key))
    monkeypatch.setenv("SECLOG_STREAM_RESPONSE_ASSET", ASSET)
    for flag in ("SECLOG_WEB_PORT_SINCE", "SECLOG_PROBE_LINK_SINCE", "SECLOG_WEB_FOLLOWUP_SINCE"):
        monkeypatch.setenv(flag, BASE.isoformat())


def event(i, source=SOURCE, *, port=443, user=None, session=None, signal=None, age=None):
    request = {
        "time_iso8601": (BASE + timedelta(seconds=i if age is None else age)).isoformat(),
        "remote_addr": source, "server_port": port, "remote_user": user,
        "request": f"GET /missing/{i} HTTP/1.1", "status": 404,
    }
    if signal:
        # 在离线日志中标记已识别的结构，网络上不发送请求。
        request.update(request="POST /comment HTTP/1.1", request_body="<script></script>", status=200)
    record = stream_ingest.parse_event({
        "fields": {"asset_id": ASSET, "asset_ip": "10.0.0.15"},
        "log": {"file": {"path": "/logs/access.log"}, "offset": i}, "message": json.dumps(request),
    })["row"]
    if signal == "SQL_Injection":
        data = json.loads(record["payload_summary"])
        data["web_v1"].update({"正文": ["SQL 语句结构"], "结构": ["SQL 语句结构"]})
        record["payload_summary"] = json.dumps(data, separators=(",", ":"))
    return {**record, "log_id": f"LOG-20261227-{7600+i:04d}", "session_id": session}


def local(rows, source=None):
    investigation = InvestigationSession(case_id="probe", tools={}, seed_asset_id=ASSET, seed_src_ip=source)
    investigation.logs = rows
    investigation.evidence_ids = [r["log_id"] for r in rows]
    return investigation.build_results().model_dump(), investigation


def scans(rows):
    return [a for a in detect_supplementary(list(map(to_normalized, rows))) if a.attack_type == "Scanning_Probe"]


def test_masked_visitors_do_not_share_alerts_or_evidence():
    other = [event(i, f"8.8.8.{20+i}") for i in range(5)]
    assert not scans(other) and not stream_evidence._scan_refs(other)
    assert local(other)[0]["attack_type"] == "insufficient_evidence"
    assert not list(stream_watch.cases(other))
    same = [event(i) for i in range(5, 10)]
    rows = other + same
    assert {r["src_ip"] for r in rows} == {"8.8.8.0"}
    assert SOURCE not in json.dumps(rows)
    assert len({probe_subject(r) for r in rows}) == 6
    expected = {r["log_id"] for r in same}
    alert, = scans(rows)
    assert set(alert.related_event_ids) == expected == stream_evidence._scan_refs(rows)
    seed, = [s for s, _ in stream_watch.cases(rows)]
    assert set(seed["evidence_log_ids"]) == expected
    verdict, _ = local(rows[::-1])
    assert verdict["attack_type"] == "Scan" and set(verdict["evidence_log_ids"]) == expected
    assert verdict["recommended_action"] == "none"


@pytest.mark.parametrize("field", ["port", "user", "session"])
def test_different_services_and_identities_do_not_accumulate_failures(field):
    source = "192.0.2.76"
    rows = [event(i, source, **{field: 443 + i if field == "port" else str(i)}) for i in range(5)]
    assert not scans(rows) and not stream_evidence._scan_refs(rows)
    assert not local(rows)[0]["is_malicious"]
    assert not rate_evidence.select(map(rate_evidence.event, rows), now=BASE + timedelta(seconds=10))
    same = [event(i, source, user="visitor", session="session") for i in range(5)]
    assert len(rate_evidence.select(map(rate_evidence.event, same), now=BASE + timedelta(seconds=10))) == 5


def test_replay_and_missing_origin_cannot_borrow_the_new_tag(monkeypatch):
    before = [event(i, age=-10) for i in range(5)]
    assert not scans(before)
    today = event(0)
    assert today == event(0) and probe_subject(today) != probe_subject(event(0, age=86400))
    monkeypatch.delenv("SECLOG_PROBE_LINK_SINCE")
    assert before == [event(i, age=-10) for i in range(5)]
    assert not probe_subject(event(0))
    assert not probe_subject({**today, "trace_id": "historical"})
    assert not probe_subject({**today, "payload_summary": "invalid"})


@pytest.mark.parametrize("change", [{"source": "8.8.8.18"}, {"port": 8443}, {"user": "another"}])
def test_distinct_probe_and_later_request_cannot_form_a_chain(change):
    rows = [event(i, user="visitor") for i in range(5)]
    later = event(8, signal="XSS", **change)
    verdict, session = local([*rows, later])
    assert verdict["attack_type"] == "XSS" and verdict["evidence_log_ids"] == [later["log_id"]]
    assert len(session._behavior_facts()["independent_probes"]) == 5
    claim = {**verdict, "attack_type": "XSS_After_Scan", "evidence_log_ids": session.evidence_ids}
    gap, review = stream_evidence.review(claim, [*rows, later])
    assert gap == "unverified_chain" and review["unsupported"] == ["Scan"]
    assert set(review["independent_probes"]) == {r["log_id"] for r in rows}
    assert review["supported_primary"] == "XSS"


def test_investigation_focus_and_summary_follow_observed_client_and_order():
    first, second = "192.0.2.11", "192.0.2.22"
    rows = [event(i, first) for i in range(5)]
    later = event(6, second, signal="XSS")
    for actor, kind, size in ((first, "Scan", 5), (second, "XSS", 1)):
        v, _ = local([*rows, later], actor)
        assert v["attacker_ip"] == actor and v["attack_type"] == kind and len(v["evidence_log_ids"]) == size
    v, _ = local([event(8, second, signal="SQL_Injection"), later])
    assert v["attack_type"] == "SQL_Injection_After_XSS"
    assert v["attack_chain_summary"].index("跨站脚本") < v["attack_chain_summary"].index("SQL 注入")


def test_distinct_web_origins_do_not_authorize_a_combined_diagnosis():
    rows = [event(0, signal="XSS"), event(1, "8.8.8.16", signal="SQL_Injection")]
    result, session = local(rows)
    assert result["attack_type"] == "SQL_Injection" and result["recommended_action"] == "none"
    claim = {**result, "attack_type": "SQL_Injection_After_XSS", "evidence_log_ids": session.evidence_ids}
    gap, timeline = stream_evidence.review(claim, rows)
    assert gap == "web_client_conflict" and timeline["web_client_conflict"]
    assert not stream_response._block_triggers(claim, rows, rows)


def test_authentication_of_a_different_client_cannot_determine_the_block_target():
    first, second = "192.0.2.5", "192.0.2.21"
    attempts = [{**event(i, first, user="user1"), "log_source": "auth_log", "action_or_method": "login_failure",
                 "status_code": None} for i in range(6)]
    later = event(9, second, signal="SQL_Injection")
    v, session = local([*attempts, later])
    assert v["attack_type"] == "SQL_Injection" and v["attacker_ip"] == second and v["recommended_action"] == "none"
    assert v["evidence_log_ids"] == [later["log_id"]]
    assert len(session._behavior_facts()["independent_requests"]) == 6
    focused, _ = local([*attempts, later], first)
    assert focused["attack_type"] == "Brute_Force" and focused["attacker_ip"] == first
    assert later["log_id"] not in focused["evidence_log_ids"]


def test_same_ip_different_accounts_do_not_form_an_exploit_chain():
    rows = [event(1, user="member1", signal="XSS"), event(2, user="member2", signal="SQL_Injection")]
    result, _ = local(rows)
    assert result["attack_type"] == "SQL_Injection" and result["evidence_log_ids"] == [rows[1]["log_id"]]
