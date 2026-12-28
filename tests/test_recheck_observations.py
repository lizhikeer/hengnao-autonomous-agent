"""补查只展示触发记录与已登记引用共同支持的行为，保留模型对影响的判断。"""

import json
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import stream_recheck as recheck

NOW = datetime(2026, 12, 28, 8, tzinfo=UTC)
HOST, CLIENT, RESOLVER = "10.0.0.15", "192.0.2.41", "192.0.2.72"


def web(i, marker="浏览器脚本或事件属性", **fields):
    return {
        "log_id": f"LOG-20261228-{i:04d}", "trace_id": f"STREAM-{i:024x}",
        "log_source": "nginx_access", "asset_id": "web-prod-01", "timestamp": (NOW + timedelta(seconds=i)).isoformat(),
        "src_ip": CLIENT, "dest_ip": HOST, "dest_port": 443, "action_or_method": "POST", "status_code": 200,
        "uri_or_target": "/private", "session_id": "private-session",
        "payload_summary": json.dumps({"web_v1": {"正文": [marker], "结构": [marker]}}, separators=(",", ":")),
        **fields,
    }


def seed(rows):
    return {"case_id": "INV-STREAM-" + "a" * 18, "asset_id": "web-prod-01", "src_ip": rows[0]["src_ip"],
            "time_start": NOW.isoformat(), "time_end": (NOW + timedelta(minutes=10)).isoformat(),
            "alert_summary": "只读补查。", "evidence_log_ids": [r["log_id"] for r in rows]}


def dns_rows(*, paired=True):
    def row(i, query):
        uid = "private-" + str(i if query or paired else i+100)
        return web(i+100 if query else i, log_source="zeek_dns" if query else "zeek_conn",
                   src_ip=HOST, dest_ip=RESOLVER, dest_port=53, action_or_method="DNS" if query else "udp",
                   status_code=None, session_id=uid, timestamp=(NOW+timedelta(minutes=i)).isoformat(),
                   payload_summary=f"qtype=TXT;query=sampledata{i:04d}.lab.test;rcode=NOERROR" if query
                   else "conn_state=SF;duration=0.002")
    return [row(i, True) for i in range(8)] + [row(i, False) for i in (1, 3, 5)]


@pytest.mark.parametrize("paired", [True, False])
def test_recheck_dns_needs_both_sources_and_distinguishes_time_from_sessions(paired):
    rows = dns_rows(paired=paired)
    request = seed(rows)
    ids = request["evidence_log_ids"]
    observed = recheck._observations(request, rows[::-1], ids)
    assert observed == {"kind": "dns_pattern", "distinct": 8, "interval": 60, "connections": 3,
                        "paired": 3 if paired else 0, "log_ids": sorted(ids)}
    assert recheck._observations(request, rows, ids[:-1]) is None
    assert recheck._observations(seed(rows[:8]), rows, ids) is None
    text = json.dumps(observed) + recheck._review_note(request, rows)
    assert "全部 11 条触发记录" in text
    assert all(v not in text for v in ("private", "lab.test", RESOLVER, HOST))


def test_scan_plan_requires_authorization_check_before_conclusion(monkeypatch):
    rows = [web(1), web(2, timestamp=(NOW+timedelta(minutes=3)).isoformat())]
    request = seed(rows)
    window = {"start": "16:00", "end": "16:02", "purpose": "private"}
    monkeypatch.setattr(recheck.stream_response, "scan_windows", lambda _: [window])
    note = recheck._review_note(request, rows)
    assert "扫描计划" in note and "允许的操作" in note
    assert "private" not in note and "明确的异常结构" not in note
    assert recheck._observations(request, rows, request["evidence_log_ids"])["in_scan_window"] == 1
    assert recheck._observations(request, rows, [rows[1]["log_id"]])["in_scan_window"] == 0


def test_missing_registry_keeps_unmodified_review(monkeypatch):
    rows = [web(1)]
    request = seed(rows)

    def unavailable():
        raise OSError

    monkeypatch.setattr(recheck, "asset_registry", unavailable)
    assert not recheck._review_note(request, rows)
    assert not recheck._observations(request, rows, request["evidence_log_ids"])


def test_large_dns_group_only_requests_representative_evidence():
    rows = dns_rows() + [web(i) for i in range(20, 31)]
    for item in rows:
        item["src_ip"] = HOST
    note = recheck._review_note(seed(rows), rows)
    assert "足以重建周期" in note and "全部" not in note


@pytest.mark.parametrize("mode", ["other", "collision", "wrong_role", "capture", "extra"])
def test_recheck_dns_rejects_ambiguous_channels(mode):
    rows = dns_rows(paired=mode != "capture")
    if mode == "other":
        rows[-1]["dest_ip"] = "192.0.2.99"
    if mode == "collision":
        rows.append({**rows[-1], "log_id": "LOG-20261228-0999"})
    if mode == "wrong_role":
        rows = [dict(r, src_ip="10.0.0.90") for r in rows]
    if mode == "capture":
        rows = [dict(r, capture_id="private") for r in rows]
    if mode == "extra":
        rows += [{**r, "dest_ip": "192.0.2.99", "log_id": f"LOG-20261228-{500+i:04d}"}
                 for i, r in enumerate(rows)]
    request = seed(rows)
    assert not recheck._observations(request, rows, request["evidence_log_ids"])


@pytest.mark.parametrize("change", [
    {"dest_port": None}, {"dest_ip": "10.0.0.11"}, {"src_ip": "192.0.2.60"}, {"asset_id": "unknown"},
    {"trace_id": "REPLAY"}, {"status_code": 500}, {"status_code": "200"}, {"log_source": "zeek_http"},
    {"timestamp": (NOW+timedelta(minutes=10)).isoformat()},
    {"payload_summary": json.dumps({"web_v1": {"正文": ["SQL 语句结构"]}})},
])
def test_unbound_web_evidence_cannot_supply_a_hint_or_observation(change):
    rows = [web(1)]
    request = seed(rows)
    rows[0].update(change)
    assert not recheck._review_note(request, rows)
    assert not recheck._observations(request, rows, request["evidence_log_ids"])


@pytest.mark.parametrize("change", [{"session_id": "other"}, {"dest_port": 80},
                                     {"log_id": "LOG-20261228-0001"}, {"marker": "SQL 语句结构"}])
def test_different_visitors_services_or_structures_are_not_merged(change):
    rows = [web(1), web(2, **change)]
    assert not recheck._review_note(seed(rows), rows)


@pytest.mark.parametrize("registered", [True, False])
@pytest.mark.parametrize("claim", ["insufficient_evidence", "none"])
def test_recheck_keeps_abstention_and_only_reports_its_verified_web_references(monkeypatch, registered, claim):
    rows = [web(1), web(2)]
    request = seed(rows)
    ids = request["evidence_log_ids"][:1]
    verdict = {"case_id": request["case_id"], "attacker_ip": CLIENT, "victim_asset": request["asset_id"],
               "is_malicious": False, "attack_type": claim, "risk_level": "LOW",
               "recommended_action": "none", "requires_human_approval": True,
               "evidence_log_ids": ids, "attack_chain_summary": "收到请求。", "unknown_items": "尚未确认影响。"}

    def send(sent, config):
        assert {**sent, "alert_summary": request["alert_summary"]} == request
        assert not any(v in sent["alert_summary"] for v in ("private", "LOG-", "XSS", CLIENT))
        return {"status": "sent", "result": verdict}

    def verify(tool, body):
        assert tool == "verify_results" and body["results"] == verdict
        return {"verified": registered}

    monkeypatch.setattr(recheck.watch, "post_to_hengnao", send)
    monkeypatch.setattr(recheck.stream_response, "call_api", verify)
    result = recheck.review(request, rows, {})
    assert request == seed(rows) and result["verified"] is registered
    if registered:
        if claim == "none":
            assert result["diagnosis"] is None and result["model_diagnosis"] == "none"
            assert result["error"] == "unexplained_activity" and result["status"] == "manual_only"
        else:
            assert result["diagnosis"] == "insufficient_evidence" and "model_diagnosis" not in result
        assert result["observations"] == {"kind": "web_request", "category": "XSS", "log_ids": ids}
    else:
        assert "observations" not in result and "model_diagnosis" not in result and not result["evidence_log_ids"]
        assert result["evidence_gap"] == "unregistered"


@pytest.mark.parametrize(("mode", "expected"), [
    ("case", "case_mismatch"), ("asset", "asset_mismatch"), ("source", "recheck_source_mismatch"),
    ("duplicate", "duplicate_snapshot"), ("foreign", "outside_snapshot"), ("missing", "missing_trigger"),
    ("shape", "invalid_verdict"), ("malformed", "invalid_verdict"),
])
def test_recheck_gap_never_saves_unverified_content(monkeypatch, mode, expected):
    rows = [web(1), web(2)]
    request = seed(rows[:1])
    verdict = {"case_id": request["case_id"], "attacker_ip": CLIENT, "victim_asset": request["asset_id"],
               "is_malicious": False, "attack_type": "insufficient_evidence", "risk_level": "LOW",
               "recommended_action": "none", "requires_human_approval": True,
               "evidence_log_ids": request["evidence_log_ids"], "attack_chain_summary": "private", "unknown_items": ""}
    if mode == "case":
        verdict["case_id"] = "other"
    elif mode == "asset":
        verdict["victim_asset"] = "other"
    elif mode == "source":
        verdict["attacker_ip"] = RESOLVER
    elif mode == "duplicate":
        rows.append(rows[0])
    elif mode == "foreign":
        verdict["evidence_log_ids"] = [web(3)["log_id"]]
    elif mode == "missing":
        verdict["evidence_log_ids"] = [rows[1]["log_id"]]
    elif mode == "shape":
        verdict["evidence_log_ids"] = [{}]
    elif mode == "malformed":
        verdict = ["private"]
    monkeypatch.setattr(recheck.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    monkeypatch.setattr(recheck.stream_response, "call_api", lambda *_: pytest.fail("本地校验未通过"))
    report = recheck.review(request, rows, {})
    assert report["status"] == "manual_only" and report["evidence_gap"] == expected
    assert not report["verified"] and not report["evidence_log_ids"] and report["diagnosis"] is None
    assert "observations" not in report and "private" not in json.dumps(report)
