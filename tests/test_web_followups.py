"""验证会话换源和导出影响的关联边界，混合回放与采集端脱敏日志均需满足。"""

import json
import secrets
from datetime import timedelta

import pytest

from scripts.ops import object_audit, stream_evidence, stream_watch
from scripts.ops import verify_web_followups as lab
from src.ai_engine.behavior_rules import web_followups


@pytest.fixture
def key(tmp_path, monkeypatch):
    raw = secrets.token_bytes(32)
    file = tmp_path / "test.key"
    file.write_bytes(raw)
    monkeypatch.setenv("SECLOG_OBJECT_KEY", str(file))
    for field in ("SECLOG_WEB_PORT_SINCE", "SECLOG_WEB_FOLLOWUP_SINCE"):
        monkeypatch.setenv(field, lab.START.isoformat())
    return raw


def numbered(event, n):
    return {**event["row"], "log_id": f"LOG-20261227-{n:04d}"}


@pytest.fixture
def rows(key):
    return [numbered(event, n) for n, event in enumerate(lab.samples(key), 1)]


def test_session_switch_and_download_on_same_subnet_require_real_origin_and_citations(rows):
    result, facts = lab.investigate(rows[::-1])
    assert result["attack_type"] == "XSS" and "导出" in result["attack_chain_summary"]
    assert result["recommended_action"] == "none" and "脱敏网段" in result["unknown_items"]
    assert {r["src_ip"] for r in rows} == {"8.8.8.0"}
    assert all(t not in json.dumps(rows) for t in (lab.SOURCE, lab.OTHER, "fixture-session", "fixture-person"))
    links = stream_evidence.stage_review(result, rows)["web_followups"]
    assert links == facts["web_followups"]
    post, view, reuse, export = [r["log_id"] for r in rows]
    assert links["sessions"] == [{"script_id": post, "view_id": view, "reuse_ids": [reuse, export]}]
    assert links["exports"] == [{"request_id": reuse, "export_id": export, "bytes_out": 85000, "same_session": True}]
    assert not any(r["session_id"] in json.dumps(links) for r in rows if r["session_id"])
    for missing in (post, view):
        partial = {**result, "evidence_log_ids": [i for i in result["evidence_log_ids"] if i != missing]}
        assert not any(stream_evidence.stage_review(partial, rows)["web_followups"].values())


def test_export_review_checks_signed_session_and_visitor_before_adding_context(rows, key):
    post, view, reuse, export = rows
    trigger = [post["log_id"]]

    def linked(group):
        return stream_evidence.export_followup(lab.ASSET, post["src_ip"], post["dest_ip"], trigger, group)

    proof = linked(rows[::-1])
    assert proof["kind"] == "XSS" and proof["same_session"] and proof["bytes_out"] == 85000
    assert [proof[k] for k in ("script_id", "view_id", "request_id", "export_id")] == [r["log_id"] for r in rows]
    assert not linked([post, reuse, export])
    assert not linked([post, view, reuse, export, export])
    other = lab.message(key, 7, "8.8.8.93", "/reports/export", bytes_out=85000)
    assert not linked([post, view, reuse, numbered(lab.parse(other, 3), 4)])
    assert not linked([post, view, reuse, dict(export, session_id="changed")])


def test_repeated_signed_download_is_context_when_volume_rule_fires(rows, key):
    def pick(events):
        (seed, _), = stream_watch.cases(events)
        return seed

    first = pick(rows[:-1])
    linked = pick(rows)
    assert linked["case_id"] != first["case_id"] and linked["export_followup"]
    assert linked["evidence_log_ids"] == first["evidence_log_ids"] == [rows[0]["log_id"]]
    assert any("download_volume_spike" in (c.get("reason_codes") or [])
               for c in stream_watch.watch.run_detection(rows, stream_watch.watch.ROOT, history=[]))
    again = lab.message(key, 30, lab.SOURCE, "/reports/export", bytes_out=95000)
    repeat = numbered(lab.parse(again, 4), 5)
    assert pick(rows + [repeat])["case_id"] == linked["case_id"]
    other = lab.message(key, 31, lab.SOURCE, "/inventory/export", bytes_out=96000)
    independent = numbered(lab.parse(other, 5), 6)
    assert independent["log_id"] in pick(rows + [repeat, independent])["evidence_log_ids"]


@pytest.mark.parametrize("visitor", [lab.OTHER, "1.1.1.2"])
def test_signed_object_reads_preserve_evidence_across_masked_sources(key, visitor, monkeypatch):
    monkeypatch.setenv("SECLOG_OBJECT_LINK_SINCE", lab.START.isoformat())
    events = [next(lab.samples(key)), lab.parse(lab.message(key, 3, visitor, "/comment"), 1)]
    for i in range(3):
        line = lab.message(key, 7 + i, lab.SOURCE, "/api/order", object_id=37105001 + i)
        assert "3710500" not in line and "fixture-session" not in line
        events.append(lab.parse(line, 2 + i))
    rows = [numbered(event, i) for i, event in enumerate(events, 1)]
    seed, _ = next(stream_watch.cases(rows))
    ids = [r["log_id"] for r in rows]
    assert stream_evidence.session_access(seed, rows) == ids
    assert "3710500" not in json.dumps(rows) and visitor not in json.dumps(rows)
    local, _ = lab.investigate([r for r in rows if r["src_ip"] == seed["src_ip"]])
    signal = {"diagnosis": local["attack_type"], "log_ids": local["evidence_log_ids"]}
    cloud = dict(local, is_malicious=False, attack_type="insufficient_evidence",
                 requires_human_approval=True, recommended_action="none", evidence_log_ids=ids)
    timeline = stream_evidence.stage_review(cloud, rows)
    assert stream_evidence.shared_session_access(seed, cloud, timeline, signal, rows) == ids
    if visitor == lab.OTHER:
        assert local["attack_type"] == "Path_Traversal_Privilege_After_XSS"
        signal["log_ids"] = ids[:1]
        assert not stream_evidence.shared_session_access(seed, cloud, timeline, signal, rows)
    else:
        assert local["attack_type"] == "XSS"


def test_signed_object_read_is_bound_to_service_identity_and_request(key, monkeypatch):
    monkeypatch.setenv("SECLOG_OBJECT_LINK_SINCE", lab.START.isoformat())
    original = lab.message(key, 5, lab.SOURCE, "/api/order", object_id="00013251")
    repeated = lab.message(key, 6, lab.SOURCE, "/api/order", object_id=13251)
    other = lab.message(key, 6, lab.SOURCE, "/api/order", object_id=13252)
    assert json.loads(original)["object_ref"] == json.loads(repeated)["object_ref"]
    actor, session = object_audit.verified_session(key, lab.ASSET, original)
    row = lab.parse(original, 4)["row"]
    assert row["user"] == actor and row["session_id"] == session
    assert json.loads(row["payload_summary"])["web_v1"]["对象摘要"] == json.loads(original)["object_ref"]
    altered = json.dumps(dict(json.loads(original), object_ref=json.loads(other)["object_ref"]),
                         sort_keys=True, separators=(",", ":"))
    invalid = lab.parse(altered, 4)["row"]
    assert not invalid.get("user") and not invalid.get("session_id") and not invalid.get("payload_summary")
    monkeypatch.delenv("SECLOG_OBJECT_LINK_SINCE")
    old = lab.parse(original, 4)["row"]
    assert old["session_id"] == session and "对象摘要" not in json.loads(old["payload_summary"])["web_v1"]


@pytest.mark.parametrize("change", [
    {"method": "POST"}, {"status": 403}, {"object_id": "1&id=2"}, {"object_id": True},
    {"object_id": "3.2"}, {"object_id": -1}, {"object_id": "2" * 33}, {"path": "/article"},
])
def test_signed_object_reference_rejects_ambiguous_or_unsupported_input(key, change):
    with pytest.raises(ValueError):
        lab.message(key, 5, lab.SOURCE, **{"path": "/api/order", "object_id": "1", **change})


@pytest.mark.parametrize("change", [
    {"actor": "another"}, {"session": "another"}, {"port": 9443}, {"status": 403}, {"method": "DELETE"},
    {"at": lab.START - timedelta(seconds=1)}, {"at": lab.START + timedelta(seconds=5)},
    {"source": lab.SOURCE}, {"path": "/other"},
])
def test_no_cross_session_evidence(key, rows, change):
    params = {"source": lab.OTHER, "path": "/comment", **change}
    line = lab.message(key, 3, **params)
    rows[1] = numbered(lab.parse(line, 1), 2)
    result, facts = lab.investigate(rows)
    assert not facts["impact"] and not facts["sessions"]
    assert result["attack_type"] == "XSS" and "会话" not in result["attack_chain_summary"]
    assert result["evidence_log_ids"] == [rows[0]["log_id"]]


@pytest.mark.parametrize("change", [
    {"remote_addr": "8.8.8.66"}, {"status": 206}, {"request": "GET /other HTTP/1.1"},
    {"body_bytes_sent": 180000}, {"server_port": 8443}, {"session_ref": "1" * 32},
    {"actor_ref": "2" * 32}, {"web_visit_v1": "3" * 64}, {"time_iso8601": "2026-12-28T20:30:00Z"},
])
def test_unsigned_and_modified_log_does_not_establish_identity(key, change):
    line = lab.message(key, 1, lab.OTHER, "/comment")
    assert not object_audit.verified_session(key, "other-asset", line)
    modified = json.dumps({**json.loads(line), **change}, sort_keys=True, separators=(",", ":"))
    row = lab.parse(modified, 3)["row"]
    assert not row["user"] and not row["session_id"]


def test_no_session_identity_from_query_cookie_or_old_event(key, monkeypatch):
    line = lab.message(key, 1, lab.OTHER, "/comment")
    fields = json.loads(line)
    del fields["web_visit_v1"]
    fields.update(request="GET /comment?session_ref=untrusted HTTP/1.1", http_cookie="session_id=untrusted")
    row = lab.parse(json.dumps(fields), 0)["row"]
    assert row["session_id"] is None and "untrusted" not in json.dumps(row)
    monkeypatch.setenv("SECLOG_WEB_FOLLOWUP_SINCE", (lab.START + timedelta(seconds=2)).isoformat())
    assert lab.parse(line, 2)["row"]["session_id"] is None
    monkeypatch.delenv("SECLOG_WEB_FOLLOWUP_SINCE")
    assert lab.parse(line, 2)["row"]["session_id"] is None


@pytest.mark.parametrize("change", [
    {"asset_id": "other"}, {"status_code": 403}, {"dest_ip": "10.0.0.32"}, {"dest_port": 8443},
    {"src_ip": "192.0.2.15"}, {"timestamp": "2026-12-27T08:15:06Z"}, {"timestamp": "2026-12-27T08:00:05Z"},
    {"timestamp": "2026-12-27T08:00:04Z"}, {"bytes_out": 49999}, {"log_source": "zeek_http"},
    {"user": "different"}, {"session_id": "different"}, {"uri_or_target": "/help?next=/export"},
    {"uri_or_target": "/article/downloadable"}, {"payload_summary": None},
])
def test_export_requires_distinct_later_request_on_matching_endpoint(rows, change):
    request, export = rows[-2:]
    claims = {request["log_id"]: ["SQL_Injection"]}
    assert web_followups([request, export], claims, [])["exports"]
    assert not web_followups([request, {**export, **change}], claims, [])["exports"]


def test_unrelated_session_does_not_increase_severity_of_denied_request(rows):
    trigger, view, reuse, export = rows
    request = {**trigger, "status_code": 403}
    result, facts = lab.investigate([request, view, reuse, export])
    assert result["attack_type"] == "XSS" and result["risk_level"] == "MEDIUM"
    assert not facts["impact"] and result["evidence_log_ids"] == [trigger["log_id"]]
    assert not web_followups([{**reuse, "status_code": 403}, export], {reuse["log_id"]: ["SQL_Injection"]}, [])["exports"]


def test_changed_origin_within_anonymized_network_cannot_inherit_submission(rows, key):
    other = lab.message(key, 6, "8.8.8.87", "/profile")
    result, facts = lab.investigate([*rows[:2], numbered(lab.parse(other, 8), 3)])
    assert not facts["impact"] and result["evidence_log_ids"] == [rows[0]["log_id"]]


def test_unconfirmed_privilege_claim_keeps_only_verified_xss_and_requires_review(rows):
    result, _ = lab.investigate(rows)
    result.update(attack_type="Path_Traversal_Privilege_After_XSS", recommended_action="block_ip")
    reason, review = stream_evidence.review(result, rows, triggers=rows[:1])
    assert reason == "unconfirmed_web_signal" and review["supported_primary"] == "XSS"
    assert review["unsupported"] == ["Path_Traversal_Privilege"] and result["recommended_action"] == "block_ip"
    assert "supported_primary" not in stream_evidence.review(result, rows, triggers=rows[1:])[1]
    partial = {**result, "evidence_log_ids": [r["log_id"] for r in rows if r is not rows[1]]}
    assert "supported_primary" not in stream_evidence.review(partial, rows)[1]


def test_download_cannot_establish_external_connection_or_erase_verified_request(rows):
    trigger, _, _, export = rows
    signal = "SQL 语句结构"
    data = json.loads(trigger["payload_summary"])
    data["web_v1"].update({"结构": [signal], "正文": [signal]})
    sql = {**trigger, "payload_summary": json.dumps(data, separators=(",", ":"))}
    export = {**export, "user": None, "session_id": None}
    result, _ = lab.investigate([sql, export])
    result.update(attack_type="C2_Exfiltration_After_SQL_Injection", recommended_action="block_ip")
    reason, timeline = stream_evidence.review(result, [sql, export], triggers=[sql])
    assert reason == "unconfirmed_remote_endpoint" and timeline["unsupported"] == ["C2_Exfiltration"]
    assert timeline["supported_primary"] == "SQL_Injection"
    assert timeline["web_followups"]["exports"][0]["same_session"] is False
    for change in ({"status_code": 403}, {"asset_id": "another"}, {"log_source": "auth_log"}):
        assert "supported_primary" not in stream_evidence.review(result, [{**sql, **change}, export])[1]
    result["attack_type"] += "_After_Scan"
    assert "supported_primary" not in stream_evidence.review(result, [sql, export])[1]
