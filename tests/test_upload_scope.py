"""用合成访问记录核对上传归属、同名覆盖、脱敏和待复核边界。"""

import json
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import stream_evidence, stream_ingest, stream_watch
from scripts.ops.verify_upload_scope import check
from src.web_signals import upload_links, upload_pairs

START = datetime(2026, 12, 26, tzinfo=UTC)


def event(i, method, path, *, address="8.8.8.27", name="sample.jsp", **fields):
    record = {"time_iso8601": (START + timedelta(seconds=i)).isoformat(), "remote_addr": address,
              "request": f"{method} {path} HTTP/1.1", "status": 200, **fields}
    if method == "POST":
        record["request_body"] = f'filename="{name}"'
    raw = {"message": json.dumps(record), "fields": {"asset_id": "web-prod-01", "asset_ip": "10.0.0.15"},
           "log": {"file": {"path": "/logs/access.log"}, "offset": i}}
    parsed = stream_ingest.parse_event(raw)
    assert address not in json.dumps(parsed)
    return {**parsed["row"], "log_id": f"LOG-20261226-{i:04}"}


@pytest.fixture
def configured(monkeypatch, tmp_path):
    path = tmp_path / "origin"
    path.write_bytes(bytes(range(32)))
    monkeypatch.setenv("SECLOG_UPLOAD_KEY", str(path))
    monkeypatch.setenv("SECLOG_UPLOAD_SINCE", START.isoformat())
    return path


def test_parser_probe_includes_zeek_and_ipv6(configured):
    checks = check()
    assert checks["zeek_origin_and_bytes"] and checks["ipv6"] and checks["ipv6_other"]


def test_masked_source_requires_independent_matching_tags(configured):
    upload = event(1, "POST", "/submit")
    read = event(2, "GET", "/uploads/sample.jsp")
    foreign = event(3, "GET", "/uploads/sample.jsp", address="8.8.8.28")
    assert upload["src_ip"] == read["src_ip"] == foreign["src_ip"] == "8.8.8.0"
    assert "sample.jsp" not in upload["payload_summary"]
    assert upload == event(1, "POST", "/submit")
    assert list(upload_pairs([read, upload])) == [(upload, read)]
    assert not list(upload_pairs([upload, foreign]))
    assert next(upload_links([upload, foreign]))[2] == "upload_identity_conflict"
    other = event(4, "GET", "/uploads/other.jsp")
    assert other["payload_summary"] != read["payload_summary"] and not list(upload_links([upload, other]))
    assert not list(upload_pairs([upload, {**read, "dest_ip": "10.0.0.99"}]))
    assert not list(upload_pairs([{**upload, "user": "staff"}, {**read, "user": "other"}]))
    # 两次提交同一秒，不得靠读取顺序选择来源。
    other_upload = {**upload, "log_id": "LOG-20261226-0081"}
    assert not list(upload_pairs([upload, other_upload, read]))
    assert not list(upload_pairs([other_upload, upload, read]))


def test_masked_revisits_use_file_origin_without_authorizing_the_subnet(configured, monkeypatch):
    from scripts.ops import investigation_order

    monkeypatch.setenv("SECLOG_WEB_PORT_SINCE", START.isoformat())
    upload = event(1, "POST", "/submit", server_port=443)
    first = event(2, "GET", "/uploads/sample.jsp", server_port=443)
    second = event(5, "GET", "/uploads/sample.jsp", server_port=443)
    other = event(7, "GET", "/uploads/sample.jsp", server_port=443, address="8.8.8.28")
    records = [upload, first, second, other]
    ids = [row["log_id"] for row in records]
    assert upload["src_ip"] == other["src_ip"] == "8.8.8.0"
    assert not stream_evidence.repeated_upload_visits([upload, first, other], set(ids))
    assert stream_evidence.repeated_upload_visits(records, set(ids)) == [
        {"upload": ids[0], "visits": ids[1:3], "seconds": 4},
    ]
    seed = {"asset_id": "web-prod-01", "src_ip": upload["src_ip"], "evidence_log_ids": ids}
    note = investigation_order._response_note(seed, records, "same_file_accessed", "10.0.0.15", records=records)
    assert "none" in note and "block_ip" not in note


def test_cutover_preserves_historical_messages(configured, monkeypatch):
    monkeypatch.setenv("SECLOG_UPLOAD_SINCE", (START + timedelta(seconds=2)).isoformat())
    before = event(1, "POST", "/submit")
    after = event(2, "GET", "/uploads/sample.jsp")
    assert "上传来源摘要" not in before["payload_summary"]
    assert next(upload_links([before, after]))[2] == "upload_identity_unknown"
    monkeypatch.delenv("SECLOG_UPLOAD_KEY")
    assert event(1, "POST", "/submit") == before
    assert not list(upload_pairs([before, event(2, "GET", "/uploads/sample.jsp")]))


def test_configuration_rejected_before_consumption(tmp_path):
    path = tmp_path / "key"
    path.write_bytes(b"short")
    with pytest.raises(ValueError):
        stream_ingest._upload_config(path, START.isoformat())
    path.write_bytes(bytes(range(32)))
    with pytest.raises(ValueError):
        stream_ingest._upload_config(path, "2026-12-26")


@pytest.mark.parametrize("claim", ["Malicious_Upload", "none"])
def test_conflicting_triggers_preserved_even_when_model_cites_one_side(configured, monkeypatch, tmp_path, claim):
    upload = event(1, "POST", "/submit")
    read = event(2, "GET", "/uploads/sample.jsp", address="8.8.8.28")
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *args, **kwargs: [])
    (seed, rows), = stream_watch.cases([read], uploads=[upload])
    assert "来源归属未核实" in seed["alert_summary"]
    result = {"case_id": seed["case_id"], "victim_asset": seed["asset_id"], "attacker_ip": seed["src_ip"],
              "is_malicious": claim != "none", "attack_type": claim, "evidence_log_ids": [read["log_id"]],
              "risk_level": "LOW" if claim == "none" else "HIGH", "attack_chain_summary": "核对同名记录。",
              "recommended_action": "none" if claim == "none" else "block_ip", "requires_human_approval": claim != "none",
              "unknown_items": "需补查。"}
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": result})
    monkeypatch.setattr(stream_watch.stream_response, "call_api", lambda name, *_: {"verified": name == "verify_results"})
    monkeypatch.setattr(stream_watch.stream_response, "submit", lambda *_: pytest.fail("禁止提交处置"))
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: pytest.fail("禁止保存案例"))
    stream_watch.queue.initialize(tmp_path)
    record = stream_watch._run(seed, rows, {}, tmp_path, None)
    assert record["error"] == "upload_identity_conflict"
    assert not record["stage_review"]["upload_steps"] and record["disposition"]["status"] == "manual_only"


def test_upload_page_visit_does_not_establish_a_scan():
    def web(i, method, path):
        return {**event(i, method, path), "src_ip": "192.0.2.25"}

    entry, upload, read = web(1, "GET", "/submit"), web(2, "POST", "/submit"), web(3, "GET", "/uploads/sample.jsp")
    rows = [entry, upload, read]
    verdict = {"victim_asset": entry["asset_id"], "attacker_ip": entry["src_ip"], "is_malicious": True,
               "attack_type": "Malicious_Upload_After_Scan", "evidence_log_ids": [r["log_id"] for r in rows]}
    reason, review = stream_evidence.review(verdict, rows)
    assert reason == "unverified_chain" and review["unsupported"] == ["Scan"]
    assert review["upload_steps"] == [{"entry": entry["log_id"], "upload": upload["log_id"],
                                       "access": read["log_id"], "gap": None}]
    verdict["evidence_log_ids"] = verdict["evidence_log_ids"][1:]
    assert stream_evidence.stage_review(verdict, rows)["upload_steps"][0]["entry"] is None


@pytest.mark.parametrize("change", [
    "same_visitor", "other_visitor", "other_reader", "same_path", "new_port", "new_account", "partial",
    "entry_only", "mixed_verb", "late_trigger", "outside_scan", "outside_chain", "outside_scope", "authorization",
    "overwritten", "old_record", "missing_origin", "shared_proxy", "ambiguous_source",
])
def test_probe_before_upload_needs_both_visitor_and_file_evidence(configured, monkeypatch, change):
    monkeypatch.setenv("SECLOG_OBJECT_KEY", str(configured))
    for key in ("SECLOG_WEB_FOLLOWUP_SINCE", "SECLOG_UPLOAD_VISIT_SINCE", "SECLOG_PROBE_LINK_SINCE",
                "SECLOG_WEB_PORT_SINCE"):
        monkeypatch.setenv(key, START.isoformat())
    if change == "old_record":
        monkeypatch.setenv("SECLOG_UPLOAD_VISIT_SINCE", (START + timedelta(minutes=1)).isoformat())
    if change == "missing_origin":
        monkeypatch.delenv("SECLOG_PROBE_LINK_SINCE")
    visitor = "8.8.8.27"
    probe = "8.8.8.28" if change == "other_visitor" else visitor
    reader = "8.8.8.28" if change == "other_reader" else visitor
    times = [0, 2, 3, 4, 5]
    if change == "late_trigger":
        times[-1] = 11
    if change == "outside_scan":
        times[-1] = 303
    paths = [f"/fictional/page-{i}" for i in range(5)]
    if change == "same_path":
        paths[4] = paths[0] + "?next=1"
    rows = [event(i, "GET", path, address=probe, status=404, server_port=443)
            for i, path in zip(times, paths, strict=True)]
    upload_time = 310 if change == "outside_scan" else 10
    upload = event(upload_time, "POST", "/submit", address=visitor, server_port=443)
    read = event(910 if change == "outside_chain" else upload_time + 3, "GET", "/uploads/sample.jsp",
                 address=reader, server_port=443)
    if change == "new_port":
        upload["dest_port"] = read["dest_port"] = 8443
    if change == "new_account":
        for row in rows:
            row["user"] = "guest"
        upload["user"] = "other"
    if change == "mixed_verb":
        rows[0]["action_or_method"] = "POST"
    if change == "shared_proxy":
        monkeypatch.setenv("SECLOG_SHARED_SOURCES", upload["src_ip"])
    if change == "ambiguous_source":
        rows[1]["payload_summary"] = None
    if change == "entry_only":
        rows = [event(3, "GET", "/submit", server_port=443)]
    rows.extend([upload, read])
    ids = [r["log_id"] for r in rows]
    seed = {"asset_id": upload["asset_id"], "src_ip": upload["src_ip"], "evidence_log_ids": ids,
            "time_start": START.isoformat(), "time_end": (START + timedelta(minutes=20)).isoformat()}
    verdict = {"attack_type": "Malicious_Upload", "is_malicious": True, "victim_asset": seed["asset_id"],
               "attacker_ip": seed["src_ip"], "evidence_log_ids": ids[1:] if change == "partial" else ids}
    if change == "outside_scope":
        seed["time_end"] = read["timestamp"]
    if change == "overwritten":
        rows.append(event(11, "POST", "/submit", address=visitor, server_port=443))
    timeline = stream_evidence.stage_review(verdict, rows)
    if change == "authorization":
        timeline["authorized_scan_ids"] = ids[:5]
    supplement = stream_evidence.web_chain_supplement(seed, verdict, timeline, rows[::-1])
    if change == "same_visitor":
        assert supplement == {"diagnosis": "Malicious_Upload_After_Scan", "added": "Scan",
                              "log_ids": ids, "upload_access": ids[-2:]}
    else:
        assert not supplement
    assert verdict["attack_type"] == "Malicious_Upload"


def test_upload_links_order_by_instant_not_local_clock(configured):
    upload = event(1, "POST", "/submit")
    accessed = event(2, "GET", "/uploads/sample.jsp")
    upload["timestamp"] = "2026-12-26T08:00:01+08:00"
    assert list(upload_pairs([accessed, upload])) == [(upload, accessed)]
    assert not list(upload_pairs([upload, {**accessed, "timestamp": "2026-12-26T00:00:00Z"}]))
    assert not list(upload_pairs([upload, {**accessed, "timestamp": "2026-12-26T00:00:02"}]))


def service_events(monkeypatch):
    monkeypatch.setenv("SECLOG_WEB_PORT_SINCE", START.isoformat())
    upload = event(1, "POST", "/submit", server_port=443)
    other = event(2, "POST", "/submit", server_port=8443)
    read = event(3, "GET", "/uploads/sample.jsp", server_port=443)
    assert [r["dest_port"] for r in (upload, other, read)] == [443, 8443, 443]
    return upload, other, read


def claim(*rows):
    return {"victim_asset": rows[0]["asset_id"], "attacker_ip": rows[0]["src_ip"], "is_malicious": True,
            "attack_type": "Malicious_Upload", "recommended_action": "none",
            "evidence_log_ids": [r["log_id"] for r in rows]}


def test_other_service_never_proves_same_file_access(configured, monkeypatch):
    from src.ai_engine.investigation import InvestigationSession

    _, other, read = service_events(monkeypatch)
    for source in (read["src_ip"], "192.0.2.67"):
        rows = [{**r, "src_ip": source} for r in (other, read)]
        assert not list(upload_links(rows))
        gap, _ = stream_evidence.review(claim(*rows), rows, triggers=rows)
        assert gap == "unconfirmed_web_signal"
        session = InvestigationSession(case_id="test", seed_asset_id=read["asset_id"], tools={})
        session.logs = rows
        session.evidence_ids = [r["log_id"] for r in rows]
        result = session.build_results()
        assert not result.is_malicious and result.recommended_action == "none"


def test_nearest_submission_is_selected_within_one_service(configured, monkeypatch):
    upload, other, read = service_events(monkeypatch)
    for different in (other, {**other, "dest_port": 443, "dest_ip": "10.0.0.22"},
                      {**other, "timestamp": upload["timestamp"]}):
        for rows in ([read, upload, different], [different, read, upload]):
            assert list(upload_pairs(rows)) == [(upload, read)]
            steps = stream_evidence.stage_review(claim(*rows), rows)["upload_steps"]
            assert steps == [{"entry": None, "upload": upload["log_id"], "access": read["log_id"], "gap": None}]


def test_unrelated_read_does_not_veto_supported_pair(configured, monkeypatch):
    upload, _, read = service_events(monkeypatch)
    unrelated = {**read, "log_id": "LOG-20261226-0034", "dest_port": 80, "log_source": "zeek_http"}
    rows = [upload, read, unrelated]
    assert list(upload_links(rows)) == [(upload, read, None)]
    reason, timeline = stream_evidence.review(claim(*rows), rows, triggers=rows)
    assert reason is None
    assert {s["access"] for s in timeline["upload_steps"]} == {read["log_id"]}


def test_ambiguous_upload_does_not_revive_an_older_match(configured, monkeypatch):
    upload, other, read = service_events(monkeypatch)
    for field in ("dest_port", "dest_ip"):
        incomplete = {**upload, field: None}
        assert next(upload_links([incomplete, read]))[2] == "upload_identity_unknown"
        assert not list(upload_pairs([upload, {**other, field: None}, read]))
        assert not list(upload_pairs([upload, {**read, field: None}]))
    # 同秒有新的同名提交，访问与提交的顺序无法确定，不能回退到上一次提交。
    tied = {**other, "dest_port": 443, "timestamp": read["timestamp"]}
    assert not list(upload_pairs([upload, read, tied]))
    assert not list(upload_pairs([tied, read, upload]))


def test_zeek_connection_is_not_a_website_session(configured, monkeypatch):
    upload, _, read = service_events(monkeypatch)
    upload["session_id"] = "web-session"
    access = {**read, "session_id": "connection", "log_source": "zeek_http"}
    assert list(upload_pairs([upload, access])) == [(upload, access)]
    assert not list(upload_pairs([upload, {**access, "log_source": "nginx_access"}]))
    assert not list(upload_pairs([{**upload, "user": "one"}, {**access, "user": "two"}]))
    assert not list(upload_pairs([upload, {**access, "dest_port": 8443}]))


def test_omitted_overwrite_cannot_confirm_an_old_upload(configured, monkeypatch):
    upload, other, read = service_events(monkeypatch)
    overwrite = {**other, "dest_port": 443}
    for cited in ([upload, read], [upload], [read]):
        reason, timeline = stream_evidence.review(
            claim(*cited), [upload, overwrite, read], triggers=[upload, read],
        )
        assert reason == "upload_identity_unknown"
        assert overwrite["log_id"] not in str(timeline)
    reason, timeline = stream_evidence.review(claim(overwrite, read), [upload, overwrite, read])
    assert reason is None and timeline["upload_steps"][0]["upload"] == overwrite["log_id"]


def uploaded_session(monkeypatch):
    from src.ai_engine.investigation import InvestigationSession

    upload, _, read = service_events(monkeypatch)
    host = read["dest_ip"]
    session = InvestigationSession(case_id="local", seed_asset_id=read["asset_id"], tools={})
    session.findings["context"] = {"asset_context": {"asset_id": read["asset_id"], "ip": host}}
    session.logs = [upload, read]
    session.evidence_ids = [r["log_id"] for r in session.logs]
    flow = {"log_id": "LOG-20261226-0040", "log_source": "zeek_conn", "action_or_method": "TCP",
            "asset_id": read["asset_id"], "src_ip": host, "dest_ip": "192.0.2.71", "dest_port": 5044,
            "timestamp": (START + timedelta(seconds=16)).isoformat(), "payload_summary": "conn_state=SF;duration=65"}
    return session, flow


def test_single_egress_is_only_context_for_a_verified_upload(configured, monkeypatch):
    session, flow = uploaded_session(monkeypatch)
    before = session.build_results()
    session.logs.append(flow)
    session.evidence_ids.append(flow["log_id"])
    after = session.build_results()
    assert before.attack_type == after.attack_type == "Malicious_Upload"
    assert (before.risk_level, before.attacker_ip, before.recommended_action, before.requires_human_approval) == (
        after.risk_level, after.attacker_ip, after.recommended_action, after.requires_human_approval,
    )
    assert after.evidence_log_ids == [*before.evidence_log_ids, flow["log_id"]]
    assert "1 条可疑脚本提交记录" in after.attack_chain_summary and "1 条同名文件访问记录" in after.attack_chain_summary
    assert "外连记录待核查" in after.attack_chain_summary and "尚未确认外连" in after.unknown_items
    plan = {r["group"]: r["log_ids"] for r in session.findings["evidence_plan"]}
    assert plan["upload_network_context"] == [flow["log_id"]] and flow["log_id"] not in plan["attack"]
    assert flow not in session._behavior_facts()["impact"]


@pytest.mark.parametrize("change", [
    {"dest_port": 53}, {"dest_port": 443}, {"dest_port": 0}, {"dest_ip": "192.0.2.0"},
    {"src_ip": "10.0.0.17"}, {"asset_id": "other"}, {"payload_summary": "conn_state=S0"},
    {"timestamp": (START + timedelta(seconds=3)).isoformat()},
    {"timestamp": (START + timedelta(minutes=16)).isoformat()},
])
def test_unrelated_flow_does_not_enter_upload_evidence(configured, monkeypatch, change):
    session, flow = uploaded_session(monkeypatch)
    session.logs.append({**flow, **change})
    session.evidence_ids.append(flow["log_id"])
    assert flow["log_id"] not in session.build_results().evidence_log_ids


def test_unconfirmed_peers_are_not_automatically_associated(configured, monkeypatch):
    session, flow = uploaded_session(monkeypatch)
    session.logs.extend([flow, {**flow, "dest_ip": "192.0.2.72", "log_id": "LOG-20261226-0041"}])
    assert not session._behavior_facts()["upload_network_context"]
    session.logs.pop()
    session.findings["context"]["asset_context"]["whitelisted_ips"] = [flow["dest_ip"]]
    assert not session._behavior_facts()["upload_network_context"]
    del session.findings["context"]
    assert not session._behavior_facts()["upload_network_context"]
