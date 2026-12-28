"""分阶段核对只采用本案引用及同源事实。覆盖时间顺序、证据缺口和误关闭。"""

import json
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import stream_evidence, stream_response, stream_watch
from scripts.ops.score_detection import action_audit


def event(number, **values):
    return {
        "log_id": f"LOG-20261222-{number:04d}", "trace_id": f"STREAM-{number:024x}",
        "log_source": "nginx_access", "action_or_method": "GET", "status_code": 404,
        "uri_or_target": f"/demo/{number}", "src_ip": "192.0.2.42", "dest_ip": "10.0.0.15",
        "asset_id": "web-prod-01", "timestamp": (datetime(2026, 12, 22, tzinfo=UTC)
                                                  + timedelta(seconds=number)).isoformat(),
        **values,
    }


def verdict(rows, kind):
    return {
        "case_id": "INV-STREAM-" + "a" * 18, "attacker_ip": "192.0.2.42", "victim_asset": "web-prod-01",
        "is_malicious": kind != "none", "attack_type": kind, "evidence_log_ids": [r["log_id"] for r in rows],
        "risk_level": "LOW" if kind == "none" else "HIGH", "recommended_action": "none",
        "requires_human_approval": False, "unknown_items": "待核查应用审计。",
        "attack_chain_summary": "按证据时间检查访问响应。",
    }


def test_inbound_note_counts_only_the_snapshot_not_unrelated_traffic():
    rows = [event(i) for i in range(5)]
    seed = {"asset_id": rows[0]["asset_id"], "src_ip": rows[0]["src_ip"],
            "time_start": rows[0]["timestamp"], "time_end": event(80)["timestamp"],
            "evidence_log_ids": [r["log_id"] for r in rows[:3]]}
    registry = {seed["asset_id"]: rows[0]["dest_ip"]}
    extras = [event(7, src_ip="192.0.2.245"), event(8, asset_id="unrelated"), event(80)]
    note = stream_evidence.inbound_note(seed, [*rows, *extras], registry)
    assert "5 条入站记录" in note and "3 条触发" in note and "缺证" in note
    assert not any(r["log_id"] in note or r["src_ip"] in note for r in rows)
    for key in ("patrol", "network_support", "subject_only", "profile_deviations", "related_asset_count",
                "upload_followup"):
        assert not stream_evidence.inbound_note({**seed, key: True}, rows, registry)
    assert not stream_evidence.inbound_note(seed, rows, {})
    assert not stream_evidence.inbound_note(seed, rows[1:], registry)
    assert not stream_evidence.inbound_note(seed, [*rows, rows[0]], registry)
    assert not stream_evidence.inbound_note(seed, [event(i) for i in range(51)], registry)
    for change in ({"dest_ip": "10.0.0.42"}, {"log_source": "zeek_dns"}, {"log_source": "nginx_error"},
                   {"capture_id": "a" * 64}):
        assert not stream_evidence.inbound_note(seed, [*rows, event(8, **change)], registry)
    masked = [{**r, "src_ip": "8.8.8.0"} for r in rows]
    assert not stream_evidence.inbound_note({**seed, "src_ip": "8.8.8.0"}, masked, registry)


def test_chronology_uses_first_supported_event_and_preserves_contrary_evidence():
    signal = {"正文": ["SQL 语句结构"], "结构": ["SQL 语句结构"]}
    payload = json.dumps({"web_v1": signal}, separators=(",", ":"))
    rows = [event(i) for i in range(5)] + [event(6, status_code=200, payload_summary=payload)]
    actual = stream_evidence.stage_review(verdict(rows, "SQL_Injection_After_Scan"), rows[::-1])
    assert not actual["unsupported"] and not actual["order_conflict"] and not actual["omitted"]
    assert [s["kind"] for s in actual["stages"]] == ["Scan", "SQL_Injection"]
    assert actual["stages"][1]["observation"] == "response_only"
    assert stream_evidence.stage_review(verdict(rows, "Scan_After_SQL_Injection"), rows)["order_conflict"]
    assert stream_evidence.stage_review(verdict(rows, "SQL_Injection"), rows)["omitted"] == ["Scan"]
    assert stream_evidence.stage_review(verdict(rows[1:], "SQL_Injection_After_Scan"), rows)["unsupported"] == ["Scan"]
    reason, review = stream_evidence.review(verdict(rows[1:], "SQL_Injection_After_Scan"), rows)
    assert reason == "unverified_chain" and review["supported_primary"] == "SQL_Injection"
    reason, review = stream_evidence.review(verdict(rows, "Scan_After_SQL_Injection"), rows)
    assert reason == "unverified_chain" and "supported_primary" not in review
    for field in ("src_ip", "asset_id"):
        altered = [{**rows[0], field: "other"}, *rows[1:]]
        assert stream_evidence.stage_review(verdict(rows, "Scan"), altered)["unsupported"] == ["Scan"]


def test_scan_must_have_reached_threshold_before_the_next_stage():
    signal = {"正文": ["SQL 语句结构"], "结构": ["SQL 语句结构"]}
    attack = event(7, status_code=200, payload_summary=json.dumps({"web_v1": signal}, separators=(",", ":")))
    early = [event(i) for i in range(4)]
    for last in (7, 8):
        rows = [*early, event(last + 20, timestamp=event(last)["timestamp"]), attack]
        reason, stages = stream_evidence.review(verdict(rows, "SQL_Injection_After_Scan"), rows)
        assert reason == "unverified_chain" and stages["order_conflict"]
    # 后续另一次探测不影响已经由早期证据独立证实的阶段。
    rows = [*early, event(6), attack, *(event(i) for i in range(500, 505))]
    reason, stages = stream_evidence.review(verdict(rows, "SQL_Injection_After_Scan"), rows)
    assert not reason and not stages["order_conflict"]


def test_same_file_requires_both_refs():
    upload = event(1, status_code=200, trace_id="historical", action_or_method="POST", payload_summary="filename=demo.jsp")
    read = event(9, status_code=200, uri_or_target="/uploads/demo.jsp")
    result = verdict([upload, read], "Malicious_Upload")
    stage, = stream_evidence.stage_review(result, [upload, read])["stages"]
    assert stage["observation"] == "same_file_accessed" and stage["log_ids"] == result["evidence_log_ids"]
    assert not stream_evidence.stage_review(result, [upload])["stages"]


def repeated_visits():
    upload = event(1, status_code=200, dest_port=443, trace_id="historical", action_or_method="POST",
                   payload_summary="filename=sample.jsp")
    visits = [event(i, status_code=200, dest_port=443, uri_or_target=f"/uploads/sample.jsp?page={i}")
              for i in (6, 20)]
    return [upload, *visits]


def test_repeated_file_visits_count_distinct_website_seconds_and_keep_only_citations():
    upload, first, second = repeated_visits()
    copy = dict(first, log_id=event(7)["log_id"])
    network = dict(second, log_source="zeek_http", log_id=event(21)["log_id"])
    rows = [network, second, copy, first, upload]
    result = verdict(rows, "Malicious_Upload")
    evidence = stream_evidence.stage_review(result, rows)["repeated_uploads"]
    assert evidence == [{"upload": upload["log_id"], "visits": [first["log_id"], second["log_id"]], "seconds": 19}]
    assert "sample.jsp" not in json.dumps(evidence)
    result["evidence_log_ids"].remove(second["log_id"])
    assert not stream_evidence.stage_review(result, rows)["repeated_uploads"]
    result = verdict([first, second], "Malicious_Upload")
    assert not stream_evidence.stage_review(result, rows)["repeated_uploads"]


@pytest.mark.parametrize("change", [
    "source", "asset", "host", "port", "missing_port", "user", "session", "folder", "file", "same_second",
    "replayed", "earlier", "rejected", "network", "overwrite", "foreign_overwrite", "ambiguous_write",
])
def test_independent_visits_require_same_submission_client_and_service(change):
    upload, first, other = repeated_visits()
    rows = [upload, first, other]
    if change in {"source", "asset", "host", "port", "folder", "file", "same_second", "earlier", "rejected", "network"}:
        other.update({
            "source": {"src_ip": "192.0.2.56"}, "asset": {"asset_id": "other"}, "host": {"dest_ip": "10.0.0.16"},
            "port": {"dest_port": 8443}, "folder": {"uri_or_target": "/uploads/archive/sample.jsp"},
            "file": {"uri_or_target": "/uploads/other.jsp"}, "same_second": {"timestamp": first["timestamp"]},
            "earlier": {"timestamp": event(0)["timestamp"]}, "rejected": {"status_code": 403},
            "network": {"log_source": "zeek_http"},
        }[change])
    if change == "missing_port":
        for row in rows:
            row.pop("dest_port")
    if change in {"user", "session"}:
        key = "user" if change == "user" else "session_id"
        first[key], other[key] = "one", "two"
    if change == "replayed":
        other["log_id"] = first["log_id"]
    eligible = {row["log_id"] for row in rows}
    if change in {"overwrite", "foreign_overwrite", "ambiguous_write"}:
        later = dict(upload, log_id=event(11)["log_id"], timestamp=event(11)["timestamp"])
        if change == "foreign_overwrite":
            later["src_ip"] = "192.0.2.56"
        if change == "ambiguous_write":
            later["timestamp"] = upload["timestamp"]
        rows.append(later)
    assert not stream_evidence.repeated_upload_visits(rows, eligible)


def test_upload_prompt_uses_current_window_and_policy_without_copying_log_content(monkeypatch):
    from scripts.ops import investigation_order

    rows = repeated_visits()
    seed = {"asset_id": rows[0]["asset_id"], "src_ip": rows[0]["src_ip"],
            "time_start": event(0)["timestamp"], "time_end": event(25)["timestamp"],
            "evidence_log_ids": [r["log_id"] for r in rows]}

    def note(**kwargs):
        return investigation_order._response_note(
            {**seed, **kwargs}, rows, "same_file_accessed", rows[0]["dest_ip"], records=rows,
        )

    text = note()
    assert "2 次成功访问" in text and "requires_human_approval=true" in text
    assert all(field not in text for field in ("LOG-", "sample.jsp", "192.0.2.", "page="))
    assert "2 次成功访问" not in note(time_end=rows[-1]["timestamp"])
    assert "2 次成功访问" not in note(evidence_log_ids=seed["evidence_log_ids"][:2])
    assert not note(network_support=True)
    monkeypatch.setattr(investigation_order.response_executor, "recommendation_restriction", lambda *a, **kw: "protected")
    assert "未通过长效封禁预检" in note() and "block_ip" not in note()


def upload_then_outbound():
    submit = event(1, status_code=200, trace_id="historical", action_or_method="POST",
                   payload_summary="filename=sample.jsp")
    visit = event(5, status_code=200, uri_or_target="/uploads/sample.jsp")
    connections = [
        event(second, src_ip=submit["dest_ip"], dest_ip="192.0.2.78", dest_port=8447, session_id=f"s{second}",
              status_code=None, log_source="zeek_conn", payload_summary="conn_state=SF;duration=270")
        for second in (60, 120, 180)
    ]
    return [submit, visit, *connections]


def test_later_egress_opens_one_new_investigation_without_adding_unqueried_ids(tmp_path, monkeypatch):
    rows = upload_then_outbound()
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *a, **kw: [])
    stream_watch.queue.initialize(tmp_path)

    def select(facts):
        return next(seed for seed, _ in stream_watch.cases(facts) if seed["src_ip"] == rows[0]["src_ip"])

    first = select(rows[:2])
    assert select(rows[:4]) == first
    linked = select(rows)
    assert linked["upload_followup"] and linked["case_id"] != first["case_id"]
    assert linked["alert_summary"] == first["alert_summary"]
    assert first["evidence_log_ids"] == linked["evidence_log_ids"]
    assert not any(r["log_id"] in json.dumps(linked) or r["dest_ip"] in json.dumps(linked) for r in rows[2:])
    more = {**rows[-1], "timestamp": event(240)["timestamp"], "log_id": "LOG-20261222-0240", "session_id": "later"}
    assert select([*rows, more]) == linked
    stream_watch.queue.register(tmp_path, {"case_id": first["case_id"], "source": first["src_ip"],
                                          "diagnosis": "unknown"}, rows[:2], job={"input": first})
    stream_watch.queue.complete(tmp_path, first["case_id"], {
        "case_id": first["case_id"], "input": first, "registry_verified": True, "status": "needs_review",
        "result": {"evidence_log_ids": [*first["evidence_log_ids"], "LOG-20261222-0999"]},
    })
    assert not stream_watch.covered_by_previous(tmp_path, linked)
    assert stream_watch.covered_by_previous(tmp_path, first)


def test_uploader_and_outbound_peer_remain_separate_in_review(tmp_path, monkeypatch):
    rows = upload_then_outbound()
    answer = verdict(rows, "C2_Exfiltration_After_Malicious_Upload")
    answer.update(recommended_action="block_ip", requires_human_approval=True)
    reason, audit = stream_evidence.review(answer, rows)
    assert reason == "upload_outbound_review" and not audit["unsupported"]
    assert [s["observation"] for s in audit["stages"]] == ["same_file_accessed", "outbound_after_access"]
    link, = audit["upload_outbound"]
    assert link["flow_ids"] == answer["evidence_log_ids"][2:]
    assert not link["masked"] and link["port"] == 8447
    seed = stream_watch.watch.investigation_input(answer, rows)
    stream_watch.queue.initialize(tmp_path)
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": answer})
    monkeypatch.setattr(stream_response, "call_api", lambda name, *_: {"verified": name == "verify_results"})
    monkeypatch.setattr(stream_response, "submit", lambda *_: pytest.fail("禁止按外连对端处置上传者"))
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: pytest.fail("待查因果关系不可入库"))
    result = stream_watch._run(seed, rows, {}, tmp_path, None)
    assert result["diagnosis"] == "Malicious_Upload" and result["error"] == reason
    assert result["result"] == answer and result["disposition"] == {"status": "manual_only"}


@pytest.mark.parametrize("change", [
    "complete", "missing_visit", "partial_local", "not_triggered", "extra_egress", "no_approval", "masked", "wrong_actor",
])
def test_reversed_egress_preserves_only_shared_upload(tmp_path, monkeypatch, change):
    rows = upload_then_outbound()
    if change == "masked":
        for row in rows[2:]:
            row["dest_ip"] = "192.0.2.0"
    answer = verdict(rows, "Malicious_Upload_After_C2_Exfiltration")
    answer.update(recommended_action="none" if change == "no_approval" else "block_ip",
                  requires_human_approval=change != "no_approval")
    seed = stream_watch.watch.investigation_input(answer, rows)
    upload = [r["log_id"] for r in rows[:2]]
    seed["evidence_log_ids"] = upload[:1] if change == "not_triggered" else upload
    signal = {"diagnosis": "Malicious_Upload", "log_ids": upload[:1] if change == "partial_local" else upload}
    if change == "missing_visit":
        answer["evidence_log_ids"].remove(upload[1])
    if change == "wrong_actor":
        answer["attacker_ip"] = "192.0.2.199"
    if change == "extra_egress":
        rows.extend(dict(row, log_id=f"LOG-20261222-4{i:03d}", dest_ip="192.0.2.80")
                    for i, row in enumerate(rows[2:]))
        answer["evidence_log_ids"] = [r["log_id"] for r in rows]
    stream_watch.queue.initialize(tmp_path)
    monkeypatch.setattr(stream_watch.stream_investigation, "current_alert", lambda *_: signal)
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": answer})
    monkeypatch.setattr(stream_response, "call_api", lambda name, *_: {"verified": name == "verify_results"})
    monkeypatch.setattr(stream_response, "submit", lambda *_: pytest.fail("顺序冲突不能授权处置"))
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: pytest.fail("不能将争议结论作为正例"))
    result = stream_watch._run(seed, rows, {}, tmp_path, None, previous_review={"verified": True}, queued_guard={})
    assert result["result"] == answer and result["status"] == "needs_review"
    assert result["disposition"]["status"] == "manual_only"
    if change == "complete":
        assert result["diagnosis"] == "Malicious_Upload" and result["error"] == "unverified_chain"
        assert result["stage_review"]["order_conflict"] and result["stage_review"]["shared_chain_ids"] == upload
    else:
        assert "shared_chain_ids" not in result["stage_review"]


@pytest.mark.parametrize("change", [
    "valid", "different_file", "source", "same_second", "outside", "not_triggered", "unrelated", "model_only", "port",
])
def test_reversed_chain_can_keep_confirmed_visits_but_never_accepts_an_extra_unrelated_log(
    tmp_path, monkeypatch, change,
):
    upload, first, second = repeated_visits()
    local = dict(first, log_id=event(26)["log_id"], timestamp=event(26)["timestamp"])
    local.update({
        "different_file": {"uri_or_target": "/uploads/unrelated.jsp"},
        "source": {"src_ip": "192.0.2.199"}, "port": {"dest_port": 8080},
        "same_second": {"timestamp": second["timestamp"]},
        "unrelated": {"uri_or_target": "/"}, "outside": {"timestamp": event(7200)["timestamp"]},
    }.get(change, {}))
    proof = [upload, first, second, *upload_then_outbound()[2:]]
    answer = verdict(proof, "Malicious_Upload_After_C2_Exfiltration")
    answer.update(recommended_action="block_ip", requires_human_approval=True)
    seed = stream_watch.watch.investigation_input(answer, proof)
    agreed = [r["log_id"] for r in (upload, first, second)]
    all_ids = [*agreed, local["log_id"]]
    seed["evidence_log_ids"] = agreed if change == "not_triggered" else all_ids
    signal = {"diagnosis": "Malicious_Upload", "log_ids": all_ids[1:] if change == "model_only" else all_ids}
    stream_watch.queue.initialize(tmp_path)
    monkeypatch.setattr(stream_watch.stream_investigation, "current_alert", lambda *_: signal)
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": answer})
    monkeypatch.setattr(stream_response, "call_api", lambda name, *_: {"verified": name == "verify_results"})
    monkeypatch.setattr(stream_response, "submit", lambda *_: pytest.fail("争议阶段禁止处置"))
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: pytest.fail("争议阶段禁止入库"))
    result = stream_watch._run(seed, [*proof, local], {}, tmp_path, None, previous_review={"verified": True}, queued_guard={})
    timeline = result["stage_review"]
    # 触发记录已滑出原窗口时，先由原有的上传身份检查拦下。
    assert timeline["order_conflict"]
    assert result["error"] == ("upload_identity_unknown" if change == "outside" else "unverified_chain")
    assert result["disposition"]["status"] == "manual_only" and result["result"] == answer
    assert local["log_id"] not in result["result"]["evidence_log_ids"]
    if change == "valid":
        assert result["diagnosis"] == "Malicious_Upload" and timeline["shared_chain_ids"] == agreed
        assert timeline["local_upload_ids"] == [local["log_id"]]
    else:
        assert "shared_chain_ids" not in timeline and "local_upload_ids" not in timeline


@pytest.mark.parametrize("mode", ["missing", "prior", "late", "same_session", "dns", "other_asset", "host", "failed"])
def test_outbound_requires_independent_cited_connections_to_same_peer(mode):
    rows = upload_then_outbound()
    answer = verdict(rows, "C2_Exfiltration_After_Malicious_Upload")
    if mode == "missing":
        answer["evidence_log_ids"].pop()
    if mode == "prior":
        rows[2]["timestamp"] = event(2)["timestamp"]
    if mode == "late":
        rows[-1]["timestamp"] = event(906)["timestamp"]
    if mode == "same_session":
        rows[2]["session_id"] = rows[3]["session_id"]
    if mode == "dns":
        for item in rows[2:]:
            item["dest_port"] = 53
    if mode == "other_asset":
        rows[2]["asset_id"] = "other"
    if mode == "host":
        rows[0]["dest_ip"] = rows[1]["dest_ip"] = "10.0.0.86"
    if mode == "failed":
        rows[2]["payload_summary"] = "conn_state=S0"
    reason, audit = stream_evidence.review(answer, rows)
    assert reason == "unconfirmed_remote_endpoint" and not audit["upload_outbound"]


def test_masked_outbound_is_a_lead_only():
    rows = upload_then_outbound()
    for entry in rows[2:]:
        entry["dest_ip"] = "192.0.2.0"
    reason, audit = stream_evidence.review(verdict(rows, "C2_Exfiltration_After_Malicious_Upload"), rows)
    assert reason == "unconfirmed_remote_endpoint" and audit["upload_outbound"][0]["masked"]
    assert audit["unsupported"] == ["C2_Exfiltration"]


@pytest.mark.parametrize("change", ["none", "wrong_host", "missing_local", "missing_citation", "unrelated_trigger",
                                     "reused", "masked", "changed_session", "other_asset", "duplicate_upload"])
def test_inbound_and_host_investigations_require_independent_verified_flows(change):
    from api.review_console import _link_investigations

    rows = upload_then_outbound()
    registry = {"web-prod-01": "10.0.0.15"}
    original = verdict(rows, "C2_Exfiltration_After_Malicious_Upload")
    source = rows[0]["src_ip"]
    host = rows[2]["src_ip"]
    if change == "masked":
        for r in rows[2:]:
            r["dest_ip"] = "192.0.2.0"
    if change == "reused":
        rows[3]["session_id"] = rows[2]["session_id"]
    signals, recent = {}, []
    for ingress in (True, False):
        subject = source if ingress else host
        role = "upload" if ingress else "egress"
        logs = [dict(r) for r in rows]
        answer = {**original, "case_id": role, "evidence_log_ids": list(original["evidence_log_ids"])}
        ids = [r["log_id"] for r in (rows[:2] if ingress else rows[2:])]
        seed = {"asset_id": "web-prod-01", "src_ip": subject, "time_start": event(0)["timestamp"],
                "time_end": event(900)["timestamp"], "evidence_log_ids": list(ids)}
        local = {"diagnosis": "Malicious_Upload" if ingress else "C2_Exfiltration", "log_ids": list(ids)}
        if not ingress:
            if change == "wrong_host":
                seed["src_ip"] = "10.0.0.24"
            if change == "missing_local":
                local["log_ids"].pop()
            if change == "missing_citation":
                answer["evidence_log_ids"].pop()
            if change == "unrelated_trigger":
                seed["evidence_log_ids"].pop()
            if change == "changed_session":
                logs[2]["session_id"] = "unrelated"
        reason, timeline = stream_evidence.review(answer, logs, seed=seed)
        if reason == "upload_outbound_review":
            assert ("supported_primary" in timeline) == ingress
        signals[role] = stream_evidence.flow_signals(seed, answer, timeline, local, logs, registry)
        recent.append({"case_id": role, "asset_id": seed["asset_id"], "source": subject,
                       "registry_verified": True, "diagnosis": local["diagnosis"]})
    if change == "other_asset":
        recent[1]["asset_id"] = "other"
    if change == "duplicate_upload":
        recent.append({**recent[0], "case_id": "second"})
        signals["second"] = signals["upload"]
    _link_investigations(recent, signals)
    if change != "none":
        assert not any(item.get("related_cases") for item in recent)
        return
    for item, other in zip(recent, reversed(recent)):
        link = item["related_cases"][other["case_id"]]
        assert link["verified_count"] == 3 and link["stage"] == other["case_id"]
        assert not any(raw in json.dumps(link) for raw in ("LOG-", host, source, "endpoint", "192.0.2.78"))
        item.pop("related_cases")
    recent[1]["registry_verified"] = False
    _link_investigations(recent, signals)
    assert not any(item.get("related_cases") for item in recent)


def test_controlled_login_failure_and_unrelated_success_are_separate():
    attempts = [event(i, log_source="auth_log", action_or_method="login_failure", user="one") for i in range(6)]
    attempts.append(event(7, log_source="auth_log", user="other", action_or_method="login_success"))
    info = stream_evidence.stage_review(verdict(attempts, "Brute_Force"), attempts)
    stage, = info["stages"]
    assert stage["observation"] == "failed_logins"
    assert attempts[-1]["log_id"] not in stage["log_ids"]
    attempts[-1]["user"] = "one"
    stage, = stream_evidence.stage_review(verdict(attempts, "Brute_Force"), attempts)["stages"]
    assert stage["observation"] == "login_after_failures"


@pytest.mark.parametrize(("kind", "error"), [
    ("none", "unexplained_activity"), ("Scan_After_Brute_Force", "unverified_chain"),
])
def test_false_clear_or_unsupported_chain_is_never_for_action(tmp_path, monkeypatch, kind, error):
    rows = [event(i) for i in range(5)]
    answer = verdict(rows, kind)
    seed = {**stream_watch.watch.investigation_input(answer, rows), "patrol": True}
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *a: {"status": "sent", "result": answer})
    monkeypatch.setattr(stream_response, "call_api", lambda *a: {"verified": True})
    monkeypatch.setattr(stream_response, "submit", lambda *a: pytest.fail("禁止处置"))
    monkeypatch.setattr(stream_watch, "_candidate", lambda *a: pytest.fail("禁止发布"))
    stream_watch.queue.initialize(tmp_path)
    record = stream_watch._run(seed, rows, {}, tmp_path, None)
    assert record["registry_verified"] and record["error"] == error
    assert record["status"] == "needs_review" and record["disposition"]["status"] == "manual_only"


def test_receipt_for_different_site_cannot_update_state(monkeypatch):
    monkeypatch.setenv("SECLOG_RESPONSE_SUBMIT_TOKEN", "test")
    item = {"case_id": "A", "input": event(1), "disposition": {"action": "rate_limit", "status": "executed",
                                                               "action_id": "sample"}}
    monkeypatch.setattr(stream_response, "call_api", lambda *a, **kw: {
        "action_id": "sample", "asset_id": "other", "status": "revoked", "action": "rate_limit",
        "target": item["input"]["src_ip"],
    })
    assert not stream_response.refresh(item)
    assert item["disposition"]["status"] == "executed"


def test_action_audit_does_not_turn_forbidden_reference_into_credit():
    reference = {**verdict([event(1)], "Scan"), "victim_asset": "db-core-01", "recommended_action": "block_ip"}
    original = reference.copy()
    score = action_audit(reference, {**reference, "recommended_action": "none"}, {"db-core-01": "database"})
    assert reference == original
    assert score["reference_conflict"] == "target_type_not_allowed"
    assert not score["expected_allowed"] and not score["action_match"]
    assert score["action_allowed"] and score["asset_match"]


def test_action_audit_separates_approval_target_and_duration():
    reference = {**verdict([event(1)], "Malicious_Upload"), "recommended_action": "block_ip"}
    change = {**reference, "recommended_action": "block_ip_short_term", "attacker_ip": "192.0.2.23"}
    score = action_audit(reference, change, {"web-prod-01": "web"})
    assert score["expected_allowed"] and score["action_allowed"]
    assert not score["action_match"] and not score["actor_match"] and not score["approval_ok"]
    assert score["asset_match"]


def test_action_audit_preserves_abstention_and_missing_response_distinction():
    ref = {**verdict([event(1)], "none"), "attack_type": "insufficient_evidence", "requires_human_approval": True}
    assert action_audit(ref, ref, {})["correct_abstention"]
    assert "correct_abstention" not in action_audit(ref, None, {})
