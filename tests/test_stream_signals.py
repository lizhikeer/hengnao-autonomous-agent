"""只用离线日志校验脱敏前后的检测覆盖，不发送攻击请求。"""

import json

import pytest

from scripts.ops.stream_ingest import parse_event
from scripts.ops.verify_stream import samples
from src.detection.from_full_chain import to_normalized
from src.detection.full_chain_rules import detect_supplementary


def row(uri, body="", *, number=1):
    event = next(samples())
    event["message"] = json.dumps({
        "remote_addr": "192.0.2.24", "time_iso8601": "2026-12-21T10:00:00Z",
        "request": f"POST {uri} HTTP/1.1", "request_body": body, "status": 200,
    })
    return {**parse_event(event)["row"], "log_id": f"LOG-20261221-{number:04d}"}


@pytest.mark.parametrize(("uri", "body", "kind", "location"), [
    ("/search?q=information_schema&token=private", "", "SQL_Injection", "参数"),
    ("/comment", "text=document.cookie&secret=private", "XSS", "正文"),
    ("/file?name=..%2Fprivate", "", "Path_Traversal", "参数"),
    ("/upload", "file=%3C%3Fphp&tag=private", "Malicious_Upload", "正文"),
])
def test_masked_signal_still_triggers(uri, body, kind, location):
    parsed = row(uri, body)
    assert "private" not in json.dumps(parsed)
    assert parsed["uri_or_target"] == uri.split("?")[0]
    assert location in json.loads(parsed["payload_summary"])["web_v1"]
    alerts = detect_supplementary([to_normalized(parsed)])
    assert kind in {alert.attack_type for alert in alerts}


def test_object_enumeration_keeps_evidence_without_values():
    rows = [row(f"/api/orders?id={991000+i}&token=private", number=i) for i in range(5)]
    assert all("99100" not in r["payload_summary"] and "private" not in r["payload_summary"] for r in rows)
    alerts = detect_supplementary([to_normalized(r) for r in rows])
    hit, = [a for a in alerts if "idor_enumeration" in a.reason_codes]
    assert set(hit.related_event_ids) == {r["log_id"] for r in rows}
    repeats = detect_supplementary([to_normalized(rows[0])] * 5)
    assert not any("idor_enumeration" in a.reason_codes for a in repeats)


@pytest.mark.parametrize("field", ["asset_id", "src_ip", "user", "session_id", "uri_or_target", "timestamp"])
def test_object_batches_cannot_mix_scopes(field):
    from src.ai_engine.behavior_rules import detect_parameter_enumeration

    rows = [row(f"/api/orders?id={991000+i}", number=i) for i in range(5)]
    rows[-1][field] = {
        "src_ip": "192.0.2.25", "timestamp": "2026-12-21T10:05:01Z", "uri_or_target": "/api/other",
    }.get(field, "other")
    assert not detect_parameter_enumeration(rows)
    assert not any("idor_enumeration" in a.reason_codes for a in detect_supplementary([to_normalized(r) for r in rows]))


def test_object_access_preserves_operations_and_requires_ownership_evidence():
    from scripts.ops import stream_evidence, stream_watch
    from src.ai_engine.investigation import InvestigationSession

    rows = [row(f"/api/order?id={991000+i}&token=private", number=i) for i in range(6)]
    for index, value in enumerate([991002, 991005, 991005, 991019], start=6):
        write = row("/api/order/submit", f"order_id={value}&unused=private", number=index)
        write["timestamp"] = "2026-12-21T10:00:10Z"
        rows.append(write)
    assert "99100" not in json.dumps(rows) and "private" not in json.dumps(rows)
    expected = {r["log_id"] for r in rows[:8]}
    alerts = detect_supplementary([to_normalized(r) for r in rows])
    hit, = [a for a in alerts if "idor_enumeration" in a.reason_codes]
    assert hit.event_time == to_normalized(rows[7]).event_time
    assert set(hit.related_event_ids) == expected
    (seed, _), = stream_watch.cases(rows)
    assert set(seed["evidence_log_ids"]) == expected
    assert "操作对象摘要" in seed["alert_summary"]
    investigation = InvestigationSession(case_id=seed["case_id"], tools={}, seed_asset_id=seed["asset_id"],
                                        seed_src_ip=seed["src_ip"])
    investigation.logs = rows
    investigation.evidence_ids = [r["log_id"] for r in rows]
    actual = investigation.build_results().model_dump()
    assert actual["attack_type"] == "insufficient_evidence" and actual["recommended_action"] == "none"
    assert "对象归属" in actual["unknown_items"] and set(actual["evidence_log_ids"]) == expected
    overclaim = {**actual, "attack_type": "Path_Traversal_Privilege", "is_malicious": True,
                 "recommended_action": "block_ip"}
    conflict, detail = stream_evidence.review(overclaim, rows)
    assert conflict == "object_permission_unknown" and not detail["stages"]
    batch, = detail["object_access"]
    assert batch["operation_ids"] == [r["log_id"] for r in rows[6:8]]
    assert len(batch["log_ids"]) == 6 and "摘要" not in json.dumps(batch, ensure_ascii=False)
    wrong = {**overclaim, "evidence_log_ids": [rows[0]["log_id"]]}
    assert not stream_evidence.stage_review(wrong, rows)["object_access"]


def test_cross_source_reuse_requires_same_account_asset_and_session(monkeypatch):
    from scripts.ops import stream_watch
    from src.ai_engine.behavior_rules import detect_parameter_enumeration

    rows = [{**row(f"/api/order?id={i}", number=i), "user": "member", "session_id": "one"} for i in range(3)]
    anchor = {**rows[0], "src_ip": "192.0.2.51", "log_id": "LOG-20261221-1001",
              "timestamp": "2026-12-21T09:59:58Z"}
    batch, = detect_parameter_enumeration([anchor, *rows])
    assert batch["pivot_id"] == anchor["log_id"] and len(batch["log_ids"]) == 3
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *a, **kw: [])
    (seed, _), = stream_watch.cases([anchor, *rows])
    assert seed["src_ip"] == rows[0]["src_ip"] and "会话归属" in seed["alert_summary"]
    assert anchor["log_id"] not in seed["evidence_log_ids"]
    for field in ("user", "asset_id", "session_id"):
        assert not detect_parameter_enumeration([{**anchor, field: "other"}, *rows])


def test_numeric_pagination_and_arbitrary_payload_do_not_imply_object_access():
    from src.ai_engine.behavior_rules import detect_parameter_enumeration

    rows = [row(f"/api/order?page={i}", number=i) for i in range(10)]
    assert not detect_parameter_enumeration(rows)
    assert not detect_parameter_enumeration([
        {**r, "uri_or_target": f"/api/order?id={i}", "payload_summary": "untrusted"} for i, r in enumerate(rows)
    ])
    assert not detect_parameter_enumeration([
        {**r, "trace_id": "REPLAY", "uri_or_target": f"/api/order?page={100+i}"} for i, r in enumerate(rows)
    ])


@pytest.mark.parametrize("changes", [
    {"status_code": 403}, {"timestamp": "2026-12-21T10:06:00Z"}, {"session_id": "other"},
    {"src_ip": "192.0.2.40"}, {"action_or_method": "GET"}, {"asset_id": "other"},
    {"uri_or_target": "/api/account/submit"}, {"timestamp": "2026-12-21T09:59:55Z"},
])
def test_unrelated_operations_cannot_supply_evidence(changes):
    from src.ai_engine.behavior_rules import detect_parameter_enumeration

    rows = [row(f"/api/order?id={i}", number=i) for i in range(5)]
    write = row("/api/order/submit", "order_id=3", number=7)
    write.update(timestamp="2026-12-21T10:00:10Z")
    batch, = detect_parameter_enumeration([*rows, {**write, **changes}])
    assert not batch.get("operation_ids")


def test_duplicate_or_non_integer_object_parameters_are_ambiguous():
    assert not row("/api/order?id=1&id=2")["payload_summary"]
    assert not row("/api/order?id=34.6")["payload_summary"]
    assert not row("/api/order/submit", "id=1&order_id=2")["payload_summary"]


def test_later_reads_extend_evidence_without_relaxing_the_trigger():
    from src.ai_engine.behavior_rules import detect_parameter_enumeration

    rows = [row(f"/api/order?id={i}", number=i) for i in range(7)]
    rows[5]["timestamp"] = "2026-12-21T10:09:00Z"
    rows[6]["timestamp"] = "2026-12-21T10:15:01Z"
    assert not detect_parameter_enumeration(rows[1:])
    batch, = detect_parameter_enumeration(rows)
    assert batch["log_ids"] == [r["log_id"] for r in rows[:6]]
    alert, = [a for a in detect_supplementary(list(map(to_normalized, rows))) if "idor_enumeration" in a.reason_codes]
    assert alert.event_time == to_normalized(rows[5]).event_time


def session_rows():
    submission = row("/comment", number=1)
    # 直接使用受控采集器的结构标记，不向服务发送请求。
    signal = "浏览器脚本或事件属性"
    submission["payload_summary"] = json.dumps(
        {"web_v1": {"正文": [signal], "结构": [signal]}}, ensure_ascii=False, separators=(",", ":")
    )
    viewed = {**row("/comment", number=2), "src_ip": "192.0.2.29", "user": "owner", "session_id": "one",
              "action_or_method": "GET", "timestamp": "2026-12-21T10:00:05Z"}
    reads = [{**row(f"/api/order?id={i}", number=i), "user": "owner", "session_id": "one",
              "action_or_method": "GET", "timestamp": f"2026-12-21T10:00:1{i}Z"} for i in range(3, 6)]
    return [submission, viewed, *reads]


def test_session_chain_requires_submission_then_view_and_new_source():
    from scripts.ops import stream_evidence
    from src.ai_engine.investigation import InvestigationSession

    rows = session_rows()
    submission, viewed, *reads = rows
    session = InvestigationSession(case_id="demo", tools={}, seed_asset_id="web-prod-01")
    session.logs = rows
    session.evidence_ids = [r["log_id"] for r in rows]
    verdict = session.build_results().model_dump()
    assert verdict["attack_type"] == "Path_Traversal_Privilege_After_XSS"
    assert set(verdict["evidence_log_ids"]) == set(session.evidence_ids)
    detail = stream_evidence.stage_review(verdict, rows)
    assert detail["object_access"][0]["script_id"] == submission["log_id"]
    assert not detail["order_conflict"] and not detail["unsupported"]
    proposed = {**verdict, "recommended_action": "block_ip"}
    reason, reviewed = stream_evidence.review(proposed, rows)
    assert reason == "object_permission_unknown" and reviewed["supported_primary"] == "XSS"
    partial = {**proposed, "evidence_log_ids": verdict["evidence_log_ids"][1:]}
    assert "supported_primary" not in stream_evidence.review(partial, rows)[1]
    for change in ({"uri_or_target": "/other"}, {"timestamp": "2026-12-21T10:00:09Z"},
                   {"asset_id": "other"}, {"src_ip": "192.0.2.55"}, {"status_code": 403}, {"dest_port": 8443}):
        session.logs = [{**submission, **change}, viewed, *reads]
        assert "Path_Traversal_Privilege" not in session.build_results().attack_type


def session_case():
    events = [{**r, "dest_port": 443} for r in session_rows()]
    submit, _, *reads = events
    seed = {"src_ip": submit["src_ip"], "asset_id": submit["asset_id"], "run_mode": "evaluation",
            "case_id": "INV-STREAM-" + "a" * 18, "time_start": submit["timestamp"],
            "time_end": "2026-12-21T10:01:00Z", "evidence_log_ids": [r["log_id"] for r in [submit, *reads]]}
    result = {"case_id": seed["case_id"], "victim_asset": seed["asset_id"], "attacker_ip": seed["src_ip"],
              "attack_type": "insufficient_evidence", "is_malicious": False, "recommended_action": "none",
              "requires_human_approval": True, "risk_level": "LOW", "attack_chain_summary": "对象权限待核实。",
              "unknown_items": "未提供授权审计。", "evidence_log_ids": [r["log_id"] for r in events]}
    signal = {"diagnosis": "XSS", "log_ids": [submit["log_id"]]}
    return seed, result, signal, events


@pytest.mark.parametrize("change", [
    "complete", "other_user", "other_session", "port", "unrelated_page", "missing_view",
    "short", "truncated", "untrusted_id", "other_case", "repeat",
])
def test_session_view_is_only_a_supporting_citation(change, monkeypatch, tmp_path):
    from api import app, datasource
    from api.evidence_check import EvidenceRegistry
    from mcp_server.server import seclog_query_logs
    from src import investigation_scope

    seed, _, _, rows = session_case()
    post, view, *reads = rows
    case = seed["case_id"]
    monkeypatch.setenv("SECLOG_SCOPE_DATABASE", str(tmp_path / "cases.sqlite3"))
    investigation_scope.bind(seed)
    registry = EvidenceRegistry()
    monkeypatch.setattr(app, "registry", registry)
    if change == "other_user":
        view["user"] = "someone_else"
    if change == "other_session":
        view["session_id"] = "other"
    if change == "port":
        view["dest_port"] = 8080
    if change == "unrelated_page":
        view["uri_or_target"] = "/other"
    if change == "missing_view":
        rows.remove(view)
    if change == "short":
        rows.pop()
    if change == "untrusted_id":
        view["log_id"] = "untrusted"
    if change == "other_case":
        registry.register([view["log_id"]], case_id="another")
        rows.remove(view)
    if change == "repeat":
        registry.register([view["log_id"]], case_id=case, scope_anchors={view["log_id"]})
    backend = datasource.ClickHouseLogSource()
    monkeypatch.setattr(app, "_log_source", lambda: backend)
    monkeypatch.setattr(backend, "query", lambda req: datasource.LogQueryResult(
        items=rows, total=len(rows) + (change == "truncated"), data_source="clickhouse",
    ))
    response = seclog_query_logs(case_id=case, log_source="nginx_access")
    notes = response["meta"]["notes"]
    hints = [n for n in notes if "另一访客浏览同页" in n]
    assert len(hints) == int(change == "complete")
    if hints:
        assert post["log_id"] in hints[0] and view["log_id"] in hints[0]
        assert all(value not in hints[0] for value in (view["user"], view["session_id"], view["src_ip"]))
        assert registry.lookup(case, view["log_id"]).scope_anchor is False
        direct, = (n for n in notes if "初始来源可引用编号" in n)
        assert view["log_id"] not in direct and reads[-1]["log_id"] in direct


@pytest.mark.parametrize("change", [
    "complete", "no_view", "no_read", "missing_local", "missing_trigger", "other_user", "another_session",
    "another_asset", "port", "missing_port", "duplicate", "stale", "same_object", "order", "third_source",
    "return", "rejected", "mismatched_actor", "unrelated", "other_type", "no_approval", "shared", "masked",
])
def test_session_alert_requires_matching_independent_records(change, monkeypatch):
    from scripts.ops import stream_evidence

    seed, result, signal, events = session_case()
    post, view, first, second, last = events
    if change == "no_view":
        result["evidence_log_ids"].remove(view["log_id"])
    if change == "no_read":
        result["evidence_log_ids"].remove(last["log_id"])
    if change == "missing_local":
        signal["log_ids"] = []
    if change == "missing_trigger":
        seed["evidence_log_ids"].remove(post["log_id"])
    if change == "other_user":
        first["user"] = "visitor"
    if change == "another_session":
        view["session_id"] = "new"
    if change == "another_asset":
        view["asset_id"] = "other"
    if change == "port":
        view["dest_port"] = 8443
    if change == "missing_port":
        for event in events:
            event["dest_port"] = None
    if change == "duplicate":
        events.append(view)
    if change == "stale":
        seed["time_end"] = last["timestamp"]
    if change == "same_object":
        last["payload_summary"] = first["payload_summary"]
    if change == "order":
        view["timestamp"] = post["timestamp"]
    if change in {"third_source", "return"}:
        # 未被模型引用的同会话记录也必须能阻断跨来源拼接。
        events.append({**view, "log_id": "LOG-20261221-1001", "timestamp": second["timestamp"],
                       "src_ip": view["src_ip"] if change == "return" else "192.0.2.100"})
    if change == "rejected":
        second["status_code"] = 403
    if change == "mismatched_actor":
        result["attacker_ip"] = view["src_ip"]
    if change == "unrelated":
        seed["profile_only"] = True
    if change == "other_type":
        signal["diagnosis"] = "Scan"
    if change == "no_approval":
        result["requires_human_approval"] = False
    if change == "shared":
        monkeypatch.setenv("SECLOG_SHARED_SOURCES", seed["src_ip"])
    if change == "masked":
        seed["src_ip"] = result["attacker_ip"] = "8.8.8.0"
        for event in [post, first, second, last]:
            event["src_ip"] = seed["src_ip"]
    timeline = stream_evidence.stage_review(result, events)
    ids = stream_evidence.shared_session_access(seed, result, timeline, signal, events[::-1])
    assert ids == (result["evidence_log_ids"] if change == "complete" else [])


@pytest.mark.parametrize("mode", [
    "insufficient", "block", "missing_view", "rejected_block", "rejected_partial", "reversed", "reversed_partial",
    "contradictory", "contradictory_partial", "contradictory_block",
])
def test_session_alert_cannot_authorize_a_block_or_case(mode, monkeypatch, tmp_path):
    from scripts.ops import patrol_queue, stream_investigation, stream_watch

    seed, verdict, signal, rows = session_case()
    if mode == "block":
        verdict.update(attack_type="Path_Traversal_Privilege_After_XSS", is_malicious=True,
                       risk_level="HIGH", recommended_action="block_ip_short_term")
    if mode in {"reversed", "reversed_partial"}:
        verdict.update(attack_type="XSS_After_Path_Traversal_Privilege", is_malicious=True,
                       risk_level="HIGH", recommended_action="block_ip_short_term")
    if mode.startswith("contradictory"):
        verdict.update(is_malicious=True, risk_level="HIGH")
        if mode == "contradictory_block":
            verdict["recommended_action"] = "block_ip_short_term"
    if mode in {"rejected_block", "rejected_partial"}:
        verdict.update(recommended_action="block_ip_short_term")
        monkeypatch.setattr(stream_watch.stream_response, "restriction", lambda _: None)
    if mode in {"missing_view", "rejected_partial", "reversed_partial", "contradictory_partial"}:
        verdict["evidence_log_ids"].pop(1)
    patrol_queue.initialize(tmp_path)
    monkeypatch.setenv("SECLOG_SCOPE_DATABASE", str(tmp_path / "scope.sqlite3"))
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    monkeypatch.setattr(stream_watch.stream_response, "call_api", lambda *_: {"verified": True})
    monkeypatch.setattr(stream_investigation, "current_alert", lambda *_: signal)
    monkeypatch.setattr(stream_watch.stream_response, "submit", lambda *_: pytest.fail("不能发起处置"))
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: pytest.fail("不能生成正例"))
    result = stream_watch._run(seed, rows, {}, tmp_path, None, previous_review={"verified": True}, queued_guard={})
    assert result["result"] == verdict and result["registry_verified"]
    assert result["status"] == "needs_review" and result["disposition"]["status"] == "manual_only"
    assert not any(result.get(k) for k in ("action", "approval_id", "candidate", "correction_digest"))
    if mode in {"rejected_block", "rejected_partial"}:
        assert result["policy_restriction"] == "no_attack_basis"
        assert result["result"]["recommended_action"] == "block_ip_short_term"
    if mode == "reversed":
        assert result["error"] == "unverified_chain" and result["stage_review"]["order_conflict"]
    if mode.startswith("contradictory"):
        assert result["error"] == "unverified_chain"
        assert result["stage_review"]["unsupported"] == ["insufficient_evidence"]
    if mode in {"reversed_partial", "contradictory_partial", "contradictory_block"}:
        assert "session_access_ids" not in result["stage_review"]
        assert result["diagnosis"] != "Path_Traversal_Privilege_After_XSS"
    elif mode in {"missing_view", "rejected_partial"}:
        assert result["diagnosis"] == "XSS" and "session_access_ids" not in result["stage_review"]
    else:
        assert result["diagnosis"] == "Path_Traversal_Privilege_After_XSS"
        assert result["diagnosis_source"] == "joint_web_review"
        assert result["stage_review"]["session_access_ids"] == verdict["evidence_log_ids"]


def test_combined_text_zeek_and_injected_metadata():
    event = next(samples())
    event["message"] = (
        '192.0.2.24 - - [21/Dec/2026:10:00:00 +0000] "GET /search?q=information_schema&token=private HTTP/1.1" 200 9 "-" "-"'
    )
    parsed = parse_event(event)["row"]
    event["log"]["file"]["path"] = "/logs/http.log"
    event["message"] = json.dumps({
        "ts": 1793181930, "id.orig_h": "192.0.2.24", "id.resp_h": "10.0.0.15",
        "method": "GET", "uri": "/search?q=information_schema&token=private",
    })
    other = parse_event(event)["row"]
    assert other["payload_summary"] == parsed["payload_summary"] and "private" not in json.dumps(other)
    assert row("/post", parsed["payload_summary"])["payload_summary"] is None
    forged = {**row("/post"), "trace_id": "CHAIN-FAKE", "payload_summary": parsed["payload_summary"]}
    assert not detect_supplementary([to_normalized(forged)])
