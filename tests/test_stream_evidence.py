"""按调查范围验证日志去重、跨源关联和错误处置拦截。全程使用合成日志。"""

import json
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import stream_evidence as evidence
from scripts.ops import stream_watch as stream
from scripts.ops.stream_ingest import parse_event
from src.ai_engine.behavior_rules import assess_outbound, originator_bytes
from src.ai_engine.investigation import InvestigationSession
from src.detection.from_full_chain import to_normalized
from src.detection.full_chain_rules import detect_supplementary
from src.web_signals import SIGNAL_TYPES, confirmed_types


def row(number, **updates):
    return {
        "log_id": f"LOG-20261222-{number:04d}", "trace_id": f"STREAM-{number:024x}",
        "asset_id": "web-prod-01", "src_ip": "192.0.2.25", "dest_ip": "10.0.0.15",
        "timestamp": (datetime(2026, 12, 22, tzinfo=UTC) + timedelta(seconds=number)).isoformat(),
        "log_source": "nginx_access", "action_or_method": "GET", "uri_or_target": f"/page/{number}",
        "status_code": 404, "payload_summary": None, **updates,
    }


def result(kind, rows):
    return {"attack_type": kind, "is_malicious": True, "victim_asset": rows[0]["asset_id"],
            "attacker_ip": rows[0]["src_ip"], "evidence_log_ids": [r["log_id"] for r in rows]}


def detect(rows):
    return [r for r in detect_supplementary([to_normalized(x) for x in rows]) if r.attack_type == "Scanning_Probe"]


def test_scan_requires_different_paths_across_collectors():
    rows = [row(i, uri_or_target=f"/book?view={i}") for i in range(10)]
    assert not detect(rows)
    assert evidence.conflict(result("Scan", rows), rows) == "unconfirmed_scan"
    rows = [row(i) for i in range(4)]
    rows += [row(5, log_source="zeek_http", uri_or_target="/page/2"), row(6, asset_id="another")]
    assert not detect(rows)
    assert not detect(rows + [row(500)])
    rows.append(row(7, status_code=403))
    hit, = detect(rows)
    assert set(hit.related_event_ids) == {row(i)["log_id"] for i in (0, 1, 3, 5, 7)}
    assert evidence.conflict(result("Scan", rows), rows) is None


def test_web_stage_counts_only_failed_paths_before_the_first_supported_request():
    marker = json.dumps({"web_v1": {"结构": ["SQL 语句结构"], "参数": ["SQL 语句结构"]}}, separators=(",", ":"))
    hit = row(12, status_code=200, payload_summary=marker)
    seed = {"src_ip": hit["src_ip"], "asset_id": hit["asset_id"], "evidence_log_ids": [hit["log_id"]],
            "time_start": row(2)["timestamp"], "time_end": row(15)["timestamp"]}
    extras = [row(1), row(3, src_ip="192.0.2.12"), row(4, asset_id="other"), row(13)]
    assert not evidence.web_stage_note([hit, *extras], seed)
    earlier = [row(2, uri_or_target="/private?a=1"), row(5, log_source="zeek_http", uri_or_target="/private")]
    note = evidence.web_stage_note([*extras, hit, *earlier], seed)
    assert "1条不同路径" in note and "private" not in note
    assert not evidence.web_stage_note([*earlier, {**hit, "status_code": 500}], seed)
    assert not evidence.web_stage_note([*earlier, {**hit, "payload_summary": None}], seed)
    assert not evidence.web_stage_note([hit, *[row(i) for i in range(3, 8)]], seed)


def test_http_error_hint_only_uses_relevant_server_responses():
    marker = json.dumps({"web_v1": {"结构": ["SQL 语句结构"], "参数": ["SQL 语句结构"]}}, separators=(",", ":"))
    failure = row(1, status_code=500, payload_summary=marker)
    denial = row(2, status_code=403, payload_summary=marker)
    other = row(3, status_code=200, uri_or_target="/ordinary")
    network = row(4, log_source="zeek_http", status_code=500, payload_summary=marker)
    batch = [failure, denial, other, network]
    ids = [r["log_id"] for r in batch]
    note = evidence.web_failure_note(batch, ids)
    assert "1条返回5xx" in note and "1条返回4xx" in note
    assert "ordinary" not in note and failure["src_ip"] not in note and "LOG-" not in note
    assert not evidence.web_failure_note(batch, ids[1:])
    assert not evidence.web_failure_note([failure, {**denial, "status_code": 200}], ids)
    assert not evidence.web_failure_note([failure, {**denial, "asset_id": "other"}], ids)
    assert not evidence.web_failure_note([failure, {**denial, "src_ip": "192.0.2.34"}], ids)
    assert not evidence.web_failure_note([{**failure, "payload_summary": None}], ids)


@pytest.mark.parametrize(("signal", "kind"), SIGNAL_TYPES.items())
def test_masked_evidence_has_the_same_meaning_in_local_review_and_response(signal, kind):
    observation = {"正文": [signal], "结构": [signal]}
    payload = json.dumps({"web_v1": observation}, ensure_ascii=False, separators=(",", ":"))
    event = row(1, action_or_method="POST", status_code=200, payload_summary=payload)
    assert confirmed_types(event) == {kind}
    assert not confirmed_types({**event, "trace_id": "foreign"})
    assert evidence.conflict(result(kind, [event]), [event]) is None
    session = InvestigationSession(case_id="test", seed_src_ip=event["src_ip"], tools={})
    session.logs = [event]
    assert session._behavior_facts()["kinds"] == [kind]
    # 只有词语或响应码，不足以申请干预。其他访客提供的强信号不能用作本案证据。
    observation.pop("结构")
    weak = row(2, status_code=200, payload_summary=json.dumps({"web_v1": observation}, separators=(",", ":")))
    rows = [weak, {**event, "src_ip": "192.0.2.26"}]
    assert evidence.conflict(result(kind, rows), rows) == "unconfirmed_web_signal"


def test_repeated_dns_queries_grouped_by_source_destination_and_suffix(monkeypatch):
    def query(i, **values):
        return row(i, log_source="zeek_dns", action_or_method="DNS", status_code=None,
                   payload_summary=f"qtype=TXT;query=fixture-{i:06d}.service.test;rcode=NOERROR", **values)

    batch = [query(i) for i in range(5)]
    assert not list(evidence.dns_leads(batch + [query(6, dest_ip="192.0.2.65"), query(400)]))
    assert not list(evidence.dns_leads([query(1)] * 12))
    batch += [query(7)]
    monkeypatch.setattr(stream.watch, "run_detection", lambda *a, **kw: [])
    (seed, _), = stream.cases(batch)
    assert len(seed["evidence_log_ids"]) == 6 and "zeek_dns" in seed["alert_summary"]
    assert "service.test" not in json.dumps(seed)
    assert evidence.conflict(result("C2_Exfiltration", batch), batch) == "unconfirmed_remote_endpoint"


def test_dns_without_suffix_needs_more_independent_observations():
    group = [row(i, log_source="zeek_dns", payload_summary=f"qtype=TXT;query=labentry{i:06d}") for i in range(8)]
    assert not list(evidence.dns_leads(group[:7]))
    assert len(list(evidence.dns_leads(group))) == 1
    regular = [{**r, "timestamp": row(i * 45)["timestamp"]} for i, r in enumerate(group[:6])]
    assert len(list(evidence.dns_leads(regular))) == 1
    regular[2]["timestamp"] = row(67)["timestamp"]
    assert not list(evidence.dns_leads(regular))
    assert not list(evidence.dns_leads([{**r, "payload_summary": f"qtype=TXT;query={i:012d}"}
                                        for i, r in enumerate(group)]))


def test_registered_but_unsupported_diagnosis_never_submits_or_generates_memory(tmp_path, monkeypatch):
    from api import review_console

    rows = [row(1, status_code=500)]
    verdict = dict(result("SQL_Injection", rows), risk_level="HIGH", case_id="INV-STREAM-" + "f" * 18,
                   requires_human_approval=True, recommended_action="block_ip",
                   attack_chain_summary="需要核对服务端错误。", unknown_items="影响未知。")
    seed = stream.watch.investigation_input(verdict, rows)
    monkeypatch.setattr(stream.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    monkeypatch.setattr(stream.stream_response, "call_api", lambda *_: {"verified": True})
    monkeypatch.setattr(stream.stream_response, "submit", lambda *_: pytest.fail("不能提交处置"))
    monkeypatch.setattr(stream, "_candidate", lambda *_: pytest.fail("不能生成记忆"))
    stream.queue.initialize(tmp_path)
    record = stream._run(seed, rows, {}, tmp_path, None)
    assert record["registry_verified"] and record["error"] == "server_errors_only"
    assert record["diagnosis"] == "insufficient_evidence" and record["result"]["attack_type"] == "SQL_Injection"
    assert record["result"] == verdict and record["disposition"]["status"] == "manual_only"
    assert record["status"] == "needs_review"
    stream.queue.complete(tmp_path, seed["case_id"], record)
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(tmp_path / "investigations.sqlite3"))
    monkeypatch.setattr(review_console.case_feedback, "statuses", dict)
    shown, = review_console.investigations(stream=True)
    assert shown["model_diagnosis"] == "SQL_Injection" and shown["diagnosis"] == "insufficient_evidence"
    assert shown["disposition"] == "manual_only" and not shown["candidate"]


def test_denied_requests_and_errors_need_independent_confirmation():
    observed = {"正文": ["SQL 语句结构"], "结构": ["SQL 语句结构"]}
    summary = json.dumps({"web_v1": observed}, separators=(",", ":"))
    records = [row(i, status_code=status, payload_summary=summary) for i, status in enumerate([403, 500, 502])]
    records.append(row(4, status_code=200))
    verdict = result("SQL_Injection", records)
    assert evidence.conflict(verdict, records) == "server_errors_only"
    records[-1]["payload_summary"] = summary
    assert evidence.conflict(verdict, records) is None


def test_delayed_file_access_requires_the_same_object_and_source():
    upload = row(1, trace_id="historical", status_code=201, action_or_method="POST", payload_summary='filename="demo.jsp"')
    access = row(3400, status_code=200, uri_or_target="/uploads/demo.jsp")
    verdict = result("Malicious_Upload", [upload, access])
    assert evidence.conflict(verdict, [access, upload]) is None
    for change in ({"uri_or_target": "/uploads/other.jsp"}, {"status_code": 404},
                   {"src_ip": "192.0.2.80"}, {"timestamp": row(0)["timestamp"]}):
        assert evidence.conflict(verdict, [upload, {**access, **change}]) == "unconfirmed_web_signal"


def test_live_upload_correlation_uses_only_local_digest_and_limits_lookback(monkeypatch):
    from src.web_signals import summarize

    marker = summarize("web-prod-01", "/submit", "", 'filename="sample.jsp"')
    assert marker and "sample.jsp" not in marker
    upload = row(1, status_code=201, action_or_method="POST", payload_summary=marker)
    access = row(3400, status_code=200, uri_or_target="/uploads/sample.jsp")
    unrelated = row(2, src_ip="192.0.2.75", status_code=201, action_or_method="POST", payload_summary=marker)
    monkeypatch.setattr(stream.watch, "run_detection", lambda *a, **kw: [])
    captured = []

    def history(sql):
        captured.append(sql)
        return "\n".join(map(json.dumps, (upload, unrelated)))

    previous = stream.prior_uploads(history, [access])
    assert previous == [upload] and "sample.jsp" not in captured[0]
    (seed, facts), = stream.cases([access], uploads=previous)
    assert set(seed["evidence_log_ids"]) == {upload["log_id"], access["log_id"]}
    assert evidence.conflict(result("Malicious_Upload", facts), facts) is None
    assert not list(stream.cases([{**access, "timestamp": row(86402)["timestamp"]}], uploads=previous))
    assert not list(stream.cases([access], uploads=[{**upload, "payload_summary": 'filename="sample.jsp"'}]))


def test_historical_review_cannot_use_action_or_live_channels():
    for case, action in (("INV-STREAM-abc", False), ("INV-123", True)):
        with pytest.raises(ValueError, match="只读"):
            stream.stream_investigation.examine({"case_id": case, "run_mode": "evaluation"}, [],
                                                for_response=action, replay=True)


def test_null_and_empty_optional_text_are_the_only_equivalent_values():
    original = row(1)
    api = {**original, "user": "", "payload_summary": "", "session_id": "", "user_agent": ""}
    assert stream.stream_investigation.same_event(original, api)
    for change in ({"payload_summary": "other"}, {"user": "other"}, {"status_code": 200},
                   {"dest_port": 0}, {"bytes_out": 0}, {"session_id": "other"}):
        assert not stream.stream_investigation.same_event(original, {**api, **change})


def test_same_source_across_assets_does_not_share_targets_or_evidence():
    rows = [row(1), row(2, asset_id="db-core-01", dest_ip="10.0.0.30")]
    seed = stream.watch.investigation_input({
        "case_id": "test", "attacker_ip": rows[0]["src_ip"], "victim_asset": rows[0]["asset_id"],
        "evidence_log_ids": [rows[0]["log_id"]],
    }, rows)
    original = seed.copy()
    evidence.bind_scope(seed, rows)
    assert seed["related_asset_count"] == 2 and seed["dest_ip"] == rows[0]["dest_ip"]
    assert rows[1]["log_id"] not in json.dumps(seed)
    multiple = original.copy()
    evidence.bind_scope(multiple, [*rows, row(3, dest_ip="10.0.0.40")])
    assert "dest_ip" not in multiple
    single = original.copy()
    evidence.bind_scope(single, [rows[0], row(5000, asset_id="other")])
    assert single == original
    recorded = original.copy()
    evidence.bind_scope(recorded, [{**rows[0], "dest_ip": original["asset_id"]}, rows[1]])
    assert recorded["dest_ip"] == original["asset_id"]
    assert (datetime.fromisoformat(recorded["time_end"]) - datetime.fromisoformat(recorded["time_start"])).seconds == 2


def test_connection_scope_requires_distinct_failed_ports_and_one_target():
    batch = [row(i, log_source="zeek_conn", payload_summary="conn_state=S0", dest_port=1000 + i) for i in range(4)]
    assert len(list(evidence.network_probes(batch))) == 1
    assert evidence.conflict(result("Scan", batch), batch) is None
    for change in ({"dest_port": 1001}, {"payload_summary": "conn_state=SF"}, {"dest_ip": "10.0.0.40"},
                   {"asset_id": "another"}, {"timestamp": row(100)["timestamp"]}):
        assert not list(evidence.network_probes([*batch[:3], {**batch[-1], **change}]))


def test_cross_asset_activity_stays_in_two_cases(monkeypatch):
    from api.review_console import _link_investigations

    registry = {"web": "10.0.0.15", "db": "10.0.0.30"}
    records = [row(i, asset_id="web", log_source="zeek_conn", payload_summary="conn_state=S0",
                   dest_port=1000 + i, src_ip=registry["web"], dest_ip=registry["db"]) for i in range(4)]
    records += [row(i, asset_id="db", log_source="auth_log", action_or_method="login_failure",
                    user=f"login{i}", dest_port=1001, src_ip=registry["web"], dest_ip="db") for i in range(5, 8)]
    monkeypatch.setattr(stream.watch, "run_detection", lambda *a, **kw: [])
    jobs = list(stream.cases(records))
    assert len(jobs) == 2
    signals = {s["case_id"]: evidence.link_signals(s, r, registry) for s, r in jobs}
    summaries = [{"case_id": s["case_id"], "asset_id": s["asset_id"], "source": s["src_ip"]} for s, _ in jobs]
    summaries[1].update(registry_verified=True, diagnosis="Brute_Force", cited_log_ids=["L1", "L2", "L2"])
    _link_investigations(summaries, signals)
    first, second = summaries
    assert first["related_cases"][second["case_id"]]["stage"] == "login_failure"
    link = first["related_cases"][second["case_id"]]
    assert link["hypothesis"] == "Brute_Force_After_Scan" and link["accounts"] == 3 and link["affected_asset"] == "db"
    assert link["verified_count"] == 2 and link["diagnosis"] == "Brute_Force"
    assert "L1" not in str(link) and second["related_cases"][first["case_id"]]["verified_count"] is None
    assert "login5" not in json.dumps(signals)
    assert second["related_cases"][first["case_id"]]["stage"] == "probe"
    assert set(jobs[0][0]["evidence_log_ids"]).isdisjoint(jobs[1][0]["evidence_log_ids"])
    for item in summaries:
        item.pop("related_cases")
    signals[second["case_id"]][0]["accounts_in_five_minutes"] = 2
    _link_investigations(summaries, signals)
    assert "hypothesis" not in first["related_cases"][second["case_id"]]
    for item in summaries:
        item.pop("related_cases")
    signals[second["case_id"]][0]["time"] = row(1900)["timestamp"]
    _link_investigations(summaries, signals)
    assert not any("related_cases" in x for x in summaries)
    monkeypatch.setenv("SECLOG_SHARED_SOURCES", registry["web"])
    assert all(not evidence.link_signals(s, r, registry) for s, r in jobs)


def test_knowledge_preload_only_in_hybrid_mode(monkeypatch, caplog):
    from api import service

    queries = []

    def lookup(query, *, top_k):
        queries.append((query, top_k))
        raise RuntimeError("sensitive")

    monkeypatch.setattr(service.knowledge_adapter, "search", lookup)
    monkeypatch.setenv("SECLOG_PRELOAD_KNOWLEDGE", "1")
    monkeypatch.setenv("SECLOG_SEARCH_MODE", "mock")
    service.preload_knowledge()
    assert not queries
    monkeypatch.setenv("SECLOG_SEARCH_MODE", "auto")
    service.preload_knowledge()
    assert queries == [("日志调查证据", 1)]
    assert "知识库预加载失败" in caplog.text and "sensitive" not in caplog.text


def test_prior_failures_only_supplement_current_subjects(monkeypatch):
    def failure(i, **kwargs):
        return row(i, action_or_method="login_failure", log_source="auth_log",
                   status_code=None, user=f"user-{i}", **kwargs)

    previous = [failure(i * 3600) for i in range(5)]
    latest = [failure(5 * 3600)]
    history = [*previous, *latest, failure(1, src_ip="192.0.2.60"), failure(2, asset_id="other")]
    prior = stream.prior_failures(lambda _: "\n".join(map(json.dumps, history)), latest)
    assert prior == previous
    monkeypatch.setattr(stream.watch, "run_detection", lambda *a, **kw: [])
    assert not list(stream.cases([], failures=prior))
    assert not list(stream.cases([failure(26 * 3600)], failures=prior))
    assert not list(stream.cases(latest, failures=[{**item, "user": "one"} for item in prior]))
    (seed, records), = stream.cases(latest, failures=prior)
    assert set(seed["evidence_log_ids"]) == {r["log_id"] for r in history[:6]}
    assert len(records) == 6
    assert not list(stream.cases([failure(1), failure(2)]))
    assert len(list(stream.cases([failure(1), failure(2), failure(3)]))) == 1


def zeek(file, **data):
    event = {
        "fields": {"asset_id": "web-prod-01", "asset_ip": "10.0.0.15"},
        "log": {"file": {"path": "/logs/" + file}, "offset": 0},
        "message": json.dumps({
            "ts": 1797925686, "id.orig_h": "10.0.0.15", "id.resp_h": "192.0.2.90",
            "id.resp_p": 443, "uid": "session", **data,
        }),
    }
    return dict(parse_event(event)["row"], log_id="LOG-20261222-1234")


def test_transfer_direction_and_session_accounting():
    received = zeek("conn.log", proto="tcp", conn_state="SF", orig_bytes=20, resp_bytes=2000000)
    unknown = zeek("conn.log", proto="tcp", conn_state="SF", resp_bytes=2000000)
    sent = zeek("conn.log", proto="tcp", conn_state="SF", orig_bytes=2000000, resp_bytes=20)
    body = zeek("http.log", method="POST", uri="/backup", request_body_len=1800000, response_body_len=20)
    for item in (received, unknown):
        assert not detect_supplementary([to_normalized(item)])
    for item in (sent, body):
        assert "Data_Exfiltration" in {a.attack_type for a in detect_supplementary([to_normalized(item)])}
    group, = assess_outbound([sent, body])
    assert group.signals["total_bytes_out"] == 2000000
    assert originator_bytes("zeek_conn", "orig_bytes=-1") is None
    assert originator_bytes("zeek_conn", "orig_bytes=4;orig_bytes=8") is None
    assert originator_bytes("zeek_http", '{"web_v1":{"request_body_len":24}}') == 24
    assert originator_bytes("zeek_dns", "orig_bytes=2000000") is None
