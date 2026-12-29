"""首查和补查必须共享同一调查范围，查询出错时不允许登记不合格的证据。"""

import asyncio
import json
import logging
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from unittest.mock import Mock

import pytest

from api import app, datasource
from mcp_server.server import (
    seclog_get_context,
    seclog_query_logs,
    seclog_search_knowledge,
)
from scripts.ops import holdout_regression as gate
from scripts.ops import realtime_watch_trigger as watch
from src import investigation_scope as scope

SEED = {
    "run_mode": "evaluation", "case_id": "INV-STREAM-" + "b" * 18,
    "asset_id": "web-prod-01", "src_ip": "192.0.2.1",
    "time_start": "2026-12-22T10:00:00Z", "time_end": "2026-12-22T10:15:00Z",
}
ROW = {
    "log_id": "LOG-20261222-1101", "timestamp": SEED["time_start"], "trace_id": "STREAM-" + "3" * 24,
    "asset_id": SEED["asset_id"], "src_ip": SEED["src_ip"], "dest_ip": "10.0.0.15", "log_source": "zeek_conn",
}


@pytest.fixture
def source(tmp_path, monkeypatch):
    app.registry.clear()
    monkeypatch.setenv("SECLOG_SCOPE_DATABASE", str(tmp_path / "scope.db"))
    scope.bind(SEED)
    backend = datasource.ClickHouseLogSource()
    rows = [ROW]
    query = Mock(side_effect=lambda q: datasource.LogQueryResult(items=rows, total=len(rows), data_source="clickhouse"))
    monkeypatch.setattr(backend, "query", query)
    monkeypatch.setattr(app, "_log_source", lambda: backend)
    yield rows, query
    app.registry.clear()


def _scanner(rows, index, stamp, **changes):
    sample = {
        **ROW, "timestamp": stamp, "log_source": "nginx_access", "action_or_method": "GET",
        "log_id": f"LOG-20261105-{index:04d}", "uri_or_target": "/fixture", "status_code": 404,
        "src_ip": "10.0.0.77", "dest_port": 443, **changes,
    }
    rows.append(sample)
    return sample


@pytest.mark.parametrize(("first", "second", "expected", "hits"), [
    ("2026-11-05T06:00:00Z", "2026-11-05T06:30:00Z", "inside", 2),
    ("2026-11-05T05:59:59Z", "2026-11-05T06:00:00Z", "mixed", 1),
    ("2026-11-05T06:30:00Z", "2026-11-05T06:30:01Z", "mixed", 1),
    ("2026-11-08T06:00:00Z", "2026-11-08T06:05:00Z", "outside", 0),
    ("2026-11-05T14:00:00Z", "2026-11-05T14:02:00Z", "outside", 0),
])
def test_scan_clock_uses_registered_times_even_if_requested_time_differs(source, first, second, expected, hits):
    rows, _ = source
    rows.clear()
    case = "INV-STREAM-" + "d" * 18
    data = {**SEED, "case_id": case, "src_ip": "10.0.0.77", "time_start": "2026-11-01T00:00:00Z",
            "time_end": "2026-11-10T00:00:00Z"}
    scope.bind(data)
    args = {"case_id": case, "asset_id": SEED["asset_id"], "at_time": "2026-11-05T06:10:00Z"}
    before = seclog_get_context(**args)["asset_context"]
    assert "scan_timing" not in before and "CHAIN-" not in str(before)
    assert "source_limits" not in before
    _scanner(rows, 1, first)
    _scanner(rows, 2, second, log_source="zeek_http")
    _scanner(rows, 3, first, src_ip="10.0.0.78")
    _scanner(rows, 4, first, dest_ip="10.0.0.33")
    _scanner(rows, 5, first, log_source="zeek_conn")
    for _ in range(2):
        result = seclog_query_logs(case_id=case, log_source="nginx_access")
        assert any(f"{hits}条在授权扫描时段内，{2-hits}条在时段外" in n for n in result["meta"]["notes"])
        assert any("recommended_action=none" in n for n in result["meta"]["notes"])
    result = seclog_get_context(**args)
    context = result["asset_context"]
    assert context["in_maintenance_window"] is True
    assert "CHAIN-" not in str(context)
    assert context["scan_timing"]["status"] == expected
    assert context["source_limits"] == {
        "target": "initial_source", "prohibited_actions": ["rate_limit", "block_ip_short_term", "block_ip"],
    }
    assert context["scan_timing"]["inside"] == hits and context["scan_timing"]["outside"] == 2-hits
    assert datetime.fromisoformat(context["scan_timing"]["first_local"]) == datetime.fromisoformat(first)
    assert "scan_timing" not in seclog_get_context(**{**args, "case_id": SEED["case_id"]})["asset_context"]
    assert "scan_timing" not in seclog_get_context(**{**args, "asset_id": "db-core-01"})["asset_context"]
    full = app.get_context(app.GetContextRequest(**args)).asset_context
    assert "scan_timing" not in full and "source_limits" not in full and "activity" in full["matched_window"]


@pytest.mark.parametrize("change", ["primary", "foreign", "different_host", "cross_case", "unregistered"])
def test_source_constraints_only_cover_bound_inbound_evidence(source, monkeypatch, change):
    rows, _ = source
    if change == "foreign":
        rows[0] = {**ROW, "src_ip": "192.0.2.22"}
    elif change == "different_host":
        rows[0] = {**ROW, "dest_ip": "192.0.2.33"}
    checks = []

    def restrict(action, asset, address, ids, *, requires_approval):
        checks.append((action, asset, address, ids))
        assert requires_approval is True
        return "target_type_not_allowed" if action == "block_ip" else None

    monkeypatch.setattr(app.response_executor, "recommendation_restriction", restrict)
    case = SEED["case_id"]
    if change != "unregistered":
        result = seclog_query_logs(case_id=case, log_source="zeek_conn")
        assert not any("recommended_action=none" in n for n in result["meta"]["notes"])
    checks.clear()
    key = "INV-STREAM-" + "1"*18 if change == "cross_case" else case
    result = seclog_get_context(case_id=key, asset_id=SEED["asset_id"])
    if change == "primary":
        assert result["asset_context"]["source_limits"]["prohibited_actions"] == ["block_ip"]
        assert len(checks) == 3
        assert all(c[1:] == (SEED["asset_id"], SEED["src_ip"], [ROW["log_id"]]) for c in checks)
    else:
        assert not checks and "source_limits" not in result["asset_context"]


@pytest.mark.parametrize("prefix", ["PATROL", "CHECK"])
def test_lab_retrieval_separates_memory_and_compares_registered_versions(source, monkeypatch, prefix):
    trace = "PATROL-123456abcdef"
    case = prefix + "-123456abcdef"
    monkeypatch.setenv("SECLOG_QUERY_PROGRESS", "off")
    card = {"card_id": "KB-LAB", "version": 1, "card_type": "security_knowledge", "title": "探测", "score": 1}
    search = Mock(return_value=([card, {**card, "card_type": "verified_correct_case"}], {}))
    monkeypatch.setattr(app.knowledge_adapter, "search", search)

    def read(key=case):
        result = seclog_search_knowledge(case_id=key, trace_id=trace, query="目录探测")
        assert search.call_args.kwargs["filters"]["knowledge_only"] is True
        assert [r["card_type"] for r in result["items"]] == ["security_knowledge"]
        return "".join(result["meta"]["notes"])

    assert "演练库" in read() and "上次检索" not in read()
    app.registry.register([ROW["log_id"]], case_id=case, trace_ids=[trace],
                          query_params={"data_source": "clickhouse", "trace_id": trace})
    assert "上次检索" not in read()
    assert "上次检索" in read()
    assert "上次检索" not in read("different")
    card["version"] = 2
    assert "上次检索" not in read()


def test_knowledge_total_excludes_citations_and_preserves_registered_scope(source, monkeypatch, client):
    case = SEED["case_id"]
    cards = [{"card_id": f"KB-{i}", "version": 1, "card_type": "security_knowledge",
              "title": "访问核查", "score": 1} for i in range(3)]
    monkeypatch.setattr(app.knowledge_adapter, "search", Mock(return_value=(cards, {})))
    args = {"case_id": case, "query": "访问核查"}

    def hint():
        result = seclog_search_knowledge(**args)
        assert result["meta"]["total"] == len(result["items"]) == 3
        return "".join(n for n in result["meta"]["notes"] if "未补查时" in n)

    assert not hint()
    app.registry.register(["LOG-20261222-1110"], case_id="other")
    for _ in range(2):
        seclog_query_logs(case_id=case, src_ip=SEED["src_ip"])
    note = hint()
    assert "3 张知识卡" in note and "最多填 1 个" in note and "LOG-" not in note
    assert app.registry.known_log_ids(case_id=case) == {ROW["log_id"]}
    reply = client.post("/tools/search_knowledge", json=args)
    assert reply.status_code == 200 and "未补查时" not in str(reply.json()["meta"]["notes"])
    source[0].extend([{**ROW, "log_id": f"LOG-20261222-{i}"} for i in (1102, 1103)])
    seclog_query_logs(case_id=case, src_ip=SEED["src_ip"])
    assert not hint()


@pytest.mark.parametrize("key", [
    "INV-STREAM-" + "c" * 18, "inv-stream-typo", "INV-STREAM-" + "1" * 17, " INV-STREAM-" + "b" * 18,
    "INV-" + "e" * 16, "INV-" + "f" * 15, "inv-invalid",
])
def test_unbound_investigation_never_runs_an_explicit_query(source, monkeypatch, caplog, key):
    monkeypatch.setenv("SECLOG_EVAL_SCOPE_DATABASE", os.environ["SECLOG_SCOPE_DATABASE"])
    monkeypatch.setenv("SECLOG_TOOL_TIMINGS", "1")
    _, query = source
    args = {"src_ip": SEED["src_ip"], "time_start": SEED["time_start"], "time_end": SEED["time_end"]}
    with caplog.at_level(logging.INFO, logger="uvicorn.error"):
        reply = seclog_query_logs(case_id=key, **args)
    assert reply["code"] == "invalid_params" and "case_id" in reply["message"]
    assert not query.called and not app.registry.known_log_ids(case_id=key)
    events = [json.loads(r.message.removeprefix("INVESTIGATION_TOOL ")) for r in caplog.records
              if r.message.startswith("INVESTIGATION_TOOL ")]
    assert events[-1]["parameter_issue"] == "unregistered_case" and key not in caplog.text
    assert SEED["src_ip"] not in caplog.text
    retry = seclog_query_logs(case_id=SEED["case_id"], **args)
    assert [item["log_id"] for item in retry["items"]] == [ROW["log_id"]]
    assert query.call_count == 1 and not app.registry.known_log_ids(case_id=key)


def test_named_trace_and_regular_queries_stay_separate_from_scoped_investigations(source, monkeypatch):
    monkeypatch.setenv("SECLOG_EVAL_SCOPE_DATABASE", os.environ["SECLOG_SCOPE_DATABASE"])
    _, query = source
    for key in ("ordinary", None, "INV-OPENAPI-" + "a" * 12):
        assert seclog_query_logs(case_id=key, src_ip=SEED["src_ip"])["items"]
    assert seclog_query_logs(case_id="INV-" + "a" * 16, trace_id="CHAIN-CASE-01")["items"]
    assert seclog_query_logs(case_id="INV-STREAM-" + "a" * 18, trace_id="CHAIN-CASE-01")["code"] == "invalid_params"
    assert query.call_count == 4


def test_non_scanner_has_no_scan_note_and_unscoped_evidence_has_no_event_time(source):
    rows, _ = source
    rows.clear()
    _scanner(rows, 1, SEED["time_start"], src_ip=SEED["src_ip"])
    result = seclog_query_logs(case_id=SEED["case_id"], src_ip=SEED["src_ip"])
    assert not any("扫描时段" in n for n in result["meta"]["notes"])
    result = seclog_get_context(case_id=SEED["case_id"], asset_id=SEED["asset_id"])
    assert "scan_timing" not in result["asset_context"]
    assert result["asset_context"]["source_limits"] == {"target": "initial_source", "prohibited_actions": []}
    seclog_query_logs(case_id="ordinary", src_ip=SEED["src_ip"])
    assert app.registry.snapshot(case_id="ordinary")[0].observed_at is None


def test_context_reloads_only_changed_schedule_and_policy_without_process_restart(tmp_path, monkeypatch):
    ac = app.asset_context
    monkeypatch.setenv("SECLOG_CONFIG_DIR", str(tmp_path))
    (tmp_path / "assets.yaml").write_text("assets: [{asset_id: service}]", encoding="utf-8")
    plan = tmp_path / "maintenance-windows.yaml"
    policy = tmp_path / "response-policy.yaml"
    args = {"target": "service", "at_time": "2026-11-05T06:15:00Z"}
    assert ac.get_asset_context(**args)["in_maintenance_window"] is False
    plan.write_text(
        'timezone: Asia/Shanghai\nwindows: [{asset_id: service, days: [thu], start: "14:00", end: "14:30"}]',
        encoding="utf-8",
    )
    policy.write_text("allowlist: {assets: [{asset_id: service}]}", encoding="utf-8")
    assert ac.get_asset_context(**args)["in_maintenance_window"] is True
    assert ac.get_asset_context(**args)["whitelisted"] is True
    plan.write_text("windows: []", encoding="utf-8")
    assert ac.get_asset_context(**args)["in_maintenance_window"] is False
    policy.unlink()
    assert ac.get_asset_context(**args)["whitelisted"] is False
    plan.write_text("windows: [", encoding="utf-8")
    with pytest.raises(ac.AssetContextUnavailable):
        ac.get_asset_context(**args)
    plan.write_text("timezone: invalid/local", encoding="utf-8")
    with pytest.raises(ac.AssetContextUnavailable):
        ac.get_asset_context(**args)


def test_login_counts_only_use_distinct_returned_log_sources(source):
    rows, _ = source
    rows.clear()
    for i in range(5):
        _scanner(rows, i, SEED["time_start"], src_ip=SEED["src_ip"], action_or_method="POST", status_code=401)
        _scanner(rows, i+5, SEED["time_start"], src_ip=SEED["src_ip"], action_or_method="login_failure",
                 log_source="auth_log", user="private_visitor", status_code=None)
    result = seclog_query_logs(case_id=SEED["case_id"], src_ip=SEED["src_ip"])
    notes = str(result["meta"]["notes"])
    assert "同源认证失败5条" in notes and "跨端口" in notes and "private_visitor" not in notes
    rows[0]["src_ip"] = "192.0.2.12"
    result = seclog_query_logs(case_id=SEED["case_id"], log_source="nginx_access")
    assert "同源认证失败" not in str(result["meta"]["notes"])


def test_dns_note_is_bound_to_returned_sources_and_not_query_text(source, monkeypatch, caplog):
    rows, _ = source
    monkeypatch.setenv("SECLOG_DNS_POLICY_NOTES", "1")
    monkeypatch.setenv("SECLOG_TOOL_TIMINGS", "1")
    monkeypatch.setenv("SECLOG_QUERY_PROGRESS", "off")
    card = {"card_id": "KB-1", "card_type": "security_knowledge", "title": "排查网络通信", "score": 1}
    monkeypatch.setattr(app.knowledge_adapter, "search", Mock(return_value=([card], {})))
    case = SEED["case_id"]

    def search(key, question="DNS 外连"):
        return "".join(seclog_search_knowledge(query=question, case_id=key)["meta"]["notes"])

    def query():
        return "".join(seclog_query_logs(case_id=case, src_ip=SEED["src_ip"])["meta"]["notes"])

    assert "DNS 对端受保护" not in search(case)
    rows[:] = [{**ROW, "dest_port": 443, "payload_summary": "DNS 53 TXT"}]
    assert "DNS 对端受保护" not in query()
    rows[:] = [{**ROW, "log_id": "LOG-20261222-1120", "log_source": "zeek_dns", "src_ip": "192.0.2.32"}]
    assert "DNS 对端受保护" not in query() and "DNS 对端受保护" not in search(case)
    rows[:] = [{**ROW, "log_id": "LOG-20261222-1121", "log_source": "zeek_dns",
                "payload_summary": "qtype=TXT;query=hidden.example.test"}]
    with caplog.at_level(logging.INFO, logger="uvicorn.error"):
        notes = query()
        reference = search(case)
    assert "DNS 对端受保护" in notes and "recommended_action" in reference
    assert all(value not in notes + reference for value in ("hidden.example", ROW["src_ip"], ROW["dest_ip"]))
    assert "DNS 对端受保护" not in search(case, "登录失败") and "DNS 对端受保护" not in search("INV-STREAM-other")
    events = [json.loads(item.getMessage().partition(" ")[2]) for item in caplog.records
              if item.getMessage().startswith("INVESTIGATION_TOOL ")]
    assert [e["tool"] for e in events if e.get("dns_advice")] == ["query_logs", "search_knowledge"]


def test_dns_control_is_compact_and_only_changes_the_note(source, monkeypatch):
    rows, _ = source
    rows[:] = [{**ROW, "dest_port": 53, "status_code": 0}]
    monkeypatch.setenv("SECLOG_EVAL_SCOPE_DATABASE", os.environ["SECLOG_SCOPE_DATABASE"])
    monkeypatch.setenv("SECLOG_DNS_POLICY_NOTES", "evaluation")
    monkeypatch.setenv("SECLOG_QUERY_PROGRESS", "off")

    def read(key):
        return seclog_query_logs(case_id=key, src_ip=SEED["src_ip"])

    assert "DNS 对端受保护" not in "".join(read(SEED["case_id"])["meta"]["notes"])
    arms = []
    for code, view in (("a", "compact_no_dns_note"), ("b", "compact")):
        key = "INV-" + code * 16
        scope.bind({**SEED, "case_id": key}, replay_format=view)
        data = read(key)
        assert "capture_id" not in data["items"][0] and data["items"][0]["status_code"] == 0
        assert app.registry.snapshot(case_id=key)[0].dns_peer == ROW["dest_ip"]
        arms.append(data)
    assert arms[0]["items"] == arms[1]["items"]
    assert "DNS 对端受保护" not in "".join(arms[0]["meta"]["notes"])
    assert "DNS 对端受保护" in "".join(arms[1]["meta"]["notes"])
    with pytest.raises(ValueError):
        scope.bind(SEED, replay_format="compact_no_dns_note")
    assert app.replay_tool_format.get() is None


def test_repeat_still_checks_for_new_rows_and_reports_only_numbers(source, monkeypatch, caplog, client):
    rows, backend = source
    monkeypatch.setenv("SECLOG_QUERY_PROGRESS", "all")
    monkeypatch.setenv("SECLOG_TOOL_TIMINGS", "1")
    args = {"case_id": SEED["case_id"], "src_ip": ROW["src_ip"]}
    with caplog.at_level(logging.INFO, logger="uvicorn.error"):
        initial = seclog_query_logs(**args)
        again = client.post("/tools/query_logs", json=args).json()
        rows.append({**ROW, "log_id": "LOG-20261222-1103", "log_source": "zeek_dns"})
        later = seclog_query_logs(**args)
    assert initial["items"] == again["items"] and backend.call_count == 3 and len(later["items"]) == 2
    assert "zeek_dns" in next(n for n in initial["meta"]["notes"] if "未命中" in n)
    assert "zeek_dns" not in next(n for n in later["meta"]["notes"] if "未命中" in n)
    assert "本批编号已全部查回" in "".join(again["meta"]["notes"])
    assert "新增 1 个" in "".join(later["meta"]["notes"])
    records = [r.getMessage() for r in caplog.records if r.getMessage().startswith("INVESTIGATION_TOOL ")]
    assert not any(key in str(records) for key in (args["case_id"], args["src_ip"], ROW["log_id"]))
    data = [json.loads(item.split(" ", 1)[1]) for item in records]
    assert [(r["channel"], r["new_log_ids"]) for r in data] == [("mcp", 1), ("api", 0), ("mcp", 1)]


def test_truncated_results_never_suggest_that_coverage_is_complete(source, monkeypatch):
    rows, backend = source
    monkeypatch.setenv("SECLOG_QUERY_PROGRESS", "all")
    backend.side_effect = lambda _: datasource.LogQueryResult(items=rows, total=16, data_source="clickhouse")
    for _ in range(2):
        result = seclog_query_logs(case_id=SEED["case_id"], src_ip=ROW["src_ip"], limit=1)
        notes = "".join(result["meta"]["notes"])
        assert "15 条未返回" in notes and "已全部查回" not in notes
        assert "已查所有来源" not in notes


def test_progress_compares_card_versions_and_keeps_scope_boundaries(source, monkeypatch):
    args = {"case_id": SEED["case_id"], "src_ip": ROW["src_ip"]}
    monkeypatch.setenv("SECLOG_QUERY_PROGRESS", "evaluation")
    assert "本案新增" not in "".join(seclog_query_logs(**args)["meta"]["notes"])
    monkeypatch.setenv("SECLOG_QUERY_PROGRESS", "all")
    card = {"card_id": "TEST-1", "version": 1, "card_type": "security_knowledge", "title": "样例", "score": 1.0}
    monkeypatch.setattr(app.knowledge_adapter, "search", lambda *a, **kw: ([card], {"retrieval_mode": "hybrid"}))

    def search(case=SEED["case_id"]):
        return "".join(seclog_search_knowledge(query="检查网络连接", case_id=case)["meta"]["notes"])

    assert "zeek_conn 1 条" in search()
    assert "上次检索" in search()
    card["version"] = 2
    assert "上次检索" not in search()
    assert "zeek_conn" not in search("INV-STREAM-" + "e" * 18)
    app.registry.clear()
    assert "zeek_conn" not in search()


@pytest.mark.parametrize("change", [{}, {"action_or_method": "login_success"}])
def test_replay_looks_up_asset_at_registered_login_time_without_live_history(source, monkeypatch, client, change):
    monkeypatch.setenv("SECLOG_EVAL_SCOPE_DATABASE", os.environ["SECLOG_SCOPE_DATABASE"])
    seed = {**SEED, "case_id": "INV-" + "5" * 16}
    scope.bind(seed)
    source[0][:] = [{**ROW, "trace_id": "CHAIN-CASE-91", "user": "replay_user", "log_source": "auth_log",
                     "action_or_method": "login_failure", **change}]
    monkeypatch.setattr(datasource.ClickHouseLogSource, "login_history", lambda *_: pytest.fail("禁止读取现场画像"))
    seclog_query_logs(case_id=seed["case_id"], log_source="auth_log")
    args = {"case_id": seed["case_id"], "login_log_id": ROW["log_id"], "at_time": "2024-02-01T00:00:00Z"}
    result = client.post("/tools/get_context", json=args).json()
    assert result["login_history"] is None and "行为基线未知" in "".join(result["meta"]["notes"])
    assert datetime.fromisoformat(result["asset_context"]["evaluated_at"]) == datetime.fromisoformat(ROW["timestamp"])
    for altered in ({"asset_id": "other"}, {"case_id": "other"}, {"user": "different"}):
        assert client.post("/tools/get_context", json={**args, **altered}).status_code == 422


@pytest.mark.parametrize("change", [
    {"src_ip": "192.0.2.99"}, {"trace_id": "STREAM-" + "0" * 24}, {"log_source": "nginx_access"},
    {"action_or_method": "session_opened"},
])
def test_replay_refuses_non_login_and_unrelated_anchors(source, monkeypatch, client, change):
    monkeypatch.setenv("SECLOG_EVAL_SCOPE_DATABASE", os.environ["SECLOG_SCOPE_DATABASE"])
    seed = {**SEED, "case_id": "INV-" + "4" * 16}
    scope.bind(seed)
    source[0][:] = [{**ROW, "trace_id": "CHAIN-CASE-91", "user": "replay_user", "log_source": "auth_log",
                     "action_or_method": "login_failure", **change}]
    seclog_query_logs(case_id=seed["case_id"], log_source=source[0][0]["log_source"])
    args = {"case_id": seed["case_id"], "login_log_id": ROW["log_id"]}
    assert client.post("/tools/get_context", json=args).status_code == 422


def _login_row(n, action="login_failure", **fields):
    return {**ROW, "log_id": f"LOG-20261222-{2300 + n}", "timestamp": f"2026-12-22T10:0{n}:00Z",
            "log_source": "auth_log", "action_or_method": action, "user": "private_test_user", **fields}


def _direct_ids(reply):
    note, = (text for text in reply["meta"]["notes"] if "本批初始来源可引用编号" in text)
    return json.loads(note[note.index("["):])


@pytest.mark.parametrize("change", ["complete", "other_user", "other_service", "other_source", "untrusted", "short"])
def test_query_keeps_probes_tied_to_the_same_visitor(source, change):
    rows = source[0]
    rows.clear()
    for i, (path, code) in enumerate((("/", 200), ("/.env", 404), ("/catalog", 200), ("/catalog", 200))):
        _scanner(rows, i, f"2026-12-22T10:00:{i:02}Z", src_ip=SEED["src_ip"], user_agent="sqlmap",
                 uri_or_target=path, status_code=code, user="private_visitor")
    marker = "SQL 语句结构"
    rows[-1]["payload_summary"] = json.dumps({"web_v1": {"参数": [marker], "结构": [marker]}}, separators=(",", ":"))
    rows[1].update({"other_user": {"user": "different"}, "other_service": {"dest_port": 80},
                    "other_source": {"src_ip": "192.0.2.18"}, "untrusted": {"log_id": "untrusted"}}.get(change, {}))
    if change == "short":
        rows.pop(0)
    result = seclog_query_logs(case_id=SEED["case_id"], log_source="nginx_access")
    hints = [s for s in result["meta"]["notes"] if "前置探测" in s]
    assert len(hints) == int(change == "complete")
    if hints:
        assert "、".join(r["log_id"] for r in rows) in hints[0]
        assert all(k not in hints[0] for k in ("sqlmap", "/catalog", "private_visitor", "/.env"))


@pytest.mark.parametrize("change", ["separate", "same", "missing", "success", "untrusted", "confirmed", "one_user"])
def test_partial_login_hint_cannot_override_confirmed_evidence(source, change):
    rows = source[0]
    rows.clear()
    for i in range(5 if change == "confirmed" else 4):
        account = f"private_account_{0 if change == 'one_user' else i}"
        rows.append(_login_row(i, dest_port=22, user=account))
        _scanner(rows, i, rows[-1]["timestamp"], user=account, src_ip=SEED["src_ip"], action_or_method="POST",
                 uri_or_target="/login", status_code=401, dest_port=22 if change == "same" else 443)
    if change == "missing":
        rows[0]["dest_port"] = None
    if change == "success":
        rows.append(_login_row(6, action="login_success", dest_port=22))
    if change == "untrusted":
        rows[0]["log_id"] = "untrusted"
    result = seclog_query_logs(case_id=SEED["case_id"], src_ip=SEED["src_ip"])
    hints = [s for s in result["meta"]["notes"] if "两端分别计数" in s]
    assert len(hints) == int(change == "separate")
    if hints:
        assert "认证失败 4 条" in hints[0] and "private_account" not in hints[0]
        assert "insufficient_evidence" in hints[0]


@pytest.mark.parametrize("change", [
    "complete", "no_view", "account", "session", "port", "other_page", "anonymous", "small", "denied",
    "untrusted", "unexpected_source", "ambiguous", "incomplete",
])
def test_session_export_note_requires_registered_visits_and_subject(source, change):
    rows, query = source
    rows.clear()
    marker = "浏览器脚本或事件属性"
    for i, path in enumerate(("/comment", "/comment", "/settings", "/export")):
        _scanner(rows, i, f"2026-12-22T10:00:{i:02}Z", src_ip="192.0.2.38" if i == 1 else SEED["src_ip"],
                 action_or_method="POST" if i == 0 else "GET", uri_or_target=path, status_code=200,
                 user="fixture-owner" if i else None, session_id="fixture-session" if i else None,
                 bytes_out=65000 if i == 3 else 70)
    post, view, reuse, export = rows
    post["payload_summary"] = json.dumps({"web_v1": {"正文": [marker], "结构": [marker]}}, separators=(",", ":"))
    export.update({"account": {"user": "other"}, "session": {"session_id": "other"}, "port": {"dest_port": 80},
                   "small": {"bytes_out": 49999}, "denied": {"status_code": 403},
                   "unexpected_source": {"src_ip": "192.0.2.77"}}.get(change, {}))
    if change == "other_page":
        view["uri_or_target"] = "/other"
    if change == "no_view":
        rows.remove(view)
    if change == "untrusted":
        view["log_id"] = "untrusted"
    if change == "anonymous":
        for row in (view, reuse, export):
            row["user"] = "anonymous"
    if change == "ambiguous":
        rows.append(dict(export, log_id="LOG-20261105-0011", timestamp="2026-12-22T10:00:08Z"))
    if change == "incomplete":
        query.side_effect = lambda q: datasource.LogQueryResult(items=rows, total=len(rows) + 1, data_source="clickhouse")
    result = seclog_query_logs(case_id=SEED["case_id"], log_source="nginx_access")
    hints = [s for s in result["meta"]["notes"] if "随后导出" in s]
    assert len(hints) == int(change == "complete")
    if hints:
        assert all(hints[0].count(r["log_id"]) == 1 for r in rows)
        assert all(value not in hints[0] for value in ("fixture-", "/comment", "/settings", "192.0.2."))
        assert view["log_id"] not in _direct_ids(result)
        assert app.registry.lookup(SEED["case_id"], view["log_id"]).scope_anchor is False


def test_citations_only_include_registered_direct_rows_in_this_batch(source, client):
    rows, _ = source
    case = SEED["case_id"]
    args = {"case_id": case, "log_source": "auth_log"}
    rows[:] = [_login_row(i) for i in (8, 4, 3, 5, 7)]
    rows.append(_login_row(9, src_ip="192.0.2.99"))
    assert _direct_ids(seclog_query_logs(**args)) == [row["log_id"] for row in rows[:5]]
    # 对照记录的来源发生变化，首次登记仍然有效。
    rows[:] = [_login_row(3), _login_row(9), _login_row(1, log_id="untrusted-text")]
    assert _direct_ids(seclog_query_logs(**args)) == [rows[0]["log_id"]]
    api = client.post("/tools/query_logs", json=args).json()
    assert not any("可引用编号" in text for text in api["meta"]["notes"])


def test_citation_note_is_bounded_without_truncating_evidence(source):
    rows, _ = source
    rows[:] = [_login_row(i, timestamp=SEED["time_start"]) for i in range(51)]
    reply = seclog_query_logs(case_id=SEED["case_id"], log_source="auth_log", limit=60)
    assert len(reply["items"]) == 51
    assert _direct_ids(reply) == [row["log_id"] for row in rows[:50]]
    assert len(app.registry.known_log_ids(case_id=SEED["case_id"])) == 51


def test_replay_notes_give_only_queryable_login_ids(source, monkeypatch, client):
    monkeypatch.setenv("SECLOG_EVAL_SCOPE_DATABASE", os.environ["SECLOG_SCOPE_DATABASE"])
    a, b = ("INV-" + digit * 16 for digit in ("4", "8"))
    for case, view in ((a, "compact"), (b, "compact_no_refs")):
        scope.bind({**SEED, "case_id": case}, replay_format=view)
    with pytest.raises(ValueError, match="独立只读"):
        scope.bind(SEED, replay_format="compact_no_refs")
    calls = Mock(side_effect=AssertionError("历史回放不能读取现场历史"))
    monkeypatch.setattr(datasource.ClickHouseLogSource, "login_history", calls)
    rows = source[0]
    rows[:] = [{**r, "trace_id": "CHAIN-CASE-91"} for r in [
        _login_row(1), _login_row(2), _login_row(3, "login_success"), _login_row(4, "session_opened"),
        _login_row(5, user=None), _login_row(6, src_ip="192.0.2.99"), _login_row(7, log_source="nginx_access"),
    ]]
    trial = seclog_query_logs(case_id=a, log_source="auth_log")
    base = seclog_query_logs(case_id=b, log_source="auth_log")
    notes = trial["meta"]["notes"]
    hint, = [n for n in notes if "login_log_id" in n]
    assert rows[1]["log_id"] in hint and rows[2]["log_id"] in hint
    assert all(row["log_id"] not in hint for row in [rows[0], *rows[3:]])
    assert "private_test_user" not in hint and "省略 capture_log_id" in "".join(notes)
    assert _direct_ids(trial) == [row["log_id"] for row in rows if row["src_ip"] == SEED["src_ip"]]
    assert not any("可引用编号" in n for n in base["meta"]["notes"])
    assert not any("login_log_id" in n or "capture_log_id" in n for n in base["meta"]["notes"])
    assert trial["items"] == base["items"]
    for row in rows[1:3]:
        reply = client.post("/tools/get_context", json={"case_id": a, "login_log_id": row["log_id"]})
        assert reply.status_code == 200 and reply.json()["login_history"] is None
    assert not calls.called
    assert client.post("/tools/query_logs", json={"case_id": a, "capture_log_id": rows[1]["log_id"]}).status_code == 422


@pytest.mark.parametrize("replay", [False, True])
def test_login_hint_matches_account_and_endpoint_before_selecting_latest_result(source, monkeypatch, replay):
    case = SEED["case_id"]
    if replay:
        case = "INV-" + "9" * 16
        monkeypatch.setenv("SECLOG_EVAL_SCOPE_DATABASE", os.environ["SECLOG_SCOPE_DATABASE"])
        scope.bind({**SEED, "case_id": case}, replay_format="compact")
    service = {"dest_port": 22, "uri_or_target": "sshd"}
    if replay:
        service["trace_id"] = "CHAIN-CASE-91"
    original = _login_row(1, **service)
    failure = _login_row(2, **service)
    success = _login_row(3, "login_success", **service)
    other = _login_row(4, "login_success", user="different_user", **service)
    # 工具响应顺序不保证与事件时刻一致。另一个账号的成功仍在原始证据中。
    source[0][:] = [success, original, failure, other]
    result = seclog_query_logs(case_id=case, log_source="auth_log")
    hint, = [n for n in result["meta"]["notes"] if "login_log_id" in n]
    assert "另有其他账号" in hint and "先失败" in hint
    assert hint.index(failure["log_id"]) < hint.index(success["log_id"])
    assert other["log_id"] not in hint and original["log_id"] not in hint
    assert "private_test_user" not in hint and "different_user" not in hint
    assert {r["log_id"] for r in result["items"]} == {r["log_id"] for r in source[0]}


@pytest.mark.parametrize("change", [
    {"user": "other"}, {"dest_port": 2222}, {"uri_or_target": "other"}, {"dest_port": None},
    {"timestamp": "2026-12-22T10:01:00Z"}, {"timestamp": "2026-12-22T10:02:00Z"},
])
def test_other_services_and_earlier_logins_are_not_paired(source, change):
    first = _login_row(2, dest_port=22, uri_or_target="sshd")
    second = {**_login_row(3, "login_success", dest_port=22, uri_or_target="sshd"), **change}
    source[0][:] = [first, second]
    result = seclog_query_logs(case_id=SEED["case_id"], log_source="auth_log")
    hint, = [n for n in result["meta"]["notes"] if "login_log_id" in n]
    assert "随后成功" not in hint
    if set(change) - {"timestamp"}:
        assert second["log_id"] not in hint


@pytest.mark.parametrize("change", [
    {"dest_port": 2222}, {"src_port": 33002}, {"trace_id": "STREAM-" + "9" * 24},
    {"timestamp": "2026-12-22T10:04:00Z"}, {"user": "unknown"}, {"payload_summary": "changed"},
])
def test_login_hint_rejects_changed_registration(source, change):
    original = _login_row(1, "login_success", dest_port=22, uri_or_target="sshd")
    params = {"case_id": SEED["case_id"], "log_source": "auth_log"}
    source[0][:] = [original]
    assert any("login_log_id" in n for n in seclog_query_logs(**params)["meta"]["notes"])
    source[0][:] = [{**original, **change}]
    assert not any("login_log_id" in n for n in seclog_query_logs(**params)["meta"]["notes"])


@pytest.mark.parametrize("matching", [False, True])
def test_login_pair_requires_same_masked_ssh_origin(matching):
    from api.schemas import LogItem

    attrs = {"src_ip": "8.8.8.0", "dest_port": 22, "uri_or_target": "sshd"}
    failure = _login_row(1, payload_summary="ssh_origin_v1=" + "a" * 32, **attrs)
    success = _login_row(2, "login_success", payload_summary="ssh_origin_v1=" + ("a" if matching else "b") * 32,
                         **attrs)
    hint, count = app._login_examples([LogItem(**r) for r in [failure, success]])
    assert count == 2 and ("随后成功" in hint) == matching
    assert "ssh_origin" not in hint and "8.8.8" not in hint


def test_capture_examples_are_bound_deduplicated_and_usable(client, source):
    rows = source[0]
    case = SEED["case_id"]
    rows[:] = [{**ROW, "log_id": f"LOG-20261222-{2500+i}", "capture_id": marker * 64}
               for i, marker in enumerate("abcc")]
    rows.append({**ROW, "src_ip": "192.0.2.98", "capture_id": "f" * 64})
    first = seclog_query_logs(case_id=case, log_source="zeek_conn")
    hint, = [n for n in first["meta"]["notes"] if "capture_log_id" in n]
    assert rows[3]["log_id"] in hint and rows[1]["log_id"] in hint
    assert all(rows[i]["log_id"] not in hint for i in (0, 2, 4))
    assert rows[3]["capture_id"] not in hint
    pick = rows[3]
    rows[:] = [pick]
    request = {"case_id": case, "capture_log_id": pick["log_id"]}
    reply = seclog_query_logs(**request)
    assert reply["items"][0]["log_id"] == pick["log_id"]
    assert "capture_log_id" not in "".join(reply["meta"]["notes"])
    assert client.post("/tools/query_logs", json={**request, "case_id": "other"}).status_code == 422
    rows[0] = {**pick, "capture_id": "d" * 64}
    later = seclog_query_logs(case_id=case, log_source="zeek_conn")
    assert "省略 capture_log_id" in "".join(later["meta"]["notes"])
    assert client.post("/tools/query_logs", json=request).status_code == 503


@pytest.mark.parametrize("change", [
    {"src_ip": "192.0.2.99"}, {"action_or_method": "session_closed"}, {"log_source": "nginx_access"},
    {"trace_id": "CHAIN-CASE-91"}, {"user": None},
])
def test_live_lookup_rejects_unrelated_or_non_login_rows_before_history(client, source, monkeypatch, change):
    row = _login_row(2, **change)
    source[0][:] = [row]
    history = Mock(side_effect=AssertionError("非本案登录事件不能触发画像查询"))
    monkeypatch.setattr(datasource.ClickHouseLogSource, "login_history", history)
    case = SEED["case_id"]
    reply = seclog_query_logs(case_id=case, log_source=row["log_source"])
    assert "login_log_id" not in "".join(reply["meta"]["notes"])
    assert client.post("/tools/get_context", json={"case_id": case, "login_log_id": row["log_id"]}).status_code == 422
    assert not history.called


@pytest.mark.parametrize("mode", [
    "same_user", "other_user", "unrelated", "ambiguous", "asset", "wrong_source", "opposite", "other_case",
    "different_dataset", "invalid_id", "missing", "compact_no_refs", "no_login", "placeholder", "foreign_origin",
])
def test_rejected_login_lookup_only_suggests_a_unique_bound_record(client, source, monkeypatch, mode):
    case = "INV-" + "9" * 16
    other = "INV-" + "8" * 16
    monkeypatch.setenv("SECLOG_EVAL_SCOPE_DATABASE", os.environ["SECLOG_SCOPE_DATABASE"])
    for key in (case, other):
        scope.bind({**SEED, "case_id": key}, replay_format="compact_no_refs" if mode == "compact_no_refs" else "compact")
    history = Mock(side_effect=AssertionError("历史回放不得读取现场画像"))
    monkeypatch.setattr(datasource.ClickHouseLogSource, "login_history", history)
    wrong = _login_row(1, user="first_actor", trace_id="CHAIN-CASE-91")
    target = _login_row(2, user="second_actor", trace_id="CHAIN-CASE-91")
    if mode == "same_user":
        wrong.update(log_source="nginx_access", user="second_actor", action_or_method="GET")
    if mode == "unrelated":
        target["user"] = "unrelated"
    if mode == "wrong_source":
        target["src_ip"] = "192.0.2.222"
    if mode == "foreign_origin":
        wrong["src_ip"] = "192.0.2.222"
    if mode == "opposite":
        target["action_or_method"] = "login_success"
    if mode == "different_dataset":
        target["trace_id"] = "STREAM-" + "c" * 24
    if mode == "invalid_id":
        target["log_id"] = "not-an-identifier"
    if mode == "no_login":
        target["action_or_method"] = "session_opened"
    if mode == "placeholder":
        target["user"] = "unknown"
    source[0][:] = [wrong, target]
    if mode == "ambiguous":
        source[0].append(_login_row(3, user=target["user"], trace_id=target["trace_id"]))
    if mode == "other_case":
        seclog_query_logs(case_id=other, log_source="auth_log")
        source[0][:] = [wrong]
    seclog_query_logs(case_id=case, log_source="auth_log")
    request = {"case_id": case, "login_log_id": wrong["log_id"], "user": "second_actor"}
    if mode == "missing":
        request["login_log_id"] = "LOG-20261222-9921"
    if mode == "asset":
        request["asset_id"] = "other"
    if mode == "placeholder":
        request["user"] = target["user"]
    before = app.registry.known_log_ids(case_id=case)
    rejected = seclog_get_context(**request)
    assert rejected["code"] == "invalid_params"
    assert all(word not in json.dumps(rejected) for word in ("first_actor", "second_actor", "192.0.2."))
    assert app.registry.known_log_ids(case_id=case) == before
    rest = client.post("/tools/get_context", json=request)
    assert rest.status_code == 422 and "retry" not in rest.json()["details"]
    if mode in {"same_user", "other_user"}:
        retry = rejected["details"]["retry"]
        assert retry == {"case_id": case, "login_log_id": target["log_id"]}
        confirmed = seclog_get_context(**retry)
        assert confirmed["asset_context"]["evaluated_at"] == target["timestamp"]
    else:
        assert "retry" not in rejected["details"] and target["log_id"] not in json.dumps(rejected)
    assert not history.called


def test_live_login_retry_requires_explicit_second_request(source, monkeypatch, caplog):
    first, second = _login_row(1, user="actor_one"), _login_row(2, user="actor_two")
    source[0][:] = [first, second]
    case = SEED["case_id"]
    history = Mock(return_value={"source": "clickhouse", "log_id": second["log_id"], "event_time": second["timestamp"],
                                 "sample_days": 3, "successes": 6, "same_source_successes": 1, "hours_utc": [10]})
    monkeypatch.setattr(datasource.ClickHouseLogSource, "login_history", history)
    seclog_query_logs(case_id=case, log_source="auth_log")
    monkeypatch.setenv("SECLOG_TOOL_TIMINGS", "1")
    with caplog.at_level(logging.INFO, logger="uvicorn.error"):
        reply = seclog_get_context(case_id=case, user=second["user"], login_log_id=first["log_id"])
    assert not history.called and reply["code"] == "invalid_params"
    assert reply["details"]["retry"] == {"case_id": case, "login_log_id": second["log_id"]}
    timing, = [r.message for r in caplog.records if "INVESTIGATION_TOOL" in r.message]
    assert json.loads(timing.split("INVESTIGATION_TOOL ")[1])["login_retry_hint"] is True
    assert all(v not in timing for v in (first["user"], second["user"], first["log_id"], second["log_id"], case))
    with caplog.at_level(logging.INFO, logger="uvicorn.error"):
        corrected = seclog_get_context(**reply["details"]["retry"])
    assert history.call_count == 1 and history.call_args.args[0].log_id == second["log_id"]
    assert corrected["login_history"] == history.return_value
    assert json.loads(caplog.records[-1].message.split("INVESTIGATION_TOOL ")[1])["login_retry_matched"] is True


def test_login_retry_matches_once_within_the_same_case(source):
    first, second = _login_row(1), _login_row(2)
    case = SEED["case_id"]
    source[0][:] = [first, second]
    seclog_query_logs(case_id=case, log_source="auth_log")
    registry = app.registry
    registry.note_login_hint(case, second["log_id"])
    assert not registry.match_login_hint(case, second["log_id"], 0)
    assert not registry.match_login_hint(case, first["log_id"], float("inf"))
    assert not registry.match_login_hint("other", second["log_id"], float("inf"))
    with ThreadPoolExecutor(max_workers=2) as pool:
        matches = list(pool.map(lambda _: registry.match_login_hint(case, second["log_id"], float("inf")), range(2)))
    assert matches.count(True) == 1
    registry.note_login_hint(case, second["log_id"])
    registry.clear()
    assert not registry.match_login_hint(case, second["log_id"], float("inf"))


def test_login_history_uses_one_registered_record_without_copying_the_case(client, source, monkeypatch):
    row = _login_row(1)
    source[0][:] = [row]
    case = SEED["case_id"]
    history = Mock(return_value={"source": "clickhouse", "log_id": row["log_id"], "event_time": row["timestamp"],
                                 "sample_days": 2, "successes": 7, "same_source_successes": 0, "hours_utc": [12]})
    monkeypatch.setattr(datasource.ClickHouseLogSource, "login_history", history)
    monkeypatch.setattr(app.registry, "snapshot", lambda **_: pytest.fail("补查无需复制全部记录"))
    notes = seclog_query_logs(case_id=case, log_source="auth_log")["meta"]["notes"]
    assert any("login_log_id" in line and row["log_id"] in line for line in notes)
    for key, expected in ((case, 200), ("another", 422)):
        assert client.post("/tools/get_context", json={"case_id": key, "login_log_id": row["log_id"]}).status_code == expected
    assert history.call_count == 1


def test_login_index_only_lists_available_records_for_each_account(source, monkeypatch, client):
    case = SEED["case_id"]
    rows = [_login_row(i, user=f"private_{i % 3}", dest_port=22, uri_or_target="sshd") for i in range(1, 6)]
    rows[-1]["action_or_method"] = "login_success"
    ignored = [_login_row(6, "session_opened"), _login_row(7, user="unknown"),
               _login_row(8, src_ip="192.0.2.125"), _login_row(9, log_source="nginx_access")]
    source[0][:] = [*reversed(rows), *ignored]
    params = {"case_id": case, "log_source": "auth_log"}
    all_sources = seclog_query_logs(case_id=case, src_ip=SEED["src_ip"], log_source="all")
    assert not any("按账号分组" in n for n in all_sources["meta"]["notes"])
    assert any("login_log_id" in n for n in all_sources["meta"]["notes"])
    assert "按账号分组" not in str(seclog_query_logs(**params))
    assert seclog_get_context(case_id=case, login_log_id=ignored[0]["log_id"])["code"] == "invalid_params"
    assert "按账号分组" not in str(seclog_query_logs(case_id=case, src_ip=SEED["src_ip"]))
    response = seclog_query_logs(**params)
    index, = [note for note in response["meta"]["notes"] if "按账号分组" in note]
    assert all(index.count(r["log_id"]) == 1 for r in rows)
    assert all(r["log_id"] not in index for r in ignored)
    assert "private" not in index and "192.0.2." not in index
    assert f"失败 {rows[1]['log_id']}、成功 {rows[-1]['log_id']}" in index
    assert "按账号分组" not in str(seclog_query_logs(**params))
    assert "按账号分组" not in str(client.post("/tools/query_logs", json=params).json())
    # 提示不查询画像，也不把其他来源的编号登记为本案可补查的登录。
    lookups = Mock(return_value={"source": "clickhouse", "event_time": rows[0]["timestamp"], "sample_days": 1})
    monkeypatch.setattr(datasource.ClickHouseLogSource, "login_history", lookups)
    for record in [*rows, *ignored]:
        result = client.post("/tools/get_context", json={"case_id": case, "login_log_id": record["log_id"]})
        assert result.status_code == (200 if record in rows else 422)
    assert lookups.call_count == len(rows)
    source[0][:] = [{**r, "dest_port": 2222} for r in rows]
    assert seclog_get_context(case_id=case, login_log_id="LOG-20261222-9944")["code"] == "invalid_params"
    assert "按账号分组" not in str(seclog_query_logs(**params)["meta"]["notes"])


@pytest.mark.parametrize("actor", [None, "", "  ", "-", " UnKnOwN "])
def test_placeholder_never_reads_or_suggests_login_history(source, client, monkeypatch, actor):
    case = SEED["case_id"]
    row = _login_row(1, user=actor)
    source[0][:] = [row]
    no_reads = Mock(side_effect=AssertionError("占位账号不得读取登录历史"))
    monkeypatch.setattr(datasource.ClickHouseLogSource, "login_history", no_reads)
    reply = seclog_query_logs(case_id=case, log_source="auth_log")
    assert not any("login_log_id" in note for note in reply["meta"]["notes"])
    assert row["log_id"] in _direct_ids(reply)
    request = {"case_id": case, "login_log_id": row["log_id"]}
    assert client.post("/tools/get_context", json=request).status_code == 422
    assert seclog_get_context(**request)["code"] == "invalid_params"
    assert not no_reads.called


def test_large_login_index_limits_examples_but_keeps_all_evidence(source):
    rows = [_login_row(i, user=f"user-{i}", timestamp=SEED["time_start"]) for i in range(15)]
    source[0][:] = rows[::-1]
    seclog_query_logs(case_id=SEED["case_id"], log_source="auth_log")
    assert seclog_get_context(case_id=SEED["case_id"], login_log_id="LOG-20261222-9988")["code"] == "invalid_params"
    result = seclog_query_logs(case_id=SEED["case_id"], log_source="auth_log")
    index, = [note for note in result["meta"]["notes"] if "按账号分组" in note]
    assert "最近8条" in index and index.count("LOG-") == 8 and "user-" not in index
    assert rows[6]["log_id"] not in index and rows[7]["log_id"] in index
    assert len(result["items"]) == 15 and len(_direct_ids(result)) == 15


def test_login_index_does_not_follow_successful_retry_or_another_case(source, monkeypatch):
    case = SEED["case_id"]
    source[0][:] = [_login_row(i, user=f"account-{i}") for i in range(4)]
    params = {"case_id": case, "log_source": "auth_log"}
    seclog_query_logs(**params)
    assert seclog_get_context(case_id=case, login_log_id="LOG-20261222-9988")["code"] == "invalid_params"
    assert not app.registry.consume_login_error(case, 0)
    assert not app.registry.consume_login_error("unrelated", float("inf"))
    history = Mock(return_value={"source": "clickhouse", "event_time": SEED["time_start"], "sample_days": 3})
    monkeypatch.setattr(datasource.ClickHouseLogSource, "login_history", history)
    assert seclog_get_context(case_id=case, login_log_id=source[0][0]["log_id"])["login_history"]
    assert "按账号分组" not in str(seclog_query_logs(**params))
    app.registry.note_login_error(case)
    app.registry.clear()
    assert not app.registry.consume_login_error(case, float("inf"))


def test_duplicate_identifiers_and_malformed_examples_are_not_suggested(client, source):
    first = _login_row(1)
    source[0][:] = [first, {**first, "user": "changed"}]
    args = {"case_id": SEED["case_id"], "log_source": "auth_log"}
    assert client.post("/tools/query_logs", json=args).status_code == 503
    assert not app.registry.known_log_ids(case_id=SEED["case_id"])
    source[0][:] = [{**first, "log_id": "untrusted-text"}]
    notes = "".join(seclog_query_logs(**args)["meta"]["notes"])
    assert "untrusted-text" not in notes and "login_log_id" not in notes


def test_compact_scoped_logs_keep_ids_and_zero_values(source, monkeypatch, client):
    from api.schemas import LogItem

    rows, _ = source
    rows[0] = {**ROW, "bytes_out": 0, "status_code": 0, "user_agent": ""}
    monkeypatch.setenv("SECLOG_MCP_COMPACT", "1")
    args = {"case_id": SEED["case_id"], "src_ip": ROW["src_ip"]}
    mcp = seclog_query_logs(**args)
    full = client.post("/tools/query_logs", json=args).json()["items"]
    assert mcp["items"][0]["bytes_out"] == 0 and "capture_id" not in mcp["items"][0]
    assert [LogItem.model_validate(row).model_dump() for row in mcp["items"]] == full
    assert app.registry.known_log_ids(case_id=SEED["case_id"]) == {ROW["log_id"]}


def test_table_is_lossless_and_never_reformats_other_sessions(source, monkeypatch, client, caplog):
    from api.schemas import LogItem

    rows, _ = source
    monkeypatch.setenv("SECLOG_EVAL_SCOPE_DATABASE", os.environ["SECLOG_SCOPE_DATABASE"])
    monkeypatch.setenv("SECLOG_TOOL_TIMINGS", "1")
    monkeypatch.setenv("SECLOG_MCP_COMPACT", "1")
    replay = {**SEED, "case_id": "INV-" + "c" * 16}
    scope.bind(replay, replay_format="table")
    with pytest.raises(ValueError, match="独立只读"):
        scope.bind(SEED, replay_format="table")
    rows[:] = [
        {**ROW, "log_id": f"LOG-20261222-{4200+i}", "trace_id": f"STREAM-{i:024x}",
         "bytes_out": 0 if i == 0 else None, "user_agent": "" if i == 2 else None, "status_code": 200,
         "uri_or_target": "/访问" if i == 3 else None, "log_source": "nginx_access" if i % 2 else "zeek_conn"}
        for i in range(7)
    ]
    args = {"case_id": replay["case_id"], "src_ip": SEED["src_ip"]}
    with caplog.at_level(logging.INFO, logger="uvicorn.error"):
        table = seclog_query_logs(**args)
    assert len(table["items"]) == 7 and table["columns"][0] == "log_id"
    recovered = [LogItem.model_validate(dict(zip(table["columns"], row, strict=True))).model_dump()
                 for row in table["items"]]
    assert recovered == client.post("/tools/query_logs", json=args).json()["items"]
    assert app.registry.known_log_ids(case_id=args["case_id"]) == {row["log_id"] for row in rows}
    logged = [json.loads(r.getMessage().partition("INVESTIGATION_VIEW ")[2]) for r in caplog.records
              if r.getMessage().startswith("INVESTIGATION_VIEW ")]
    assert logged[0]["table"] and logged[0]["returned"] < logged[0]["original"]
    assert "columns" not in seclog_query_logs(case_id=SEED["case_id"], src_ip=SEED["src_ip"])
    rows[:] = rows[:2]
    assert "columns" not in seclog_query_logs(**args)


def test_pair_format_cannot_change_live_queries_or_reassign_a_session(source, monkeypatch, caplog):
    from api.schemas import LogItem

    monkeypatch.setenv("SECLOG_EVAL_SCOPE_DATABASE", os.environ["SECLOG_SCOPE_DATABASE"])
    monkeypatch.setenv("SECLOG_TOOL_TIMINGS", "1")
    monkeypatch.setenv("SECLOG_MCP_COMPACT", "0")
    with pytest.raises(ValueError, match="独立只读"):
        scope.bind(SEED, replay_format="compact")
    seed = {**SEED, "case_id": "INV-" + "7" * 16}
    scope.bind(seed, replay_format="compact")
    scope.bind(seed)
    with pytest.raises(ValueError, match="不可替换"):
        scope.bind(seed, replay_format="full")
    assert scope.replay_format(seed["case_id"]) == "compact" and not scope.replay_format(SEED["case_id"])
    with caplog.at_level(logging.INFO, logger="uvicorn.error"):
        result = seclog_query_logs(case_id=seed["case_id"], src_ip=seed["src_ip"])
    assert "capture_id" not in result["items"][0]
    assert LogItem.model_validate(result["items"][0]).log_id == ROW["log_id"]
    event, = [json.loads(r.getMessage().split(" ", 1)[1]) for r in caplog.records
              if r.getMessage().startswith("INVESTIGATION_VIEW ")]
    assert event["returned"] < event["original"] and event["format"] == "compact"
    assert ROW["log_id"] not in str(event) and seed["case_id"] not in str(event)
    assert app.replay_tool_format.get() is None
    assert "capture_id" in seclog_query_logs(case_id=SEED["case_id"], src_ip=seed["src_ip"])["items"][0]


@pytest.mark.parametrize("view", ["full", "compact"])
def test_both_format_arms_use_same_live_knowledge_filter(source, monkeypatch, view):
    monkeypatch.setenv("SECLOG_EVAL_SCOPE_DATABASE", os.environ["SECLOG_SCOPE_DATABASE"])
    case = "INV-" + "4" * 16
    scope.bind({**SEED, "case_id": case}, replay_format=view)
    card = {"card_id": "KB-1", "card_type": "security_knowledge", "title": "登录", "score": 0}
    search = Mock(return_value=([card, {**card, "card_type": "verified_correct_case"}], {}))
    monkeypatch.setattr(app.knowledge_adapter, "search", search)
    result = seclog_search_knowledge(query="登录核查", case_id=case, trace_id="test")
    assert search.call_args.kwargs["filters"]["knowledge_only"]
    assert len(result["items"]) == 1 and ("mitre_id" in result["items"][0]) == (view == "full")
    assert app.replay_tool_format.get() is None


def test_only_registered_stream_triggers_can_take_priority(source, client):
    seed = {**SEED, "case_id": "INV-STREAM-" + "e" * 18, "evidence_log_ids": [ROW["log_id"]]}
    scope.bind(seed)
    scope.bind(seed)
    assert scope.lookup(seed["case_id"]).trigger_ids == (ROW["log_id"],)
    with pytest.raises(ValueError, match="不可替换"):
        scope.bind({**seed, "evidence_log_ids": ["LOG-20261222-8111"]})
    with pytest.raises(ValueError, match="触发编号"):
        scope.bind({**seed, "evidence_log_ids": ["not-a-log-id"]})
    rows, backend = source
    backend.side_effect = lambda _: datasource.LogQueryResult(items=rows, total=50, data_source="clickhouse")
    response = client.post("/tools/query_logs", json={
        "case_id": seed["case_id"], "src_ip": seed["src_ip"], "limit": 1,
    })
    assert response.status_code == 200
    assert backend.call_args.args[0].trigger_ids == (ROW["log_id"],)
    assert "保留 1 条" in "".join(response.json()["meta"]["notes"])
    assert not scope.lookup(SEED["case_id"]).trigger_ids


def test_trigger_priority_does_not_grant_evidence_before_it_is_read(source):
    seed = {**SEED, "case_id": "INV-STREAM-" + "d" * 18, "evidence_log_ids": ["LOG-20261222-8112"]}
    scope.bind(seed)
    assert not app.registry.known_log_ids(case_id=seed["case_id"])
    seclog_query_logs(case_id=seed["case_id"], src_ip=seed["src_ip"])
    assert app.registry.known_log_ids(case_id=seed["case_id"]) == {ROW["log_id"]}


def test_scoped_page_prioritizes_then_restores_chronology(source):
    backend = datasource.ClickHouseLogSource()
    db = Mock()
    backend._client = db
    trigger = {**ROW, "log_id": "LOG-20261222-1199", "timestamp": "2026-12-22T10:11:25Z"}
    db.query.return_value.named_results.return_value = [trigger, ROW]
    db.query.return_value.first_row = (93,)
    s = scope.lookup(SEED["case_id"])
    query = datasource.LogQuery(case_id=SEED["case_id"], start_time=s.start, end_time=s.end, scope_asset=s.asset,
                                scope_source=s.source, scope_host=ROW["dest_ip"], scope_end=s.end,
                                trigger_ids=(trigger["log_id"],), limit=2)
    result = backend.query(query)
    assert [row["log_id"] for row in result.items] == [ROW["log_id"], trigger["log_id"]]
    assert result.total == 93
    read, count = db.query.call_args_list
    assert "has({trigger_ids:Array(String)},log_id)" in read.args[0]
    assert read.kwargs["parameters"]["trigger_ids"] == [trigger["log_id"]]
    assert trigger["log_id"] not in read.args[0] and "trigger_ids" not in count.args[0]
    query.scope_asset = None
    with pytest.raises(ValueError, match="绑定"):
        backend.query(query)


def test_scope_binding_is_immutable_and_cannot_be_set_from_query(source):
    scope.bind(SEED)
    with pytest.raises(ValueError, match="绑定"):
        scope.bind({**SEED, "asset_id": "another"})
    reply = seclog_query_logs(case_id=SEED["case_id"], log_source="zeek_conn")
    assert reply["items"][0]["log_id"] == ROW["log_id"]
    q, = source[1].call_args.args
    assert q.scope_asset == SEED["asset_id"] and q.scope_source == SEED["src_ip"]
    assert q.scope_host == ROW["dest_ip"]
    assert q.start_time == datetime.fromisoformat(SEED["time_start"])
    assert q.end_time == q.scope_end == datetime.fromisoformat(SEED["time_end"])
    assert app.registry.known_log_ids(case_id=SEED["case_id"]) == {ROW["log_id"]}


def test_claim_needs_bound_asset_and_at_least_one_direct_reference(client, source):
    source[0].append({**ROW, "log_id": "LOG-20261222-1102", "src_ip": "192.0.2.77"})
    response = seclog_query_logs(case_id=SEED["case_id"], log_source="zeek_conn")
    assert response["meta"]["total"] == 2
    notes = " ".join(response["meta"]["notes"])
    assert SEED["asset_id"] in notes and ROW["log_id"] in notes and "LOG-20261222-1102" not in notes
    assert "192.0.2.77" not in notes

    def verify(ids, asset):
        data = {
            "case_id": SEED["case_id"], "risk_level": "LOW", "is_malicious": False, "attack_type": "none",
            "attacker_ip": SEED["src_ip"], "victim_asset": asset, "evidence_log_ids": ids,
            "attack_chain_summary": "本次查询未发现未授权操作。", "recommended_action": "none",
            "requires_human_approval": False, "unknown_items": "未取得终端审计。",
        }
        return client.post("/tools/verify_results", json={"case_id": SEED["case_id"], "results": data}).json()

    assert not verify(["LOG-20261222-1102"], SEED["asset_id"])["verified"]
    assert not verify([ROW["log_id"]], "db-core-01")["verified"]
    assert verify([ROW["log_id"], "LOG-20261222-1102"], SEED["asset_id"])["verified"]


def test_concurrent_scope_writers_keep_independent_cases(source):
    def save_and_read(i):
        seed = {**SEED, "case_id": "INV-STREAM-" + f"{i:018x}", "asset_id": f"asset-{i}"}
        scope.bind(seed)
        return scope.lookup(seed["case_id"]).asset

    with ThreadPoolExecutor(max_workers=8) as pool:
        assert list(pool.map(save_and_read, range(48))) == [f"asset-{n}" for n in range(48)]


@pytest.mark.parametrize("bad", [
    {"timestamp": SEED["time_end"]}, {"asset_id": "other"},
    {"src_ip": "192.0.2.8", "dest_ip": "10.0.0.30"},
])
def test_scope_mismatch_never_registers_partial_results(source, client, bad):
    source[0].append({**ROW, "log_id": "LOG-20261222-1102", **bad})
    response = client.post("/tools/query_logs", json={"case_id": SEED["case_id"], "src_ip": SEED["src_ip"]})
    assert response.status_code == 503
    assert not app.registry.known_log_ids(case_id=SEED["case_id"])


def test_database_error_cannot_widen_the_search(source, client, tmp_path, monkeypatch):
    monkeypatch.setenv("SECLOG_SCOPE_DATABASE", str(tmp_path / "missing.db"))
    req = {"case_id": SEED["case_id"], "src_ip": SEED["src_ip"]}
    assert client.post("/tools/query_logs", json=req).status_code == 503
    assert not source[1].called
    monkeypatch.setenv("SECLOG_SCOPE_DATABASE", str(tmp_path / "absent" / "scope.db"))
    assert watch.post_to_hengnao(SEED, {}, opener=Mock())["error"] == "scope_unavailable"


def test_legacy_and_scoped_runs_cannot_be_promoted_by_comparison(monkeypatch):
    config = {"agent_id": "test"}
    monkeypatch.delenv("SECLOG_SCOPE_DATABASE", raising=False)
    old = gate.run_metadata(config)
    monkeypatch.setenv("SECLOG_SCOPE_DATABASE", "enabled")
    new = gate.run_metadata(config)
    assert new["protocol"] == gate.SCOPED_PROTOCOL
    assert not gate._compatible(old, new)


def test_replay_does_not_read_live_scope_database(source, monkeypatch, tmp_path):
    other = {**SEED, "case_id": "INV-" + "e" * 16}
    path = str(tmp_path / "evaluation.db")
    monkeypatch.setenv("SECLOG_SCOPE_DATABASE", path)
    scope.bind(other)
    monkeypatch.setenv("SECLOG_EVAL_SCOPE_DATABASE", path)
    monkeypatch.setenv("SECLOG_SCOPE_DATABASE", str(tmp_path / "scope.db"))
    assert scope.lookup(other["case_id"]).asset == other["asset_id"]
    assert scope.lookup(SEED["case_id"]).asset == SEED["asset_id"]
    monkeypatch.setenv("SECLOG_EVAL_SCOPE_DATABASE", str(tmp_path / "scope.db"))
    assert scope.lookup(other["case_id"]) is None


def test_direct_patrol_filters_destination_queries_and_rechecks_returned_rows(client, source):
    case = "INV-STREAM-" + "5" * 18
    s = {**SEED, "case_id": case, "subject_only": True}
    scope.bind(s)
    assert scope.lookup(case).subject_only
    with pytest.raises(ValueError, match="绑定"):
        scope.bind({**s, "subject_only": False})
    args = {"case_id": case, "dest_ip": ROW["dest_ip"]}
    result = client.post("/tools/query_logs", json=args)
    query = source[1].call_args.args[0]
    assert result.status_code == 200 and query.scope_source == SEED["src_ip"] and query.subject_only
    source[0].clear()
    empty = client.post("/tools/query_logs", json={**args, "src_ip": "192.0.2.81"})
    assert empty.status_code == 200 and empty.json()["items"] == []
    assert "范围无交集" in "".join(empty.json()["meta"]["notes"])
    query = source[1].call_args.args[0]
    assert query.subject_only and query.scope_source == SEED["src_ip"] and query.src_ip == "192.0.2.81"
    source[0].append({**ROW, "src_ip": "192.0.2.81", "log_id": "LOG-20261222-1109"})
    assert client.post("/tools/query_logs", json=args).status_code == 503
    assert app.registry.known_log_ids(case_id=case) == {ROW["log_id"]}


def test_reverse_query_does_not_rule_out_egress(source, monkeypatch, caplog):
    rows, query = source
    key = "INV-STREAM-" + "9" * 18
    scope.bind({**SEED, "case_id": key, "subject_only": True})
    monkeypatch.setenv("SECLOG_QUERY_PROGRESS", "all")
    monkeypatch.setenv("SECLOG_TOOL_TIMINGS", "1")
    rows.clear()
    with caplog.at_level(logging.INFO, logger="uvicorn.error"):
        direct = seclog_query_logs(case_id=key, src_ip=SEED["src_ip"])
        reverse = seclog_query_logs(case_id=key, src_ip=ROW["dest_ip"])
        general = seclog_query_logs(case_id=SEED["case_id"], src_ip=ROW["dest_ip"])
    for result in (direct, general):
        notes = "".join(result["meta"]["notes"])
        assert "已查所有来源" in notes and "范围无交集" not in notes
    notes = "".join(reverse["meta"]["notes"])
    assert reverse["meta"]["total"] == 0 and not reverse["items"]
    assert "无法据此排除资产外连" in notes and "已查所有来源" not in notes
    assert ROW["dest_ip"] not in notes and SEED["src_ip"] not in notes
    events = [json.loads(r.getMessage().partition(" ")[2]) for r in caplog.records
              if r.getMessage().startswith("INVESTIGATION_TOOL ")]
    assert [e.get("outside_source") for e in events] == [None, True, None]
    query.side_effect = datasource.BackendUnavailable("clickhouse", "unavailable")
    assert seclog_query_logs(case_id=key, src_ip=ROW["dest_ip"])["code"] == "backend_unavailable"


@pytest.mark.parametrize("return_rows", [True, False])
def test_disjoint_source_cannot_register_any_results(source, return_rows):
    key = "INV-STREAM-" + "2" * 18
    scope.bind({**SEED, "case_id": key, "subject_only": True})
    _, query = source
    query.side_effect = lambda _: datasource.LogQueryResult(
        items=[ROW] if return_rows else [], total=1, data_source="clickhouse",
    )
    assert seclog_query_logs(case_id=key, src_ip=ROW["dest_ip"])["code"] == "backend_unavailable"
    assert not app.registry.known_log_ids(case_id=key)


def test_foreign_audit_in_same_asset_is_rejected(client, source):
    source[0].append({**ROW, "log_source": "nginx_access", "log_id": "LOG-20261222-1103",
                      "src_ip": "192.0.2.77", "payload_summary": '{"object_audit_v1":{}}'})
    result = client.post("/tools/query_logs", json={"case_id": SEED["case_id"], "dest_ip": ROW["dest_ip"]})
    assert result.status_code == 503
    assert not app.registry.known_log_ids(case_id=SEED["case_id"])


def test_general_mcp_only_supplies_a_missing_source_for_direct_scope(client, source):
    rows, query = source
    case = "INV-STREAM-" + "7" * 18
    scope.bind({**SEED, "case_id": case, "subject_only": True})
    assert client.post("/tools/query_logs", json={"case_id": case}).status_code == 422
    for unbound in (None, SEED["case_id"], "INV-STREAM-" + "1" * 18):
        assert seclog_query_logs(case_id=unbound)["code"] == "invalid_params"
    assert not query.called
    result = seclog_query_logs(case_id=case)
    actual = query.call_args.args[0]
    assert actual.subject_only and actual.scope_source == actual.src_ip == SEED["src_ip"]
    assert actual.scope_asset == SEED["asset_id"]
    assert actual.start_time == datetime.fromisoformat(SEED["time_start"])
    assert actual.end_time == datetime.fromisoformat(SEED["time_end"])
    assert "唯一来源" in "".join(result["meta"]["notes"])
    assert app.registry.known_log_ids(case_id=case) == {ROW["log_id"]}
    rows.clear()
    seclog_query_logs(case_id=case, src_ip="192.0.2.89")
    assert query.call_args.args[0].src_ip == "192.0.2.89"
    rows.append({**ROW, "log_id": "LOG-20261222-1145", "src_ip": "192.0.2.89"})
    assert seclog_query_logs(case_id=case)["code"] == "backend_unavailable"
    assert app.registry.known_log_ids(case_id=case) == {ROW["log_id"]}


def _managed_logs(**kwargs):
    from api.service import investigation_mcp

    _, result = asyncio.run(investigation_mcp.call_tool("seclog_query_logs", kwargs))
    return result


@pytest.mark.parametrize("replay", [True, False])
def test_managed_default_source_preserves_explicit_comparisons(source, monkeypatch, tmp_path, replay):
    rows, query = source
    case = SEED["case_id"]
    if replay:
        case = "INV-" + "7" * 16
        monkeypatch.setenv("SECLOG_EVAL_SCOPE_DATABASE", str(tmp_path / "eval.db"))
        # 独立回放进程写自己的登记库，API 同时只读两份登记库。
        with monkeypatch.context() as worker:
            worker.setenv("SECLOG_SCOPE_DATABASE", str(tmp_path / "eval.db"))
            scope.bind({**SEED, "case_id": case}, replay_format="compact")
    result = _managed_logs(case_id=case, log_source="all", src_ip=None, time_start=SEED["time_start"], limit=7)
    actual = query.call_args.args[0]
    assert actual.src_ip == actual.scope_source == SEED["src_ip"] and not actual.subject_only
    assert actual.scope_asset == SEED["asset_id"] and actual.limit == 7
    assert actual.end_time == datetime.fromisoformat(SEED["time_end"])
    assert "仅查告警初始来源" in "".join(result["meta"]["notes"])
    assert app.registry.known_log_ids(case_id=case) == {ROW["log_id"]}
    # 对照查询不沿用默认来源。通用入口也不能继承刚才的调查设置。
    assert not app.use_initial_source.get()
    assert seclog_query_logs(case_id=case)["code"] == "invalid_params"
    rows[:] = [{**ROW, "src_ip": "192.0.2.89", "log_id": "LOG-20261222-1147"}]
    assert _managed_logs(case_id=case, log_source="zeek_conn")["items"]
    assert query.call_args.args[0].src_ip is None
    assert _managed_logs(case_id=case, src_ip="192.0.2.89")["items"]
    assert query.call_args.args[0].src_ip == "192.0.2.89"


@pytest.mark.parametrize("args", [
    {"source_ip": "192.0.2.89"}, {"src_ip": ""}, {"time_window": "30m"}, {"time_start": ""},
    {"case_id": "INV-STREAM-" + "c" * 18}, {"case_id": "ordinary"},
])
def test_managed_default_refuses_unknown_conditions_or_unbound_case(source, args):
    _, query = source
    reply = _managed_logs(**{"case_id": SEED["case_id"], **args})
    assert reply["code"] == "invalid_params" and not query.called
    assert not app.registry.known_log_ids(case_id=SEED["case_id"])


def test_managed_default_rechecks_source_before_registering_batch(source):
    rows, _ = source
    rows.append({**ROW, "src_ip": "192.0.2.89", "log_id": "LOG-20261222-1147"})
    assert _managed_logs(case_id=SEED["case_id"])["code"] == "backend_unavailable"
    assert not app.registry.known_log_ids(case_id=SEED["case_id"])


@pytest.mark.parametrize("direct", [True, False])
def test_scope_sql_is_bound_before_limit(source, monkeypatch, direct):
    backend = datasource.ClickHouseLogSource()
    db = Mock()
    monkeypatch.setattr(backend, "_connect", lambda: db)
    db.query.return_value.named_results.return_value = [ROW]
    db.query.return_value.first_row = (7,)
    s = scope.lookup(SEED["case_id"])
    backend.query(datasource.LogQuery(case_id=SEED["case_id"], start_time=s.start, end_time=s.end, subject_only=direct, limit=1,
                                       scope_asset=s.asset, scope_source=s.source, scope_host=ROW["dest_ip"], scope_end=s.end))
    assert db.query.call_count == 2
    for call in db.query.call_args_list:
        statement = call.args[0]
        assert "asset_id = {scope_asset:String}" in statement and "timestamp < {scope_end:" in statement
        assert "src_ip = {scope_source:String}" in statement and "dest_ip = {scope_host:String}" in statement
        assert "{audit_prefix:String}" in statement
        assert (" AND src_ip = {scope_source:String}" in statement) == direct
        assert call.kwargs["parameters"]["audit_prefix"] == '{"object_audit_v1":'
        assert s.source not in statement and s.asset not in statement
        assert call.kwargs["parameters"]["scope_source"] == s.source
