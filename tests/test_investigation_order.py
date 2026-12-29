"""验证首查排序、脱敏地址关联、排队时限，以及独立实验的输入与引用隔离。"""

import json
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import investigation_order as priority
from scripts.ops import route_review, stream_watch
from scripts.ops.stream_response import restriction


def log(i, **values):
    return {
        "log_id": f"LOG-20261222-{i:04d}", "timestamp": (datetime(2026, 12, 22, tzinfo=UTC)
                                                        + timedelta(seconds=i)).isoformat(),
        "asset_id": "web-prod-01", "src_ip": "10.0.0.15", "dest_ip": "10.0.0.30",
        "log_source": "zeek_conn", "action_or_method": "tcp", "status_code": None,
        "payload_summary": "conn_state=S0", "dest_port": 1000 + i, **values,
    }


def candidate(rows, name):
    seed = stream_watch.watch.investigation_input({
        "case_id": name, "attacker_ip": rows[0]["src_ip"], "victim_asset": rows[0]["asset_id"],
        "evidence_log_ids": [r["log_id"] for r in rows],
    }, rows)
    return seed, rows


def _login_web(i, **values):
    row = log(i, src_ip="192.0.2.46", dest_ip="10.0.0.15", dest_port=443, log_source="nginx_access",
              action_or_method="POST", user="fixture", uri_or_target="/admin/login.php", status_code=401,
              payload_summary=None)
    return {**row, **values}


def test_threshold_login_includes_original_requests_and_never_offers_automatic_rate(monkeypatch):
    rows = [_login_web(i) for i in range(1, 6)]
    ids = [r["log_id"] for r in rows]
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *_a, **_kw: [
        {"src_ip": rows[0]["src_ip"], "related_event_ids": ids[-1:], "attack_type": "brute_force",
         "risk_level": "high", "rule_hits": ["集中登录失败"]},
    ])
    registry = {"web-prod-01": "10.0.0.15"}
    (seed, _, lead), = priority.rank(stream_watch.cases(rows), registry)
    assert lead == "failed_logins" and set(seed["evidence_log_ids"]) == set(ids)
    note = seed["alert_summary"]
    assert "5 次 POST" in note and "block_ip_short_term" in note and "requires_human_approval=true" in note
    assert "rate_limit" not in note and "fixture" not in note and "login.php" not in note
    assert not priority._response_note(seed, rows, lead, "10.0.0.16")
    monkeypatch.setattr(priority.response_executor, "recommendation_restriction", lambda *a, **kw: "blocked")
    assert not priority._response_note(seed, rows, lead, "10.0.0.15")


@pytest.mark.parametrize("change", [
    {"src_ip": "192.0.2.7"}, {"asset_id": "other"}, {"user": "another"}, {"session_id": "other"},
    {"dest_ip": "10.0.0.17"}, {"dest_port": 8080}, {"uri_or_target": "/login"}, {"uri_or_target": "/private"},
    {"status_code": 200}, {"action_or_method": "GET"}, {"log_id": "LOG-20261222-0002"},
    {"timestamp": "2026-12-21T23:54:00+00:00"}, {"timestamp": "2026-12-22T00:00:06+00:00"},
])
def test_web_login_window_does_not_mix_other_identities_or_later_visits(change):
    rows = [_login_web(i) for i in range(1, 6)]
    rows[0].update(change)
    assert not priority.evidence.authentication_evidence(rows, [rows[-1]["log_id"]])


@pytest.mark.parametrize("path,method", [
    ("/private", "POST"), ("/private?next=/login", "POST"), ("/api/profile", "GET"), ("/login", "GET"),
])
def test_unauthorized_resource_requests_do_not_support_brute_force(path, method):
    rows = [_login_web(i, uri_or_target=path, action_or_method=method) for i in range(8)]
    verdict = {"evidence_log_ids": [r["log_id"] for r in rows], "attack_type": "Brute_Force", "is_malicious": True,
               "victim_asset": rows[0]["asset_id"], "attacker_ip": rows[0]["src_ip"]}
    reason, timeline = priority.evidence.review(verdict, rows)
    assert reason == "unconfirmed_auth_pattern" and not timeline["stages"]
    assert not priority.evidence.web_login_window(rows, verdict["evidence_log_ids"])


def test_web_only_alerts_do_not_pool_protected_sources_or_reuse_mixed_receipts():
    protected = [_login_web(i, src_ip="8.8.8.0") for i in range(5)]
    assert not priority.evidence.web_login_window(protected, [protected[-1]["log_id"]])
    rows = [_login_web(i) for i in range(5)]
    rows.append(_login_web(7, log_source="auth_log", action_or_method="login_success", status_code=None))
    assert not priority.evidence.authentication_evidence(rows, [rows[4]["log_id"]])


@pytest.mark.parametrize("change", [
    {}, {"uri_or_target": "/account"}, {"dest_port": 8080}, {"user": "missing"},
    {"src_ip": "192.0.2.77"}, {"timestamp": "2026-12-22T00:00:59+00:00"}, {"log_id": "LOG-20261222-0002"},
])
def test_mixed_login_services_require_two_independent_windows(change):
    web = [_login_web(i, user=f"member-{i}") for i in range(1, 7)]
    auth = [dict(r, log_source="auth_log", action_or_method="login_failure", status_code=None, uri_or_target="sshd",
                 dest_ip="10.0.0.22", dest_port=22, log_id=f"auth-{i}") for i, r in enumerate(web)]
    triggers = {r["log_id"] for r in auth} | {web[-1]["log_id"]}
    web[0].update(change)
    rows = web + auth
    actual = priority.evidence.authentication_evidence(rows, triggers)
    assert {r["log_id"] for r in auth} <= actual
    if change:
        assert not actual.intersection(r["log_id"] for r in web)
        return
    assert len(actual) == 12
    seed, _ = candidate(rows, "mixed")
    note = priority._response_note(seed, rows, "failed_logins", web[0]["dest_ip"])
    assert "本站有 6 条" in note and "另一服务有 6 条" in note and "不适用自动限速" in note
    assert not priority.evidence.separate_login_posts(rows, actual, [r["log_id"] for r in auth])


def test_followup_on_same_endpoint_beats_traffic_volume(monkeypatch):
    rows = [log(i) for i in range(4)] + [
        log(i, asset_id="db-core-01", dest_ip="db-core-01", dest_port=1002,
            log_source="auth_log", user=f"member{i}", action_or_method="login_failure") for i in range(5, 8)
    ]
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *_a, **_kw: [])
    first, new, why, total = route_review.select(rows[::-1])
    assert (why, total) == ("followup_login", 2)
    assert first["asset_id"] == "web-prod-01" and new["asset_id"] == "db-core-01"
    assert {**first, "asset_id": "db-core-01"} == new
    assert not any(word in str(new) for word in ("member", "LOG-", "login_failure", "REPLAY", "followup_login"))
    assert route_review.select([{**r, "dest_port": 2000} if "user" in r else r for r in rows])[2] != "followup_login"
    assert route_review.select([*rows[:4], *[{**r, "src_ip": "10.0.0.44"} for r in rows[4:]]])[2] != "followup_login"


def test_shared_subnet_cannot_supply_file_access():
    sent = log(1, src_ip="8.8.8.8", dest_port=443, log_source="nginx_access", action_or_method="POST",
               status_code=201, payload_summary="filename=example.jsp", uri_or_target="/submit")
    visit = log(2, src_ip="8.8.8.8", dest_port=443, log_source="nginx_access", action_or_method="GET",
                status_code=200, uri_or_target="/uploads/example.jsp")
    seed, records = candidate([sent, visit], "file")
    assert seed["src_ip"] == "8.8.8.0"
    assert priority.rank([(seed, records)], {})[0][2] == "same_file_accessed"
    assert priority.rank([(seed, [sent, {**visit, "dest_port": 8443}])], {})[0][2] == "activity"
    assert priority.rank([(seed, [sent, {**visit, "src_ip": "8.8.8.9"}])], {})[0][2] == "activity"
    assert priority.rank([(seed, [sent])], {})[0][2] != "same_file_accessed"


def test_time_credit_is_bounded():
    old = {"started": 20.0, "result": "{}"}
    new = {"started": 50.0, "result": '{"lead":"followup_login"}'}
    assert priority.queue_order(new) < priority.queue_order(old)
    assert priority.queue_order({**new, "started": 80.0}) > priority.queue_order(old)
    assert priority.queue_order({**old, "result": '{"lead":"unknown"}'}) == priority.queue_order(old)


def test_dispatch_picks_urgent_work_without_dropping_earlier_jobs(tmp_path, monkeypatch):
    queue = stream_watch.queue
    queue.initialize(tmp_path)
    rows = [log(i) for i in range(3)]
    calls = []

    def invoke(seed, config):
        assert "lead" not in seed
        calls.append(seed["case_id"])
        return {"status": "failed", "error": "TimeoutError"}

    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", invoke)
    monkeypatch.setattr(stream_watch, "_read_only_review", lambda *_: {"verified": False})
    for i, reason in enumerate(("activity", "response_only", "same_file_accessed")):
        key = f"INV-STREAM-{i:018x}"
        seed, batch = candidate([rows[i]], key)
        queue.register(tmp_path, {"case_id": key, "source": seed["src_ip"], "diagnosis": "unknown"},
                       batch, job={"phase": "ready", "attempts": 0, "input": seed, "lead": reason})
    with ThreadPoolExecutor(max_workers=2) as pool:
        scheduler = stream_watch.Scheduler(pool)
        scheduler.dispatch(tmp_path, rows, {}, None)
        assert [int(k[-1]) for k in scheduler.running] == [2, 1]
        wait(list(scheduler.running.values()) + list(scheduler.queued_reviews.values()))
        scheduler.collect(tmp_path)
        scheduler.dispatch(tmp_path, rows, {}, None)
        wait(list(scheduler.running.values()))
        scheduler.collect(tmp_path)
    assert not queue.active(tmp_path)
    assert sorted(int(k[-1]) for k in calls) == [0, 1, 2]
    assert json.loads((tmp_path / (calls[-1] + ".json")).read_text(encoding="utf-8"))["lead"] == "activity"


@pytest.mark.parametrize("same_service", [True, False])
def test_database_alert_cannot_submit_unsupported_action(tmp_path, monkeypatch, same_service):
    # 同一服务的六次失败能支持类型判断。每个端口各一次仅保留异常线索，两种情况均禁止封禁。
    rows = [log(i, log_source="auth_log", action_or_method="login_failure", dest_port=3306 if same_service else 1000 + i,
                user="reader", asset_id="db-core-01", src_ip="192.0.2.45") for i in range(6)]
    seed, _ = candidate(rows, "INV-STREAM-" + "f" * 18)
    result = {
        "case_id": seed["case_id"], "is_malicious": True, "risk_level": "HIGH", "attack_type": "Brute_Force",
        "attacker_ip": seed["src_ip"], "victim_asset": "db-core-01", "recommended_action": "block_ip_short_term",
        "requires_human_approval": True, "evidence_log_ids": seed["evidence_log_ids"],
        "unknown_items": "是否取得访问权限仍待核查。", "attack_chain_summary": "同源出现连续认证失败。",
    }
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": result})
    monkeypatch.setattr(stream_watch.stream_response, "call_api", lambda *_: {"verified": True})
    monkeypatch.setattr(stream_watch.stream_response, "submit", lambda *_: pytest.fail("禁止越权提交"))
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: "pending-only")
    stream_watch.queue.initialize(tmp_path)
    record = stream_watch._run(seed, rows, {}, tmp_path, None)
    assert record["result"] == result
    assert record["policy_restriction"] == "target_type_not_allowed"
    assert record["status"] == "needs_review"
    if same_service:
        assert record["diagnosis"] == "Brute_Force"
        assert record["disposition"] == {"status": "blocked_by_policy", "action": "none"}
    else:
        assert record["diagnosis"] == "insufficient_evidence" and record["error"] == "unconfirmed_auth_pattern"
        assert record["disposition"] == {"status": "manual_only"}
        assert not any(record.get(k) for k in ("approval_id", "action", "candidate"))


def test_highest_priority_does_not_remove_other_alerts():
    first = candidate([log(i) for i in range(5)], "first")
    second = candidate([log(10, log_source="nginx_access", status_code=200)], "second")
    ranked = priority.rank([second, first], {})
    assert [seed["case_id"] for seed, _, _ in ranked] == ["first", "second"]
    assert ranked[0][2] == "distinct_probes"
    assert first[0]["evidence_log_ids"] == [r["log_id"] for r in first[1]]


def test_duplicate_evidence_is_rejected():
    with pytest.raises(ValueError, match="重号"):
        route_review.select([log(1), log(1)])


def test_only_confirmed_web_probe_groups_receive_the_citation_note():
    web = [log(n, src_ip="192.0.2.44", dest_ip="10.0.0.15", dest_port=443, log_source="nginx_access",
               action_or_method="GET", uri_or_target=f"/fixture/{n}", payload_summary=None, status_code=404)
           for n in range(5)]
    first = candidate(web, "web")
    job, = priority.rank([first], {})
    assert job[2] == "distinct_probes"
    assert job[0]["alert_summary"].count("至少5个不同路径") == 1
    assert "source_limits" in job[0]["alert_summary"] and "rate_limit" in job[0]["alert_summary"]
    assert "已有30秒内5条不同404路径" in job[0]["alert_summary"]
    assert "空列表表示地址预检未发现禁令" in job[0]["alert_summary"]
    mixed = [*web[:-1], dict(web[-1], status_code=403)]
    guarded, = priority.rank([candidate(mixed, "mixed")], {})
    assert guarded[2] == "distinct_probes" and "未满足30秒" in guarded[0]["alert_summary"]
    for change in ({"log_source": "zeek_http"}, {"user": "different"}, {"dest_port": 8443},
                   {"uri_or_target": "/fixture/2?other=1"}, {"session_id": "different"}):
        assert "未满足30秒" in priority._rate_window_note([*web[:-1], dict(web[-1], **change)])
    assert "至少5个不同路径" not in first[0]["alert_summary"]
    assert priority.rank([job[:2]], {})[0][0] == job[0]
    for control in (web[:4], [dict(r, uri_or_target="/repeat") for r in web],
                    [*web[:4], dict(web[4], status_code=200)], [log(n) for n in range(5)]):
        seed, = priority.rank([candidate(control, "control")], {})
        assert "至少5个不同路径" not in seed[0]["alert_summary"]


@pytest.mark.parametrize(("reason", "note"), [
    ("same_file_accessed", "同名脚本回访"), ("response_only", "block_ip_short_term"),
    ("failed_logins", "目标地址不同"),
])
def test_action_hints_keep_service_and_source_constraints(reason, note):
    host = "10.0.0.15"
    web = log(1, src_ip="192.0.2.46", dest_ip=host, log_source="nginx_access", status_code=401,
              user="private-user", uri_or_target="/login?token=private")
    auth = log(2, src_ip=web["src_ip"], dest_ip="10.0.0.35", dest_port=22,
               log_source="auth_log", action_or_method="login_failure")
    rows = [web, auth]
    seed, _ = candidate(rows, "fixture")
    message = priority._response_note(seed, rows, reason, host)
    assert note in message and "private" not in message
    assert all(r["log_id"] not in message and r["dest_ip"] not in message for r in rows)
    for change in ("network_support", "profile_only", "related_asset_count"):
        assert not priority._response_note({**seed, change: True}, rows, reason, host)
    assert not priority._response_note(seed, rows, reason, "10.0.0.90")
    assert not priority._response_note(seed, [dict(r, src_ip="10.0.0.77") for r in rows], reason, host)
    assert not priority._response_note(seed, rows, "activity", host)


@pytest.mark.parametrize("code", [403, 404])
@pytest.mark.parametrize("signal", ["上级目录或系统文件引用", "SQL 语句结构", "浏览器脚本或事件属性", "服务端脚本结构"])
def test_denied_web_request_note_requires_confirmed_structure_and_eligible_asset(signal, code, monkeypatch):
    host = "10.0.0.15"
    event = log(1, src_ip="192.0.2.46", dest_ip=host, dest_port=443, log_source="nginx_access",
                action_or_method="POST", status_code=code, uri_or_target="/catalog", trace_id="STREAM-" + "b"*24,
                payload_summary=json.dumps({"web_v1": {"正文": [signal], "结构": [signal]}}, separators=(",", ":")))
    seed, rows = candidate([event], "test")
    note = priority._response_note(seed, rows, "activity", host)
    assert "block_ip_short_term" in note and "requires_human_approval=true" in note
    assert "不适用 rate_limit" in note and "填 none" in note
    assert event["log_id"] not in note and event["src_ip"] not in note
    for change in ({"status_code": 500}, {"status_code": 200}, {"dest_port": None}, {"dest_port": 70000},
                   {"src_ip": "10.0.0.77"}, {"src_ip": "172.17.0.1"}, {"log_source": "zeek_http"},
                   {"payload_summary": None}, {"payload_summary": json.dumps({"web_v1": {"正文": [signal]}})}):
        assert not priority._response_note(seed, [{**event, **change}], "activity", host)
    for key in ("patrol", "network_support", "profile_only", "related_asset_count", "export_followup"):
        assert not priority._response_note({**seed, key: True}, rows, "activity", host)
    monkeypatch.setattr(priority, "_address_limits", lambda *_: None)
    assert not priority._response_note(seed, rows, "activity", host)


@pytest.mark.parametrize("change", [{"dest_port": 80}, {"user": "other"}, {"session_id": "other"},
                                     {"dest_ip": "10.0.0.30"}, {"log_id": "unknown"}])
def test_denied_web_request_does_not_join_different_visitors_or_incomplete_queries(change):
    event = log(1, src_ip="192.0.2.46", dest_ip="10.0.0.15", dest_port=443, log_source="nginx_access",
                action_or_method="GET", status_code=403, uri_or_target="/catalog", trace_id="STREAM-" + "b"*24,
                payload_summary=json.dumps({"web_v1": {"参数": ["SQL 语句结构"], "结构": ["SQL 语句结构"]}},
                                           separators=(",", ":")))
    other = {**event, "log_id": log(2)["log_id"]}
    seed, rows = candidate([event, other], "test")
    assert priority._response_note(seed, rows, "activity", event["dest_ip"])
    assert not priority._response_note(seed, [event, {**other, **change}], "activity", event["dest_ip"])


def test_denied_request_guidance_preserves_queue_order_and_payload(monkeypatch):
    marker = "上级目录或系统文件引用"
    visit = log(0, src_ip="192.0.2.46", dest_ip="10.0.0.15", dest_port=443, log_source="nginx_access",
                action_or_method="GET", status_code=403, uri_or_target="/reports", trace_id="STREAM-" + "1" * 24,
                payload_summary=json.dumps({"web_v1": {"参数": [marker], "结构": [marker]}}, separators=(",", ":")))
    seed, rows = candidate([visit], "fixture")
    original = json.dumps([seed, rows])
    registry = {visit["asset_id"]: visit["dest_ip"]}
    (updated, _, reason), = priority.rank([(seed, rows)], registry)
    assert reason == "activity" and "block_ip_short_term" in updated["alert_summary"]
    assert {**updated, "alert_summary": seed["alert_summary"]} == seed
    assert json.dumps([seed, rows]) == original
    assert priority.rank([(updated, rows)], registry)[0][0] == updated
    monkeypatch.setattr(priority.response_executor, "recommendation_restriction", lambda *a, **kw: "policy_unavailable")
    assert priority.rank([(seed, rows)], registry)[0][0] == seed


def test_denied_request_note_counts_paths_without_query_values():
    marker = "上级目录或系统文件引用"
    summary = json.dumps({"web_v1": {"参数": [marker], "结构": [marker]}}, separators=(",", ":"))
    web = [log(i, src_ip="192.0.2.46", dest_ip="10.0.0.15", dest_port=443, log_source="nginx_access",
               action_or_method="GET", status_code=code, uri_or_target=uri, payload_summary=summary,
               trace_id=f"STREAM-{i:024x}") for i, (code, uri) in enumerate([
                   (403, "/reports?token=private"), (404, "/reports#private"), (404, "/download"),
               ])]
    seed, rows = candidate(web, "test")
    note = priority._response_note(seed, rows, "activity", "10.0.0.15")
    assert "涉及 2 条路径" in note and "5 分钟内至少 5 条" in note
    assert not any(value in note for value in ("private", "/reports", "/download"))
    seed["evidence_log_ids"].append(web[0]["log_id"])
    assert not priority._response_note(seed, rows, "activity", "10.0.0.15")


def test_missing_port_keeps_scan_evidence_without_counting_it_for_rate_limit():
    web = [log(i, src_ip="192.0.2.46", dest_ip="10.0.0.15", dest_port=None, log_source="nginx_access",
               action_or_method="GET", status_code=404, uri_or_target=f"/fictional/{i}") for i in range(5)]
    job, = priority.rank([candidate(web, "missing-port")], {})
    seed, rows, lead = job
    assert lead == "distinct_probes" and seed["evidence_log_ids"] == [r["log_id"] for r in rows]
    message = seed["alert_summary"]
    assert "缺少目标端口" in message and "Scan" in message and "recommended_action 填 none" in message
    assert "不再按日志源重查" in message and "首条失败记录" in message
    assert "未满足30秒" not in message and "建议 rate_limit" not in message
    assert priority.rank([job[:2]], {})[0][0] == seed
    assert not priority.rate_probe_windows(web)
    assert not priority.rate_probe_windows([{**r, "dest_port": -1} for r in web])


def test_protected_probe_does_not_receive_a_competing_action_instruction(monkeypatch):
    web = [log(i, src_ip="10.0.0.77", dest_ip="10.0.0.15", dest_port=443, log_source="nginx_access",
               action_or_method="GET", status_code=404, uri_or_target=f"/fictional/{i}") for i in range(5)]
    note = priority._rate_window_note(web)
    assert "保留 Scan" in note and "禁止改用封禁" in note and "建议 rate_limit" not in note
    monkeypatch.setattr(priority, "_address_limits", lambda *_: None)
    assert "交人工核查" in priority._rate_window_note(web)


@pytest.mark.parametrize("change", [{}, {"src_ip": "192.0.2.11"}, {"dest_port": 80},
                                    {"uri_or_target": "/home"}, {"bytes_out": 27}, {"status_code": 403}])
def test_batch_export_guidance_needs_a_related_download(change):
    request = log(0, src_ip="192.0.2.46", dest_ip="10.0.0.15", dest_port=443, log_source="nginx_access",
                  action_or_method="GET", uri_or_target="/catalog", status_code=200, trace_id="STREAM-" + "a"*24,
                  payload_summary=json.dumps({"web_v1": {"参数": ["SQL 语句结构"], "结构": ["SQL 语句结构"]}}))
    later = {**request, "timestamp": log(10)["timestamp"], "log_id": log(10)["log_id"], "bytes_out": 70000,
             "uri_or_target": "/export", "payload_summary": None, **change}
    seed, _ = candidate([request], "test")
    note = priority._response_note(seed, [later, request], "response_only", request["dest_ip"])
    if change.get("src_ip"):
        assert not note  # 混入其他来源时整组不能用于提示
    elif change:
        assert "block_ip_short_term" in note
    else:
        assert not note  # 同源、同服务且达到导出量时沿用平台多源核验规则
    assert request["log_id"] not in note and "/catalog" not in note


def export_events():
    marker = "SQL 语句结构"
    request = log(0, src_ip="192.0.2.46", dest_ip="10.0.0.15", dest_port=443, log_source="nginx_access",
                  action_or_method="GET", uri_or_target="/catalog", status_code=200, trace_id="STREAM-" + "a" * 24,
                  payload_summary=json.dumps({"web_v1": {"参数": [marker], "结构": [marker]}}),
                  user_agent="private-agent", user="private-user", session_id="private-session")
    export = {**request, "timestamp": log(20)["timestamp"], "log_id": log(20)["log_id"],
              "trace_id": "STREAM-" + "b" * 24, "uri_or_target": "/export", "payload_summary": None,
              "bytes_out": 70000}
    return request, export


def rank_export(rows, monkeypatch):
    registry = {"web-prod-01": "10.0.0.15"}
    monkeypatch.setattr(stream_watch.stream_ingest, "asset_registry", lambda: registry)
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *_a, **_kw: [{
        "attack_type": "SQL_Injection", "src_ip": rows[0]["src_ip"], "risk_level": "high",
        "related_event_ids": [rows[0]["log_id"]], "rule_hits": ["异常查询"],
    }])
    monkeypatch.setattr(stream_watch.watch, "is_high_suspicion", lambda _: True)
    (seed, _, reason), = priority.rank(stream_watch.cases(rows), registry)
    assert reason == "response_only"
    return seed


def test_first_export_reopens_review_once_without_new_block_anchor(tmp_path, monkeypatch):
    request, export = export_events()
    before = rank_export([request], monkeypatch)
    assert "block_ip_short_term" in before["alert_summary"]
    current = rank_export([request, export], monkeypatch)
    assert current["export_followup"] and before["case_id"] != current["case_id"]
    assert current["evidence_log_ids"] == before["evidence_log_ids"] == [request["log_id"]]
    assert "70000 字节" in current["alert_summary"] and "block_ip_short_term" not in current["alert_summary"]
    assert "requires_human_approval=true" in current["alert_summary"]
    assert not any(value in str(current) for value in ("private-", export["log_id"], "/export"))
    assert not priority.pending_series(current, [request], "response_only")
    again = {**export, "timestamp": log(80)["timestamp"], "log_id": log(80)["log_id"], "bytes_out": 100000}
    repeated = rank_export([request, again, export], monkeypatch)
    assert repeated["case_id"] == current["case_id"] and "70000 字节" in repeated["alert_summary"]
    queue = stream_watch.queue
    queue.initialize(tmp_path)
    queue.register(tmp_path, {"case_id": before["case_id"], "source": before["src_ip"], "diagnosis": "unknown"},
                   [request], job={"input": before})
    queue.complete(tmp_path, before["case_id"], {
        "case_id": before["case_id"], "input": before, "registry_verified": True, "status": "needs_review",
        "result": {"evidence_log_ids": [request["log_id"], log(7)["log_id"]]},
    })
    assert not stream_watch.covered_by_previous(tmp_path, current)
    assert stream_watch.covered_by_previous(tmp_path, before)


@pytest.mark.parametrize("change", [
    {"src_ip": "192.0.2.88"}, {"dest_ip": "10.0.0.32"}, {"dest_port": 80}, {"user": "another"},
    {"session_id": "different"}, {"asset_id": "other"}, {"log_source": "zeek_http"},
    {"timestamp": log(0)["timestamp"]}, {"timestamp": log(901)["timestamp"]}, {"status_code": 403},
    {"bytes_out": 49999}, {"uri_or_target": "/help?to=/export"},
])
def test_unrelated_download_does_not_start_export_review(change):
    request, export = export_events()
    result = priority.evidence.export_followup(request["asset_id"], request["src_ip"], request["dest_ip"],
                                               [request["log_id"]], [request, {**export, **change}])
    assert result is None


@pytest.mark.parametrize(("extra", "keep"), [
    (["maintenance_window"], False), (["allowlisted_context"], False),
    (["maintenance_window", "allowlisted_context"], False),
    (["maintenance_window", "new_source_then_sensitive_access"], True),
])
def test_mitigation_tags_do_not_promote_export_context_to_another_trigger(monkeypatch, extra, keep):
    request, export = export_events()
    registry = {"web-prod-01": request["dest_ip"]}
    monkeypatch.setattr(stream_watch.stream_ingest, "asset_registry", lambda: registry)
    common = {"src_ip": request["src_ip"], "risk_level": "high", "rule_hits": ["fixture"]}
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *_a, **_kw: [
        {**common, "attack_type": "SQL_Injection", "related_event_ids": [request["log_id"]]},
        {**common, "attack_type": "data_exfiltration", "related_event_ids": [export["log_id"]],
         "reason_codes": ["download_volume_spike", "sensitive_resource_access", *extra]},
    ])
    monkeypatch.setattr(stream_watch.watch, "is_high_suspicion", lambda *_: True)
    (seed, _), = stream_watch.cases([request, export])
    assert seed["export_followup"] and request["log_id"] in seed["evidence_log_ids"]
    assert (export["log_id"] in seed["evidence_log_ids"]) is keep


def test_export_boundary_and_unbound_clients(monkeypatch):
    request, export = export_events()
    for row in (request, export):
        row.update(user=None, session_id=None)
    export["timestamp"] = log(900)["timestamp"]
    seed = rank_export([request, export], monkeypatch)
    assert datetime.fromisoformat(seed["time_end"]) > datetime.fromisoformat(export["timestamp"])
    assert seed["export_followup"] and "导出响应为" not in seed["alert_summary"]
    other = rank_export([request, dict(export, user_agent="other")], monkeypatch)
    assert not other.get("export_followup")
    request, export = export_events()
    monkeypatch.setattr(priority.response_executor, "recommendation_restriction", lambda *_a, **_kw: "protected_asset")
    assert "导出响应为" not in rank_export([request, export], monkeypatch)["alert_summary"]


def test_earlier_export_is_not_a_consequence_of_file_upload():
    request, export = export_events()
    seed, _ = candidate([request], "earlier")
    note = priority._response_note(dict(seed, export_followup=True), [request, export],
                                   "same_file_accessed", request["dest_ip"], records=[request, export])
    assert "同名脚本回访" in note and "导出响应为" not in note


@pytest.mark.parametrize("value", ["-", "unknown", "null", "anonymous", " "])
def test_placeholder_session_cannot_support_long_block_hint(monkeypatch, value):
    request, export = export_events()
    request["session_id"] = export["session_id"] = value
    seed = rank_export([request, export], monkeypatch)
    assert "导出响应为" not in seed["alert_summary"]
    assert "block_ip_short_term" in seed["alert_summary"] and "缺少可核对的账号或会话" in seed["alert_summary"]


def test_no_signal_keeps_same_request_without_inventing_attack(monkeypatch):
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *_a, **_kw: [])
    original, selected, reason, jobs = route_review.select([log(0, attack_stage_hint="secret")])
    assert original == selected and reason == "activity" and jobs == 0
    assert "secret" not in str(selected)


def test_assessment_rejects_case_reuse_and_changed_subject(tmp_path):
    request = {"case_id": "INV-" + "a" * 16, "src_ip": "192.0.2.2", "run_mode": "evaluation"}
    arm = tmp_path / "first"
    arm.mkdir()
    (arm / "example.json").write_text(json.dumps({
        "seed": request, "receipt": {"status": "failed", "error": "TimeoutError"}, "seconds": 240,
    }), encoding="utf-8")
    seen = set()
    result = route_review._review(tmp_path, "first", "example", request, [], {}, seen)
    assert not result["valid"] and result["error"] == "TimeoutError"
    with pytest.raises(ValueError, match="复用"):
        route_review._review(tmp_path, "first", "example", request, [], {}, seen)
    with pytest.raises(ValueError, match="改写"):
        route_review._review(tmp_path, "first", "example", {**request, "src_ip": "192.0.2.5"}, [], {}, set())


def test_score_reads_answers_only_after_all_choices(monkeypatch):
    order = []
    cases = [{"case_id": str(i), "split": "dev"} for i in (1, 2)]

    def frozen(entry, kind):
        order.append(kind)
        if kind == "log":
            return [log(int(entry["case_id"]))]
        return {"case_id": entry["case_id"], "victim_asset": "web-prod-01",
                "is_malicious": False, "evidence_log_ids": []}

    monkeypatch.setattr(route_review.gate, "read_frozen", frozen)
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *a, **kw: [])
    assert route_review.audit(cases)["summary"]["dev"]["total"] == 2
    assert order == ["log", "log", "truth", "truth"]


def test_business_asset_policy_cannot_be_replaced_by_a_model_recommendation():
    result = {"victim_asset": "db-core-01", "attacker_ip": "192.0.2.45", "recommended_action": "block_ip_short_term",
              "requires_human_approval": True, "evidence_log_ids": ["LOG-20261222-1000"]}
    assert restriction(result) == "target_type_not_allowed"
    assert restriction({**result, "victim_asset": "web-prod-01"}) is None
    assert restriction({**result, "victim_asset": "web-prod-01", "requires_human_approval": False}) == "missing_approval"
    assert restriction({**result, "victim_asset": "web-prod-01", "attacker_ip": "10.0.0.15"}) == "protected_asset"
    assert restriction({**result, "recommended_action": "none"}) is None
