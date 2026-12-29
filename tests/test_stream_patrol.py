"""验证独立于告警的定时抽查、查询证据核对、任务去重和告警隔离。"""

import json
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from scripts.ops import patrol_queue as queue
from scripts.ops import stream_patrol as patrol
from scripts.ops import stream_response, stream_watch

ASSET = "web-prod-01"


def row(i, source="127.0.0.7", **fields):
    return {
        "asset_id": ASSET, "src_ip": source, "log_id": f"LOG-20261221-{i:04}",
        "timestamp": (datetime.now(UTC) - timedelta(seconds=15)).isoformat(),
        "trace_id": f"STREAM-{i:024x}", "log_source": "nginx_access",
        "uri_or_target": "/", "action_or_method": "GET", "status_code": 200, **fields,
    }


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    queue.initialize(tmp_path)
    monkeypatch.setenv("SECLOG_STREAM_PATROL_ASSET", ASSET)
    monkeypatch.setattr(stream_watch, "ROOT", tmp_path)
    monkeypatch.setattr(stream_response, "submit", lambda *_: pytest.fail("普通抽查不得提交动作"))


def _reviewed_visit(root, now, change=None):
    visit = row(8, timestamp=(now - timedelta(seconds=10)).isoformat())
    prior = "INV-STREAM-" + "a" * 18
    original = [row(i)["log_id"] for i in range(1, 6)]
    check = {"passed": True, "recovery": {
        "state": "restored", "ended_at": (now - timedelta(seconds=40)).isoformat(),
        "target": {"at": visit["timestamp"], "status": 200}, "control": {"status": 200, "at": visit["timestamp"]},
    }}
    action = {"action_id": "ACT-1", "asset_id": ASSET, "target": visit["src_ip"],
              "action": "rate_limit", "status": "revoked", "post_check": check}
    record = {"case_id": prior, "registry_verified": True, "action": action, "post_check": check,
              "disposition": action, "input": {"case_id": prior, "asset_id": ASSET, "src_ip": visit["src_ip"],
                                               "evidence_log_ids": original}}
    proof = {"case_id": "INV-STREAM-" + "b" * 18, "verified": True, "registry_verified": True,
             "status": "effective", "judgement": "EFFECT_OK", "outside_count": 0, "missing_count": 0,
             "evidence_log_ids": [row(i)["log_id"] for i in range(1, 10)]}
    if change == "unverified":
        proof["verified"] = False
    elif change == "same_case":
        proof["case_id"] = prior
    elif change == "extra":
        proof["evidence_log_ids"].append(row(10)["log_id"])
    elif change == "wrong_order":
        action["action_id"] = "ACT-2"
    elif change == "not_restored":
        check["recovery"]["control"]["status"] = 429
    elif change == "time":
        visit["timestamp"] = (now - timedelta(seconds=1)).isoformat()
    elif change == "other_source":
        visit["src_ip"] = "127.0.0.9"
    elif change == "missing_original":
        proof["evidence_log_ids"][0] = row(10)["log_id"]
    with queue.connect(root) as db:
        db.execute("INSERT INTO investigations VALUES(?,?,?,?,?,?,?,?,?)",
                   (prior, now.timestamp() - 1830, now.timestamp() - 5, action["target"], "Scan", "ACT-1",
                    "needs_review", json.dumps(original), json.dumps(record)))
        if change != "missing":
            db.execute("INSERT INTO effect_checks VALUES(?,?)", (prior, json.dumps(proof)))
    return visit


def test_verified_recovery_does_not_reopen_a_patrol_or_hide_new_evidence(tmp_path):
    now = datetime.now(UTC)
    visit = _reviewed_visit(tmp_path, now)
    patrol.schedule(tmp_path, [visit], set(), now=now)
    assert not queue.active(tmp_path)
    later = {**visit, "log_id": row(10)["log_id"], "trace_id": row(10)["trace_id"]}
    patrol.schedule(tmp_path, [visit, later], set(), now=now)
    job, = queue.active(tmp_path)
    assert json.loads(job["evidence"]) == [later["log_id"]]


@pytest.mark.parametrize("change", ["unverified", "same_case", "extra", "wrong_order", "not_restored",
                                     "time", "other_source", "missing_original", "missing"])
def test_ambiguous_recovery_keeps_patrol(tmp_path, change):
    now = datetime.now(UTC)
    visit = _reviewed_visit(tmp_path, now, change)
    patrol.schedule(tmp_path, [visit], set(), now=now)
    job, = queue.active(tmp_path)
    assert json.loads(job["evidence"]) == [visit["log_id"]]


@pytest.mark.parametrize("extra", [
    {"status_code": 404}, {"user": "staff"}, {"payload_summary": "unresolved"}, {"session_id": "new"},
    {"action_or_method": "POST"}, {"user_agent": "scanner"}, {"capture_id": "other"},
])
def test_recovery_with_other_signals_is_still_sampled(tmp_path, extra):
    now = datetime.now(UTC)
    visit = {**_reviewed_visit(tmp_path, now), **extra}
    patrol.schedule(tmp_path, [visit], set(), now=now)
    assert len(queue.active(tmp_path)) == 1


def test_outage_keeps_sampling_without_replaying_a_source_or_flooding_recovery(tmp_path, monkeypatch):
    rows = [row(i, source=f"192.0.2.{i}") for i in range(1, 5)]
    monkeypatch.setattr(stream_watch, "cases", lambda *args, **kw: [])
    checked, sent = [], []

    def local(seed, records):
        checked.append(seed["src_ip"])
        return {"verified": True, "retrieval": "ok", "evidence_log_ids": seed["evidence_log_ids"]}

    def send(seed, *args, **kw):
        sent.append(seed["case_id"])
        return {"case_id": seed["case_id"], "status": "needs_review", "input": seed, "registry_verified": True}

    monkeypatch.setattr(stream_watch, "_read_only_review", local)
    monkeypatch.setattr(stream_watch, "_run", send)
    with ThreadPoolExecutor(2) as pool:
        scheduler = stream_watch.Scheduler(pool)
        scheduler.ingress = SimpleNamespace(tick=lambda _: False, waiting=True, status="timeout")

        def scan():
            stream_watch.poll(lambda _: "\n".join(map(json.dumps, rows)), {}, tmp_path, scheduler=scheduler)
            for future in scheduler.queued_reviews.values():
                future.result(timeout=5)
            assert not scheduler.running and not sent

        for count in (1, 2, 3, 3):
            scan()
            scan()
            assert len(checked) == len(set(checked)) == len(queue.active(tmp_path)) == count
            with queue.connect(tmp_path) as db:
                assert not db.execute("SELECT 1 FROM notifications").fetchone()
                db.execute("UPDATE investigations SET started=started-601")
        # 断网期间先到的普通抽查，不能抢占刚刚触发的告警或独占两条模型连接。
        alert = row(5, source="192.0.2.50")
        case = "INV-STREAM-" + "c" * 18
        seed = {"case_id": case, "asset_id": ASSET, "src_ip": alert["src_ip"],
                "evidence_log_ids": [alert["log_id"]]}
        queue.register(tmp_path, {"case_id": case, "source": alert["src_ip"], "diagnosis": "unknown"},
                       [alert], job={"phase": "ready", "input": seed, "attempts": 0})
        scheduler.ingress = SimpleNamespace(tick=lambda _: False, waiting=False, status="ok")
        scheduler.platform.require_trial()
        for n in range(4):
            scheduler.dispatch(tmp_path, [*rows, alert], {}, None)
            task, = scheduler.running.values()
            task.result(timeout=4)
            if not n:
                assert sent == [case]
            scheduler.collect(tmp_path)
        assert len(set(sent)) == 4 and not queue.active(tmp_path)


@pytest.mark.parametrize("state", [
    {"phase": "running"}, {"phase": "cooldown"}, {"attempts": 1}, {"local_review": None},
    {"local_review": {"verified": False}}, {"local_review": {"verified": True, "retrieval": "failed"}},
    {"early": {"status": "executed"}}, {"local_review": {"verified": True, "retrieval": "ok", "failures": ["logs"]}},
])
def test_outage_preserves_priority_of_unfinished_work(tmp_path, state):
    patrol.schedule(tmp_path, [row(1)], set())
    previous, = queue.active(tmp_path)
    job = {**json.loads(previous["result"]), "local_review": {"verified": True, "retrieval": "ok"}, **state}
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET result=?,started=started-601", (json.dumps(job),))
    patrol.schedule(tmp_path, [row(2, source="192.0.2.100")], set(), disconnected=True)
    assert len(queue.active(tmp_path)) == 1


def test_requires_explicit_asset_new_data_and_idle_queue(tmp_path, monkeypatch):
    rows = [row(1)]
    monkeypatch.delenv("SECLOG_STREAM_PATROL_ASSET")
    patrol.schedule(tmp_path, rows, set())
    monkeypatch.setenv("SECLOG_STREAM_PATROL_ASSET", ASSET)
    for batch in ([], [row(1, asset_id="other")], [row(2, source=None)],
                  [row(3, timestamp=(datetime.now(UTC) + timedelta(minutes=1)).isoformat())],
                  [row(4, timestamp=(datetime.now(UTC) - timedelta(hours=1)).isoformat())]):
        patrol.schedule(tmp_path, batch, set())
    patrol.schedule(tmp_path, rows, {(ASSET, rows[0]["src_ip"])})
    assert not queue.active(tmp_path)
    queue.register(tmp_path, {"case_id": "other", "source": "unknown", "diagnosis": "Scan"}, rows)
    patrol.schedule(tmp_path, rows, set())
    active, = queue.active(tmp_path)
    assert active["case_id"] == "other"


@pytest.mark.parametrize(("route", "status", "expected"), [
    ("/reports/export?token=private", 200, True), ("/download", 206, True),
    ("/download", 403, False), ("/reports?next=/download", 200, False),
])
def test_export_review_keeps_download_direction_and_checks_authorization(tmp_path, route, status, expected):
    sample = [row(1, uri_or_target=route, status_code=status, bytes_out=6000000), row(2, log_source="auth_log")]
    patrol.schedule(tmp_path, sample, set())
    prompt = json.loads(queue.active(tmp_path)[0]["result"])["input"]["alert_summary"]
    assert ("访客下载" in prompt and "账号权限" in prompt and "主机为源" in prompt) is expected
    assert "private" not in prompt and "6000000" not in prompt


@pytest.mark.parametrize(("change", "expected"), [
    ({}, True), ({"session_id": "different"}, False), ({"user": "different"}, False),
    ({"dest_port": 22}, False), ({"dest_ip": "192.0.2.3"}, False), ({"status_code": 403}, False),
    ({"action_or_method": "POST"}, False), ({"src_ip": "127.0.0.8"}, False),
])
def test_followup_hint_requires_same_web_session(change, expected):
    post = row(3, action_or_method="POST", dest_ip="192.0.2.2", dest_port=443, user="test-user",
               session_id="sample-session")
    follow = dict(post, log_id="other", action_or_method="GET",
                  timestamp=(datetime.fromisoformat(post["timestamp"]) + timedelta(seconds=2)).isoformat())
    follow.update(change)
    note = patrol._session_note([follow, post])
    assert ("还有1条成功 GET" in note) is expected
    assert "test-user" not in note and "sample-session" not in note
    assert not patrol._session_note([post, {**follow, "timestamp": post["timestamp"]}])


def test_get_burst_counts_paths_without_disclosing_request_values(tmp_path):
    rows = [row(i, uri_or_target=path) for i, path in enumerate(
        ["/", "/app", "/app/", "/app?private=1", "/private", "/"], 1
    )]
    patrol.schedule(tmp_path, rows, set())
    seed = json.loads(queue.active(tmp_path)[0]["result"])["input"]
    prompt = seed["alert_summary"]
    assert "6次 GET" in prompt and "3条路径" in prompt and "insufficient_evidence" in prompt
    assert "private" not in prompt and "attacker_ip" in prompt and seed["subject_only"]


@pytest.mark.parametrize("change", [
    {"status_code": 404}, {"action_or_method": "POST"}, {"payload_summary": "sensitive"},
    {"log_source": "zeek_http"}, {"uri_or_target": "/?debug=1"},
])
def test_get_burst_does_not_hide_other_signals(tmp_path, change):
    rows = [row(1), row(2, **{"uri_or_target": "/app", **change})]
    patrol.schedule(tmp_path, rows, set())
    job, = queue.active(tmp_path)
    assert "多路径成功访问" not in job["result"] and "sensitive" not in job["result"]


def test_mixed_patrol_binds_report_to_sampled_source_even_for_normal_activity(tmp_path):
    patrol.schedule(tmp_path, [row(1), row(2, log_source="zeek_conn", action_or_method="TCP")], set())
    seed = json.loads(queue.active(tmp_path)[0]["result"])["input"]
    prompt = seed["alert_summary"]
    assert seed["subject_only"] and prompt.count("attacker_ip") == 1
    assert "正常或证据不足" in prompt and "原样填写输入的 src_ip" in prompt
    assert prompt.index("query_logs") < prompt.index("get_context") < prompt.index("evidence_log_ids")
    assert "实际查回" in prompt and "只输出一份完整结果" in prompt
    assert "多路径成功访问" not in prompt


def test_single_homepage_patrol_preserves_history_and_requires_complete_results(tmp_path):
    record = row(1)
    patrol.schedule(tmp_path, [record], set())
    seed = json.loads(queue.active(tmp_path)[0]["result"])["input"]
    assert "覆盖全部日志源" in seed["alert_summary"] and "结果截断时继续调查" in seed["alert_summary"]
    assert seed["evidence_log_ids"] == [record["log_id"]] and seed["subject_only"]
    observed = datetime.fromisoformat(record["timestamp"]).replace(microsecond=0)
    assert datetime.fromisoformat(seed["time_start"]) == observed - timedelta(minutes=15)


@pytest.mark.parametrize("fields", [
    {"log_source": "zeek_http"}, {"uri_or_target": "/account"}, {"uri_or_target": "/?query=test"},
    {"status_code": 403}, {"action_or_method": "POST"}, {"user_agent": "scanner"}, {"user": "member"},
    {"session_id": "session"}, {"payload_summary": "signal"}, {"capture_id": "a" * 64}, {},
])
def test_other_samples_do_not_request_shorter_query_sequence(tmp_path, fields):
    patrol.schedule(tmp_path, [row(1, **fields)] if fields else [row(1), row(2)], set())
    seed = json.loads(queue.active(tmp_path)[0]["result"])["input"]
    assert "覆盖全部日志源" not in seed["alert_summary"]


def icon(**fields):
    return row(1, **{"uri_or_target": "/favicon.ico", "dest_ip": "10.0.0.15", "dest_port": 8080,
                     "bytes_out": 657, **fields})


@pytest.mark.parametrize("fields", [
    {"uri_or_target": "/favicon.ico?test"}, {"log_source": "zeek_http"}, {"status_code": 403},
    {"status_code": 404}, {"status_code": 500}, {"action_or_method": "POST"}, {"user_agent": "scanner"},
    {"session_id": "session"}, {"user": "member"}, {"payload_summary": "signal"}, {"capture_id": "a" * 64},
    {"dest_ip": "10.0.0.20"}, {"dest_port": 0}, {"bytes_out": 65537}, {"attack_stage_hint": "Scan"}, {},
])
def test_icon_prompt_requires_one_plain_request(tmp_path, fields):
    rows = [icon(**fields)] if fields else [icon(), row(2, log_source="auth_log", status_code=401)]
    patrol.schedule(tmp_path, rows, set())
    seed = json.loads(queue.active(tmp_path)[0]["result"])["input"]
    assert "single_icon" not in seed and "图标路径" not in seed["alert_summary"]


@pytest.mark.parametrize("change", ["unchanged", "path", "failures", "changed", "missing", "error", "offline", "risk"])
def test_icon_clear_requires_independent_readback(tmp_path, monkeypatch, change):
    sample = icon()
    patrol.schedule(tmp_path, [sample], set())
    seed = json.loads(queue.active(tmp_path)[0]["result"])["input"]
    assert seed["single_icon"] and "继续取证" in seed["alert_summary"]

    def invoke(request, config):
        assert "single_icon" not in request
        return {"status": "sent", "result": {
            "case_id": seed["case_id"], "is_malicious": False, "attack_type": "none",
            "risk_level": "MEDIUM" if change == "risk" else "LOW", "attacker_ip": seed["src_ip"],
            "victim_asset": ASSET, "recommended_action": "none", "requires_human_approval": False,
            "evidence_log_ids": seed["evidence_log_ids"], "attack_chain_summary": "访问站点图标。", "unknown_items": "无。",
        }}

    def query(sql):
        assert "facts.timestamp" in sql and "log_source =" not in sql
        records = [sample]
        if change == "path":
            records.append(row(2, timestamp=sample["timestamp"], uri_or_target="/account"))
        elif change == "failures":
            records.extend(row(i, timestamp=sample["timestamp"], log_source="auth_log", status_code=401)
                           for i in range(2, 7))
        elif change == "changed":
            records = [{**sample, "trace_id": row(2)["trace_id"]}]
        elif change == "missing":
            return ""
        elif change == "error":
            raise OSError
        return "\n".join(map(json.dumps, records))

    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", invoke)
    monkeypatch.setattr(stream_response, "call_api", lambda *_: {"verified": True})
    record = stream_watch._run(seed, [sample], {}, tmp_path, None, query=None if change == "offline" else query)
    assert record["registry_verified"] and record["result"]["attack_type"] == "none"
    if change == "unchanged":
        assert record["status"] == "patrol_clear"
    else:
        assert record["status"] == "needs_review" and record["error"] == "icon_read_unverified"
        assert record["diagnosis"] == "insufficient_evidence" and not record.get("candidate")


def test_site_patrol_keeps_history_and_excludes_later_arrivals(tmp_path):
    last = datetime.now(UTC).replace(microsecond=0) - timedelta(seconds=20)
    first = last - timedelta(minutes=2)
    sample = [row(1, timestamp=last.isoformat()), row(2, timestamp=first.isoformat())]
    patrol.schedule(tmp_path, sample, set())
    seed = json.loads(queue.active(tmp_path)[0]["result"])["input"]
    assert datetime.fromisoformat(seed["time_start"]) == first - timedelta(minutes=15)
    assert seed["subject_only"] is True
    assert datetime.fromisoformat(seed["time_end"]) == last + timedelta(seconds=1)
    subsequent = row(3, timestamp=seed["time_end"])
    verdict = {"evidence_log_ids": [subsequent["log_id"]]}
    assert not stream_watch._supplement(seed, sample, verdict, lambda _: json.dumps(subsequent))


@pytest.mark.parametrize(("change", "expected"), [
    ({"evidence_log_ids": []}, "missing_trigger"),
    ({"evidence_log_ids": ["outside"]}, "outside_snapshot"),
    ({"attacker_ip": "192.0.2.8"}, "patrol_source_mismatch"),
    ({"victim_asset": "other"}, "asset_mismatch"),
    ({"victim_asset": "unknown", "attacker_ip": "unknown", "attack_type": "insufficient_evidence",
      "is_malicious": False, "recommended_action": "none", "evidence_log_ids": []}, "empty_platform_result"),
    ({"victim_asset": "unknown", "attacker_ip": "unknown", "attack_type": "insufficient_evidence",
      "is_malicious": False, "recommended_action": "none"}, "asset_mismatch"),
    ({"case_id": "other"}, "case_mismatch"),
])
def test_patrol_gap_does_not_retain_unverified_response(change, expected):
    seed = {"patrol": True, "src_ip": "192.0.2.1", "asset_id": ASSET, "case_id": "original",
            "evidence_log_ids": ["anchor"]}
    result = {"attacker_ip": seed["src_ip"], "victim_asset": ASSET, "case_id": seed["case_id"],
              "evidence_log_ids": ["anchor"], **change}
    assert stream_watch._evidence_gap(seed, result, ["anchor"], True) == expected


def test_selects_multiple_log_sources_without_exporting_raw_values(tmp_path):
    rows = [row(i, raw_log="sensitive", user="account", attack_stage_hint="truth") for i in range(1, 19)]
    rows += [row(19, log_source="zeek_http"), row(20, "127.0.0.6", status_code=404)]
    patrol.schedule(tmp_path, rows, set())
    job, = queue.active(tmp_path)
    seed = json.loads(job["result"])["input"]
    assert seed["patrol"] and seed["run_mode"] == "evaluation"
    assert seed["subject_only"] is True
    assert len(seed["evidence_log_ids"]) == 12 and rows[-2]["log_id"] in seed["evidence_log_ids"]
    assert rows[-1]["log_id"] not in seed["evidence_log_ids"]
    assert not any(value in job["result"] for value in ("sensitive", "truth", "account"))


@pytest.mark.parametrize("other,margin", [("a" * 64, 1), ("b" * 64, 900), ("", 900)])
def test_capture_scope_only_applies_to_one_recording(tmp_path, other, margin):
    start = datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=2)
    end = start + timedelta(seconds=20)
    rows = [
        row(1, log_source="zeek_conn", capture_id=other, timestamp=start.isoformat()),
        row(2, log_source="zeek_dns", capture_id="a" * 64, timestamp=end.isoformat()),
    ]
    patrol.schedule(tmp_path, rows, set())
    job, = queue.active(tmp_path)
    seed = json.loads(job["result"])["input"]
    assert "zeek_dns" in seed["alert_summary"]
    assert ("capture_log_id" in seed["alert_summary"]) == (margin == 1)
    assert datetime.fromisoformat(seed["time_start"]) == start - timedelta(seconds=margin)
    assert datetime.fromisoformat(seed["time_end"]) == end + timedelta(seconds=margin)


@pytest.mark.parametrize("result", ["clear", "unregistered", "foreign", "malicious"])
def test_poll_without_alert_checks_queries_and_persists_budget(tmp_path, monkeypatch, result):
    rows = [row(1), row(2, "127.0.0.6")]
    seeds = []
    calls = []

    def invoke(seed, config):
        seeds.append(seed)
        ids = [r["log_id"] for r in rows] if result == "foreign" else seed["evidence_log_ids"]
        return {"status": "sent", "result": {
            "case_id": seed["case_id"], "is_malicious": result == "malicious",
            "attack_type": "Scan" if result == "malicious" else "none", "risk_level": "LOW",
            "attacker_ip": seed["src_ip"], "victim_asset": ASSET,
            "recommended_action": "rate_limit" if result == "malicious" else "none",
            "requires_human_approval": False, "evidence_log_ids": ids,
            "attack_chain_summary": "按来源核对访问记录。", "unknown_items": "无。",
        }}

    def verify(tool, args):
        assert tool == "verify_results"
        calls.append(args["case_id"])
        return {"verified": result != "unregistered"}

    if result == "malicious":
        monkeypatch.setattr(stream_response, "submit", lambda *_: {"status": "requires_review"})
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *_a, **_kw: [])
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", invoke)
    monkeypatch.setattr(stream_response, "call_api", verify)
    with ThreadPoolExecutor(max_workers=2) as pool:
        scheduler = stream_watch.Scheduler(pool)
        stream_watch.poll(lambda _: "\n".join(map(json.dumps, rows)), {}, tmp_path, scheduler=scheduler)
        wait(list(scheduler.running.values()))
        scheduler.collect(tmp_path)
    seed, = seeds
    assert len(calls) == int(result != "foreign")
    record = json.loads((tmp_path / (seed["case_id"] + ".json")).read_text(encoding="utf-8"))
    assert record["registry_verified"] == (result in {"clear", "malicious"})
    assert record["status"] == ("patrol_clear" if result == "clear" else "needs_review")
    with queue.connect(tmp_path) as db:
        events = [r[0] for r in db.execute("SELECT event FROM notifications")]
    assert events == ([] if result == "clear" else ["needs_review"])
    stream_watch.recover(tmp_path)
    now = datetime.now(UTC)
    patrol.schedule(tmp_path, rows, set(), now=now + timedelta(seconds=580))
    assert not queue.active(tmp_path)
    patrol.schedule(tmp_path, rows, set(), now=now + timedelta(seconds=620))
    next_job, = queue.active(tmp_path)
    assert next_job["source"] != seed["src_ip"]
