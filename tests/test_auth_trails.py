"""核对网络连接与登录失败的时间、端点和授权边界，测试不向任何主机发起登录。"""

import json
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import stream_evidence, stream_watch
from src.ai_engine.behavior_rules import authentication_trails, dns_channels
from src.ai_engine.investigation import InvestigationSession

ASSET = "nas-host-01"
DEST = "10.0.0.20"
REGISTRY = {ASSET: DEST}
START = datetime(2026, 12, 24, tzinfo=UTC)


def event(i, seconds, **changes):
    return {
        "log_id": f"LOG-20261224-{i:04d}", "timestamp": (START + timedelta(seconds=seconds)).isoformat(),
        "asset_id": ASSET, "src_ip": "192.0.2.188", "dest_ip": DEST, "src_port": 31000 + i,
        "dest_port": 22, "log_source": "zeek_conn", "action_or_method": "tcp", "payload_summary": "conn_state=S0",
        "trace_id": f"STREAM-{i:024x}", "status_code": None, "uri_or_target": None, **changes,
    }


def series(interval=2400, count=6):
    rows = []
    for i in range(count):
        rows.append(event(i, 120 + interval * i))
        rows.append(event(20 + i, 122 + interval * i, src_port=31000 + i, user=f"member-{i}",
                          log_source="auth_log", action_or_method="login_failure", dest_ip=ASSET,
                          payload_summary=None, uri_or_target="sshd"))
    return rows


def investigate(rows):
    session = InvestigationSession(case_id="test", tools={})
    session.logs = rows
    session.evidence_ids = [r["log_id"] for r in rows]
    session.findings["context"] = {"asset_context": {"asset_id": ASSET, "ip": DEST, "role": "host"}}
    return session.build_results().model_dump()


@pytest.mark.parametrize("change", [
    "complete", "outside", "unrelated_user", "missing_local", "missing_anchor", "ambiguous_flow",
    "missing_flow", "wrong_order", "different_port", "no_user", "late", "interleaved", "other_host",
    "foreign_asset", "missing_success", "other_service", "shared", "success_only", "uncited_trigger",
])
def test_incomplete_login_citations_need_independent_authentication_results(change, monkeypatch):
    rows = series(interval=20)
    success = event(80, 240, user="member-2", log_source="auth_log", action_or_method="login_success",
                    uri_or_target="sshd", payload_summary=None, dest_ip=ASSET)
    rows.append(success)
    accounts = [r["log_id"] for r in rows if r["log_source"] == "auth_log"]
    seed = {"src_ip": rows[0]["src_ip"], "asset_id": ASSET, "evidence_log_ids": list(accounts),
            "time_start": START.isoformat(), "time_end": (START + timedelta(minutes=15)).isoformat()}
    cited = [r["log_id"] for r in rows if r["log_source"] == "zeek_conn"] + [accounts[0], accounts[-1]]
    verdict = {"attack_type": "Brute_Force", "is_malicious": True, "attacker_ip": seed["src_ip"],
               "victim_asset": ASSET, "evidence_log_ids": cited}
    signal = {"diagnosis": "Brute_Force", "log_ids": list(accounts)}
    if change == "outside":
        seed["time_end"] = success["timestamp"]
    if change == "unrelated_user":
        success["user"] = "someone-else"
    if change == "missing_local":
        signal["log_ids"].remove(accounts[1])
    if change == "missing_anchor":
        cited.remove(accounts[0])
    if change == "ambiguous_flow":
        rows.append(dict(rows[2], log_id="duplicate"))
    if change == "missing_flow":
        cited.remove(rows[2]["log_id"])
    if change == "wrong_order":
        rows[2]["timestamp"] = (START + timedelta(seconds=143)).isoformat()
    if change == "different_port":
        rows[3]["src_port"] = 5000
    if change == "no_user":
        rows[3]["user"] = "unknown"
    if change == "late":
        success["timestamp"] = (START + timedelta(seconds=423)).isoformat()
    if change == "interleaved":
        rows.append(dict(success, log_id="another", timestamp=rows[4]["timestamp"]))
    if change == "other_host":
        rows[2]["dest_ip"] = "10.0.0.21"
    if change == "foreign_asset":
        rows[2]["asset_id"] = "other"
    if change == "missing_success":
        cited.remove(accounts[-1])
    if change == "other_service":
        rows[3]["dest_port"] = 443
    if change == "shared":
        monkeypatch.setenv("SECLOG_SHARED_SOURCES", seed["src_ip"])
    if change == "success_only":
        signal["log_ids"] = [accounts[-1]]
    if change == "uncited_trigger":
        seed["evidence_log_ids"].remove(accounts[2])
    found = stream_evidence.shared_login_sequence(seed, verdict, signal, rows[::-1], REGISTRY)
    assert found == (accounts[1:-1] if change == "complete" else [])


def test_slow_auth_requires_independent_connections(monkeypatch):
    rows = series()
    verdict = investigate(rows[::-1])
    assert verdict["attack_type"] == "Brute_Force" and verdict["victim_asset"] == ASSET
    assert verdict["recommended_action"] == "block_ip_short_term" and verdict["requires_human_approval"]
    assert set(verdict["evidence_log_ids"]) == {r["log_id"] for r in rows}
    assert stream_evidence.review(verdict, rows)[0] is None
    assert stream_evidence.conflict(verdict, rows[1:]) == "unconfirmed_auth_pattern"
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *a, **kw: [])
    (seed, records), = stream_watch.cases(rows[-2:], failures=rows[:-2])
    assert {r["log_id"] for r in records} == set(verdict["evidence_log_ids"]) == set(seed["evidence_log_ids"])
    assert "6条认证失败" in seed["alert_summary"] and "member-" not in seed["alert_summary"]


@pytest.mark.parametrize("change", [
    {"src_port": None}, {"dest_port": 80}, {"dest_ip": "10.0.0.31"}, {"src_ip": "192.0.2.1"},
    {"action_or_method": "udp"}, {"payload_summary": "conn_state=REJ"},
    {"timestamp": START.isoformat()}, {"timestamp": (START + timedelta(seconds=130)).isoformat()},
    {"asset_id": "unknown"},
])
def test_wrong_connection_cannot_fill_gap(change):
    rows = series()
    rows[0].update(change)
    assert not authentication_trails(rows, REGISTRY)


def test_retries_duplicates_and_shared_network_are_not_distinct_visitors():
    rows = series()
    assert not authentication_trails(rows + rows[:1], REGISTRY)
    assert not authentication_trails(rows + [{**rows[0], "log_id": "LOG-20261224-1001"}], REGISTRY)
    assert not authentication_trails([{**r, "src_ip": "8.8.8.0"} for r in rows], REGISTRY)
    assert not authentication_trails([{**r, "user": "same"} for r in rows], REGISTRY)
    assert not authentication_trails(rows, {ASSET: "10.0.0.22"})
    assert not authentication_trails(series(interval=18000), REGISTRY)


@pytest.mark.parametrize("change", [
    "intact", "three", "other_service", "different_host", "missing_port", "non_ssh",
    "web", "success", "different_port", "shared", "slow", "protected", "network",
])
def test_ssh_citation_note_is_limited_to_local_failed_logins(monkeypatch, change):
    priority = stream_watch.investigation_order
    rows = series(interval=80 if change == "slow" else 40, count=3 if change == "three" else 5)
    if change == "different_port":
        rows[1]["dest_port"] = 2222
    if change == "other_service":
        rows[0]["dest_port"] = 443
    if change == "different_host":
        rows[1]["dest_ip"] = "10.0.0.99"
    if change == "missing_port":
        rows[0]["src_port"] = None
    if change == "non_ssh":
        rows[1]["uri_or_target"] = "portal"
    if change == "web":
        rows.append(event(100, 120, log_source="nginx_access", action_or_method="GET"))
    if change == "success":
        rows[-1]["action_or_method"] = "login_success"
    if change == "shared":
        monkeypatch.setenv("SECLOG_SHARED_SOURCES", rows[0]["src_ip"])
    if change == "protected":
        monkeypatch.setattr(priority.response_executor, "recommendation_restriction", lambda *a, **kw: "restricted")
    seed = {"asset_id": ASSET, "src_ip": rows[0]["src_ip"], "network_support": change == "network",
            "evidence_log_ids": [r["log_id"] for r in rows]}
    note = priority._response_note(seed, rows, "failed_logins", DEST)
    if change in {"intact", "three"}:
        assert "逐对" in note and "insufficient_evidence" in note and "requires_human_approval=true" in note
        if change == "three":
            assert "推荐封禁" not in note and "block_ip" not in note and "recommended_action=none" in note
            assert "只计一次" in note
        assert not any(word in note for word in ("member-", "LOG-", "rate_limit"))
    else:
        assert "逐对" not in note


@pytest.mark.parametrize("change", ["intact", "short", "slow", "shared", "unpaired", "two_users"])
def test_single_account_ssh_burst_binds_internal_source(monkeypatch, change):
    rows = series(interval=76 if change == "slow" else 40, count=4 if change == "short" else 5)
    source = "10.75.0.80"
    for row in rows:
        row["src_ip"] = source
        if row["log_source"] == "auth_log":
            row["user"] = "member"
    if change == "shared":
        monkeypatch.setenv("SECLOG_SHARED_SOURCES", source)
    if change == "unpaired":
        rows.pop(0)
    if change == "two_users":
        rows[-1]["user"] = "other"
    if change != "intact":
        assert not authentication_trails(rows, REGISTRY)
        return
    verdict = investigate(rows)
    assert verdict["attack_type"] == "Brute_Force" and verdict["attacker_ip"] == source
    assert set(verdict["evidence_log_ids"]) == {r["log_id"] for r in rows}
    assert stream_evidence.review(verdict, rows)[0] is None
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *a, **kw: [])
    (seed, _), = stream_watch.cases(rows)
    assert set(seed["evidence_log_ids"]) == set(verdict["evidence_log_ids"])
    assert "涉及1个账号" in seed["alert_summary"] and "member" not in seed["alert_summary"]


def test_ssh_burst_before_success_requires_five_accounts_and_their_connections(monkeypatch):
    rows = series(interval=75, count=5)
    assert not authentication_trails(rows[:-2], REGISTRY)
    trail, = authentication_trails(rows[::-1], REGISTRY)
    assert trail["users"] == 5 and not trail["followup_ids"]
    assert trail["flow_ids"] == [r["log_id"] for r in rows[::2]]
    assert trail["failure_ids"] == [r["log_id"] for r in rows[1::2]]
    verdict = investigate(rows)
    assert verdict["attack_type"] == "Brute_Force" and verdict["risk_level"] == "MEDIUM"
    assert verdict["requires_human_approval"] and verdict["recommended_action"] == "block_ip_short_term"
    assert set(verdict["evidence_log_ids"]) == {r["log_id"] for r in rows}
    issue, timeline = stream_evidence.review(verdict, rows)
    assert not issue and timeline["stages"][0]["observation"] == "failed_logins"
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *a, **kw: [])
    (seed, _), = stream_watch.cases(rows)
    assert set(seed["evidence_log_ids"]) == set(verdict["evidence_log_ids"])
    assert not seed.get("network_support") and "5条认证失败" in seed["alert_summary"]
    assert "member-" not in seed["alert_summary"]


@pytest.mark.parametrize("change", [
    "slow", "repeated_user", "unknown_user", "no_ssh", "wrong_port", "duplicate_flow",
    "wrong_asset", "reused_port", "reused_session", "split_capture", "same_second",
    "wrong_source", "shared", "control", "multiple_assets", "same_host",
])
def test_ssh_burst_rejects_ambiguous_or_unrelated_events(monkeypatch, change):
    rows = series(interval=76 if change == "slow" else 40, count=5)
    registry = REGISTRY.copy()
    if change == "repeated_user":
        rows[-1]["user"] = rows[1]["user"].upper()
    if change == "unknown_user":
        rows[-1]["user"] = "unknown"
    if change == "no_ssh":
        rows[-1]["uri_or_target"] = "portal"
    if change == "wrong_port":
        rows[0]["dest_port"] = 2222
    if change == "duplicate_flow":
        rows.append({**rows[0], "log_id": "LOG-20261224-1234"})
    if change == "wrong_asset":
        rows[0]["asset_id"] = "web-prod-01"
    if change == "reused_port":
        rows[-1]["src_port"] = rows[-2]["src_port"] = rows[0]["src_port"]
    if change == "reused_session":
        rows[0]["session_id"] = rows[2]["session_id"] = "same"
    if change == "split_capture":
        rows[0]["capture_id"] = "other"
    if change == "same_second":
        rows[-1]["timestamp"] = rows[-3]["timestamp"]
        rows[-2]["timestamp"] = rows[-4]["timestamp"]
    if change == "wrong_source":
        rows[0]["src_ip"] = "192.0.2.189"
    if change == "shared":
        monkeypatch.setenv("SECLOG_SHARED_SOURCES", rows[0]["src_ip"])
    if change == "control":
        monkeypatch.setenv("SECLOG_STREAM_CONTROL_IP", rows[0]["src_ip"])
    if change == "multiple_assets":
        registry["other"] = DEST
    if change == "same_host":
        for row in rows:
            row["src_ip"] = DEST
    assert not authentication_trails(rows, registry)


@pytest.mark.parametrize("change", ["missing_flow", "other_candidate", "unrelated_candidate"])
def test_omitted_connection_can_only_disprove_the_cited_pair(change):
    rows = series(interval=35, count=5)
    verdict = investigate(rows)
    if change == "missing_flow":
        verdict["evidence_log_ids"].remove(rows[0]["log_id"])
    else:
        extra = {**rows[0], "log_id": "LOG-20261224-1234"}
        if change == "unrelated_candidate":
            extra["src_port"] = 24000
        rows.append(extra)
    issue, timeline = stream_evidence.review(verdict, rows)
    if change == "unrelated_candidate":
        assert not issue
    else:
        assert issue == "unconfirmed_auth_pattern" and not timeline["stages"]


def test_unpaired_multi_user_failures_remain_a_lead():
    rows = series(interval=15)[1::2]
    result = investigate(rows)
    assert result["attack_type"] == "insufficient_evidence" and result["recommended_action"] == "none"
    assert len(result["evidence_log_ids"]) == 6
    assert list(stream_evidence.authentication_leads(rows))
    claimed = {**result, "is_malicious": True, "attack_type": "Brute_Force"}
    assert stream_evidence.conflict(claimed, rows) == "unconfirmed_auth_pattern"


def test_cross_asset_probe_links_timeline_without_granting_execution(monkeypatch):
    network = [event(60+i, i*10, dest_port=p, asset_id="web-prod-01") for i, p in enumerate([22, 80, 443, 8080])]
    attempts = series(interval=40, count=3)
    for row in attempts[::2]:
        row["asset_id"] = "web-prod-01"
    other = event(90, 260, user="different", log_source="auth_log", action_or_method="login_success")
    rows = [*network, *attempts, other]
    result = investigate(rows)
    assert result["attack_type"] == "Brute_Force_After_Scan" and result["victim_asset"] == ASSET
    assert other["log_id"] in result["evidence_log_ids"] and "登录结果无法证明" not in result["unknown_items"]
    assert stream_evidence.conflict(result, rows) == "unconfirmed_auth_pattern"
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *a, **kw: [])
    seed, logs = next((s, rs) for s, rs in stream_watch.cases(rows) if s["asset_id"] == ASSET)
    assert all(r["asset_id"] == ASSET for r in logs)
    assert set(seed["evidence_log_ids"]).isdisjoint(r["log_id"] for r in network)
    assert seed["network_support"]["probed_ports"] == 4
    assert seed["network_support"]["accounts"] == 3
    for diagnosis in ("Brute_Force", "Brute_Force_After_Scan"):
        model = {**result, "attack_type": diagnosis, "evidence_log_ids": seed["evidence_log_ids"]}
        check = stream_evidence.network_review(seed, logs, model, rechecked=True)
        assert check["finding"] == "Brute_Force_After_Scan"
        assert check["aligned"] == (diagnosis == check["finding"])
    assert not authentication_trails([*network[1:], *attempts], REGISTRY)


def cross_asset_batch():
    rows = series()
    for flow in rows[::2]:
        flow["asset_id"] = "web-prod-01"
    return rows


def test_history_retains_only_flows_addressed_to_auth_asset(monkeypatch):
    rows = cross_asset_batch()
    snapshots = rows[:-2] + [{**rows[0], "log_id": "LOG-20261224-5001", "dest_ip": "10.0.0.99"}]
    prior = stream_watch.prior_failures(lambda _: "\n".join(map(json.dumps, snapshots)), rows[-2:])
    assert prior == rows[:-2]
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *a, **kw: [])
    (seed, records), = stream_watch.cases(rows[-2:], failures=prior)
    assert len(seed["evidence_log_ids"]) == len(records) == 6
    assert all(r["asset_id"] == ASSET for r in records)
    assert seed["network_support"]["pairs"] == 6
    assert not stream_evidence.linked_authentication(seed, rows, REGISTRY)
    monkeypatch.setenv("SECLOG_SHARED_SOURCES", seed["src_ip"])
    assert not stream_evidence.linked_authentication(seed, rows, stream_watch.stream_ingest.asset_registry())


@pytest.mark.parametrize("mode", ["aligned", "abstain", "timeout", "missing", "changed", "unavailable", "partial"])
def test_external_connections_only_support_read_only_investigation(mode, tmp_path, monkeypatch):
    rows = cross_asset_batch()
    outside = {r["log_id"] for r in rows[::2]}
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *a, **kw: [])
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: pytest.fail("不能自动学习"))
    monkeypatch.setattr(stream_watch.stream_response, "submit", lambda *_: pytest.fail("不能据此处置"))
    monkeypatch.setattr(stream_watch, "_read_only_review", lambda *_: {})
    stream_watch.queue.initialize(tmp_path)
    (seed, records), = stream_watch.cases(rows)

    def verify(name, body):
        assert name == "verify_results" and outside.isdisjoint(body["results"]["evidence_log_ids"])
        return {"verified": True}

    def model(item, _):
        assert "network_support" not in item
        assert all(key not in json.dumps(item) for key in outside)
        if mode == "timeout":
            return {"status": "failed", "error": "TimeoutError"}
        verdict = {**investigate(records), "case_id": seed["case_id"], "attacker_ip": seed["src_ip"],
                   "victim_asset": ASSET, "evidence_log_ids": item["evidence_log_ids"]}
        if mode != "abstain":
            verdict.update(attack_type="Brute_Force", is_malicious=True, recommended_action="block_ip_short_term",
                           requires_human_approval=True)
        if mode == "partial":
            verdict["evidence_log_ids"] = verdict["evidence_log_ids"][:1]
        return {"status": "sent", "result": verdict}

    def query(sql):
        assert all(r["log_id"] in sql for r in rows)
        if mode == "unavailable":
            raise RuntimeError
        readback = list(reversed(rows))
        if mode == "changed":
            readback[0] = {**readback[0], "user": "replacement"}
        if mode == "missing":
            readback.pop()
        return "\n".join(map(json.dumps, readback))

    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", model)
    monkeypatch.setattr(stream_watch.stream_response, "call_api", verify)
    item = stream_watch._run(seed, records, {}, tmp_path, None, query=query)
    summary = item["network_review"]
    assert summary["rechecked"] == (mode not in {"missing", "changed", "unavailable"})
    assert summary["aligned"] == (mode == "aligned")
    assert item["diagnosis"] == ("Brute_Force" if summary["rechecked"] else "insufficient_evidence")
    assert not item.get("action") and not item.get("candidate")
    assert item["disposition"]["status"] == "manual_only"
    assert "member-" not in json.dumps(summary)
    assert all(key not in json.dumps(summary) for key in outside)


@pytest.mark.parametrize("mode", ["complete", "missing", "changed", "unavailable"])
def test_disconnected_queue_checks_network_before_cloud_without_registering_it(tmp_path, monkeypatch, mode):
    from api import review_console
    from src import investigation_scope

    rows = cross_asset_batch()
    outside = {r["log_id"] for r in rows[::2]}
    monkeypatch.setenv("SECLOG_STREAM_INGRESS_CHECK", "1")
    monkeypatch.setenv("SECLOG_SCOPE_DATABASE", str(tmp_path / "never-fire.db"))
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(tmp_path / "investigations.sqlite3"))
    monkeypatch.setattr(stream_watch.stream_ingress, "check", lambda: "timeout")
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *a, **kw: [])
    monkeypatch.setattr(stream_watch, "_read_only_review", lambda *_: {"verified": True})
    monkeypatch.setattr(investigation_scope, "bind", lambda *a, **kw: pytest.fail("排队回读不能登记给恒脑"))
    monkeypatch.setattr(stream_watch.stream_response, "submit", lambda *_: pytest.fail("不能处置"))
    (seed, records), = stream_watch.cases(rows)
    case = seed["case_id"]
    queue = stream_watch.queue
    queue.initialize(tmp_path)
    queue.register(tmp_path, {"case_id": case, "source": seed["src_ip"], "diagnosis": "unknown"}, records,
                   job={"phase": "ready", "input": seed, "attempts": 0})

    def query(sql):
        assert all(r["log_id"] in sql for r in rows)
        if mode == "unavailable":
            raise RuntimeError
        proof = rows.copy()
        if mode == "changed":
            proof[-1] = {**proof[-1], "user": "changed"}
        if mode == "missing":
            proof.pop()
        return "\n".join(map(json.dumps, proof))

    scheduler = stream_watch.Scheduler(None)
    scheduler.dispatch(tmp_path, records, {}, None, query=query)
    scheduler.queued_reviews[case].result(timeout=4)
    item, = review_console.investigations(stream=True)
    link = item["network_review"]
    assert link["rechecked"] == (mode == "complete") and not link["aligned"]
    assert item["diagnosis"] == ("Brute_Force" if mode == "complete" else "unknown")
    assert item["model_attempts"] == 0 and not item["action"] and not item["candidate"]
    assert all(key not in json.dumps(link) for key in outside)
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET started=0")
    scheduler.dispatch(tmp_path, [], {}, None)
    item, = review_console.investigations(stream=True)
    assert item["state"] == "needs_review" and not item["registry_verified"]
    assert (item["diagnosis_source"] == "network_review") == (mode == "complete")


@pytest.mark.parametrize("mode", ["running", "receiving_late", "cooldown", "stale", "new_attempt", "interrupted"])
def test_network_finding_is_visible_before_the_model_returns(tmp_path, monkeypatch, mode):
    from api import review_console

    stream = stream_watch
    rows = cross_asset_batch()
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(tmp_path / "investigations.sqlite3"))
    for flag in ("SECLOG_STREAM_INGRESS_CHECK", "SECLOG_SCOPE_DATABASE", "SECLOG_LATE_REVIEW"):
        monkeypatch.delenv(flag, raising=False)
    monkeypatch.setattr(stream.watch, "run_detection", lambda *a, **kw: [])
    monkeypatch.setattr(stream.stream_response, "submit", lambda *_: pytest.fail("本地核查不能提交处置"))
    (seed, records), = stream.cases(rows)
    case = seed["case_id"]
    stream.queue.initialize(tmp_path)
    stream.queue.register(tmp_path, {"case_id": case, "source": seed["src_ip"], "diagnosis": "unknown"}, records,
                          job={"phase": "ready", "input": seed, "attempts": 0})
    check = Future()
    sent, release = threading.Event(), threading.Event()

    def send(request, config):
        assert "network_support" not in request
        sent.set()
        assert release.wait(5)
        if mode == "cooldown":
            return {"status": "failed", "error": "platform_rejected", "code": -301}
        return {"status": "failed", "error": "TimeoutError"}

    monkeypatch.setattr(stream.watch, "post_to_hengnao", send)
    monkeypatch.setattr(stream._network_workers, "submit_check", lambda *_: check)
    monkeypatch.setattr(stream, "_read_only_review", lambda *_: {"verified": True})
    with ThreadPoolExecutor(2) as pool:
        worker = stream.Scheduler(pool)
        worker.dispatch(tmp_path, records, {}, None)
        try:
            assert sent.wait(3)
            if mode in {"receiving_late", "stale", "new_attempt"}:
                edit = {"receiving_late": ("$.phase", "receiving_late"), "stale": ("$.input.network_support.digest", "changed"),
                        "new_attempt": ("$.attempts", 2)}[mode]
                with stream.queue.connect(tmp_path) as db:
                    db.execute("UPDATE investigations SET result=json_set(result,?,?)", edit)
            check.set_result(True)
            current, = review_console.investigations(stream=True)
            assert not current["registry_verified"] and not current["cited_log_ids"] and not current["candidate"]
            if mode in {"stale", "new_attempt"}:
                assert current["network_review"] is None and current["diagnosis"] == "unknown"
                return
            assert current["diagnosis"] == "Brute_Force" and current["diagnosis_source"] == "network_review"
            link = current["network_review"]
            assert link["rechecked"] and link["pairs"] == 6 and not link["aligned"] and not link["cited_failures"]
            assert "member-" not in json.dumps(link) and all(r["log_id"] not in json.dumps(link) for r in rows)
            if mode == "interrupted":
                stream.recover(tmp_path)
        finally:
            release.set()
        worker.running[case].result(timeout=3)
        if mode != "interrupted":
            worker.collect(tmp_path)
        final, = review_console.investigations(stream=True)
        assert final["network_review"] == link and final["diagnosis"] == "Brute_Force"
        assert not final["registry_verified"] and not final["action"] and not final["candidate"]
        if mode == "cooldown":
            assert final["phase"] == mode and final["model_attempts"] == 1


def test_dns_evidence_reconstructs_window_with_repeated_tail():
    rows = [event(i, i * 60, log_source="zeek_dns", src_ip=DEST, dest_ip="192.0.2.31", dest_port=53,
                  session_id=f"q-{i}", payload_summary=f"qtype=TXT;query=exampledata{i%6:04d}.lab.test")
            for i in range(8)]
    rows += [event(i + 30, i * 60, src_ip=DEST, dest_ip="192.0.2.31", dest_port=53,
                   session_id=f"s-{i}", payload_summary="conn_state=SF") for i in (1, 4, 7)]
    group, = dns_channels(rows)
    assert group["distinct"] == 6
    retained = set(group["query_ids"] + group["flow_ids"])
    assert dns_channels([r for r in rows if r["log_id"] in retained]) == [group]


def test_browser_name_alone_does_not_confirm_a_scan():
    record = event(1, 1, user_agent="Nmap", log_source="nginx_access", status_code=200,
                   uri_or_target="/help", payload_summary=None, action_or_method="GET")
    result = investigate([record])
    assert not result["is_malicious"] and result["recommended_action"] == "none"
