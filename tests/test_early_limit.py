"""验证先行限速的独立证据、授权时长、重复提交和故障恢复。"""

import json
import threading
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from operations import opa_policy
from operations import response_executor as rx
from scripts.ops import patrol_queue as queue
from scripts.ops import stream_investigation as local
from scripts.ops import stream_response as response
from scripts.ops import stream_watch as stream


@pytest.fixture
def sample(tmp_path, monkeypatch):
    queue.initialize(tmp_path)
    monkeypatch.setenv("SECLOG_EARLY_RATE_LIMIT", "1")
    monkeypatch.setenv("SECLOG_STREAM_RESPONSE_ASSET", "web-prod-01")
    monkeypatch.setenv("SECLOG_STREAM_CONTROL_IP", "127.0.0.15")
    monkeypatch.setenv("SECLOG_RESPONSE_SUBMIT_TOKEN", "local-test")
    monkeypatch.setenv("SECLOG_STATE_DIR", str(tmp_path / "audit"))
    monkeypatch.delenv("SECLOG_RESPONSE_DB", raising=False)
    now = datetime.now(UTC)
    rows = [{
        "log_id": f"LOG-20261222-{n:04}", "src_ip": "127.0.0.18", "dest_ip": "10.0.0.15", "dest_port": 8080,
        "asset_id": "web-prod-01", "uri_or_target": f"/fictional/page-{n}", "status_code": 404,
        "action_or_method": "GET", "timestamp": now.isoformat(), "log_source": "nginx_access",
        "trace_id": f"STREAM-{n:024x}",
    } for n in range(5)]
    seed = {"case_id": "INV-STREAM-" + "a" * 18, "src_ip": rows[0]["src_ip"], "asset_id": "web-prod-01",
            "time_start": (now - timedelta(seconds=60)).isoformat(),
            "time_end": (now + timedelta(seconds=60)).isoformat(),
            "evidence_log_ids": [r["log_id"] for r in rows]}
    return seed, rows


def test_fresh_distinct_paths_required_and_controls_are_excluded(sample, monkeypatch):
    seed, rows = sample
    assert local.early_candidate(seed, rows)
    assert not local.early_candidate(seed, rows, now=datetime.now(UTC) + timedelta(seconds=31))
    assert not local.early_candidate(seed, [{**r, "uri_or_target": "/lost"} for r in rows])
    assert not local.early_candidate(seed, [*rows, {**rows[0], "status_code": 200}])
    for change in [{"asset_id": "other"}, {"patrol": True}, {"profile_deviations": ["new_source_ip"]}]:
        assert not local.early_candidate({**seed, **change}, rows)
    for ip in ("127.0.0.1", "127.0.0.15", "172.17.0.1", "192.0.2.4"):
        assert not local.early_candidate({**seed, "src_ip": ip}, [{**r, "src_ip": ip} for r in rows])
    monkeypatch.delenv("SECLOG_EARLY_RATE_LIMIT")
    assert not local.early_candidate(seed, rows)


def test_zeek_corroboration_does_not_inflate_or_disqualify_accesses(sample):
    seed, rows = sample
    twin = {**rows[2], "log_id": "LOG-20261222-0066", "log_source": "zeek_http"}
    seed["evidence_log_ids"].append(twin["log_id"])
    assert local.early_candidate(seed, [*rows, twin])
    assert not local.early_candidate(seed, [{**r, "dest_port": None} for r in rows] + [twin])
    assert not local.early_candidate(seed, [*rows[:4], twin])
    for change in [{"status_code": 200}, {"uri_or_target": "/other"}, {"src_ip": "127.0.0.19"}, {"dest_port": 443},
                   {"timestamp": (datetime.now(UTC) - timedelta(seconds=8)).isoformat()}]:
        assert not local.early_candidate(seed, [*rows, {**twin, **change}])


def wire(monkeypatch, rows, maintenance=False):
    requests = []

    def call(tool, body, *, token=None):
        if tool == "query_logs":
            items = [r for r in rows if body["log_source"] in ("all", r["log_source"])]
            return {"meta": {"data_source": "clickhouse", "total": len(items)}, "items": items}
        if tool == "search_knowledge":
            return {"items": [{"card_id": "KB-TEST", "version": 1}],
                    "meta": {"retrieval_mode": "hybrid", "degraded": False, "total": 1}}
        if tool == "get_context":
            return {"meta": {"total": 1}, "asset_context": {
                "role": "web", "asset_id": "web-prod-01", "ip": "10.0.0.15", "whitelisted": False,
                "in_maintenance_window": maintenance,
            }}
        if tool == "verify_results":
            assert token is None
            return {"verified": True}
        if tool == "response_receipt":
            assert body["case_id"] == requests[0]["case_id"]
            return {"case_id": body["case_id"], "asset_id": rows[0]["asset_id"], "provisional": True,
                    "action": "rate_limit", "action_id": "ACT-1", "status": "revoked",
                    "target": rows[0]["src_ip"], "post_check": {"passed": True}}
        assert tool == "request_response" and body["provisional"] and token
        requests.append(body)
        return {"status": "executed", "executed": True, "action_id": "ACT-1"}

    monkeypatch.setattr(response, "call_api", call)
    return requests


def _accelerating(sample, ages=(80, 70, 60, 50, 40, 5, 4, 3, 2, 1)):
    _, events = sample
    now = datetime.now(UTC).replace(microsecond=0)
    rows = [
        {**events[0], "log_id": f"LOG-20261222-{i:04}", "trace_id": f"STREAM-{i:024x}",
         "uri_or_target": f"/fictional/page-{i}", "dest_port": 80,
         "timestamp": (now - timedelta(seconds=age)).isoformat()}
        for i, age in enumerate(ages)
    ]
    return now, rows


def test_slow_probe_triggers_one_followup_when_distinct_404s_accelerate(sample, monkeypatch, tmp_path):
    now, rows = _accelerating(sample)
    first, _ = next(stream.cases(rows[:5]))
    pending, _ = next(stream.cases(rows[:9]))
    assert first["case_id"] == pending["case_id"]
    assert local.early_scope(first, rows[:9], now=now) is None
    full, _ = next(stream.cases(rows))
    assert full["case_id"] != first["case_id"]
    assert set(full["evidence_log_ids"]) == {r["log_id"] for r in rows}
    extra = {**rows[-1], "log_id": "LOG-20261222-1000", "trace_id": "STREAM-" + "a" * 24,
             "uri_or_target": "/fictional/last", "timestamp": now.isoformat()}
    assert next(stream.cases(rows + [extra]))[0]["case_id"] == full["case_id"]
    recent = local.early_scope(full, rows, now=now)
    assert recent["evidence_log_ids"] == [r["log_id"] for r in rows[5:]]
    assert recent["time_start"] == (now - timedelta(seconds=30)).isoformat()
    assert full["time_start"] != recent["time_start"] and len(full["evidence_log_ids"]) == 10
    requests = wire(monkeypatch, rows)
    folder = tmp_path / "test-accelerating"
    folder.mkdir()
    review, action = stream._early_check(full, rows, folder, 1)
    assert review["verified"] and action["status"] == "executed"
    assert requests[0]["case_id"] != full["case_id"]
    assert set(requests[0]["evidence_log_ids"]) == set(recent["evidence_log_ids"])
    stream._early_check(full, rows, folder, 2)
    assert len(requests) == 1


@pytest.mark.parametrize("change", [
    "port", "user", "session", "duplicate_path", "only_four", "denied", "another_origin",
])
def test_followup_only_counts_five_distinct_not_found_paths(sample, change):
    now, rows = _accelerating(sample)
    initial = next(stream.cases(rows[:5]))[0]
    rows[-1].update({
        "port": {"dest_port": 81}, "user": {"user": "another"}, "session": {"session_id": "other"},
        "duplicate_path": {"uri_or_target": rows[-2]["uri_or_target"] + "?page=1"},
        "only_four": {"timestamp": (now - timedelta(seconds=36)).isoformat()},
        "denied": {"status_code": 403}, "another_origin": {"src_ip": "127.0.0.42"},
    }[change])
    assert next(stream.cases(rows))[0]["case_id"] == initial["case_id"]


@pytest.mark.parametrize("change", [
    "old_login", "different_asset", "changed_user", "changed_session", "wrong_port", "unknown_id", "duplicate",
    "future", "recent_success", "payload", "not_live", "expired", "too_short", "no_start",
])
def test_old_evidence_cannot_be_ignored_to_bypass_early_limits(sample, change):
    now, rows = _accelerating(sample)
    seed, _ = next(stream.cases(rows))
    rows[0].update({
        "old_login": {"log_source": "auth_log", "action_or_method": "login_failure"},
        "different_asset": {"asset_id": "other"}, "changed_user": {"user": "someone"},
        "changed_session": {"session_id": "someone"}, "wrong_port": {"dest_port": 8080},
        "payload": {"payload_summary": "unexpected"}, "not_live": {"trace_id": "REPLAY"},
    }.get(change, {}))
    if change == "unknown_id":
        seed["evidence_log_ids"].append("LOG-20261222-9999")
    if change == "duplicate":
        rows.append(dict(rows[0]))
    if change == "future":
        rows[0]["timestamp"] = (now + timedelta(seconds=1)).isoformat()
    if change == "recent_success":
        rows.append({**rows[-1], "log_id": "LOG-20261222-5555", "status_code": 200})
    if change == "expired":
        now += timedelta(seconds=26)
    if change == "too_short":
        seed["time_start"] = rows[1]["timestamp"]
    if change == "no_start":
        del seed["time_start"]
    assert local.early_scope(seed, rows, now=now) is None


def test_maintenance_keeps_local_review_read_only(sample, monkeypatch):
    seed, rows = sample
    requests = wire(monkeypatch, rows, maintenance=True)
    assert "proposal" not in local.examine(seed, rows, for_response=True)
    assert not requests


def enqueue(root, seed, rows, phase="ready"):
    queue.register(root, {"case_id": seed["case_id"], "source": seed["src_ip"], "diagnosis": "unknown"}, rows,
                   job={"input": seed, "phase": phase, "attempts": 0})


@pytest.mark.parametrize("outcome", ["finished", "maintenance", "restart", "window_elapsed"])
def test_queue_saturation_does_not_delay_local_protection(sample, tmp_path, monkeypatch, outcome):
    seed, rows = sample
    case = seed["case_id"]
    calls = wire(monkeypatch, rows, maintenance=outcome == "maintenance")
    monkeypatch.setattr(stream.watch, "post_to_hengnao", lambda *_: {"status": "failed", "error": "TimeoutError"})
    release = threading.Event()
    with ThreadPoolExecutor(max_workers=2) as pool:
        scheduler = stream.Scheduler(pool)
        scheduler.running = {str(n): pool.submit(release.wait, 10) for n in range(2)}
        enqueue(tmp_path, seed, rows)
        try:
            scheduler.dispatch(tmp_path, rows, {}, None)
            scheduler.guards[case][0].result(timeout=4)
            assert not any(f.done() for f in scheduler.running.values())
            assert len(calls) == int(outcome != "maintenance")
            state = json.loads(queue.active(tmp_path)[0]["result"])
            assert state["guard_checked"] and state["phase"] == "ready" and state["attempts"] == 0
            assert state["local_review"]["before_dispatch"]
            if outcome == "restart":
                stream.recover(tmp_path)
            scheduler.dispatch(tmp_path, rows, {}, None)
            assert not scheduler.guards and not scheduler.queued_reviews
        finally:
            release.set()
            wait(list(scheduler.running.values()))
            scheduler.running.clear()
        scheduler.dispatch(tmp_path, [] if outcome == "window_elapsed" else rows, {}, None)
        wait(list(scheduler.running.values()))
        scheduler.collect(tmp_path)
        assert not queue.active(tmp_path)
        stream.reconcile(tmp_path)
    actual = json.loads((tmp_path / (case + ".json")).read_bytes())
    assert actual["error"] == ("window_elapsed" if outcome == "window_elapsed" else "TimeoutError")
    if outcome == "maintenance":
        assert not calls and "action" not in actual
    else:
        assert len(calls) == 1
        assert actual["disposition"]["status"] == "revoked"
        assert actual["disposition"]["local_case_id"] == calls[0]["case_id"]
        assert actual["local_review"]["before_dispatch"]


def test_unreachable_public_entry_keeps_early_rate_limit_and_never_resubmits(sample, tmp_path, monkeypatch):
    seed, rows = sample
    monkeypatch.setenv("SECLOG_STREAM_INGRESS_CHECK", "1")
    monkeypatch.setattr(stream.stream_ingress, "check", lambda: "timeout")
    monkeypatch.setattr(stream.watch, "post_to_hengnao", lambda *_: pytest.fail("入口未恢复时不能发送"))
    enqueue(tmp_path, seed, rows)
    calls = wire(monkeypatch, rows)
    with ThreadPoolExecutor(2) as pool:
        worker = stream.Scheduler(pool)
        worker.collect(tmp_path)
        worker.ingress.future.result(timeout=2)
        worker.dispatch(tmp_path, rows, {}, None)
        worker.guards[seed["case_id"]][0].result(timeout=4)
        worker.collect(tmp_path)
        stream.recover(tmp_path)
        worker.dispatch(tmp_path, rows, {}, None)
        assert not worker.running and not worker.guards
        state = json.loads(queue.active(tmp_path)[0]["result"])
        assert state["phase"] == "ready" and state["attempts"] == 0
        assert len(calls) == 1 and state["early"]["action"] == "rate_limit"


def test_guard_recovery_preserves_uncertain_submission(sample, tmp_path, monkeypatch):
    seed, rows = sample
    case = seed["case_id"]
    folder = tmp_path / case
    folder.mkdir()
    enqueue(tmp_path, seed, rows, "prechecking")
    stream.write(folder / "seed.json", seed)
    stream.write(folder / "disposition.json", {"status": "unknown"})
    monkeypatch.setattr(stream, "_early_check", lambda *_: pytest.fail("不能重复调用"))
    monkeypatch.setattr(stream.watch, "post_to_hengnao", lambda *_: {"status": "failed", "error": "TimeoutError"})
    stream.recover(tmp_path)
    with ThreadPoolExecutor(max_workers=1) as pool:
        scheduler = stream.Scheduler(pool)
        scheduler.dispatch(tmp_path, rows, {}, None)
        scheduler.running[case].result(timeout=4)
        scheduler.collect(tmp_path)
    actual = json.loads((folder / "result.json").read_bytes())
    assert actual["disposition"] == {"status": "unknown"}


@pytest.mark.parametrize("lost", [False, True])
def test_revocation_while_waiting_survives_late_result(sample, tmp_path, monkeypatch, lost):
    seed, rows = sample
    case = seed["case_id"]
    enqueue(tmp_path, seed, rows)
    calls = wire(monkeypatch, rows)
    waiting, release = threading.Event(), threading.Event()
    if lost:
        original = response.call_api

        def dropped(tool, body, **opts):
            reply = original(tool, body, **opts)
            if tool == "request_response":
                return {}
            if tool == "response_receipt" and body.get("request_ref"):
                assert body["request_ref"] == calls[0]["request_ref"]
                return {**reply, "case_id": body["case_id"], "request_ref": body["request_ref"],
                        "asset_id": seed["asset_id"], "status": "executed"}
            return reply

        monkeypatch.setattr(response, "call_api", dropped)

    def delayed(*_):
        waiting.set()
        release.wait(6)
        return {"status": "failed", "error": "TimeoutError"}

    monkeypatch.setattr(stream.watch, "post_to_hengnao", delayed)
    with ThreadPoolExecutor(max_workers=2) as pool:
        scheduler = stream.Scheduler(pool)
        scheduler.dispatch(tmp_path, rows, {}, None)
        try:
            assert waiting.wait(3)
            stream.reconcile(tmp_path)
            if lost:
                confirmed, = queue.active(tmp_path)
                assert json.loads(confirmed["result"])["early"]["recovered"]
                assert confirmed["action_id"] == "ACT-1"
                stream.reconcile(tmp_path)
            progress = json.loads(queue.active(tmp_path)[0]["result"])
            assert progress["phase"] == "running" and progress["early"]["status"] == "revoked"
            assert not (tmp_path / case / "result.json").exists()
        finally:
            release.set()
        scheduler.running[case].result(timeout=3)
        scheduler.collect(tmp_path)
    assert len(calls) == 1
    for path in (tmp_path / case / "result.json", tmp_path / (case + ".json")):
        actual = json.loads(path.read_bytes())
        assert actual["disposition"]["status"] == "revoked"
        assert actual["action"]["action_id"] == "ACT-1" and actual["post_check"]["passed"]


def test_model_cannot_claim_during_check(sample, tmp_path, monkeypatch):
    seed, rows = sample
    case = seed["case_id"]
    started, release = threading.Event(), threading.Event()
    enqueue(tmp_path, seed, rows)

    def checking(*_):
        started.set()
        release.wait(5)
        return {"verified": False}, None

    monkeypatch.setattr(stream, "_early_check", checking)
    with ThreadPoolExecutor(max_workers=2) as pool:
        scheduler = stream.Scheduler(pool)
        scheduler.running = {str(i): pool.submit(release.wait, 6) for i in range(2)}
        try:
            scheduler.dispatch(tmp_path, rows, {}, None)
            assert started.wait(2)
            other = stream.Scheduler(pool)
            other.dispatch(tmp_path, rows, {}, None)
            assert not other.running and not other.guards
        finally:
            release.set()
            scheduler.guards[case][0].result(timeout=4)


def test_late_network_rows_must_match_case_and_be_registered(sample, tmp_path, monkeypatch):
    seed, rows = sample
    monkeypatch.delenv("SECLOG_EARLY_RATE_LIMIT")
    extra = {**rows[0], "log_source": "zeek_http", "log_id": "LOG-20261222-0099"}
    answer = {"case_id": seed["case_id"], "is_malicious": True, "attack_type": "Scan", "risk_level": "LOW",
              "attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"],
              "evidence_log_ids": [*seed["evidence_log_ids"], extra["log_id"]],
              "attack_chain_summary": "网站与抓包记录一致。", "recommended_action": "none",
              "requires_human_approval": False, "unknown_items": "无。"}
    for change in ({"asset_id": "other"}, {"src_ip": "127.0.0.30"}, {"timestamp": "2021-01-01T00:00:00Z"}):
        assert not stream._supplement(seed, rows, answer, lambda _, change=change: json.dumps({**extra, **change}))
    def check_lookup(sql):
        assert "ingest_time >=" not in sql and "log_id IN ('LOG-20261222-0099')" in sql
        return json.dumps(extra)

    assert stream._supplement(seed, rows, answer, check_lookup) == [extra]
    assert stream.recent(lambda _: pytest.fail("格式错误的编号不能进入查询"), references=["bad"]) == []
    monkeypatch.setattr(stream.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": answer})
    monkeypatch.setattr(response, "call_api", lambda *_: {"verified": False})
    record = stream._run(seed, rows, {}, tmp_path, None, query=lambda _: json.dumps(extra))
    assert not record["registry_verified"] and not record["supplemental_ids"] and "candidate" not in record


@pytest.mark.parametrize("outcome", ["agree", "reject", "failed"])
def test_response_precedes_model_and_cannot_be_extended(sample, tmp_path, monkeypatch, outcome):
    seed, rows = sample
    requests = wire(monkeypatch, rows)

    def model(current, config):
        assert len(requests) == 1 and requests[0]["case_id"] != current["case_id"]
        if outcome == "failed":
            return {"status": "failed", "error": "TimeoutError"}
        return {"status": "sent", "result": {
            "case_id": current["case_id"], "is_malicious": True, "attack_type": "Scan",
            "risk_level": "MEDIUM", "attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"],
            "evidence_log_ids": seed["evidence_log_ids"], "attack_chain_summary": "已核对不同路径。",
            "recommended_action": "rate_limit" if outcome == "agree" else "block_ip",
            "requires_human_approval": outcome != "agree", "unknown_items": "无。",
        }}

    monkeypatch.setattr(stream.watch, "post_to_hengnao", model)
    monkeypatch.setattr(stream, "_candidate", lambda *_: "MEM-TEST")
    result = stream._run(seed, rows, {}, tmp_path, None)
    assert result["early_agreement"] == {"agree": True, "reject": False, "failed": None}[outcome]
    assert result["action"]["local_case_id"] == result["local_review"]["case_id"]
    assert result["registry_verified"] == (outcome != "failed")
    assert response.refresh(result) and result["disposition"]["status"] == "revoked"
    assert len(requests) == 1


def test_interrupted_model_does_not_lose_local_receipt(sample, tmp_path, monkeypatch):
    seed, rows = sample
    requests = wire(monkeypatch, rows)

    def interrupted(*_args):
        raise OSError("interrupted")

    monkeypatch.setattr(stream.watch, "post_to_hengnao", interrupted)
    with pytest.raises(OSError):
        stream._run(seed, rows, {}, tmp_path, None)
    stream.recover(tmp_path)
    stream.reconcile(tmp_path)
    result = json.loads((tmp_path / seed["case_id"] / "result.json").read_text(encoding="utf-8"))
    assert result["error"] == "interrupted"
    assert result["disposition"]["local_case_id"] == requests[0]["case_id"]
    assert result["disposition"]["status"] == "revoked"
    assert len(requests) == 1


def test_retry_reuses_existing_action(sample, tmp_path, monkeypatch):
    seed, rows = sample
    requests = wire(monkeypatch, rows)
    monkeypatch.setattr(stream.watch, "post_to_hengnao", lambda *_: {
        "status": "failed", "error": "platform_rejected", "code": -301,
    })
    first = stream._run(seed, rows, {}, tmp_path, None, can_defer=True)
    assert first["phase"] == "cooldown" and first["early"]["status"] == "executed"
    second = stream._run(seed, rows, {}, tmp_path, None, attempt=2)
    assert second["action"] == first["early"] and len(requests) == 1


def test_opa_bound_duration_and_overlap(sample, monkeypatch, tmp_path):
    seed, _ = sample
    decisions = []

    def permit(*args, **kwargs):
        decisions.append(json.loads(kwargs["input"]))
        return SimpleNamespace(stdout=b"true\n")

    monkeypatch.setattr(opa_policy.subprocess, "run", permit)
    monkeypatch.setenv("SECLOG_OPA_BINARY", str(tmp_path / "opa"))
    kwargs = {"target_type": "web", "target_ip": seed["src_ip"], "case_id": seed["case_id"],
              "evidence_log_ids": seed["evidence_log_ids"], "authenticated": True, "provisional": True}
    assert rx.evaluate_action("block_ip", **kwargs)["status"] == rx.BLOCKED
    assert rx.evaluate_action("rate_limit", **{**kwargs, "evidence_log_ids": ["a"]*5})["status"] == rx.BLOCKED
    first = rx.evaluate_action("rate_limit", **kwargs)
    assert first["status"] == rx.EXECUTED and decisions[-1]["duration_minutes"] == 2
    assert datetime.fromisoformat(first["expires_at"]) - datetime.fromisoformat(first["record"]["ts"]) == timedelta(minutes=2)
    assert rx.evaluate_action("rate_limit", **kwargs)["status"] == rx.BLOCKED
    assert len(rx.list_actions()) == 1
    monkeypatch.delenv("SECLOG_OPA_BINARY")
    assert rx.evaluate_action("rate_limit", **kwargs)["status"] == rx.BLOCKED


@pytest.mark.parametrize("scenario", [
    "valid", "duplicate", "maintenance", "mismatch", "stale", "unconfigured", "arriving_success",
    "arriving_probe", "other_account", "other_port", "login", "changed_path", "expired", "duplicate_id",
    "missing", "truncated", "unavailable", "not_direct", "unbound", "no_request_ref", "zeek_copy", "mixed_method",
    "missing_port",
])
def test_backend_rechecks_evidence_instead_of_trusting_client(sample, tmp_path, monkeypatch, scenario, client):
    from api import app, datasource, response_http
    from api.evidence_check import EvidenceRegistry
    from api.schemas import RequestResponseRequest
    from src import investigation_scope

    seed, rows = sample
    seed.update(subject_only=scenario != "not_direct", run_mode="evaluation")
    monkeypatch.setenv("SECLOG_RESPONSE_AUTH_MODE", "token")
    monkeypatch.setenv("SECLOG_RESPONSE_MODE", "enforced")
    monkeypatch.setenv("SECLOG_SCOPE_DATABASE", str(tmp_path / "scopes.sqlite3"))
    monkeypatch.delenv("SECLOG_EARLY_LOGIN_LIMIT", raising=False)
    if scenario == "missing_port":
        for row in rows:
            row["dest_port"] = None
    if scenario == "unbound":
        investigation_scope.bind({**seed, "evidence_log_ids": seed["evidence_log_ids"][1:]})
    else:
        investigation_scope.bind(seed)
    registry = EvidenceRegistry()
    monkeypatch.setattr(response_http, "registry", registry)
    monkeypatch.setattr(app, "registry", registry)
    monkeypatch.setattr(response_http.asset_context, "get_asset_context", lambda *a, **kw: {
        "asset_id": seed["asset_id"], "ip": "10.0.0.15", "role": "web", "whitelisted": False,
        "in_maintenance_window": scenario == "maintenance",
    })
    if scenario == "duplicate":
        rows[0]["uri_or_target"] = rows[1]["uri_or_target"]
    if scenario == "stale":
        rows[0]["timestamp"] = (datetime.now(UTC) - timedelta(seconds=45)).isoformat()
    if scenario == "unconfigured":
        monkeypatch.delenv("SECLOG_EARLY_RATE_LIMIT")
    backend = datasource.ClickHouseLogSource()
    queries = []

    def query(q):
        queries.append(q)
        data = [dict(row) for row in rows]
        if len(queries) > 1:
            assert q.subject_only and q.src_ip == seed["src_ip"] and q.scope_asset == seed["asset_id"]
            assert not q.trigger_ids and q.log_source == "all" and q.limit == 100
            new = {**rows[-1], "log_id": "LOG-20261222-0088", "trace_id": "STREAM-" + "f" * 24}
            if scenario == "unavailable":
                raise OSError
            if scenario == "missing":
                data.pop()
            if scenario == "mismatch":
                data[0]["src_ip"] = "127.0.0.20"
            if scenario == "duplicate_id":
                data.append(rows[-1])
            if scenario == "expired":
                data[0]["timestamp"] = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
            if scenario == "changed_path":
                data[0]["uri_or_target"] = "/another"
            extra = {
                "arriving_success": {"status_code": 200}, "arriving_probe": {"uri_or_target": "/more"},
                "other_account": {"user": "another"}, "other_port": {"dest_port": 8081},
                "login": {"log_source": "auth_log", "action_or_method": "login_success"},
                "zeek_copy": {"log_source": "zeek_http"}, "mixed_method": {"action_or_method": "POST"},
            }
            if scenario in extra:
                data.append({**new, **extra[scenario]})
        count = len(data) + int(len(queries) > 1 and scenario == "truncated")
        return datasource.LogQueryResult(items=data, total=count, data_source="clickhouse")

    monkeypatch.setattr(backend, "query", query)
    monkeypatch.setattr(app, "_log_source", lambda: backend)
    response = client.post("/tools/query_logs", json={k: seed[k] for k in ("case_id", "src_ip", "time_start", "time_end")})
    assert response.status_code == 200, response.text
    request = RequestResponseRequest(
        case_id=seed["case_id"], asset_id=seed["asset_id"], action="rate_limit", target_ip=seed["src_ip"],
        evidence_log_ids=seed["evidence_log_ids"], reason="核对演练访问记录", provisional=True,
        request_ref=None if scenario == "no_request_ref" else "b" * 32,
    )
    allowed = scenario in {"valid", "arriving_probe", "zeek_copy"}
    assert bool(response_http.bound_target(request)) == allowed
    if allowed:
        assert len(queries) == 2
