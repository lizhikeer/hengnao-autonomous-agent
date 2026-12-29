"""流式巡检的任务接续、重试边界、并发上限和断网取证隔离。"""

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import patrol_queue as queue
from scripts.ops import stream_investigation, stream_response
from scripts.ops import stream_watch as stream
from scripts.ops.verify_profiles import fixture as profile_fixture


def group(n):
    now = datetime.now(UTC)
    source = f"192.0.2.{n}"
    log_id = f"LOG-20261221-70{n:02d}"
    row = {
        "log_id": log_id, "trace_id": f"STREAM-{n:024x}", "src_ip": source,
        "asset_id": "web-prod-01", "timestamp": now.isoformat(), "user": None, "status_code": 404,
        "action_or_method": "GET", "uri_or_target": "/missing", "log_source": "nginx_access",
    }
    seed = {
        "case_id": f"INV-STREAM-{n:018x}", "src_ip": source, "evidence_log_ids": [log_id],
        "time_start": (now - timedelta(seconds=30)).isoformat(), "time_end": (now + timedelta(seconds=30)).isoformat(),
        "asset_id": row["asset_id"], "run_mode": "evaluation", "alert_summary": "核对来源",
    }
    return seed, row


def stage(root, n):
    seed, row = group(n)
    queue.register(root, {"case_id": seed["case_id"], "source": row["src_ip"], "diagnosis": "unknown"},
                   [row], job={"phase": "ready", "input": seed, "attempts": 0})
    return seed, row


@pytest.mark.parametrize("failure", ["refresh", "search"])
def test_memory_outage_does_not_block_dispatch_or_hide_review_state(tmp_path, monkeypatch, failure):
    import sqlite3
    from unittest.mock import Mock

    from api import review_console

    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(tmp_path / "investigations.sqlite3"))
    seed, row = stage(tmp_path, 1)
    kb = Mock()
    kb.search.side_effect = RuntimeError("private")
    sent = []

    def send(request, config):
        sent.append(request)
        return {"status": "failed", "error": "TimeoutError"}

    monkeypatch.setattr(stream.watch, "post_to_hengnao", send)
    monkeypatch.setattr(stream, "_read_only_review", lambda *_: {"verified": False})
    monkeypatch.setattr(review_console.case_feedback, "statuses", Mock(side_effect=sqlite3.OperationalError()))
    with ThreadPoolExecutor(2) as pool:
        scheduler = stream.Scheduler(pool)
        active = stream.MEMORY_UNAVAILABLE if failure == "refresh" else kb
        scheduler.dispatch(tmp_path, [row], {}, active)
        scheduler.running[seed["case_id"]].result(timeout=4)
        scheduler.collect(tmp_path)
    assert sent == [seed]
    visible, = review_console.investigations(stream=True)
    assert visible["memory_unavailable"] and visible["feedback_unavailable"]
    assert not visible["memory_reused"] and visible["state"] == "needs_review"
    assert not stream.queue.active(tmp_path)


def test_expiring_rows_do_not_reopen_subset_or_hide_new_evidence(tmp_path):
    seed, row = group(1)
    ids = [f"LOG-20261222-{i:04}" for i in range(1, 6)]
    seed["evidence_log_ids"] = ids
    case = seed["case_id"]
    queue.initialize(tmp_path)
    queue.register(tmp_path, {"case_id": case, "source": row["src_ip"], "diagnosis": "Scan"},
                   [{**row, "log_id": value} for value in ids], job={"input": seed, "phase": "running"})
    remaining = {**seed, "evidence_log_ids": ids[2:]}
    assert stream.covered_by_previous(tmp_path, remaining)
    extra = "LOG-20261222-9827"
    queue.complete(tmp_path, case, {"case_id": case, "input": seed, "status": "needs_review", "registry_verified": True,
                                    "result": {"evidence_log_ids": [*ids, extra]}})
    assert stream.covered_by_previous(tmp_path, remaining)
    assert stream.covered_by_previous(tmp_path, {**seed, "evidence_log_ids": [extra]})
    for fields in ({"src_ip": "192.0.2.3"}, {"asset_id": "other"},
                   {"evidence_log_ids": [*ids[2:], "LOG-20261222-0009"]}):
        assert not stream.covered_by_previous(tmp_path, {**remaining, **fields})


@pytest.mark.parametrize("flag", ["patrol", "profile_only"])
def test_lower_priority_observation_does_not_suppress_alert(tmp_path, flag):
    seed, row = group(2)
    queue.initialize(tmp_path)
    queue.register(tmp_path, {"case_id": seed["case_id"], "source": row["src_ip"], "diagnosis": "unknown"},
                   [row, {**row, "log_id": "LOG-20261222-0099"}], job={"input": {**seed, flag: True}})
    assert not stream.covered_by_previous(tmp_path, seed)


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    queue.initialize(tmp_path)
    monkeypatch.setattr(stream_response, "call_api", lambda *_: {})
    monkeypatch.setattr(stream_response, "submit", lambda *_: pytest.fail("本地复核不得触发处置"))


@pytest.mark.parametrize("change", [
    "local_only", "running", "retry", "input", "action", "replaced", "check", "session", "not_queued",
])
def test_dispatch_while_local_review_is_saved(tmp_path, monkeypatch, change):
    seed, row = stage(tmp_path, 1)
    case = seed["case_id"]
    starts = []
    with ThreadPoolExecutor(max_workers=2) as workers:
        scheduler = stream.Scheduler(workers)
        signal = threading.Event()

        def local():
            assert signal.wait(3)
            return stream._review_while_waiting(
                threading.Event(), time.monotonic(), tmp_path, seed, [row], 1, queued=True,
            )

        monkeypatch.setattr(stream, "_read_only_review", lambda *_: {"verified": False, "failures": ["unavailable"]})
        task = workers.submit(local)
        scheduler.queued_reviews[case] = task

        def before_claim(*_):
            # 队列快照已经读完，在线程提交恒脑请求前精确插入本地写回。
            signal.set()
            task.result(timeout=3)
            with queue.connect(tmp_path) as db:
                state = json.loads(db.execute("SELECT result FROM investigations").fetchone()[0])
                assert state["local_review"]["before_dispatch"]
                if change == "running":
                    state.update(phase="running", attempts=1)
                if change == "retry":
                    state["retry_at"] = time.time() + 60
                if change == "input":
                    state["input"]["src_ip"] = "192.0.2.80"
                if change == "action":
                    db.execute("UPDATE investigations SET action_id='other'")
                if change == "replaced":
                    db.execute("UPDATE investigations SET state='superseded'")
                if change == "check":
                    state["guard_checked"] = True
                if change == "not_queued":
                    state["local_review"]["before_dispatch"] = False
                if change == "session":
                    state["local_review"]["verified"] = True
                    state["local_alert"] = {"diagnosis": "XSS"}
                    monkeypatch.setattr(stream_investigation, "session_changed", lambda *_: True)
                db.execute("UPDATE investigations SET result=?", (json.dumps(state),))

        def run(seed, *args, **kwargs):
            starts.append((seed["case_id"], kwargs["previous_review"]))
            return {"case_id": case, "status": "needs_review"}

        monkeypatch.setattr(stream, "_context", before_claim)
        monkeypatch.setattr(stream, "_run", run)
        scheduler.dispatch(tmp_path, [row], {}, object())
        wait(list(scheduler.running.values()))
        if change == "local_only":
            assert starts == [(case, task.result())]
            assert case not in scheduler.queued_reviews
            scheduler.dispatch(tmp_path, [row], {}, None)
            assert len(starts) == 1
        else:
            assert not starts


def test_slow_job_does_not_block_another_or_duplicate(tmp_path, monkeypatch):
    entered = threading.Event()
    release = threading.Event()
    inputs = [stage(tmp_path, n) for n in range(1, 4)]
    rows = [row for _, row in inputs]
    calls = []

    def submit(seed, config):
        calls.append(seed["case_id"])
        if seed["src_ip"] == "192.0.2.1":
            entered.set()
            release.wait(8)
        return {"status": "failed", "error": "TimeoutError"}

    monkeypatch.setattr(stream.watch, "post_to_hengnao", submit)
    with ThreadPoolExecutor(max_workers=2) as workers:
        scheduler = stream.Scheduler(workers)
        try:
            scheduler.dispatch(tmp_path, rows, {}, None)
            assert entered.wait(3)
            assert len(scheduler.running) == 2 and len(queue.active(tmp_path)) == 3
            scheduler.running[inputs[1][0]["case_id"]].result(timeout=3)
            scheduler.collect(tmp_path)
            scheduler.dispatch(tmp_path, rows, {}, None)
            assert set(scheduler.running) == {inputs[0][0]["case_id"], inputs[2][0]["case_id"]}
        finally:
            release.set()
        wait(list(scheduler.running.values()))
        scheduler.collect(tmp_path)
    assert not queue.active(tmp_path) and len(set(calls)) == len(calls) == 3
    for case in calls:
        record = json.loads((tmp_path / (case + ".json")).read_text(encoding="utf-8"))
        assert record["disposition"]["status"] == "manual_only" and not record["registry_verified"]
        assert "candidate" not in record


def test_two_stalled_calls_do_not_block_read_only_review_of_next_alert(tmp_path, monkeypatch):
    queue_items = [stage(tmp_path, n) for n in (1, 2, 3)]
    rows = [row for _, row in queue_items]
    last = queue_items[-1][0]["case_id"]
    release = threading.Event()
    calls, reviews = [], []

    def delay(seed, config):
        calls.append(seed["case_id"])
        release.wait(5)
        return {"status": "failed", "error": "platform_rejected", "code": -504}

    def inspect(seed, records):
        reviews.append(seed["case_id"])
        return {"verified": True, "diagnosis": "insufficient_evidence", "evidence_log_ids": seed["evidence_log_ids"]}

    monkeypatch.setattr(stream.watch, "post_to_hengnao", delay)
    monkeypatch.setattr(stream.stream_investigation, "examine", inspect)
    with ThreadPoolExecutor(max_workers=2) as pool:
        scheduler = stream.Scheduler(pool)
        try:
            scheduler.dispatch(tmp_path, rows, {}, None)
            result = scheduler.queued_reviews[last].result(timeout=3)
            assert result["before_dispatch"] and last not in calls
            scheduler.dispatch(tmp_path, rows, {}, None)
            job, = [x for x in queue.active(tmp_path) if x["case_id"] == last]
            assert json.loads(job["result"])["local_review"] == result
        finally:
            release.set()
        wait(list(scheduler.running.values()))
        scheduler.collect(tmp_path)
        scheduler.dispatch(tmp_path, rows, {}, None)
        scheduler.running[last].result(timeout=3)
        scheduler.collect(tmp_path)
    assert not queue.active(tmp_path)
    state = json.loads((tmp_path / (last + ".json")).read_text())
    assert state["local_review"] == result
    assert calls.count(last) == reviews.count(last) == 1
    assert not state["registry_verified"] and "action" not in state and "candidate" not in state


def test_cooldown_survives_restart_and_only_retries_unaccepted(tmp_path, monkeypatch):
    seed, row = stage(tmp_path, 1)
    attempts = []

    def submit(current, config):
        attempts.append(current)
        return {"status": "failed", "error": "platform_rejected", "code": -301}

    monkeypatch.setattr(stream.watch, "post_to_hengnao", submit)
    with ThreadPoolExecutor(max_workers=2) as workers:
        for n in range(3):
            stream.recover(tmp_path)
            scheduler = stream.Scheduler(workers)
            scheduler.dispatch(tmp_path, [row], {}, None)
            wait(list(scheduler.running.values()))
            scheduler.collect(tmp_path)
            if n < 2:
                job, = queue.active(tmp_path)
                result = json.loads(job["result"])
                assert result["attempts"] == n + 1 and result["phase"] == "cooldown"
                assert result["retry_at"] >= time.time() + 29 * 2 ** n
                scheduler.dispatch(tmp_path, [row], {}, None)
                assert not scheduler.running
                monkeypatch.setattr(stream.time, "time", lambda t=result["retry_at"]: t + 1)
    assert attempts == [seed] * 3 and not queue.active(tmp_path)


def test_out_of_window_and_interrupted_jobs_are_not_submitted(tmp_path):
    one, _ = stage(tmp_path, 1)
    two, _ = stage(tmp_path, 2)
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET result=? WHERE case_id=?",
                   (json.dumps({"phase": "running", "input": one}), one["case_id"]))
    stream.recover(tmp_path)
    stream.Scheduler(None).dispatch(tmp_path, [], {}, None)
    assert not queue.active(tmp_path)
    for seed, expected in ((one, "interrupted"), (two, "window_elapsed")):
        entry = json.loads((tmp_path / (seed["case_id"] + ".json")).read_text(encoding="utf-8"))
        assert entry["error"] == expected


def test_local_review_is_scoped_and_never_submits_actions(monkeypatch, tmp_path):
    from src import investigation_scope

    monkeypatch.setenv("SECLOG_SCOPE_DATABASE", str(tmp_path / "scopes.sqlite3"))
    seed, row = group(1)
    _, foreign = group(2)
    end = {**row, "timestamp": seed["time_end"], "log_id": "LOG-20261221-7099"}
    calls = []

    def api(name, args):
        calls.append(name)
        if name == "query_logs":
            assert args["case_id"] != seed["case_id"] and args["time_start"] == seed["time_start"]
            scope = investigation_scope.lookup(args["case_id"])
            assert scope.subject_only and scope.source == seed["src_ip"] and scope.asset == seed["asset_id"]
            assert scope.end == datetime.fromisoformat(seed["time_end"])
            return {"meta": {"data_source": "clickhouse"}, "items": [row, foreign, end]}
        if name == "get_context":
            return {"meta": {"total": 1}, "asset_context": {"asset_id": row["asset_id"], "role": "web"}}
        if name == "search_knowledge":
            return {"meta": {"total": 1}, "items": [{"card_id": "KB-DEMO", "version": 1}]}
        assert name == "verify_results"
        assert args["case_id"] != seed["case_id"]
        return {"verified": True}

    monkeypatch.setattr(stream_response, "call_api", api)
    info = stream_investigation.examine(seed, [row, foreign, end])
    assert investigation_scope.lookup(seed["case_id"]) is None
    assert calls == ["query_logs", "get_context", "search_knowledge", "verify_results"]
    assert info["verified"] and info["evidence_log_ids"] == [row["log_id"]]
    assert info["cards"] == [{"card_id": "KB-DEMO", "version": 1}]


def test_slow_rejection_shows_local_review_before_return_and_reuses_it(tmp_path, monkeypatch):
    from api import review_console

    seed, row = stage(tmp_path, 1)
    calls = []
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(tmp_path / "investigations.sqlite3"))
    monkeypatch.setattr(stream, "LOCAL_REVIEW_DELAY", 0.02)

    def local_check(current, records):
        calls.append(current["case_id"])
        return {"case_id": "INV-STREAM-" + "e"*18, "verified": True, "diagnosis": "Scan",
                "evidence_log_ids": current["evidence_log_ids"]}

    def delayed(current, config):
        until = time.monotonic() + 3
        while time.monotonic() < until:
            job, = queue.active(tmp_path)
            progress = json.loads(job["result"])
            if progress.get("local_review"):
                assert progress["phase"] == "running"
                assert progress["local_review"]["case_id"] != current["case_id"]
                visible, = review_console.investigations(stream=True)
                assert visible["phase"] == "running" and visible["local_diagnosis"] == "Scan"
                assert visible["local_verified"] and visible["local_ready_seconds"] is not None
                assert visible["model_wait_seconds"] is None
                return {"status": "failed", "error": "platform_rejected", "code": -504}
            time.sleep(0.01)
        pytest.fail("平台请求返回前没有本地证据")

    monkeypatch.setattr(stream_investigation, "examine", local_check)
    monkeypatch.setattr(stream.watch, "post_to_hengnao", delayed)
    with ThreadPoolExecutor(max_workers=2) as workers:
        scheduler = stream.Scheduler(workers)
        scheduler.dispatch(tmp_path, [row], {}, None)
        result = scheduler.running[seed["case_id"]].result(timeout=5)
        scheduler.collect(tmp_path)
    assert calls == [seed["case_id"]]
    assert result["local_review"]["prepared_seconds"] <= result["model_wait_seconds"]
    assert result["disposition"]["status"] == "manual_only"
    assert not result["registry_verified"] and result["result"] is None and "candidate" not in result
    visible, = review_console.investigations(stream=True)
    assert visible["platform_code"] == -504 and visible["local_verified"]
    assert visible["model_wait_seconds"] >= visible["local_ready_seconds"]


def test_local_check_does_not_replace_late_verified_model_result(tmp_path, monkeypatch):
    seed, row = stage(tmp_path, 4)
    seed["patrol"] = True
    monkeypatch.setattr(stream, "LOCAL_REVIEW_DELAY", 0)
    monkeypatch.setattr(stream_response, "call_api", lambda name, _: {"verified": name == "verify_results"})
    monkeypatch.setattr(stream, "_candidate", lambda *_: "pending")
    started = threading.Event()
    finished = threading.Event()

    def wait_for_cloud(*_):
        started.set()
        assert finished.wait(4)
        return {"verified": True, "diagnosis": "Scan"}

    def benign(*_):
        assert started.wait(3)
        return {"status": "sent", "result": {
            "case_id": seed["case_id"], "attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"],
            "attack_type": "none", "risk_level": "LOW", "is_malicious": False,
            "evidence_log_ids": seed["evidence_log_ids"], "attack_chain_summary": "单次页面访问失败。",
            "unknown_items": "无。", "recommended_action": "none", "requires_human_approval": False,
        }}

    monkeypatch.setattr(stream_investigation, "examine", wait_for_cloud)
    monkeypatch.setattr(stream.watch, "post_to_hengnao", benign)
    with ThreadPoolExecutor(1) as pool:
        try:
            task = pool.submit(stream._run, seed, [row], {}, tmp_path, None, can_defer=True)
            record = task.result(timeout=3)
            assert record["registry_verified"] and record["status"] == "patrol_clear"
            assert record["diagnosis"] == "none" and record["disposition"]["status"] == "no_action"
        finally:
            finished.set()


def test_delayed_local_check_cannot_overwrite_completed_task(tmp_path, monkeypatch):
    seed, row = stage(tmp_path, 2)
    case = seed["case_id"]
    monkeypatch.setattr(stream, "LOCAL_REVIEW_DELAY", 0)
    final = {"case_id": case, "status": "needs_review", "registry_verified": True}

    def concurrent(*args):
        queue.complete(tmp_path, case, final)
        return {"verified": False}

    monkeypatch.setattr(stream_investigation, "examine", concurrent)
    stream._review_while_waiting(threading.Event(), time.monotonic(), tmp_path, seed, [row], 1)
    with queue.connect(tmp_path) as db:
        stored = json.loads(db.execute("SELECT result FROM investigations").fetchone()[0])
    assert stored == final


def test_fast_result_cancels_delayed_local_check(tmp_path, monkeypatch):
    seed, row = stage(tmp_path, 3)
    completed = threading.Event()
    completed.set()
    monkeypatch.setattr(stream_investigation, "examine", lambda *_: pytest.fail("快速返回时不应二次取证"))
    assert stream._review_while_waiting(completed, time.monotonic(), tmp_path, seed, [row], 1) is None


def test_scan_window_requires_five_distinct_queried_paths():
    seed, base = group(1)
    records = [{**base, "uri_or_target": f"/fixture/{i}", "log_id": f"log{i}"} for i in range(5)]
    seed["evidence_log_ids"] = [r["log_id"] for r in records]
    assert len(stream_investigation.scan_window(records, seed)) == 5
    for changes in (
        {"src_ip": "192.0.2.99"}, {"asset_id": "different"}, {"status_code": 200},
        {"log_id": "foreign"}, {"uri_or_target": "/fixture/1?ref=other"},
        {"timestamp": (datetime.now(UTC) - timedelta(minutes=1)).isoformat()},
    ):
        assert not stream_investigation.scan_window([{**records[0], **changes}, *records[1:]], seed)
    assert not stream_investigation.scan_window(
        [{**r, "src_ip": "8.8.8.0"} for r in records], {**seed, "src_ip": "8.8.8.0"}
    )


def test_profile_history_excludes_today_failed_events_and_unrelated_users():
    seed, row = group(1)
    now = datetime.now(UTC)
    previous = {
        **row, "user": "sample", "log_source": "auth_log", "action_or_method": "login_success",
        "timestamp": (now - timedelta(days=1)).isoformat(),
    }
    current = {**previous, "timestamp": now.isoformat()}
    data = [previous, current, {**previous, "action_or_method": "login_failure"},
            {**previous, "user": "other"}, {**previous, "asset_id": "other"},
            {**previous, "timestamp": (now - timedelta(days=31)).isoformat()},
            {**previous, "trace_id": "different"}]
    history = stream.login_history(lambda _: "\n".join(map(json.dumps, data)), [current])
    assert history == [previous]
    proposal = stream_response.proposal(
        {**seed, "profile_only": True},
        {"attacker_ip": row["src_ip"], "recommended_action": "block_ip"}, [current], now=now,
    )
    assert proposal == (None, "profile_only")


def test_profile_pair_needs_current_source_time_and_reliable_history():
    rows = [{**r, "timestamp": r["timestamp"].replace(" ", "T") + "Z", "user": r["user_name"], "ingest_time": None}
            for r in profile_fixture()]
    today = datetime.now(UTC).date().isoformat()
    current = [r for r in rows if r["timestamp"].startswith(today)]
    history = stream.login_history(lambda _: "\n".join(map(json.dumps, rows)), current)
    assert len(history) == 33
    (seed, _), = stream.cases(current, history=history)
    assert seed["profile_only"] and seed["src_ip"] == "192.0.2.68"
    assert seed["profile_deviations"] == ["new_source_ip", "outside_active_hours"]
    assert set(seed["evidence_log_ids"]) <= {row["log_id"] for row in current}
