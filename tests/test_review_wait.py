"""用隔离台账核对复核超时、并发饱和与迟到回读，禁止重发、扩权或覆盖初查。"""

import json
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor

import pytest
from test_stream_jobs import group, stage

from api import review_console
from scripts.ops import patrol_queue as queue
from scripts.ops import review_wait, stream_response
from scripts.ops import stream_watch as watch


@pytest.fixture(autouse=True)
def sandbox(tmp_path, monkeypatch):
    queue.initialize(tmp_path)
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(tmp_path / "investigations.sqlite3"))
    monkeypatch.delenv("SECLOG_LATE_REVIEW", raising=False)
    monkeypatch.setattr(watch, "REVIEW_WAIT_SECONDS", 0.05)
    monkeypatch.setattr(watch, "LOCAL_REVIEW_DELAY", 0)
    monkeypatch.setattr(watch.watch, "post_to_hengnao", lambda *_: {"status": "failed", "error": "TimeoutError"})
    monkeypatch.setattr(stream_response, "submit", lambda *_: pytest.fail("复核不能发起处置"))
    monkeypatch.setattr(watch, "_candidate", lambda *_: pytest.fail("复核不能生成候选案例"))


def link(seed):
    return {"port": 22, "accounts": 3, "pairs": 3, "probed_ports": 4, "elapsed_seconds": 30,
            "failure_ids": seed["evidence_log_ids"]}


def test_late_local_and_network_stay_separate_from_the_original_case(tmp_path, monkeypatch):
    seed, row = group(1)
    seed["network_support"] = link(seed)
    local, network = Future(), Future()
    monkeypatch.setattr(watch._network_workers, "submit_check", lambda *_: network)
    monkeypatch.setattr(watch, "_read_only_review", lambda *_: pytest.fail("超时不能另起查询"))
    monkeypatch.setattr(watch, "REVIEW_WAIT_SECONDS", 0)
    result = watch._run(seed, [row], {}, tmp_path, None, queued_review=local, can_defer=True)
    watch._finish(tmp_path, seed["case_id"], result)
    assert result["review_status"] == {"local": "deadline", "network": "deadline"}
    assert result["network_review"]["rechecked"] is False
    assert result["error"] == "TimeoutError" and result["disposition"]["status"] == "manual_only"
    before = (tmp_path / seed["case_id"] / "result.json").read_bytes()
    local.set_result({"verified": True, "diagnosis": "Scan", "evidence_log_ids": [row["log_id"]],
                      "recommendation": "block_ip", "cards": ["do not publish"]})
    network.set_result(True)
    visible, = review_console.investigations(stream=True)
    assert visible["late_checks"]["local"]["diagnosis"] == "Scan"
    assert visible["late_checks"]["network"]["verified"] is True
    assert not visible["registry_verified"] and not visible["candidate"] and not visible["action"]
    assert "recommendation" not in visible["late_checks"]["local"]
    assert (tmp_path / seed["case_id"] / "result.json").read_bytes() == before
    with queue.connect(tmp_path) as db:
        stored = db.execute("SELECT result FROM investigations").fetchone()[0]
        assert json.loads(stored) == result
        db.execute("UPDATE investigations SET result=json_set(result,'$.attempts',2)")
    newer, = review_console.investigations(stream=True)
    assert not newer["late_checks"]


@pytest.mark.parametrize(("mode", "expected"), [
    ("failure", "failed"), ("timeout", "query_timeout"), ("cancel", "cancelled"),
])
def test_query_exception_does_not_hide_model_error_or_start_another_check(tmp_path, monkeypatch, mode, expected):
    seed, row = group(2)
    task = Future()
    if mode == "cancel":
        task.cancel()
    else:
        task.set_exception((TimeoutError if mode == "timeout" else ValueError)("private query"))
    monkeypatch.setattr(watch, "_read_only_review", lambda *_: pytest.fail("不能重新查询"))
    result = watch._run(seed, [row], {}, tmp_path, None, queued_review=task)
    assert result["review_status"] == {"local": expected} and result["error"] == "TimeoutError"
    assert "private query" not in json.dumps(result)


def test_local_failure_after_model_deadline_does_not_leak_payload(tmp_path, monkeypatch):
    seed, row = group(3)
    task = Future()
    monkeypatch.setattr(watch, "REVIEW_WAIT_SECONDS", 0)
    result = watch._run(seed, [row], {}, tmp_path, None, queued_review=task)
    watch._finish(tmp_path, seed["case_id"], result)
    task.set_result({"verified": True, "evidence_gap": "unconfirmed_scan",
                     "diagnosis": "Scan", "evidence_log_ids": ["foreign"]})
    visible, = review_console.investigations(stream=True)
    note = visible["late_checks"]["local"]
    assert not note["verified"] and "diagnosis" not in note and "foreign" not in str(note)


def test_one_deadline_for_both_waits(tmp_path, monkeypatch):
    seed, row = group(4)
    seed["network_support"] = link(seed)
    local, network = Future(), Future()
    monkeypatch.setattr(watch._network_workers, "submit_check", lambda *_: network)
    clock = [10.0]
    waits = []

    def expired(timeout):
        waits.append(timeout)
        clock[0] += timeout
        raise TimeoutError

    monkeypatch.setattr(watch.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(local, "result", expired)
    monkeypatch.setattr(network, "result", expired)
    watch._run(seed, [row], {}, tmp_path, None, queued_review=local)
    assert waits == pytest.approx([watch.REVIEW_WAIT_SECONDS, 0])


def test_queue_is_bounded_and_capacity_returns_after_completion(tmp_path, monkeypatch):
    release = threading.Event()
    with review_wait.ReviewPool("review-test", workers=1) as pool:
        monkeypatch.setattr(watch, "_local_workers", pool)
        monkeypatch.setattr(watch, "_network_workers", pool)
        first = pool.submit_check(release.wait, 4)
        try:
            assert pool.submit_check(lambda: True) is None
            seed, row = group(5)
            seed["network_support"] = link(seed)
            result = watch._run(seed, [row], {}, tmp_path, None, can_defer=True)
            assert result["review_status"] == {"local": "busy", "network": "busy"}
            assert not result["network_review"]["rechecked"] and not result.get("action")
        finally:
            release.set()
        first.result(timeout=2)
        pool.submit(lambda: None).result(timeout=2)
        assert pool.submit_check(lambda: 42).result(timeout=2) == 42


def test_wait_keeps_poll_interval_when_only_cooldown_remains(tmp_path, monkeypatch):
    seed, _ = stage(tmp_path, 9)
    future = Future()
    future.set_result({"case_id": seed["case_id"], "phase": "cooldown", "attempts": 1,
                       "input": seed, "retry_at": time.time() + 30})
    scheduler = watch.Scheduler(None)
    scheduler.running[seed["case_id"]] = future
    sleeps = []
    monkeypatch.setattr(watch.time, "sleep", sleeps.append)
    scheduler.wait_for_poll(tmp_path)
    assert len(sleeps) == 1 and 8 < sleeps[0] <= 10
    assert not scheduler.running and len(queue.active(tmp_path)) == 1


def test_ordinary_model_grace_period_keeps_local_workers_available(tmp_path, monkeypatch):
    first = [stage(tmp_path, i) for i in (1, 2)]
    release = threading.Event()
    entered = threading.Barrier(3)
    cloud, local = [], []

    def stall(seed, config):
        cloud.append(seed["case_id"])
        entered.wait(timeout=5)
        release.wait(timeout=5)
        return {"status": "failed", "error": "TimeoutError"}

    def review(seed, rows):
        local.append(seed["case_id"])
        return {"verified": False}

    monkeypatch.setattr(watch.watch, "post_to_hengnao", stall)
    monkeypatch.setattr(watch, "_read_only_review", review)
    monkeypatch.setattr(watch, "LOCAL_REVIEW_DELAY", 30)
    with ThreadPoolExecutor(max_workers=2) as workers, review_wait.ReviewPool("grace", queued=2) as checks:
        monkeypatch.setattr(watch, "_local_workers", checks)
        scheduler = watch.Scheduler(workers)
        rows = [row for _, row in first]
        try:
            scheduler.dispatch(tmp_path, rows, {}, None)
            entered.wait(timeout=5)
            added = [stage(tmp_path, i) for i in (3, 4)]
            rows.extend(row for _, row in added)
            scheduler.dispatch(tmp_path, rows, {}, None)
            for seed, _ in added:
                result = scheduler.queued_reviews[seed["case_id"]].result(timeout=2)
                assert result["before_dispatch"]
            assert sorted(local) == sorted(seed["case_id"] for seed, _ in added)
            assert sorted(cloud) == sorted(seed["case_id"] for seed, _ in first)
        finally:
            release.set()
        for task in scheduler.running.values():
            task.result(timeout=3)
        scheduler.collect(tmp_path)
        # 两次快速失败各补查一次，已排队的两件也各只查一次。
        assert sorted(local) == sorted(seed["case_id"] for seed, _ in first + added)


def test_cancelled_delays_and_completed_checks_return_one_slot_each():
    calls = []
    with review_wait.ReviewPool("delay", workers=1, queued=1) as pool:
        pending = [pool.defer_check(60, calls.append, i) for i in (1, 2)]
        assert all(pending) and pool.submit_check(lambda: 0) is None
        assert pool.defer_check(60, lambda: 1) is None
        for task in pending:
            assert task.finish() is None and task.finish() is None
        assert calls == []
        arrived = threading.Event()
        due = pool.defer_check(0, arrived.set)
        assert arrived.wait(timeout=2)
        task = due.finish()
        assert task is due.finish()
        task.result(timeout=2)
        pool.submit(lambda: None).result(timeout=2)
        assert pool.submit_check(lambda: 42).result(timeout=2) == 42


def test_stopped_worker_releases_delayed_capacity_without_running(monkeypatch):
    launches = []

    class Timer:
        def __init__(self, delay, callback, args):
            launches.append(lambda: callback(*args))

        def start(self):
            pass

        def cancel(self):
            pass

    monkeypatch.setattr(threading, "Timer", Timer)
    with review_wait.ReviewPool("stop", workers=1) as pool:
        task = pool.defer_check(3, lambda: pytest.fail("取消后不能执行"))
        assert task.finish() is None
        launches[0]()
        second = pool.defer_check(3, lambda: pytest.fail("关闭后不能执行"))
        assert second is not None
    launches[1]()
    assert second.finish() is None
    assert pool.capacity.acquire(blocking=False) and not pool.capacity.acquire(blocking=False)


def test_queued_checks_refill_while_models_are_busy(tmp_path, monkeypatch):
    jobs = [stage(tmp_path, i) for i in range(1, 7)]
    scheduler = watch.Scheduler(None)
    scheduler.running = {"slow1": Future(), "slow2": Future()}
    waiting = []

    def submit(fn, done, started, directory, seed, records, attempt, **options):
        assert options["queued"] and fn is watch._review_while_waiting
        task = Future()
        waiting.append((seed["case_id"], task))
        return task

    monkeypatch.setattr(watch._local_workers, "submit_check", submit)
    monkeypatch.setattr(watch, "REVIEW_REFILL_SECONDS", .05)
    rows = [row for _, row in jobs]
    for batch in range(3):
        scheduler.dispatch(tmp_path, rows, {}, None)
        assert len(waiting) == (batch + 1) * 2
        assert scheduler.local_waiting == (batch < 2)
        for _, check in waiting[-2:]:
            check.set_result({"verified": True})
        if batch < 2:
            start = time.monotonic()
            scheduler.wait_for_poll(tmp_path, interval=1.5)
            assert time.monotonic() - start < 1
    assert not any(f.done() for f in scheduler.running.values())
    assert len({case for case, _ in waiting}) == len(jobs)
    assert all(json.loads(j["result"])["attempts"] == 0 for j in queue.active(tmp_path))


def test_local_wakeup_does_not_delay_a_free_model_slot(tmp_path):
    jobs = [stage(tmp_path, i) for i in range(4)]
    scheduler = watch.Scheduler(None)
    first = jobs[0][0]
    done = Future()
    done.set_result({"case_id": first["case_id"], "status": "needs_review"})
    scheduler.running = {first["case_id"]: done, "slow": Future()}
    scheduler.queued_reviews = {job["case_id"]: Future() for job, _ in jobs[1:3]}
    scheduler.local_waiting = True
    scheduler.refill_after = time.monotonic() + 30
    start = time.monotonic()
    scheduler.wait_for_poll(tmp_path, interval=1.5)
    assert time.monotonic() - start < 1 and first["case_id"] not in scheduler.running
    assert not any(t.done() for t in scheduler.queued_reviews.values())


def test_full_network_pool_cannot_promote_verified_model_result(tmp_path, monkeypatch):
    seed, row = group(11)
    seed["network_support"] = link(seed)
    verdict = {"case_id": seed["case_id"], "is_malicious": False, "attack_type": "none",
               "attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"], "risk_level": "LOW",
               "recommended_action": "none", "requires_human_approval": False,
               "evidence_log_ids": seed["evidence_log_ids"], "attack_chain_summary": "模型判为普通访问。",
               "unknown_items": "登录关联待查。"}
    monkeypatch.setattr(watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    monkeypatch.setattr(stream_response, "call_api", lambda *_: {"verified": True})
    monkeypatch.setattr(watch._network_workers, "submit_check", lambda *_: None)
    record = watch._run(seed, [row], {}, tmp_path, None)
    assert record["error"] == "network_pending" and record["registry_verified"]
    assert record["disposition"]["status"] == "manual_only" and not record.get("candidate")
    assert not record["network_review"]["rechecked"] and record["review_status"] == {"network": "busy"}


def test_backlog_wakes_after_slot_release_even_if_both_reviews_stall(tmp_path, monkeypatch):
    calls, queries = [], []
    gate = threading.Event()
    jobs = [stage(tmp_path, i) for i in (6, 7, 8)]
    rows = [r for _, r in jobs]
    third = jobs[-1][0]["case_id"]

    def model(seed, config):
        calls.append(seed["case_id"])
        return {"status": "failed", "error": "TimeoutError"}

    def blocked(seed, records):
        queries.append(seed["case_id"])
        gate.wait(4)
        return {"verified": False}

    monkeypatch.setattr(watch.watch, "post_to_hengnao", model)
    monkeypatch.setattr(watch, "_read_only_review", blocked)
    with ThreadPoolExecutor(max_workers=2) as workers, review_wait.ReviewPool("blocked", queued=2) as checks:
        monkeypatch.setattr(watch, "_local_workers", checks)
        scheduler = watch.Scheduler(workers)
        try:
            scheduler.dispatch(tmp_path, rows, {}, None)
            started = time.monotonic()
            scheduler.wait_for_poll(tmp_path, interval=2)
            assert time.monotonic() - started < 1.5
            assert third not in calls
            scheduler.dispatch(tmp_path, rows, {}, None)
            scheduler.running[third].result(timeout=2)
            assert sorted(calls) == sorted(seed["case_id"] for seed, _ in jobs)
        finally:
            gate.set()
        for future in scheduler.running.values():
            future.result(timeout=2)
        scheduler.collect(tmp_path)
    assert not queue.active(tmp_path) and len(queries) == len(set(queries))
