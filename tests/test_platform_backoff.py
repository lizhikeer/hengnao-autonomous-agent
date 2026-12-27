"""验证平台连续故障时保留本地调查、限制新请求，并在有效回执后恢复双并发。"""

import json
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from test_stream_jobs import stage

from scripts.ops import patrol_queue as queue
from scripts.ops import stream_recheck, stream_watch

OUTAGE = {"platform_code": -504, "error": "platform_rejected", "platform_category": "platform_internal"}


@pytest.fixture
def clock(monkeypatch):
    timer = SimpleNamespace(now=100.0, time=time.time, sleep=Mock())
    timer.monotonic = lambda: timer.now
    monkeypatch.setattr(stream_recheck, "time", timer)
    monkeypatch.setattr(stream_watch, "time", timer)
    monkeypatch.delenv("SECLOG_STREAM_WAKE_FILE", raising=False)
    return timer


def outage(platform):
    for key in ("A", "B", "C"):
        platform.observe(key, OUTAGE)


@pytest.mark.parametrize("failure", [
    OUTAGE, {"error": "TimeoutError"}, {"error": "URLError"}, {"http_status": 503},
    {"platform_code": -504}, {"platform_code": -504, "platform_category": "remote_timeout"},
])
def test_only_distinct_failures_in_one_window_count(clock, failure):
    platform = stream_recheck.PlatformBackoff()
    for _ in range(5):
        platform.observe("A", failure)
    platform.observe("B", failure)
    assert not platform.waiting()
    clock.now += 301
    platform.observe("C", failure)
    platform.observe("D", failure)
    assert not platform.waiting()
    platform.observe("E", failure)
    assert platform.waiting() and platform.until == clock.now + 30


@pytest.mark.parametrize("other", [
    {"platform_code": -504, "platform_category": "workflow_code"},
    {"platform_code": -504, "platform_category": "evidence_scope"},
    {"platform_code": -301}, {"platform_code": -303}, {"error": "invalid_evidence"},
    {"registry_verified": True}, {"http_status": 403},
    {"error": "TimeoutError", "late_review": {"verified": True}},
])
def test_single_case_failures_and_verified_late_results_do_not_stop_dispatch(clock, other):
    platform = stream_recheck.PlatformBackoff()
    platform.observe("A", OUTAGE)
    platform.observe("B", OUTAGE)
    platform.observe("C", other)
    platform.observe("D", OUTAGE)
    platform.observe("E", OUTAGE)
    assert not platform.waiting()


def test_two_exhausted_receivers_pause_dispatch_without_waiting_for_a_third_case(clock):
    platform = stream_recheck.PlatformBackoff()
    expired = {"error": "TimeoutError", "model_wait_seconds": 240,
               "late_review": {"verified": False, "error": "late_expired"}}
    platform.observe("A", expired)
    platform.observe("A", expired)
    assert not platform.waiting()
    clock.now += 1
    platform.observe("B", expired)
    assert platform.waiting() and platform.until == clock.now + 30
    clock.now += 30
    platform.started("C")
    assert platform.waiting()
    platform.observe("C", {"registry_verified": True})
    assert not platform.waiting() and not platform.failures


@pytest.mark.parametrize("other", [
    {"error": "TimeoutError"}, OUTAGE, {"http_status": 503},
    {"error": "TimeoutError", "late_review": {"verified": True}},
    {"error": "TimeoutError", "late_review": {"verified": False, "error": "invalid_evidence"}},
])
def test_slow_or_rejected_receipt_does_not_count_as_exhausted(clock, other):
    platform = stream_recheck.PlatformBackoff()
    expired = {"error": "TimeoutError", "late_review": {"verified": False, "error": "late_expired"}}
    platform.observe("A", expired)
    clock.now += 301
    platform.observe("B", expired)
    platform.observe("C", other)
    assert not platform.waiting()


def test_only_a_verified_trial_restores_capacity(clock):
    platform = stream_recheck.PlatformBackoff()
    outage(platform)
    for i, delay in enumerate((30, 60, 120, 120)):
        assert platform.until == clock.now + delay
        platform.observe("old", {"registry_verified": True})
        assert platform.waiting()
        clock.now += delay
        assert not platform.waiting()
        platform.started(i)
        assert platform.waiting()
        platform.observe("old", OUTAGE)
        assert platform.probe == i
        platform.observe(i, OUTAGE if i != 1 else {"platform_code": -301})
    clock.now += 120
    platform.started("next")
    platform.observe("next", {"registry_verified": True})
    assert not platform.waiting() and platform.until is None
    outage(platform)
    assert platform.until == clock.now + 30


def test_balance_error_immediately_limits_new_calls_until_verified(clock):
    platform = stream_recheck.PlatformBackoff()
    platform.observe("a", {**OUTAGE, "platform_category": "provider_balance"})
    assert platform.waiting() and platform.until == clock.now + 120
    clock.now += 120
    platform.started("b")
    platform.observe("b", {"registry_verified": True})
    assert not platform.waiting() and platform.delay == 30


def test_dispatch_preserves_local_checks_and_waits_for_one_probe(tmp_path, clock, monkeypatch):
    queue.initialize(tmp_path)
    batch = [stage(tmp_path, i) for i in range(1, 4)]
    rows = [r for _, r in batch]
    calls = []

    def run(seed, *args, **kwargs):
        calls.append(seed["case_id"])
        return {"case_id": seed["case_id"], "input": seed, "registry_verified": True, "status": "needs_review"}

    monkeypatch.setattr(stream_watch, "_run", run)
    monkeypatch.setattr(stream_watch, "_read_only_review", lambda *_: {"verified": False})
    monkeypatch.setattr(stream_watch.stream_response, "submit", lambda *_: pytest.fail("本地复核不能提交动作"))
    with ThreadPoolExecutor(max_workers=2) as pool:
        worker = stream_watch.Scheduler(pool)
        outage(worker.platform)
        for _ in range(3):
            worker.dispatch(tmp_path, rows, {}, None)
            for task in worker.queued_reviews.values():
                task.result(timeout=2)
        assert not worker.running and not calls
        assert all(json.loads(r["result"])["local_review"]["before_dispatch"] for r in queue.active(tmp_path))
        clock.now += 28
        worker.wait_for_poll(tmp_path)
        clock.sleep.assert_called_once_with(2)
        clock.now += 2
        worker.dispatch(tmp_path, rows, {}, None)
        worker.dispatch(tmp_path, rows, {}, None)
        assert len(worker.running) == 1
        next(iter(worker.running.values())).result(timeout=2)
        worker.collect(tmp_path)
        worker.dispatch(tmp_path, rows, {}, None)
        assert len(worker.running) == 2
        for task in worker.running.values():
            task.result(timeout=2)
        worker.collect(tmp_path)
    assert len(calls) == len(set(calls)) == 3 and not queue.active(tmp_path)


def test_downstream_reviews_wait_while_platform_unavailable(tmp_path, monkeypatch, clock):
    worker = stream_watch.Scheduler(None)
    outage(worker.platform)
    schedule = Mock(return_value=None)
    monkeypatch.setattr(stream_watch.stream_effect, "schedule", schedule)
    monkeypatch.setattr(stream_recheck, "schedule", schedule)
    stream_watch.poll(lambda sql: "", {}, tmp_path, scheduler=worker)
    assert not schedule.called
