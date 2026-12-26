"""核对从 ClickHouse 确认写入到下一次巡检的时序、合并边界及通知失效时的降级。"""

import os
import sys
from concurrent.futures import Future
from types import SimpleNamespace

import pytest

from scripts.ops import stream_ingest, stream_wakeup, stream_watch


class Clock:
    def __init__(self):
        self.now = 0.0
        self.on_tick = None

    def monotonic(self):
        return self.now

    def time(self):
        return 1_800_000_000 + self.now

    def sleep(self, seconds):
        assert seconds > 0
        self.now += seconds
        if self.on_tick:
            self.on_tick(self.now)


@pytest.fixture
def setup(tmp_path, monkeypatch):
    marker = tmp_path / "verified"
    monkeypatch.setenv("SECLOG_STREAM_WAKE_FILE", str(marker))
    clock = Clock()
    for module in (stream_wakeup, stream_watch):
        monkeypatch.setattr(module, "time", clock)
    return clock, marker, stream_watch.Scheduler(None)


def touch(marker, n=1):
    assert stream_wakeup.notify(marker)
    os.utime(marker, (100 + n, 100 + n))


@pytest.mark.parametrize("busy", [False, True])
def test_new_record_wakes_even_if_both_workers_are_busy(setup, tmp_path, monkeypatch, busy):
    clock, marker, scheduler = setup
    if busy:
        scheduler.running = {"one": Future(), "two": Future()}

        def wait(tasks, timeout, return_when):
            assert not any(t.done() for t in tasks)
            clock.sleep(timeout)
            return SimpleNamespace(done=set())

        monkeypatch.setattr(stream_watch, "wait", wait)
    scheduler.begin_poll()

    def during_wait(now):
        if now < 0.5:
            touch(marker, int(now * 10))

    clock.on_tick = during_wait
    scheduler.wait_for_poll(tmp_path)
    assert clock.now == pytest.approx(1)
    assert marker.stat().st_size == 0
    scheduler.begin_poll()
    scheduler.wait_for_poll(tmp_path)
    assert clock.now == pytest.approx(11)


def test_query_in_flight_and_file_recreation_are_observed(setup, tmp_path):
    clock, marker, scheduler = setup
    touch(marker)
    scheduler.begin_poll()
    clock.now = 2
    touch(marker, 10)
    scheduler.wait_for_poll(tmp_path)
    assert clock.now == pytest.approx(2.25)
    scheduler.begin_poll()
    marker.unlink()
    scheduler.wait_for_poll(tmp_path)
    assert clock.now == pytest.approx(12.25)
    scheduler.begin_poll()
    touch(marker, 20)
    scheduler.wait_for_poll(tmp_path)
    assert clock.now == pytest.approx(13.25)


def test_continuous_traffic_cannot_postpone_or_flood_polls(setup, tmp_path):
    clock, marker, scheduler = setup
    clock.on_tick = lambda now: touch(marker, int(now * 1000))
    for _ in range(6):
        scheduler.begin_poll()
        before = clock.now
        scheduler.wait_for_poll(tmp_path)
        assert 0.99 <= clock.now - before <= 1.21


@pytest.mark.parametrize("awaiting,seconds", [(False, 10), (True, 2)])
def test_idle_or_unavailable_marker_preserves_regular_poll(setup, tmp_path, awaiting, seconds):
    clock, _, scheduler = setup
    scheduler.awaiting_logs = awaiting
    scheduler.begin_poll()
    scheduler.wait_for_poll(tmp_path)
    assert clock.now == pytest.approx(seconds)
    assert not stream_wakeup.notify(tmp_path / "missing" / "verified")


def test_released_worker_preempts_batched_wake(setup, tmp_path, monkeypatch):
    clock, marker, scheduler = setup
    finished = Future()
    finished.set_result(None)
    scheduler.running = {"old": finished}
    touch(marker)
    monkeypatch.setattr(scheduler, "collect", lambda _: scheduler.running.clear())
    monkeypatch.setattr(stream_watch.queue, "active", lambda _: [{"result": '{"phase":"ready"}', "case_id": "next"}])
    scheduler.wait_for_poll(tmp_path)
    assert clock.now == 0


def writer_fixture(monkeypatch, messages, order):
    class Consumer:
        def __iter__(self):
            return iter(SimpleNamespace(value=entry, partition=0, offset=i) for i, entry in enumerate(messages))

        def commit(self):
            order.append("commit")

    monkeypatch.setitem(sys.modules, "kafka", SimpleNamespace(KafkaConsumer=lambda *a, **k: Consumer()))
    monkeypatch.setattr(stream_ingest.ch, "load_env", lambda *_: {})


def test_signal_follows_verified_event_and_failed_wake_does_not_prevent_commit(tmp_path, monkeypatch):
    order = []
    writer_fixture(monkeypatch, ['{"ignored":true}', '{"error":true}', '{}', '{}'], order)
    monkeypatch.setenv("SECLOG_STREAM_WAKE_FILE", str(tmp_path / "verified"))

    def store(*_):
        order.append("verified")
        return "LOG-20261226-0001"

    def notify(path):
        order.append("notify")
        return order.count("notify") > 1

    monkeypatch.setattr(stream_ingest, "store_event", store)
    monkeypatch.setattr(stream_wakeup, "notify", notify)
    stream_ingest.consume()
    assert order == ["commit", "commit", "verified", "notify", "commit", "verified", "notify", "commit"]


def test_storage_conflict_does_not_signal_or_commit(tmp_path, monkeypatch):
    order = []
    writer_fixture(monkeypatch, ['{}'], order)
    monkeypatch.setenv("SECLOG_STREAM_WAKE_FILE", str(tmp_path / "verified"))

    def conflict(*_):
        raise ValueError("数据冲突")

    monkeypatch.setattr(stream_ingest, "store_event", conflict)
    with pytest.raises(ValueError, match="数据冲突"):
        stream_ingest.consume()
    assert not order and not (tmp_path / "verified").exists()
