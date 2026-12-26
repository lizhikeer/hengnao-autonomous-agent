"""核对慢查单、补查唤醒、跨案回执和重启恢复。模拟接口只允许查单，不提交处置。"""

import json
import threading
import time
from concurrent.futures import Future, wait

import pytest
from test_stream_jobs import group, stage

from scripts.ops import patrol_queue as queue
from scripts.ops import stream_receipts as receipts
from scripts.ops import stream_response, stream_watch


@pytest.fixture
def tracker(tmp_path, monkeypatch):
    monkeypatch.setenv("SECLOG_RESPONSE_SUBMIT_TOKEN", "isolated")
    monkeypatch.delenv("SECLOG_STREAM_WAKE_FILE", raising=False)
    queue.initialize(tmp_path)
    worker = receipts.ReceiptTracker()
    yield worker
    worker.workers.shutdown(wait=True, cancel_futures=True)


def finished(root, n):
    seed, _ = stage(root, n)
    case = seed["case_id"]
    folder = root / case
    folder.mkdir()
    record = {"case_id": case, "input": seed, "status": "needs_review", "diagnosis": "Scan",
              "disposition": {"status": "executed", "action": "rate_limit", "action_id": f"ACT-{n}"}}
    stream_watch.write(folder / "result.json", record)
    queue.complete(root, case, record)
    return record


def stored(root, case):
    with queue.connect(root) as db:
        row = db.execute("SELECT result FROM investigations WHERE case_id=?", (case,)).fetchone()
    return json.loads(row[0])


def revoked(body, n):
    seed, _ = group(n)
    return {"case_id": body["case_id"], "target": seed["src_ip"], "asset_id": seed["asset_id"],
            "status": "revoked", "action": "rate_limit", "action_id": body["action_id"],
            "post_check": {"passed": True, "recovery": {"state": "restored"}}}


def drain(tracker, root):
    until = time.monotonic() + 5
    while tracker.running:
        assert time.monotonic() < until
        wait(list(tracker.running.values()), timeout=0.25)
        tracker.collect(root)
    assert not tracker.waiting


def test_parallel_reads_never_block_new_alert_or_resubmit(tmp_path, tracker, monkeypatch):
    orders = [finished(tmp_path, n) for n in range(1, 6)]
    seed, log = stage(tmp_path, 6)
    release, two, reviewed = threading.Event(), threading.Event(), threading.Event()
    calls = []
    scheduler = stream_watch.Scheduler(None)
    scheduler.receipts = tracker
    scheduler.running = {"busy_1": Future(), "busy_2": Future()}

    def call(name, body, **kwargs):
        assert name == "response_receipt"
        calls.append(body["action_id"])
        if len(calls) == 2:
            two.set()
        assert release.wait(5)
        return revoked(body, int(body["action_id"][4:]))

    def local(job, rows):
        assert job["case_id"] == seed["case_id"] and rows == [log]
        reviewed.set()
        return {"verified": False}

    monkeypatch.setattr(stream_response, "call_api", call)
    monkeypatch.setattr(stream_watch, "_read_only_review", local)
    monkeypatch.setattr(stream_watch, "cases", lambda *a, **k: [])
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: pytest.fail("模型名额已满"))
    try:
        stream_watch.poll(lambda _: json.dumps(log), {}, tmp_path, scheduler=scheduler)
        assert two.wait(2) and reviewed.wait(2)
        scheduler.queued_reviews[seed["case_id"]].result(timeout=3)
        assert stored(tmp_path, seed["case_id"])["local_review"]["before_dispatch"]
        for _ in range(4):
            tracker.schedule(tmp_path)
        assert len(calls) == len(tracker.running) == 2 and len(tracker.waiting) == 3
    finally:
        release.set()
    drain(tracker, tmp_path)
    assert sorted(calls) == [f"ACT-{n}" for n in range(1, 6)]
    for order in orders:
        case = order["case_id"]
        value = stored(tmp_path, case)
        assert value["disposition"]["status"] == "revoked"
        for path in (tmp_path / case / "result.json", tmp_path / (case + ".json")):
            assert value == json.loads(path.read_text(encoding="utf-8"))
    assert not receipts._due(tmp_path)


def test_slow_result_must_match_version_before_writing_files(tmp_path, tracker, monkeypatch):
    record = finished(tmp_path, 1)
    case = record["case_id"]
    monkeypatch.setattr(stream_response, "call_api", lambda name, body, **kw: revoked(body, 1))
    tracker.schedule(tmp_path)
    tracker.running[case].result(timeout=3)
    assert stored(tmp_path, case) == record  # 工作线程已返回，尚未提交。
    record["disposition"].update(action_id="different")
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET result=? WHERE case_id=?", (json.dumps(record), case))
    stream_watch.write(tmp_path / case / "result.json", record)
    tracker.collect(tmp_path)
    assert stored(tmp_path, case) == record
    assert json.loads((tmp_path / case / "result.json").read_text(encoding="utf-8")) == record


@pytest.mark.parametrize("finish_first", [True, False])
def test_inflight_early_receipt_never_replaces_model_progress(tmp_path, tracker, monkeypatch, finish_first):
    seed, log = group(2)
    case = seed["case_id"]
    early = {"local_case_id": "local", "status": "executed", "action": "rate_limit", "action_id": "ACT-2"}
    queue.register(tmp_path, {"case_id": case, "source": seed["src_ip"], "diagnosis": "unknown"}, [log],
                   job={"input": seed, "phase": "running", "early": early, "attempts": 1})
    monkeypatch.setattr(stream_response, "call_api", lambda name, body, **kw: {**revoked(body, 2), "provisional": True})
    tracker.schedule(tmp_path)
    tracker.running[case].result(timeout=3)
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET result=json_set(result,'$.progress',42) WHERE case_id=?", (case,))
    if not finish_first:
        tracker.collect(tmp_path)
        state = stored(tmp_path, case)
        assert state["progress"] == 42 and state["early"]["status"] == "revoked"
    folder = tmp_path / case
    folder.mkdir()
    result = {"case_id": case, "input": seed, "status": "needs_review", "action": early,
              "disposition": early, "diagnosis": "Scan", "registry_verified": True}
    stream_watch.write(folder / "result.json", result)
    stream_watch._finish(tmp_path, case, result)
    tracker.collect(tmp_path)
    if finish_first:
        assert stored(tmp_path, case)["disposition"] == early
        tracker.schedule(tmp_path)
        drain(tracker, tmp_path)
    current = stored(tmp_path, case)
    assert current["registry_verified"] and current["diagnosis"] == "Scan"
    assert current["disposition"]["status"] == "revoked"
    assert current == json.loads((folder / "result.json").read_text(encoding="utf-8"))


def test_faulty_snapshot_does_not_prevent_other_receipts_and_disk_recovery(tmp_path, tracker, monkeypatch, capsys):
    bad, good, saved = [finished(tmp_path, i) for i in range(1, 4)]
    (tmp_path / bad["case_id"] / "result.json").write_text("private-error", encoding="utf-8")
    saved["disposition"].update(status="revoked")
    saved["post_check"] = {"recovery": {"state": "restored"}}
    stream_watch.write(tmp_path / saved["case_id"] / "result.json", saved)
    monkeypatch.setattr(stream_response, "call_api", lambda name, body, **kw: revoked(body, 2))
    tracker.schedule(tmp_path)
    drain(tracker, tmp_path)
    assert stored(tmp_path, good["case_id"])["disposition"]["status"] == "revoked"
    assert stored(tmp_path, saved["case_id"]) == saved
    assert stored(tmp_path, bad["case_id"]) == bad
    output = capsys.readouterr().out
    assert "receipt_error" in output and "private-error" not in output


def test_receipt_index_ignores_closed_cases_and_throttles_missing(tmp_path, tracker):
    for n, due in enumerate((time.time() + 600, "bad", 0, 0), 1):
        r = finished(tmp_path, n)
        r["disposition"].update(status="unknown", request_ref="f" * 32, lookup_after=due)
        with queue.connect(tmp_path) as db:
            db.execute("UPDATE investigations SET result=?, updated=? WHERE case_id=?", (json.dumps(r), n, r["case_id"]))
    first = group(3)[0]["case_id"]
    assert receipts._due(tmp_path) == [first]
    with queue.connect(tmp_path) as db:
        plan = db.execute(f"EXPLAIN QUERY PLAN SELECT case_id FROM investigations WHERE {receipts._TRACKED} "
                          "ORDER BY updated,case_id").fetchall()
    assert any("tracked_receipts" in row["detail"] for row in plan)


def test_busy_local_pool_wakes_for_another_read(tmp_path, monkeypatch):
    queue.initialize(tmp_path)
    _, row = stage(tmp_path, 8)
    scheduler = stream_watch.Scheduler(None)
    scheduler.running = {"busy_1": Future(), "busy_2": Future()}
    monkeypatch.setattr(stream_watch._local_workers, "submit_check", lambda *_a, **_kw: None)
    scheduler.dispatch(tmp_path, [row], {}, None)
    assert scheduler.local_waiting and not scheduler.queued_reviews
    scheduler.refill_after = time.monotonic()
    monkeypatch.setattr(stream_watch, "wait", lambda *_a, **_kw: pytest.fail("不应继续等待模型"))
    scheduler.wait_for_poll(tmp_path)
