"""验证恒脑已返回时的写回重试、重启接续和处置状态一致性。"""

import json
import sqlite3
import time
from concurrent.futures import Future, ThreadPoolExecutor
from unittest.mock import Mock

import pytest
from test_stream_jobs import group, stage

from scripts.ops import patrol_queue as queue
from scripts.ops import stream_watch as stream


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    queue.initialize(tmp_path)
    monkeypatch.delenv("SECLOG_STREAM_WAKE_FILE", raising=False)
    monkeypatch.setattr(stream.stream_response, "submit", lambda *_: pytest.fail("写回不能申请处置"))
    monkeypatch.setattr(stream.watch, "post_to_hengnao", lambda *_: pytest.fail("写回不能重发调查"))
    monkeypatch.setattr(stream, "_candidate", lambda *_: pytest.fail("写回不能重复生成案例"))


def finished(root, n, *, early=None):
    seed, row = group(n)
    case = seed["case_id"]
    state = {"phase": "running", "input": seed, "attempts": 1, "early": early}
    queue.register(root, {"case_id": case, "source": row["src_ip"], "diagnosis": "unknown"}, [row], job=state)
    folder = root / case
    folder.mkdir()
    receipt = early or {"status": "manual_only"}
    record = {"case_id": case, "input": seed, "status": "needs_review", "registry_verified": True,
              "disposition": receipt, "diagnosis": "Scan"}
    if early:
        record["action"] = receipt
    stream.write(folder / "result.json", record)
    ready = Future()
    ready.set_result(record)
    return case, ready


def snapshot(root, case):
    with queue.connect(root) as db:
        entry = db.execute("SELECT state,result FROM investigations WHERE case_id=?", (case,)).fetchone()
        notices = db.execute("SELECT count(*) FROM notifications WHERE case_id=? AND event='needs_review'",
                             (case,)).fetchone()[0]
    return entry["state"], json.loads(entry["result"]), notices


def assert_synced(root, case):
    status, result, count = snapshot(root, case)
    assert status == "needs_review" and count == 1
    assert result == json.loads((root / case / "result.json").read_text(encoding="utf-8"))
    assert result == json.loads((root / (case + ".json")).read_text(encoding="utf-8"))
    return result


@pytest.mark.parametrize("original,latest", [
    ({"status": "executed", "action_id": "ACT-1"}, {"status": "revoked", "action_id": "ACT-1"}),
    ({"status": "unknown", "request_ref": "ref"}, {"status": "executed", "request_ref": "ref",
                                                     "recovered": True, "action_id": "ACT-2"}),
])
def test_restart_preserves_newer_early_receipt(tmp_path, original, latest):
    common = {"local_case_id": "local", "action": "rate_limit"}
    case, _ = finished(tmp_path, 1, early={**common, **original})
    current = {**common, **latest, "post_check": {"passed": True}}
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET result=json_set(result,'$.early',json(?)) WHERE case_id=?",
                   (json.dumps(current), case))
    stream.recover(tmp_path)
    stream.recover(tmp_path)
    saved = assert_synced(tmp_path, case)
    assert saved["disposition"] == saved["action"] == current
    assert saved["post_check"] == current["post_check"] and saved["registry_verified"]


def test_newer_receipt_must_match_the_same_operation(tmp_path):
    original = {"local_case_id": "local", "action": "rate_limit", "status": "executed", "action_id": "ACT-1"}
    case, _ = finished(tmp_path, 1, early=original)
    other = {**original, "status": "revoked", "action_id": "ACT-2"}
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET result=json_set(result,'$.early',json(?)) WHERE case_id=?",
                   (json.dumps(other), case))
    stream.recover(tmp_path)
    assert assert_synced(tmp_path, case)["disposition"] == original


def test_summary_failure_can_be_recovered_after_restart(tmp_path, monkeypatch):
    case, future = finished(tmp_path, 1)
    write = stream.write

    def fail(path, data):
        if path == tmp_path / (case + ".json"):
            raise OSError("summary unwritable")
        write(path, data)

    with monkeypatch.context() as m:
        m.setattr(stream, "write", fail)
        with pytest.raises(OSError):
            stream._finish(tmp_path, case, future.result())
    status, _, notices = snapshot(tmp_path, case)
    assert status == "investigating" and notices == 0
    stream.recover(tmp_path)
    assert assert_synced(tmp_path, case) == future.result()


def test_finished_case_replay_cannot_replace_final_summary(tmp_path):
    case, future = finished(tmp_path, 1)
    stream._finish(tmp_path, case, future.result())
    stream._finish(tmp_path, case, {**future.result(), "diagnosis": "none"})
    assert assert_synced(tmp_path, case) == future.result()


def test_real_sqlite_writer_lock_defers_completion_without_blocking_for_seconds(tmp_path, monkeypatch):
    case, future = finished(tmp_path, 1)
    scheduler = stream.Scheduler(None)
    scheduler.running[case] = future
    with queue.connect(tmp_path) as blocker:
        blocker.execute("BEGIN IMMEDIATE")
        started = time.perf_counter()
        scheduler.collect(tmp_path)
        assert time.perf_counter() - started < 1
        assert not scheduler.running and case in scheduler.pending_writes
        assert snapshot(tmp_path, case)[0] == "investigating"
    delays = []
    monkeypatch.setattr(stream.time, "sleep", delays.append)
    scheduler.wait_for_poll(tmp_path)
    assert len(delays) == 1 and 0 < delays[0] <= 1
    started_at = scheduler.pending_writes[case][1]
    monkeypatch.setattr(stream.time, "monotonic", lambda: started_at)
    scheduler.collect(tmp_path)
    assert not scheduler.pending_writes
    assert assert_synced(tmp_path, case) == future.result()


def test_failure_while_writing_recovered_operation_does_not_lose_original_reference(tmp_path, monkeypatch):
    old = {"local_case_id": "local", "status": "unknown", "action": "rate_limit", "request_ref": "req"}
    case, future = finished(tmp_path, 1, early=old)
    latest = {**old, "recovered": True, "status": "executed", "action_id": "ACT-1"}
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET result=json_set(result,'$.early',json(?)) WHERE case_id=?",
                   (json.dumps(latest), case))
    with monkeypatch.context() as m:
        m.setattr(stream, "write", Mock(side_effect=OSError()))
        with pytest.raises(OSError):
            stream._finish(tmp_path, case, future.result())
    assert future.result()["disposition"] == old
    stream._finish(tmp_path, case, future.result())
    assert assert_synced(tmp_path, case)["disposition"] == latest


def test_worker_file_failure_reuses_the_original_verified_result(tmp_path, monkeypatch):
    seed, row = stage(tmp_path, 4)
    case = seed["case_id"]
    verdict = {"case_id": case, "is_malicious": False, "attack_type": "insufficient_evidence",
               "attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"], "recommended_action": "none",
               "requires_human_approval": True, "risk_level": "LOW", "evidence_log_ids": seed["evidence_log_ids"],
               "attack_chain_summary": "单次访问失败，原因待查。", "unknown_items": "来源授权待查。"}
    send = Mock(return_value={"status": "sent", "result": verdict})
    verify = Mock(return_value={"verified": True})
    monkeypatch.setattr(stream.watch, "post_to_hengnao", send)
    monkeypatch.setattr(stream.stream_response, "call_api", verify)
    monkeypatch.setattr(stream.stream_response, "submit", lambda *_: {"status": "manual_only"})
    monkeypatch.setattr(stream, "_candidate", lambda *_: None)
    monkeypatch.setattr(stream, "_early_check", lambda *_: (None, None))
    monkeypatch.delenv("SECLOG_LATE_REVIEW", raising=False)
    monkeypatch.setattr(stream, "_read_only_review", lambda *_: {"verified": False})
    write = stream.write

    def unavailable(path, result):
        if path.name == "result.json":
            raise OSError("read-only filesystem")
        write(path, result)

    with ThreadPoolExecutor(max_workers=2) as pool:
        scheduler = stream.Scheduler(pool)
        with monkeypatch.context() as m:
            m.setattr(stream, "write", unavailable)
            scheduler.dispatch(tmp_path, [row], {}, None)
            scheduler.running[case].result(timeout=4)
            scheduler.collect(tmp_path)
            assert case in scheduler.pending_writes and not scheduler.running
        ready = scheduler.pending_writes[case][1]
        monkeypatch.setattr(stream.time, "monotonic", lambda: ready)
        scheduler.collect(tmp_path)
        scheduler.dispatch(tmp_path, [row], {}, None)
    saved = assert_synced(tmp_path, case)
    assert send.call_count == verify.call_count == 1
    assert saved["registry_verified"] and saved["result"] == verdict


def test_failed_write_does_not_block_another_receipt_or_new_work(tmp_path, monkeypatch, capsys):
    first, f1 = finished(tmp_path, 1)
    second, f2 = finished(tmp_path, 2)
    seed, row = stage(tmp_path, 3)
    complete = queue.complete
    attempts = []
    seconds = [100.]
    monkeypatch.setattr(stream.time, "monotonic", lambda: seconds[0])

    def flaky(root, case, record, **kw):
        attempts.append(case)
        if case == first and attempts.count(first) <= 2:
            raise sqlite3.OperationalError("private database path")
        return complete(root, case, record, **kw)

    monkeypatch.setattr(queue, "complete", flaky)
    payload = {"case_id": seed["case_id"], "status": "needs_review", "input": seed}
    worker = Mock(return_value=payload)
    monkeypatch.setattr(stream, "_run", worker)
    with ThreadPoolExecutor(max_workers=2) as pool:
        scheduler = stream.Scheduler(pool)
        scheduler.running.update({first: f1, second: f2})
        scheduler.collect(tmp_path)
        assert not scheduler.running and snapshot(tmp_path, first)[0] == "investigating"
        assert assert_synced(tmp_path, second) == f2.result()
        scheduler.dispatch(tmp_path, [row], {}, None)
        scheduler.running[seed["case_id"]].result(timeout=2)
        scheduler.collect(tmp_path)
        assert not scheduler.running and attempts == [first, second, seed["case_id"]]
        seconds[0] += 1
        scheduler.collect(tmp_path)
        seconds[0] += 1
        scheduler.collect(tmp_path)
        assert attempts.count(first) == 2
        seconds[0] += 1
        scheduler.collect(tmp_path)
        scheduler.collect(tmp_path)
    assert worker.call_count == 1 and attempts.count(first) == 3
    assert not queue.active(tmp_path)
    assert assert_synced(tmp_path, first) == f1.result()
    assert "private database path" not in capsys.readouterr().out
