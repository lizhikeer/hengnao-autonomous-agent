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


def test_local_review_is_scoped_and_never_writes(monkeypatch):
    seed, row = group(1)
    _, foreign = group(2)
    calls = []

    def api(name, args):
        calls.append(name)
        if name == "query_logs":
            assert args["case_id"] != seed["case_id"] and args["time_start"] == seed["time_start"]
            return {"meta": {"data_source": "clickhouse"}, "items": [row, foreign]}
        if name == "get_context":
            return {"meta": {"total": 1}, "asset_context": {"asset_id": row["asset_id"], "role": "web"}}
        if name == "search_knowledge":
            return {"meta": {"total": 1}, "items": [{"card_id": "KB-DEMO", "version": 1}]}
        assert name == "verify_results"
        assert args["case_id"] != seed["case_id"]
        return {"verified": True}

    monkeypatch.setattr(stream_response, "call_api", api)
    info = stream_investigation.examine(seed, [row, foreign])
    assert calls == ["query_logs", "get_context", "search_knowledge", "verify_results"]
    assert info["verified"] and info["evidence_log_ids"] == [row["log_id"]]
    assert info["cards"] == [{"card_id": "KB-DEMO", "version": 1}]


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
