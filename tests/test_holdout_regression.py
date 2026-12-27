"""用虚构记录检查盲测输入、核验程序和版本回归判据，不将答案放入调查端。"""

import json

import pytest

from scripts.ops import holdout_regression as regression
from scripts.ops import patrol_replay as replay

CONFIG = {"agent_id": "test-agent"}


def rows():
    return [{"src_ip": "192.0.2.88", "asset_id": "web-prod-01", "ts": "2026-12-01T10:00:00Z",
             "log_id": "LOG-20261201-5001", "trace_id": "hidden", "attack_stage_hint": "secret"}]


def test_request_contains_no_label_or_scenario():
    seed = replay.free_seed(rows())
    assert set(seed) == {"case_id", "src_ip", "asset_id", "time_start", "time_end", "run_mode", "alert_summary"}
    assert seed["run_mode"] == "evaluation"
    assert all(value not in json.dumps(seed) for value in ("hidden", "secret", "LOG-"))


def test_balance_failure_preserves_first_receipt_without_rerunning_the_batch(tmp_path, monkeypatch):
    failure = {"status": "failed", "error": "platform_rejected", "code": -504, "category": "provider_balance"}
    sent = []

    def fail(seed, config, **kwargs):
        sent.append(seed["case_id"])
        return failure

    monkeypatch.setattr(replay.watch, "post_to_hengnao", fail)
    pairs = [("first", rows()), ("second", rows())]
    with pytest.raises(replay.ProviderBalanceError, match="已保存"):
        regression.collect_pairs(tmp_path, pairs, CONFIG, challenger="brief_report")
    original = tmp_path / "baseline"
    item = json.loads((original / "first.json").read_text(encoding="utf-8"))
    assert item["receipt"] == failure and not item["verified_by_registry"]
    assert not (tmp_path / "brief_report/first.json").exists() and not (original / "second.json").exists()
    regression.supplement(original, pairs[:1], CONFIG)
    replay.write(original / "supplement/first.json", item)
    regression.diagnose_transport(original, pairs[:1], CONFIG)
    assert len(sent) == 1


def test_batch_stops_queued_workers_but_keeps_an_inflight_response(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    entered, release = Event(), Event()
    sent = []

    def send(seed, config, **options):
        key = seed["case_id"]
        sent.append(key)
        if key == "busy":
            entered.set()
            assert release.wait(3)
            return {"status": "failed", "error": "TimeoutError"}
        return {"status": "failed", "category": "provider_balance"}

    monkeypatch.setattr(replay.watch, "post_to_hengnao", send)
    batch = replay.batch_investigator()

    def run(submit, key):
        return submit({"run_mode": "evaluation", "case_id": key}, [], CONFIG, tmp_path / f"{key}.json")

    with ThreadPoolExecutor(max_workers=2) as pool:
        busy = pool.submit(run, batch, "busy")
        try:
            assert entered.wait(2)
            with pytest.raises(replay.ProviderBalanceError):
                pool.submit(run, batch, "empty").result(timeout=2)
            with pytest.raises(replay.ProviderBalanceError):
                pool.submit(run, batch, "queued").result(timeout=2)
        finally:
            release.set()
        assert busy.result(timeout=2)["receipt"]["error"] == "TimeoutError"
    assert sent == ["busy", "empty"] and not (tmp_path / "queued.json").exists()
    with pytest.raises(replay.ProviderBalanceError):
        run(replay.batch_investigator(), "new")
    assert sent[-1] == "new"


def test_retry_preserves_every_accepted_answer(tmp_path, monkeypatch):
    replay.write(tmp_path / "run.json", regression.run_metadata(CONFIG))
    seed = replay.free_seed(rows())
    refused = {"seed": seed, "receipt": {"status": "failed", "error": "platform_rejected", "code": -301}}
    replay.write(tmp_path / "busy.json", refused)
    replay.write(tmp_path / "original.json", {"seed": seed, "receipt": {"status": "sent", "result": {}}})
    replay.write(tmp_path / "timeout.json", {"seed": seed, "receipt": {"status": "failed", "error": "timeout"}})
    calls = []

    def submit(current, logs, config, path):
        calls.append(current)
        result = {"seed": current, "receipt": {"status": "sent", "result": {}}}
        replay.write(path, result)
        return result

    monkeypatch.setattr(replay, "investigate", submit)
    cases = [(name, rows()) for name in ["busy", "original", "timeout"]]
    regression.retry_rejected(tmp_path, cases, CONFIG)
    regression.retry_rejected(tmp_path, cases, CONFIG)
    assert calls == [seed]
    assert json.loads((tmp_path / "busy.json").read_text(encoding="utf-8")) == refused
    assert (tmp_path / "retry/busy.json").is_file()
    with pytest.raises(ValueError, match="评测版本"):
        regression.retry_rejected(tmp_path, cases, {"agent_id": "another-agent"})


def test_invalid_and_missing_remain_in_denominator(tmp_path):
    replay.write(tmp_path / "run.json", regression.run_metadata(CONFIG))
    entries = regression.manifest()
    initial = regression.score(tmp_path)["summary"]
    assert initial["missing"] == initial["total"] == len(entries)
    assert initial["attacks"] + initial["normal"] == initial["total"]
    entry = entries[0]
    index = regression.index_rows(entry)
    replay.write(tmp_path / (entry["case_id"] + ".json"), {
        "seed": replay.free_seed(index), "receipt": {"status": "failed"}, "verified_by_registry": False,
    })
    summary = regression.score(tmp_path)["summary"]
    assert summary["invalid"] == 1 and summary["missing"] == len(entries) - 1
    assert initial["key_total"] == summary["key_total"]


def test_version_gate_rejects_unverified_or_regressed_batches(tmp_path):
    replay.write(tmp_path / "run.json", regression.run_metadata(CONFIG))
    report = regression.score(tmp_path)
    report["summary"].update(missing=0, detected=3, diagnosis=4, key_hits=6, action=4)
    assert regression.compare(report)["decision"] == "retain"
    assert regression.compare(report, report)["decision"] == "retain"
    candidate = {**report, "versions": {**report["versions"], "knowledge": "test-v2"}}
    assert regression.compare(candidate, report)["decision"] == "eligible"
    for updates in ({"invalid": 1}, {"policy_conflicts": 1}, {"detected": 2}, {"action": 3},
                    {"diagnosis": 3}, {"key_hits": 5}, {"normal_interventions": 1}, {"abstained": 1}):
        changed = {**candidate, "summary": {**candidate["summary"], **updates}}
        assert regression.compare(changed, report)["decision"] == "retain"
    with pytest.raises(ValueError, match="已变化"):
        regression.read_frozen({**regression.manifest()[0], "sha256_log": "changed"}, "log")


def test_supplement_never_replaces_primary_scores(tmp_path, monkeypatch):
    replay.write(tmp_path / "run.json", regression.run_metadata(CONFIG))
    entry = regression.manifest()[0]
    trace = entry["case_id"]
    index = regression.index_rows(entry)
    seed = replay.free_seed(index)
    path = tmp_path / (trace + ".json")
    failure = {"seed": seed, "receipt": {"status": "failed", "error": "platform_rejected", "code": -504}}
    replay.write(path, failure)
    initial = regression.score(tmp_path)
    calls = []

    def submit(current, logs, config, file):
        calls.append(current)
        replay.write(file, failure)

    monkeypatch.setattr(replay, "investigate", submit)
    for _ in range(2):
        regression.supplement(tmp_path, [(trace, index)], CONFIG)
    assert calls == [seed] and json.loads(path.read_text(encoding="utf-8")) == failure
    assert initial == regression.score(tmp_path)
    assert initial["summary"]["rpc_errors"] == 1 and initial["summary"]["supplemented"] == 0
    assert regression.score(tmp_path, include_supplement=True)["summary"]["supplemented"] == 1


def test_transport_diagnostics_remain_out_of_score(tmp_path, monkeypatch):
    replay.write(tmp_path / "run.json", regression.run_metadata(CONFIG))
    entry = regression.manifest()[0]
    trace = entry["case_id"]
    index = regression.index_rows(entry)
    seed = replay.free_seed(index)
    failure = {"seed": seed, "receipt": {"status": "failed", "error": "platform_rejected", "code": -504}}
    replay.write(tmp_path / (trace + ".json"), failure)
    (tmp_path / "supplement").mkdir()
    replay.write(tmp_path / "supplement" / (trace + ".json"), failure)
    initial = regression.score(tmp_path)
    calls = []

    def stream_run(current, logs, config, file, *, stream):
        assert stream and current["case_id"] != seed["case_id"]
        assert current["run_mode"] == "evaluation"
        calls.append(current)
        replay.write(file, {"receipt": {"status": "sent"}})

    monkeypatch.setattr(replay, "investigate", stream_run)
    regression.diagnose_transport(tmp_path, [(trace, index)], CONFIG)
    regression.diagnose_transport(tmp_path, [(trace, index)], CONFIG)
    assert len(calls) == 1 and initial == regression.score(tmp_path)


def test_stream_only_accepts_complete_end_node():
    def line(source, content, message_id="1"):
        data = {"from": source, "content": content, "message_id": message_id}
        return ("data:" + json.dumps({"code": 0, "data": data})).encode()

    chunks = [b": heartbeat", line("react_observe", "discard"), line("execute_result", '{"case_id":'),
              line("execute_result", '"case"}'), line("execute_result", None)]
    assert replay.watch._stream_results(chunks)["data"]["results"] == {"case_id": "case"}
    with pytest.raises(ValueError, match="不完整"):
        replay.watch._stream_results(chunks[:-1])
    with pytest.raises(ValueError, match="编号"):
        replay.watch._stream_results(chunks[:-1] + [line("execute_result", None, "2")])
    assert replay.watch._stream_results(chunks[:-1] + [b'data:{"code":-504}']) == {"code": -504}
    with pytest.raises(ValueError, match="只读"):
        replay.watch.post_to_hengnao({"run_mode": "live"}, {}, stream=True)
