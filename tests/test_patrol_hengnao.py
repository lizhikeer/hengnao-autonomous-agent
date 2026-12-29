"""恒脑复核只接收隔离演练证据，跨案、冲突和模型弃权都不能通过自动审核。"""

import json

import pytest

from scripts.ops import patrol_hengnao as bridge
from scripts.ops.patrol_replay import make_seed
from scripts.ops.score_patrol_replay import TRACES, evaluation, score


def sample_rows(case):
    return [
        {
            "trace_id": case, "log_id": f"LOG-20261221-{8000 + i}", "src_ip": "127.0.0.2",
            "asset_id": "web-prod-01", "status_code": 404, "timestamp": "2026-12-21T09:37:00Z",
            "log_source": "nginx_access", "action_or_method": "GET", "bytes_out": 9,
            "uri_or_target": f"/fictional/page-{i}", "user": "do-not-send", "session_id": "local",
        }
        for i in range(5)
    ]


def test_prepare_readonly_input_and_reject_external_logs():
    case = "PATROL-abcdef012345"
    rows = sample_rows(case)
    logs, seed = bridge.prepare(case, rows)
    assert seed["run_mode"] == "evaluation"
    assert seed["time_start"] == "2026-12-21T09:36:58Z"
    assert "do-not-send" not in json.dumps([logs, seed])
    assert all(row["attack_stage_hint"] == "unknown" for row in logs)
    for bad in ({"src_ip": "192.0.2.1"}, {"uri_or_target": "/private"}, {"trace_id": "other"}):
        with pytest.raises(ValueError):
            bridge.prepare(case, [{**rows[0], **bad}, *rows[1:]])


def test_scan_review_converts_event_time_and_does_not_supply_an_answer():
    case = "PATROL-abcdef012345"
    rows = sample_rows(case)
    _, seed = bridge.prepare(case, rows)
    repeated = [{**r, "timestamp": "2026-12-21T17:37:00+08:00", "uri_or_target": "/fictional/same-missing-page"}
                for r in rows]
    _, control = bridge.prepare(case, repeated)
    assert seed == control
    assert "不同路径" in seed["alert_summary"] and "rate_limit" in seed["alert_summary"]
    assert "page-" not in str(seed) and "LOG-" not in str(seed)
    with pytest.raises(ValueError):
        bridge.prepare(case, [{**rows[0], "timestamp": "2026-12-21T09:37:00"}, *rows[1:]])


def test_conflicting_log_id_aborts_insert(monkeypatch):
    case = "PATROL-abcdef012345"
    logs, _ = bridge.prepare(case, sample_rows(case))
    calls = []

    def read(env, sql):
        calls.append(sql)
        return json.dumps({"log_id": logs[0]["log_id"], "trace_id": "unrelated"})

    monkeypatch.setattr(bridge.ch, "ch_query", read)
    with pytest.raises(ValueError, match="冲突"):
        bridge.ensure_logs(logs)
    assert len(calls) == 1 and calls[0].startswith("SELECT")


@pytest.mark.parametrize("foreign", [True, False])
def test_model_evidence_scope(tmp_path, monkeypatch, foreign):
    case = "PATROL-abcdef012345"
    rows = sample_rows(case)
    path = tmp_path / (case + ".request")
    bridge.write(path, rows)
    monkeypatch.setattr(bridge, "ensure_logs", lambda records: None)

    def respond(seed, config):
        return {"status": "sent", "result": {
            "case_id": seed["case_id"], "victim_asset": seed["asset_id"],
            "attacker_ip": seed["src_ip"], "attack_type": "Scan", "is_malicious": True,
            "evidence_log_ids": ["foreign"] if foreign else [r["log_id"] for r in rows],
        }}

    monkeypatch.setattr(bridge.realtime_watch_trigger, "post_to_hengnao", respond)
    bridge.handle(path, {})
    result = json.loads(path.with_suffix(".response").read_text(encoding="utf-8"))
    assert result["status"] == ("review" if foreign else "completed")


def test_prior_approved_steps_only(tmp_path, monkeypatch):
    case, previous = "PATROL-111111111111", "PATROL-222222222222"
    card = {
        "card_id": "MEM-LAB-HENGNAO-404", "version": 1, "card_type": "verified_correct_case",
        "origin": {"case_id": previous, "trace_id": previous, "scenario_ids": [previous]},
        "analysis_rules": [{"condition": "同一来源访问多个页面。", "next_step": "核实是否有成功响应。"}],
        "case_details": {
            "verification": {"method": "controlled_experiment"},
            "investigation_summary": ["按 Web 访问日志中的来源和时间分组。", "核实授权。", "核对到期恢复。"],
            "final_judgement": "do-not-send",
        },
    }
    assert bridge.select_memory([card], case) is None
    card["review_status"] = "approved"
    assert bridge.select_memory([card], previous) is None
    memory = bridge.select_memory([card], case)
    with pytest.raises(ValueError):
        bridge.add_memory({}, {**memory, "steps": ["LOG-20261221-8199", "核查。", "复核。"]})
    seed = {"alert_summary": ""}
    bridge.add_memory(seed, memory, followup=True)
    assert "核对到期恢复" in seed["alert_summary"] and "按 Web" not in seed["alert_summary"]
    assert seed["memory"][0]["steps"] == [memory["steps"][-1], memory["next_step"]]
    assert set(seed["memory"][0]) == {"card_id", "version", "condition", "steps"}
    path = tmp_path / (case + ".request")
    rows = sample_rows(case)
    bridge.write(path, {"rows": rows, "memory": memory})
    monkeypatch.setattr(bridge, "ensure_logs", lambda records: None)
    ref = "MEM-LAB-HENGNAO-404@v1"

    def respond(seed, config):
        assert ref in seed["alert_summary"] and "按 Web" in seed["alert_summary"]
        assert seed["memory"][0]["steps"] == memory["steps"][:2]
        assert "通用知识库" in seed["alert_summary"] and "已采用[" + ref + "]" in seed["alert_summary"]
        assert "核对到期恢复" not in seed["alert_summary"] and "核实是否有成功响应" not in seed["alert_summary"]
        assert "do-not-send" not in json.dumps(seed) and previous not in json.dumps(seed)
        return {"status": "sent", "result": {
            "case_id": seed["case_id"], "victim_asset": seed["asset_id"],
            "attacker_ip": seed["src_ip"], "attack_type": "Scan", "is_malicious": True,
            "evidence_log_ids": [row["log_id"] for row in rows], "unknown_items": config["note"],
        }}

    monkeypatch.setattr(bridge.realtime_watch_trigger, "post_to_hengnao", respond)
    for note in ("", "未命中" + ref, "未参考" + ref, "参考 " + ref):
        bridge.process(path, {"note": note})
        result = json.loads(path.with_suffix(".response").read_text(encoding="utf-8"))
        assert result["memory_cited"] == note.startswith("参考")


@pytest.mark.parametrize(("notes", "expected"), [
    ("已采用[{ref}]。按路径去重。", True),
    ("核查完成。已采用[{ref}]，核对了复访。", True),
    ("参考 {ref}：相同条件。", True),
    ("检索结果有 {ref}。", False), ("未参考 {ref}", False), ("仅供参考 {ref}", False),
    ("未采用[{ref}]", False), ("已采用[{ref}0]", False), ("参考 {ref}-other", False),
    ("已采用[MEM-OTHER@v1]", False), ("没有已采用[{ref}]", False),
])
def test_memory_adoption_uses_the_supplied_version(notes, expected):
    ref = "MEM-LAB-HENGNAO-404@v1"
    assert bridge._adopted(ref, notes.format(ref=ref)) is expected
    assert not bridge._adopted(None, notes.format(ref=ref))


def test_insert_requires_full_readback(monkeypatch):
    case = "PATROL-abcdef012345"
    logs, _ = bridge.prepare(case, sample_rows(case))
    for changed in ({"status_code": 200}, {"asset_id": "other"}, {"timestamp": "other"}):
        monkeypatch.setattr(bridge.ch, "ch_query", lambda env, sql, diff=changed: json.dumps({**logs[0], **diff}))
        with pytest.raises(ValueError, match="冲突"):
            bridge.ensure_logs(logs)
    monkeypatch.setattr(bridge.ch, "ch_query", lambda env, sql: "")
    with pytest.raises(ValueError, match="不完整"):
        bridge.ensure_logs(logs)


def test_replay_uses_only_log_index_and_rejects_holdout():
    trace = "CHAIN-CASE-01"
    rows = [{**r, "ts": r["timestamp"], "attack_stage_hint": "secret"} for r in sample_rows(trace)]
    rows[0]["src_ip"] = "192.0.2.4"
    seed = make_seed(trace, rows)
    assert seed["src_ip"] == rows[1]["src_ip"] and seed["run_mode"] == "evaluation"
    assert seed["case_id"] != trace and seed["trace_id"] == trace
    assert "secret" not in json.dumps(seed)
    with pytest.raises(ValueError):
        make_seed("CHAIN-CASE-13", [{**rows[0], "trace_id": "CHAIN-CASE-13"}])


def test_score_preserves_failures_and_rechecks_citations(tmp_path):
    for trace in TRACES:
        path = evaluation.DEFAULT_TRUTH_DIR / f"chain_case_{trace[-2:]}_truth.json"
        result = json.loads(path.read_text(encoding="utf-8"))
        result.update(case_id="INV-" + trace, attack_type="Scan")
        if trace == TRACES[0]:
            result["evidence_log_ids"] = ["LOG-20260101-1234"]
        receipt = {"status": "sent", "result": result}
        if trace == TRACES[1]:
            receipt = {"status": "failed", "error": "timeout"}
        bridge.write(tmp_path / f"{trace}.json", {
            "seed": {"case_id": result["case_id"], "trace_id": trace, "run_mode": "evaluation"},
            "checked_at": "2026-12-21T00:00:00Z", "seconds": 10, "receipt": receipt, "ids_in_trace": True,
            "verified_by_registry": trace != TRACES[2],
        })
    scores = score(tmp_path)
    assert len(scores) == len(TRACES)
    assert scores[0]["status"] == "invalid"
    assert scores[1]["status"] == "failed"
    assert scores[2]["status"] == "invalid"
    assert scores[6]["label"] == "TP" and scores[6]["action_match"]
