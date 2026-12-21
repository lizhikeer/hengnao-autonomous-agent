"""恒脑复核只接收隔离演练证据，跨案、冲突和模型弃权都不能通过自动审核。"""

import json

import pytest

from scripts.ops import patrol_hengnao as bridge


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
