"""独立验证恒脑复查的证据范围、处置边界、重启去重和实验案例核验。"""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import patrol_queue as queue
from scripts.ops import stream_effect as effect
from scripts.ops import stream_watch
from scripts.ops.verify_pipeline import CONTROL, HOST, PORT, SOURCE
from scripts.ops.verify_pipeline_memory import exercise, fingerprint, lab, verify
from src.knowledge.config import KnowledgeConfig
from src.knowledge.search import KnowledgeService
from src.knowledge.tests.conftest import FakeEncoder

ASSET = "web-prod-01"
CASE = "INV-STREAM-" + "a" * 18
END = datetime.now(UTC).replace(microsecond=0) - timedelta(seconds=100)
DIGEST = "b" * 64


def stamp(seconds):
    return (END + timedelta(seconds=seconds)).isoformat()


def record():
    return {
        "case_id": CASE, "registry_verified": True,
        "input": {"asset_id": ASSET, "src_ip": SOURCE, "time_start": stamp(-2100),
                  "evidence_log_ids": [f"LOG-20261222-{i:04}" for i in range(5)]},
        "disposition": {"action_id": "A1", "status": "revoked", "target": SOURCE, "asset_id": ASSET,
                        "action": "rate_limit", "executed_at": stamp(-1800), "expires_at": stamp(0),
                        "post_check": {"passed": True, "recovery": {"state": "restored", "ended_at": stamp(0)}}},
    }


def rows():
    return [{
        "log_id": f"LOG-20261222-{i:04}", "asset_id": ASSET, "log_source": "nginx_access",
        "timestamp": stamp(-1850 if i < 5 else -10 if i < 7 else 5),
        "src_ip": CONTROL if i in (6, 8) else SOURCE, "dest_ip": HOST, "action_or_method": "GET",
        "uri_or_target": f"/fictional/page-{i}" if i < 5 else "/",
        "status_code": 404 if i < 5 else 429 if i == 5 else 200,
        "payload_summary": "action_id=A1" if i == 5 else None,
    } for i in range(9)]


def wire(monkeypatch, logs, *, label="EFFECT_OK", skip=False, registered=True):
    probes, calls = [], []

    def api(tool, args):
        if tool == "query_logs":
            probes.append(args["case_id"])
            items = [r for r in logs if r["src_ip"] == args["src_ip"]]
            return {"items": items, "meta": {"data_source": "clickhouse", "total": len(items)}}
        assert tool == "verify_results" and args["case_id"] == calls[-1]
        return {"verified": registered}

    def model(seed, config):
        assert seed["case_id"] != CASE and seed["case_id"] not in probes
        assert seed["run_mode"] == "evaluation" and "429" not in seed["alert_summary"]
        calls.append(seed["case_id"])
        return {"status": "sent", "result": {
            "case_id": seed["case_id"], "attack_type": "Scan", "is_malicious": True,
            "victim_asset": ASSET, "attacker_ip": SOURCE, "risk_level": "LOW",
            "evidence_log_ids": seed["evidence_log_ids"][int(skip):], "attack_chain_summary": "按时间和来源交叉核对。",
            "unknown_items": label, "recommended_action": "none", "requires_human_approval": False,
        }}

    monkeypatch.setattr(effect.stream_response, "call_api", api)
    monkeypatch.setattr(effect.watch, "post_to_hengnao", model)
    return calls


@pytest.mark.parametrize("scenario", ["ok", "unregistered", "omitted", "inconsistent", "adjust"])
def test_read_only_effect_review(monkeypatch, scenario):
    logs = rows()
    if scenario == "inconsistent":
        logs[5]["status_code"] = 200
        logs[5]["payload_summary"] = None
    wire(monkeypatch, logs, label="EFFECT_ADJUST" if scenario == "adjust" else "EFFECT_OK",
         registered=scenario != "unregistered", skip=scenario == "omitted")
    result = effect.review(record(), CONTROL, {})
    assert result["verified"] == (scenario == "ok")
    assert (result["status"] == "manual_only") == (scenario != "ok")
    assert bool(result["evidence_log_ids"]) == (scenario not in {"unregistered", "omitted"})


def test_incomplete_controls_do_not_call_model(monkeypatch):
    calls = wire(monkeypatch, rows()[:-1])
    with pytest.raises(ValueError, match="缺少"):
        effect.review(record(), CONTROL, {})
    assert not calls


@pytest.mark.parametrize("port", [None, 8443])
def test_control_must_revisit_the_same_service(monkeypatch, port):
    logs = [{**row, "dest_port": 8080} for row in rows()]
    logs[-1]["dest_port"] = port
    calls = wire(monkeypatch, logs)
    with pytest.raises(effect.EffectGap, match="缺少同一接口"):
        effect.review(record(), CONTROL, {})
    assert not calls


def test_other_paths_use_the_same_action_and_visitor_pair(monkeypatch):
    logs = rows()
    for row in logs[5:]:
        row["uri_or_target"] = "/orders/summary"
    logs[5]["timestamp"] = stamp(-1800)
    wire(monkeypatch, logs)
    seed, effective, _ = effect.prepare(record(), CONTROL)
    assert effective and len(seed["evidence_log_ids"]) == 9
    assert "/orders/summary" not in seed["alert_summary"] and "首页" not in seed["alert_summary"]


@pytest.mark.parametrize(("index", "changed"), [
    (5, {"payload_summary": None}), (5, {"payload_summary": "action_id=OTHER"}),
    (5, {"payload_summary": "guard=query;id=OTHER"}), (6, {"timestamp": stamp(-1800)}),
    (7, {"timestamp": stamp(0)}), (7, {"uri_or_target": "/other"}),
    (8, {"dest_ip": "192.0.2.3"}), (8, {"action_or_method": "POST"}),
])
def test_incomplete_or_unrelated_pairs_skip_model(monkeypatch, index, changed):
    logs = rows()
    logs[index].update(changed)
    calls = wire(monkeypatch, logs)
    with pytest.raises(effect.EffectGap):
        effect.review(record(), CONTROL, {})
    assert not calls


def test_adverse_response_cannot_be_hidden_by_later_success(monkeypatch):
    logs = rows()
    logs.append({**logs[5], "timestamp": stamp(-25), "status_code": 200,
                 "payload_summary": None, "log_id": "LOG-20261222-9987"})
    wire(monkeypatch, logs[::-1])
    seed, passed, _ = effect.prepare(record(), CONTROL)
    assert not passed and logs[-1]["log_id"] in seed["evidence_log_ids"]


def test_other_asset_in_receipt_skips_queries(monkeypatch):
    item = record()
    item["disposition"]["asset_id"] = "other"
    monkeypatch.setattr(effect.stream_response, "call_api", lambda *_: pytest.fail("不应查询"))
    with pytest.raises(effect.EffectGap, match="资产"):
        effect.prepare(item, CONTROL)


def test_restart_does_not_resubmit_or_mutate_pending_case(tmp_path, monkeypatch):
    calls = wire(monkeypatch, rows())
    monkeypatch.setenv("SECLOG_STREAM_CONTROL_IP", CONTROL)
    monkeypatch.setenv("SECLOG_STREAM_RESPONSE_ASSET", ASSET)
    queue.initialize(tmp_path)
    queue.register(tmp_path, {"case_id": CASE, "source": SOURCE, "diagnosis": "Scan"}, rows())
    result = {**record(), "status": "needs_review"}
    result["post_check"] = result["disposition"]["post_check"]
    queue.complete(tmp_path, CASE, result)
    with ThreadPoolExecutor(2) as pool:
        effect.schedule(tmp_path, pool, {}).result(timeout=5)
        stream_watch.recover(tmp_path)
        assert effect.schedule(tmp_path, pool, {}) is None
    with queue.connect(tmp_path) as db:
        assert json.loads(db.execute("SELECT result FROM effect_checks").fetchone()[0])["verified"]
        assert json.loads(db.execute("SELECT result FROM investigations").fetchone()[0]) == result
    assert len(calls) == 1


def trial():
    logs = rows()[:5]
    for n in range(10):
        logs.append({**logs[n % 5], "log_source": "zeek_http" if n < 5 else "zeek_conn",
                     "log_id": f"LOG-20261222-{n+5:04}", "capture_id": DIGEST, "session_id": str(n % 5),
                     "dest_port": PORT})
    ids = [r["log_id"] for r in logs]
    item = {**record(), "result": {"case_id": CASE, "evidence_log_ids": ids, "victim_asset": ASSET, "attacker_ip": SOURCE,
                                  "attack_type": "Scan", "is_malicious": True, "recommended_action": "rate_limit"}}
    events = [{"case_id": CASE, "action_id": "A1", "action": "rate_limit", "target": SOURCE,
               "event": event, "evidence_log_ids": ids} for event in ("executed", "revoked")]
    probes = [{"time": stamp(t), "source": {"status": 429 if t == -10 else 200, "action_id": "A1" if t == -10 else None},
               "control": {"status": 200, "action_id": None}} for t in (-2000, -10, 5)]
    for index, row in enumerate(logs):
        row["trace_id"] = f"STREAM-{index:024x}"
    return item, logs, events, probes


def test_experiment_requires_independent_responses_and_pcap_sessions():
    item, logs, events, probes = trial()
    verify(CASE, item, logs, events, probes, DIGEST)
    with pytest.raises(ValueError):
        verify(CASE, item, logs, events, probes, "0" * 64)
    with pytest.raises(ValueError):
        verify(CASE, item, logs, events[:1], probes, DIGEST)
    probes[-1]["control"]["status"] = 403
    with pytest.raises(ValueError):
        verify(CASE, item, logs, events, probes, DIGEST)


def test_experiment_keeps_verified_stream_data_in_lab(tmp_path, monkeypatch):
    item, logs, events, probes = trial()
    folder = tmp_path / CASE
    folder.mkdir()
    (folder / "site.pcap").write_bytes(b"fixture")
    for row in logs:
        if "capture_id" in row:
            row["capture_id"] = fingerprint(folder / "site.pcap")
    for name, value in (("result", item), ("evidence", logs), ("audit", events), ("probes", probes)):
        lab.save(folder / f"{name}.json", value)
    lab.save(tmp_path / "base.json", {"cards": 0})
    monkeypatch.setattr(lab, "ROOT", tmp_path)
    monkeypatch.setattr(lab, "DATA", tmp_path)
    config = KnowledgeConfig(sqlite_path=str(tmp_path / "cards.db"), qdrant_path=str(tmp_path / "index"))
    monkeypatch.setattr(lab, "indexed_library", lambda: KnowledgeService(config, encoder=FakeEncoder()))
    result = exercise(tmp_path, CASE)
    assert result["rank"] == 1 and result["pending"] == result["same_case"] == result["same_trace"] == []
    card = lab.read(folder / "pending" / (result["card"] + ".json"))
    assert card["dataset_split"] == "development"
    assert card["case_details"]["verification"]["method"] == "controlled_experiment"
