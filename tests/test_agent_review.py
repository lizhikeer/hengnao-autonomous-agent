"""验证独立回读、候选隔离、同案排除和后续调查的适用条件。"""

import json
from copy import deepcopy
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import agent_review, patrol_queue, stream_watch
from src.knowledge.config import KnowledgeConfig
from src.knowledge.search import KnowledgeService
from src.knowledge.tests.conftest import FakeEncoder
from src.operations import case_feedback as feedback


@pytest.fixture
def source(tmp_path, monkeypatch):
    root = tmp_path / "stream"
    root.mkdir()
    patrol_queue.initialize(root)
    monkeypatch.setattr(stream_watch, "ROOT", tmp_path)
    monkeypatch.setenv("SECLOG_FEEDBACK_DATABASE", str(tmp_path / "review.sqlite3"))
    kb = KnowledgeService(KnowledgeConfig(sqlite_path=str(tmp_path / "kb.sqlite3"),
                                         qdrant_path=str(tmp_path / "vectors")), encoder=FakeEncoder())

    def add(n, *, correction=False):
        case = f"INV-STREAM-{n:018x}"
        now = datetime.now(UTC) - timedelta(hours=1)
        row = {"src_ip": "8.8.8.0", "log_source": "nginx_access", "dest_ip": "10.0.0.15", "dest_port": 8080,
               "action_or_method": "GET", "status_code": 200, "log_id": f"LOG-20261229-{n:04d}",
               "uri_or_target": "/favicon.ico" if correction else "/", "bytes_out": 657, "timestamp": now.isoformat(),
               "trace_id": f"STREAM-{n:024x}", "asset_id": "web-prod-01"}
        seed = {"case_id": case, "src_ip": row["src_ip"], "asset_id": row["asset_id"], "patrol": True,
                "time_start": (now - timedelta(minutes=15)).isoformat(), "time_end": (now + timedelta(seconds=1)).isoformat(),
                "evidence_log_ids": [row["log_id"]], "alert_summary": "调查本次网站访问"}
        verdict = {"case_id": case, "is_malicious": correction, "attack_type": "Scan" if correction else "none",
                   "risk_level": "MEDIUM" if correction else "LOW", "attacker_ip": row["src_ip"],
                   "victim_asset": row["asset_id"], "evidence_log_ids": seed["evidence_log_ids"],
                   "attack_chain_summary": "核实网站访问。", "recommended_action": "none",
                   "requires_human_approval": False, "unknown_items": ""}
        d = root / case
        d.mkdir()
        record = {"case_id": case, "status": "patrol_clear", "input": seed, "registry_verified": True,
                  "disposition": {"status": "no_action"}, "result": verdict, "diagnosis": "none"}
        if correction:
            record.update(error="unconfirmed_scan", diagnosis="insufficient_evidence", status="needs_review",
                          disposition={"status": "manual_only"})
            record["correction_digest"] = feedback.correction_digest(record, [row])
            stream_watch.write(d / "evidence.json", [row])
            stream_watch.write(d / "hengnao.json", verdict)
        else:
            record["candidate"] = stream_watch._candidate(d, verdict, [row])
        stream_watch.write(d / "result.json", record)
        patrol_queue.register(root, {"case_id": case, "source": seed["src_ip"], "diagnosis": "unknown"}, [row],
                              job={"input": seed, "phase": "ready", "attempts": 0})
        patrol_queue.complete(root, case, record)
        return seed, row

    try:
        yield root, kb, add
    finally:
        kb.close()


@pytest.mark.parametrize("correction", [False, True])
def test_agent_memory_publication_and_reuse(source, correction):
    root, kb, add = source
    seed, row = add(1, correction=correction)
    assets = {seed["asset_id"]: row["dest_ip"]}
    case = seed["case_id"]
    assert agent_review.review(root, case, lambda _: [row], assets) in {"home", "icon"}
    assert not feedback.statuses()
    assert agent_review.review(root, case, lambda _: [row], assets, apply=True) == "queued"
    assert not kb.search(seed["alert_summary"])
    feedback.process_one(root, root.parent, kb, stream=True)
    published = feedback.statuses()[case]
    assert published["state"] == "published" and published["reviewer"].startswith("agent:")
    card = kb.store.get("default", published["card_id"], 1)
    assert card["case_details"]["verification"]["method"] == "agent_evidence_review"
    assert card["card_type"] == ("verified_error_revision" if correction else "verified_correct_case")
    assert card["recommended_action"] == "none" and card["dataset_split"] == "production"
    assert (root / case / "agent_review.json").exists() and not (root / case / "human_review.json").exists()
    stream_watch._context(kb, seed, [row])
    assert not seed.get("memory")
    another, extra = add(2, correction=correction)
    assert agent_review.review(root, another["case_id"], lambda _: [extra], assets, apply=True) == "duplicate"
    assert len(feedback.statuses()) == 1
    for incoming, logs in (({**another, "patrol": False}, [extra]), (dict(another), [{**extra, "status_code": 404}]),
                           (dict(another), [extra, {**extra, "log_source": "auth_log"}])):
        stream_watch._context(kb, incoming, logs)
        assert "memory" not in incoming
    stream_watch._context(kb, another, [extra])
    stream_watch._check_memory(root, another)
    assert another["memory"][0]["card_id"] == card["card_id"]
    assert bool(another["memory"][0]["revision"]) == correction


@pytest.mark.parametrize("change", [
    "changed", "extra", "missing", "future", "model_unverified", "action", "exercise", "different_host",
    "external_alert", "another_asset", "different_user", "not_get", "oversize", "query", "hidden_signal", "capture",
])
def test_ambiguous_evidence_never_auto_publishes(source, change):
    root, _, add = source
    seed, row = add(1)
    case = seed["case_id"]
    record = json.loads((root / case / "result.json").read_text(encoding="utf8"))
    snapshot = feedback.inspect_case(root, case)
    host = row["dest_ip"]
    stored = [row]
    window = deepcopy(stored)
    if change == "changed":
        window[0]["trace_id"] = "STREAM-" + "a" * 24
    elif change == "capture":
        window[0]["capture_id"] = "a" * 64
    elif change == "extra":
        window.append(dict(row))
    elif change == "missing":
        window.clear()
    elif change == "future":
        record["input"]["time_end"] = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    elif change == "model_unverified":
        record["registry_verified"] = False
    elif change == "action":
        record["action"] = {"status": "revoked"}
    elif change == "exercise":
        record["audit_exercise"] = True
    elif change == "different_host":
        host = "192.0.2.5"
    elif change == "external_alert":
        record["local_alert"] = {"diagnosis": "Scan"}
    else:
        fields = {"another_asset": {"asset_id": "another"}, "different_user": {"user": "member"},
                  "not_get": {"action_or_method": "POST"}, "oversize": {"bytes_out": 100000},
                  "query": {"uri_or_target": "/?x=1"}, "hidden_signal": {"payload_summary": "signal"}}[change]
        row.update(fields)
        window[0].update(fields)
    assert agent_review.assess(record, snapshot, stored, window, host) is None
    assert not feedback.statuses()


def test_old_visit_may_omit_an_empty_capture_reference(source):
    root, _, add = source
    seed, row = add(1)
    assert agent_review.review(root, seed["case_id"], lambda _: [{**row, "capture_id": ""}],
                               {seed["asset_id"]: row["dest_ip"]}) == "home"
