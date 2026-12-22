"""复核仅有一次独立取证机会，超时、重启、无关证据都不能引起重复处置。"""

import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import patrol_queue as queue
from scripts.ops import stream_recheck as recheck
from scripts.ops import stream_watch


@pytest.fixture
def incident(tmp_path, monkeypatch):
    case = "INV-STREAM-" + "a" * 18
    now = datetime.now(UTC).replace(microsecond=0)
    log = {
        "log_id": "LOG-20261222-0001", "timestamp": now.isoformat(), "src_ip": "192.0.2.52",
        "dest_ip": "10.0.0.15", "asset_id": "web-prod-01", "log_source": "nginx_access",
    }
    seed = {
        "case_id": case, "src_ip": log["src_ip"], "asset_id": log["asset_id"], "run_mode": "evaluation",
        "time_start": (now - timedelta(minutes=15)).isoformat(), "time_end": (now + timedelta(minutes=15)).isoformat(),
        "evidence_log_ids": [log["log_id"]], "alert_summary": "private",
    }
    event = {
        "input": seed, "case_id": case, "status": "needs_review", "platform_code": -504,
        "registry_verified": False, "disposition": {"status": "manual_only"},
    }
    queue.initialize(tmp_path)
    queue.register(tmp_path, {"case_id": case, "source": log["src_ip"], "diagnosis": "unknown"}, [log])
    queue.complete(tmp_path, case, event)
    monkeypatch.setenv("SECLOG_TIMEOUT_REVIEW", "1")
    monkeypatch.setattr(recheck.stream_response, "submit", lambda *_: pytest.fail("复核不能处置"))
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: pytest.fail("复核不能生成记忆"))
    return event, log


def test_recheck_scope(incident):
    event, log = incident
    missing = {**log, "log_id": "LOG-20261222-0099"}
    assert recheck.prepare(event, [missing]) is None
    assert recheck.prepare(event, [log, log]) is None
    assert recheck.prepare(event, [{**log, "src_ip": "192.0.2.22"}]) is None
    request, scope = recheck.prepare(event, [log, {**missing, "asset_id": "other"}])
    assert scope == [log] and request["dest_ip"] == log["dest_ip"]
    assert request["case_id"] != event["case_id"] and "private" not in json.dumps(request)
    start, end = (datetime.fromisoformat(request[k]) for k in ("time_start", "time_end"))
    assert (end - start).total_seconds() == 2


@pytest.mark.parametrize("outcome", ["verified", "timeout", "foreign", "unregistered"])
def test_recheck_once_without_touching_primary(incident, tmp_path, monkeypatch, outcome):
    event, log = incident
    attempts = []

    def send(seed, cfg):
        attempts.append(seed["case_id"])
        if outcome == "timeout":
            raise TimeoutError
        return {"status": "sent", "result": {
            "case_id": seed["case_id"], "attacker_ip": log["src_ip"], "victim_asset": log["asset_id"],
            "is_malicious": False, "attack_type": "none", "risk_level": "LOW",
            "recommended_action": "none", "requires_human_approval": False,
            "evidence_log_ids": [log["log_id"] if outcome != "foreign" else "LOG-20261222-9999"],
            "attack_chain_summary": "访问活动符合已核对的授权。", "unknown_items": "无。",
        }}

    def verify(name, body):
        assert name == "verify_results" and body["case_id"] == attempts[0]
        return {"verified": outcome != "unregistered"}

    monkeypatch.setattr(recheck.watch, "post_to_hengnao", send)
    monkeypatch.setattr(recheck.stream_response, "call_api", verify)
    with ThreadPoolExecutor(max_workers=1) as pool:
        assert recheck.schedule(tmp_path, pool, {}, [log]) is None
        with queue.connect(tmp_path) as db:
            db.execute("UPDATE investigations SET updated=?", (time.time() - 90,))
        recheck.schedule(tmp_path, pool, {}, [log]).result(timeout=5)
        with queue.connect(tmp_path) as db:
            db.execute("UPDATE timeout_reviews SET started=?", (time.time() - 320,))
        stream_watch.recover(tmp_path)
        assert recheck.schedule(tmp_path, pool, {}, [log]) is None
    assert len(attempts) == 1
    with queue.connect(tmp_path) as db:
        assert json.loads(db.execute("SELECT result FROM investigations").fetchone()[0]) == event
        result = json.loads(db.execute("SELECT result FROM timeout_reviews").fetchone()[0])
    assert result["status"] == ("verified" if outcome == "verified" else "manual_only")
    assert bool(result.get("evidence_log_ids")) == (outcome == "verified")


def test_interrupted_review_is_not_resubmitted(incident, tmp_path):
    event, log = incident
    with queue.connect(tmp_path) as db:
        db.execute("INSERT INTO timeout_reviews(case_id,started,review_id) VALUES(?,?,?)",
                   (event["case_id"], time.time() - 400, "review"))
        db.execute("UPDATE investigations SET updated=?", (time.time() - 420,))
    stream_watch.recover(tmp_path)
    with ThreadPoolExecutor() as pool:
        assert recheck.schedule(tmp_path, pool, {}, [log]) is None
    with queue.connect(tmp_path) as db:
        assert json.loads(db.execute("SELECT result FROM timeout_reviews").fetchone()[0])["error"] == "interrupted"
