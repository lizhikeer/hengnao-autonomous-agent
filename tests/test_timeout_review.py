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


@pytest.mark.parametrize("mode", [
    "legacy", "unsent", "expired", "prior_attempt", "seed_file", "unverified", "wrong_source",
    "stale_ids", "wrong_log", "partial", "failed", "seen_result", "acted", "queued_action",
    "mutated", "other_trace", "already_sent",
])
def test_recover_only_unsubmitted_outage_cases(incident, tmp_path, monkeypatch, mode):
    event, log = incident
    log.update(trace_id="STREAM-" + "a" * 24)
    case = event["case_id"]
    seed = dict(event["input"], subject_only=True, patrol=True)
    local = {"before_dispatch": True, "verified": True, "retrieval": "ok", "failures": [],
             "evidence_log_ids": [log["log_id"]]}
    original = {"input": seed, "case_id": case, "error": "window_elapsed", "status": "needs_review",
                "local_review": local}
    if mode == "unsent":
        original["attempts"] = 0
    if mode == "prior_attempt":
        original["attempts"] = 1
    if mode == "seed_file":
        (tmp_path / case).mkdir()
        (tmp_path / case / "seed.json").write_text("{}", encoding="utf-8")
    if mode == "unverified":
        local["verified"] = False
    if mode == "already_sent":
        local["before_dispatch"] = False
    if mode == "failed":
        local["failures"].append("query_logs")
    if mode == "stale_ids":
        seed["evidence_log_ids"] = ["LOG-20261222-0088"]
    if mode == "seen_result":
        original["result"] = {}
    if mode == "queued_action":
        original["disposition"] = {"status": "unknown"}
    now = time.time()
    age = recheck.RECOVERY_WINDOW + 10 if mode == "expired" else 8 * 3600
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET result=?,started=?,updated=?,action_id=?,source=?",
                   (json.dumps(original), now - age, now - age + 1800, "action" if mode == "acted" else None,
                    "other" if mode == "wrong_source" else log["src_ip"]))
        assert not recheck._pending(db, now)
    calls = []

    def lookup(ids):
        assert ids == {log["log_id"]}
        if mode == "mutated":
            with queue.connect(tmp_path) as db:
                db.execute("UPDATE investigations SET evidence='[]'")
        if mode == "partial":
            return []
        if mode == "wrong_log":
            return [dict(log, src_ip="192.0.2.2")]
        if mode == "other_trace":
            return [dict(log, trace_id="REPLAY")]
        return [log]

    def capture(request, scope, config):
        calls.append(request)
        assert scope == [log]
        return {"status": "manual_only", "verified": False, "case_id": request["case_id"]}

    monkeypatch.setattr(recheck, "review", capture)
    other = dict(log, log_id="LOG-20261222-9999")
    with ThreadPoolExecutor(1) as pool:
        assert recheck.schedule(tmp_path, pool, {}, [log], recovered=True) is None
        job = recheck.schedule(tmp_path, pool, {}, [other, log], recovered=True, lookup=lookup)
        if mode in {"legacy", "unsent"}:
            job.result(timeout=5)
            request, = calls
            assert request["patrol"] and request["subject_only"] and request["case_id"] != case
            assert request["evidence_log_ids"] == [log["log_id"]] and "private" not in request["alert_summary"]
        else:
            assert job is None and not calls
    with queue.connect(tmp_path) as db:
        assert json.loads(db.execute("SELECT result FROM investigations").fetchone()[0]) == original
        assert db.execute("SELECT count(*) FROM timeout_reviews").fetchone()[0] == len(calls)
        if calls:
            assert not recheck._pending(db, now + 400, recovered=True)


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


@pytest.mark.parametrize("mode", ["ready", "foreign", "lost", "changed", "approved", "verified", "no_overflow"])
def test_refresh_only_original_ids_before_claim(incident, tmp_path, monkeypatch, mode):
    event, log = incident
    event.update(error="invalid_evidence", platform_code=None, out_of_scope_count=2,
                 result={"evidence_log_ids": ["LOG-20261222-9999"]})
    if mode == "approved":
        event["approval_id"] = "other"
    if mode == "verified":
        event["registry_verified"] = True
    if mode == "no_overflow":
        event["out_of_scope_count"] = 0
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET updated=?,result=?", (time.time() - 80, json.dumps(event)))
    requested, reviews = [], []

    def lookup(ids):
        requested.append(ids)
        assert ids == {log["log_id"]}
        if mode == "lost":
            raise OSError
        if mode == "changed":
            with queue.connect(tmp_path) as db:
                db.execute("UPDATE investigations SET action_id='already-acted'")
        if mode == "foreign":
            return [{**log, "asset_id": "other"}]
        return [log, {**log, "log_id": "LOG-20261222-9999"}]

    def capture(request, scope, config):
        reviews.append((request, scope))
        return {"status": "manual_only", "case_id": request["case_id"]}

    monkeypatch.setattr(recheck, "review", capture)
    with ThreadPoolExecutor(max_workers=1) as pool:
        handle = recheck.schedule(tmp_path, pool, {}, [], lookup=lookup)
        if mode == "ready":
            handle.result(timeout=5)
            assert recheck.schedule(tmp_path, pool, {}, [], lookup=lookup) is None
            assert reviews[0][1] == [log] and "9999" not in str(reviews[0][0]["evidence_log_ids"])
        else:
            assert handle is None and not reviews
    assert len(requested) == (0 if mode in {"approved", "verified", "no_overflow"} else 1)
    with queue.connect(tmp_path) as db:
        assert json.loads(db.execute("SELECT result FROM investigations").fetchone()[0]) == event
        assert db.execute("SELECT count(*) FROM timeout_reviews").fetchone()[0] == int(mode == "ready")


def test_review_rejects_exclusive_end_boundary(incident):
    event, log = incident
    assert recheck.prepare(event, [{**log, "timestamp": event["input"]["time_end"]}]) is None


def test_balance_failure_is_not_requeued_as_an_investigation_timeout(incident, tmp_path, monkeypatch):
    event, log = incident
    event.update(error="platform_rejected", platform_category="provider_balance")
    monkeypatch.setattr(recheck.watch, "post_to_hengnao", lambda *_: pytest.fail("余额问题不能自动补交"))
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET updated=?, result=?", (time.time() - 65, json.dumps(event)))
    stream_watch.recover(tmp_path)
    with ThreadPoolExecutor(1) as pool:
        assert recheck.schedule(tmp_path, pool, {}, [log]) is None
    with queue.connect(tmp_path) as db:
        assert not recheck._pending(db, time.time())
        assert json.loads(db.execute("SELECT result FROM investigations").fetchone()[0]) == event
        assert db.execute("SELECT count(*) FROM timeout_reviews").fetchone()[0] == 0


@pytest.mark.parametrize(("gap", "patrol", "eligible"), [
    ("missing_trigger", True, True), ("patrol_source_mismatch", True, True),
    ("empty_platform_result", True, True), ("empty_platform_result", False, True),
    ("asset_mismatch", True, False), ("invalid_verdict", False, False),
    ("missing_trigger", False, False), ("case_mismatch", True, False), ("duplicate_snapshot", True, False),
])
def test_read_only_retry_requires_recoverable_patrol_gap(incident, tmp_path, gap, patrol, eligible):
    event, _ = incident
    event.update(error="invalid_evidence", evidence_gap=gap, platform_code=None, out_of_scope_count=0)
    event["input"]["patrol"] = patrol
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET updated=?, result=?", (time.time() - 65, json.dumps(event)))
        assert bool(recheck._pending(db, time.time())) is eligible


@pytest.mark.parametrize(("change", "eligible"), [
    ({"platform_category": "ambiguous_output"}, True), ({"platform_category": "empty_citations"}, True),
    ({"platform_category": None}, False), ({"platform_category": "provider_balance"}, False),
    ({"platform_code": -504}, False), ({"error": "TimeoutError"}, False),
    ({"late_review": {"verified": False}}, False), ({"evidence_gap": "missing_trigger"}, False),
    ({"registry_verified": True}, False), ({"candidate": "pending"}, False), ({"approval_id": "existing"}, False),
    ({"result": {"case_id": "unverified"}}, False), ({"action": {"status": "executed"}}, False),
])
def test_only_classified_final_empty_responses_skip_the_wait(incident, tmp_path, change, eligible):
    event, _ = incident
    event.update(error="invalid_evidence", platform_code=None, evidence_gap="empty_platform_result",
                 platform_category="empty_citations", result=None)
    event.update(change)
    now = time.time()
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET updated=?,result=?", (now, json.dumps(event)))
        assert bool(recheck._pending(db, now)) is eligible
        assert not recheck._pending(db, now - 1)
        assert not recheck._pending(db, now + 1801)


@pytest.mark.parametrize(("change", "eligible"), [
    ({}, True), ({"platform_category": "evidence_scope"}, True),
    ({"platform_category": "remote_timeout"}, False), ({"platform_category": None}, False),
    ({"platform_category": "provider_balance"}, False), ({"error": "TimeoutError"}, False),
    ({"platform_code": -301}, False), ({"candidate": "prior"}, False), ({"action": {}}, False),
    ({"approval_id": "prior"}, False), ({"late_review": {}}, False), ({"result": {}}, False),
])
def test_only_definitive_rejections_are_immediately_eligible(incident, tmp_path, change, eligible):
    event, _ = incident
    event.update(error="platform_rejected", platform_category="workflow_code")
    event.update(change)
    now = time.time()
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET result=?, updated=?", (json.dumps(event), now))
        assert bool(recheck._pending(db, now)) is eligible
        if change.get("platform_category") == "remote_timeout":
            assert not recheck._pending(db, now + 59)
            assert recheck._pending(db, now + 60)


def test_workflow_rejection_uses_new_scope_and_keeps_original_record(incident, tmp_path, monkeypatch):
    event, log = incident
    event.update(error="platform_rejected", platform_category="workflow_code", result=None)
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET result=?", (json.dumps(event),))
    sent = []

    def capture(request, scope, config):
        sent.append(request)
        assert scope == [log]
        return {"status": "manual_only", "case_id": request["case_id"]}

    monkeypatch.setattr(recheck, "review", capture)
    with ThreadPoolExecutor(1) as workers:
        recheck.schedule(tmp_path, workers, {}, [log]).result(timeout=5)
        assert not recheck.schedule(tmp_path, workers, {}, [log])
    request, = sent
    assert request["subject_only"] and request["case_id"] != event["case_id"]
    assert request["evidence_log_ids"] == [log["log_id"]] and "private" not in request["alert_summary"]
    with queue.connect(tmp_path) as db:
        assert json.loads(db.execute("SELECT result FROM investigations").fetchone()[0]) == event


def test_immediate_empty_review_keeps_budget_and_claims_only_once(incident, tmp_path, monkeypatch):
    event, log = incident
    event.update(error="invalid_evidence", platform_code=None, evidence_gap="empty_platform_result",
                 platform_category="ambiguous_output", result=None)
    now = time.time()
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET updated=?,result=?", (now, json.dumps(event)))
        db.execute("INSERT INTO timeout_reviews(case_id,started,review_id) VALUES(?,?,?)",
                   ("other", now - 299, "past"))
        assert not recheck._pending(db, now)
        db.execute("UPDATE timeout_reviews SET started=?", (now - 301,))
    calls = []

    def send(request, _):
        calls.append(request)
        return {"status": "failed", "error": "TimeoutError"}

    monkeypatch.setattr(recheck.watch, "post_to_hengnao", send)
    with ThreadPoolExecutor(2) as submitters, ThreadPoolExecutor(1) as workers:
        claims = [submitters.submit(recheck.schedule, tmp_path, workers, {}, [log]) for _ in range(2)]
        job, = [submitted for f in claims if (submitted := f.result(timeout=5))]
        job.result(timeout=5)
    request, = calls
    assert request["subject_only"] and request["case_id"] != event["case_id"]
    with queue.connect(tmp_path) as db:
        assert not recheck._pending(db, now + 400)
        assert json.loads(db.execute("SELECT result FROM investigations").fetchone()[0]) == event


@pytest.mark.parametrize("change", ["normal", "balance", "action", "candidate", "result", "late", "approved"])
def test_empty_receipt_only_gets_one_independent_read_only_review(incident, tmp_path, monkeypatch, change):
    event, log = incident
    event.update(error="invalid_evidence", evidence_gap="empty_platform_result", platform_code=None,
                 out_of_scope_count=0, result=None, diagnosis="Scan", local_alert={"diagnosis": "Scan"})
    event["input"]["patrol"] = True
    event.update({
        "normal": {}, "balance": {"platform_category": "provider_balance"}, "action": {"action": {"status": "executed"}},
        "candidate": {"candidate": "candidate-id"}, "result": {"result": {"case_id": "unrelated"}},
        "late": {"late_review": {"verified": True}}, "approved": {"approval_id": "approval-id"},
    }[change])
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET updated=?, result=?", (time.time() - 70, json.dumps(event)))
    requests = []

    def again(seed, cfg):
        requests.append(seed)
        return {"status": "failed", "error": "TimeoutError"}

    monkeypatch.setattr(recheck.watch, "post_to_hengnao", again)
    with ThreadPoolExecutor(1) as pool:
        job = recheck.schedule(tmp_path, pool, {}, [log])
        if change != "normal":
            assert job is None and not requests
            return
        job.result(timeout=5)
        request, = requests
        assert request["subject_only"] and request["patrol"]
        assert request["case_id"] != event["case_id"] and "private" not in str(request)
        assert request["asset_id"] == log["asset_id"] and request["src_ip"] == log["src_ip"]
        with queue.connect(tmp_path) as db:
            assert json.loads(db.execute("SELECT result FROM investigations").fetchone()[0]) == event
            assert json.loads(db.execute("SELECT result FROM timeout_reviews").fetchone()[0])["status"] == "manual_only"
            db.execute("UPDATE timeout_reviews SET started=?", (time.time() - 320,))
        assert recheck.schedule(tmp_path, pool, {}, [log]) is None
