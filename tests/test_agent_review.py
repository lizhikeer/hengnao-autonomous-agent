"""验证独立回读、候选隔离、同案排除和后续调查的适用条件。"""

import json
from copy import deepcopy
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import agent_review, patrol_queue, stream_investigation, stream_watch
from src.config import settings
from src.knowledge.config import KnowledgeConfig
from src.knowledge.search import KnowledgeService
from src.knowledge.tests.conftest import FakeEncoder
from src.operations import case_feedback as feedback
from src.web_signals import SIGNAL_TYPES


@pytest.fixture
def source(tmp_path, monkeypatch):
    root = tmp_path / "stream"
    root.mkdir()
    patrol_queue.initialize(root)
    monkeypatch.setattr(stream_watch, "ROOT", tmp_path)
    monkeypatch.setenv("SECLOG_FEEDBACK_DATABASE", str(tmp_path / "review.sqlite3"))
    kb = KnowledgeService(KnowledgeConfig(sqlite_path=str(tmp_path / "kb.sqlite3"),
                                         qdrant_path=str(tmp_path / "vectors")), encoder=FakeEncoder())

    def add(n, *, correction=False, signal=None):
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
        if signal:
            label = SIGNAL_TYPES[signal]
            row.update(uri_or_target="/submit", status_code=403, action_or_method="POST",
                       payload_summary=json.dumps({"web_v1": {"正文": [signal], "结构": [signal]}}, ensure_ascii=False))
            seed["patrol"] = False
            verdict.update(is_malicious=True, risk_level="MEDIUM", attack_type=label, attack_chain_summary="请求已被拒绝。")
            local_id = "INV-STREAM-" + "f" * 18
            logs = {row["log_id"]: row}
            alert = stream_investigation._local_alert(seed, dict(verdict, case_id=local_id), logs, logs, {})
            assert alert
            record.update(status="needs_review", diagnosis=label, local_review={
                "verified": True, "retrieval": "ok", "case_id": local_id, "diagnosis": label,
                "risk_level": "MEDIUM", "recommendation": "none", "alert": alert,
                "evidence_log_ids": seed["evidence_log_ids"],
            })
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
    foreign = {**another, "asset_id": "another"}
    assert not agent_review.applicable(card, foreign, [dict(extra, asset_id="another")])


@pytest.mark.parametrize("signal", SIGNAL_TYPES)
def test_rejected_attempt_requires_independent_evidence_and_reuses_only_matching_cards(source, signal):
    root, kb, add = source
    seed, row = add(1, signal=signal)
    assets = {seed["asset_id"]: row["dest_ip"]}
    case = seed["case_id"]
    record = json.loads((root / case / "result.json").read_text(encoding="utf8"))
    snapshot = feedback.inspect_case(root, case)
    for override in ({"verified": False}, {"recommendation": "block_ip"}, {"original_recommendation": "block_ip"},
                     {"authorized_scan_ids": seed["evidence_log_ids"]}, {"case_id": case}, {"alert": {}}):
        modified = dict(record, local_review={**record["local_review"], **override})
        assert not agent_review.assess(modified, snapshot, [row], [row], row["dest_ip"])
    assert agent_review.review(root, case, lambda _: [row], assets, apply=True) == "queued"
    feedback.process_one(root, root.parent, kb, stream=True)
    entry = feedback.statuses()[case]
    assert entry["state"] == "published"
    card = kb.store.get("default", entry["card_id"], 1)
    assert card["attack_category"] == SIGNAL_TYPES[signal] and card["dataset_split"] == "production"
    assert card["recommended_action"] == "none"
    other, other_row = add(2, signal=signal)
    for wrong in ({"status_code": 200}, {"payload_summary": ""}, {"status_code": 500},
                  {"payload_summary": '汇总说明'}, {"dest_port": None}):
        assert not agent_review.applicable(card, other, [{**other_row, **wrong}])
    stream_watch._context(kb, other, [other_row])
    stream_watch._check_memory(root, other)
    assert other["memory"][0]["card_id"] == entry["card_id"]


def test_ssh_failure_review_requires_same_service_and_complete_failure_sequence():
    now = datetime.now(UTC) - timedelta(hours=1)
    rows = [{"log_id": str(n), "trace_id": f"STREAM-{n:024x}", "timestamp": (now + timedelta(seconds=n)).isoformat(),
             "asset_id": "nas-host-01", "src_ip": "8.8.8.1", "dest_ip": "10.0.0.15", "log_source": "auth_log", "user": "test",
             "uri_or_target": "sshd", "action_or_method": "login_failure"} for n in range(settings.threshold_ip_fail_5m)]
    assert agent_review._attempt(rows) == "ssh"
    assert not agent_review._attempt(rows[:-1])
    assert not agent_review._attempt([dict(r, src_ip="8.8.8.0") for r in rows])
    assert not agent_review._attempt(rows[:-1] + [dict(rows[-1], action_or_method="login_success")])
    assert not agent_review._attempt(rows[:-1] + [dict(rows[-1], dest_port=2222)])
    ids = [r["log_id"] for r in rows]
    seed = {"case_id": "INV-STREAM-" + "c" * 18, "src_ip": rows[0]["src_ip"], "asset_id": rows[0]["asset_id"],
            "time_start": now.isoformat(), "time_end": (now + timedelta(minutes=5)).isoformat(), "evidence_log_ids": ids}
    verdict = {"case_id": seed["case_id"], "attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"],
               "is_malicious": True, "attack_type": "Brute_Force", "recommended_action": "none", "risk_level": "MEDIUM",
               "requires_human_approval": False, "evidence_log_ids": ids}
    logs = {row["log_id"]: row for row in rows}
    local_id = "INV-STREAM-" + "d" * 18
    local = {"case_id": local_id, "diagnosis": "Brute_Force", "verified": True, "evidence_log_ids": ids,
             "retrieval": "ok", "recommendation": "none", "risk_level": "MEDIUM",
             "alert": stream_investigation._local_alert(seed, dict(verdict, case_id=local_id), logs, logs, {})}
    record = {"case_id": seed["case_id"], "input": seed, "result": verdict, "registry_verified": True,
              "diagnosis": "Brute_Force", "local_review": local}
    snapshot = {"case_id": seed["case_id"], "executed": False, "malicious": True, "disposition": "no_action",
                "diagnosis": "Brute_Force", "correction_only": False}
    assert agent_review.assess(record, snapshot, rows, rows, rows[0]["dest_ip"]) == "ssh"
    modified = [dict(r, user="different") for r in rows]
    assert not agent_review.assess(record, snapshot, modified, modified, modified[0]["dest_ip"])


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


def test_lab_recovery_needs_exact_originals_and_verified_control_pair(source, monkeypatch):
    root, _, add = source
    seed, row = add(1)
    host, client, control = row["dest_ip"], "127.0.0.33", "127.0.0.34"
    monkeypatch.setenv("SECLOG_STREAM_RESPONSE_ASSET", seed["asset_id"])
    monkeypatch.setenv("SECLOG_STREAM_CONTROL_IP", control)
    action = "ACT-20261229000000-" + "a" * 16
    start = datetime.fromisoformat(row["timestamp"])
    end = start + timedelta(seconds=120)
    seed.update(patrol=False, src_ip=client, time_end=(end + timedelta(minutes=5)).isoformat())
    rows = []
    for n, (offset, status) in enumerate([(-5, 404)] * 5 + [(1, 429), (123, 200), (1, 200), (123, 200)]):
        rows.append(dict(row, log_id=f"LOG-20261229-{n:04d}", trace_id=f"STREAM-{n:024x}",
                         dest_port=None, src_ip=client if n < 7 else control, status_code=status,
                         uri_or_target=f"/fictional/page-{n}" if n < 5 else "/review",
                         payload_summary="action_id=" + action if status == 429 else "",
                         timestamp=(start + timedelta(seconds=offset)).isoformat()))
    ids = [r["log_id"] for r in rows]
    seed["evidence_log_ids"] = ids[:5]
    local = {"case_id": "local", "diagnosis": "Scan", "verified": True, "retrieval": "ok", "evidence_log_ids": ids[:5]}
    local["recommendation"] = "rate_limit"
    recovered = {"status": 200, "at": rows[6]["timestamp"]}
    post = {"passed": True, "blocked": 1, "control_ok": 1, "recovery": {
        "ended_at": end.isoformat(), "state": "restored", "target": recovered, "control": recovered,
    }}
    receipt = {"action_id": action, "action": "rate_limit", "target": client, "asset_id": seed["asset_id"],
               "executed_at": start.isoformat(), "expires_at": end.isoformat(), "status": "revoked",
               "local_case_id": "local", "post_check": post}
    case = seed["case_id"]
    verdict = {"case_id": case, "attacker_ip": client, "victim_asset": seed["asset_id"], "evidence_log_ids": ids[:6],
               "recommended_action": "rate_limit", "requires_human_approval": False}
    record = {"input": seed, "result": verdict, "case_id": case, "registry_verified": True, "early_agreement": True,
              "action": receipt, "disposition": receipt, "post_check": post, "local_review": local}
    snapshot = {"case_id": case, "executed": True, "malicious": True, "effect": True, "recovery": "restored",
                "diagnosis": "Scan", "disposition": "revoked", "executed_action": "rate_limit"}
    check = {"status": "effective", "verified": True, "registry_verified": True, "judgement": "EFFECT_OK",
             "case_id": "independent", "missing_count": 0, "outside_count": 0, "evidence_log_ids": ids}
    with patrol_queue.connect(root) as db:
        db.execute("UPDATE investigations SET action_id=? WHERE case_id=?", (action, case))
        db.execute("INSERT INTO effect_checks VALUES (?,?)", (case, json.dumps(check)))

    def assess(window, controls):
        def read(request):
            assert request["src_ip"] == control and not request.get("dest_ip")
            return controls

        return agent_review.assess(record, snapshot, rows[:6], window, host, recovery=lambda:
                                   agent_review._recovery(root, record, snapshot, window, host, read))

    assert assess(rows[:7], rows[7:]) == "lab-recovery"
    assert not assess(rows[:7], rows[7:8])
    assert not assess(rows[:7] + [rows[6]], rows[7:])
    for n, override in [(0, {"bytes_out": 9}), (5, {"payload_summary": "action_id=other"}),
                        (6, {"timestamp": (end + timedelta(seconds=5)).isoformat()}),
                        (6, {"status_code": 429}), (7, {"uri_or_target": "/elsewhere"}),
                        (7, {"src_ip": client}), (8, {"dest_port": 8080}), (8, {"status_code": 403})]:
        changed = deepcopy(rows)
        changed[n].update(override)
        assert not assess(changed[:7], changed[7:])
    with patrol_queue.connect(root) as db:
        db.execute("UPDATE effect_checks SET result=?", (json.dumps(dict(check, verified=False)),))
    assert not assess(rows[:7], rows[7:])
