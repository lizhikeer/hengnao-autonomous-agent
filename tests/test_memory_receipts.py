"""核对签名对象回执变化后旧审核、已排队请求及已发布案例的处理。"""

import hashlib
import json
import secrets
import sqlite3
from contextlib import closing
from datetime import timedelta

import pytest
from test_object_receipts import ASSET, START, audit_row, visit

from scripts.ops import patrol_queue as queue
from scripts.ops import stream_watch as stream
from src.knowledge.config import KnowledgeConfig
from src.knowledge.search import KnowledgeService
from src.knowledge.tests.conftest import FakeEncoder
from src.operations import case_feedback as feedback

QUESTION = "业务接口查询对象时如何核对授权与事务执行结果"


@pytest.fixture
def example(tmp_path, monkeypatch):
    root = tmp_path / "stream"
    root.mkdir()
    raw = secrets.token_bytes(32)
    key = tmp_path / "signing"
    key.write_bytes(raw)
    monkeypatch.setattr(stream, "ROOT", tmp_path)
    monkeypatch.setattr(stream, "STATE", root)
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(root / "investigations.sqlite3"))
    monkeypatch.setenv("SECLOG_FEEDBACK_DATABASE", str(tmp_path / "feedback.db"))
    monkeypatch.setenv("SECLOG_OBJECT_KEY", str(key))
    for setting in ("SECLOG_WEB_FOLLOWUP_SINCE", "SECLOG_OBJECT_LINK_SINCE", "SECLOG_WEB_PORT_SINCE"):
        monkeypatch.setenv(setting, START.isoformat())
    queue.initialize(root)
    kb = KnowledgeService(KnowledgeConfig(sqlite_path=str(tmp_path / "cards.db"),
                                         qdrant_path=str(tmp_path / "vectors")), encoder=FakeEncoder())

    def create(n):
        row = visit(raw, n)
        case = f"INV-STREAM-{n:018x}"
        ids = [row["log_id"]]
        seed = {"case_id": case, "patrol": True, "asset_id": ASSET, "src_ip": row["src_ip"],
                "time_start": START.isoformat(), "time_end": (START + timedelta(hours=1)).isoformat(),
                "evidence_log_ids": ids}
        queue.register(root, {"case_id": case, "source": seed["src_ip"], "diagnosis": "unknown"}, [row],
                       job={"input": seed, "attempts": 0, "phase": "ready"})
        verdict = {"case_id": case, "is_malicious": False, "attack_type": "none", "risk_level": "LOW",
                   "attacker_ip": seed["src_ip"], "victim_asset": ASSET, "evidence_log_ids": ids,
                   "attack_chain_summary": "单次对象读取，待核对应用侧回执。", "recommended_action": "none",
                   "requires_human_approval": False, "unknown_items": ""}
        folder = root / case
        folder.mkdir()
        candidate = stream._candidate(folder, verdict, [row])
        result = {"case_id": case, "input": seed, "status": "patrol_clear", "registry_verified": True,
                  "result": verdict, "candidate": candidate, "disposition": {"status": "no_action"}}
        stream.write(folder / "result.json", result)
        queue.complete(root, case, result)
        return case

    try:
        yield root, raw, kb, create
    finally:
        kb.close()


def decision(snapshot):
    return feedback.Feedback(snapshot=snapshot["snapshot"], decision="confirm", category="Path_Traversal_Privilege",
                             outcome="benign", diagnosis="correct", evidence="correct", response="not_applicable",
                             title="业务对象访问授权核验", condition=QUESTION, conclusion="提交来源的本次读取经过授权。",
                             next_step="核对请求号、业务授权决定和操作结果。")


@pytest.mark.parametrize("change", ["none", "verdict", "evidence", "file", "manifest", "missing", "status"])
def test_repeated_stream_candidate_preserves_original_materials(example, change):
    root, _, _, create = example
    case = create(1)
    folder = root / case
    verdict = json.loads((folder / "hengnao.json").read_bytes())
    rows = json.loads((folder / "evidence.json").read_bytes())
    path = folder / "pending" / f"MEM-REVIEW-{case}.json"
    manifest = folder / "pending" / "manifest.json"
    if change == "verdict":
        verdict["unknown_items"] = "另有未确认事项"
    if change == "evidence":
        rows[0]["status_code"] = 403
    if change == "file":
        path.write_bytes(path.read_bytes() + b" ")
    if change == "manifest":
        manifest.unlink()
    if change == "missing":
        (folder / "evidence.json").unlink()
    if change == "status":
        edited = json.loads(path.read_bytes())
        edited["review_status"] = "published"
        path.write_text(json.dumps(edited), encoding="utf-8")
        meta = json.loads(manifest.read_bytes())
        next(iter(meta["files"].values()))["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        manifest.write_text(json.dumps(meta), encoding="utf-8")
    before = {p: p.read_bytes() for p in folder.rglob("*") if p.is_file()}
    if change == "none":
        assert stream._candidate(folder, verdict, rows) == "MEM-REVIEW-" + case
    else:
        with pytest.raises(ValueError):
            stream._candidate(folder, verdict, rows)
    assert {p: p.read_bytes() for p in folder.rglob("*") if p.is_file()} == before


def publish(root, kb, case):
    feedback.submit(root, case, decision(feedback.inspect_case(root, case)), "operator")
    feedback.process_one(root, root.parent, kb, stream=True)
    item = feedback.statuses()[case]
    assert item["state"] == "published", item
    return item["card_id"]


def test_review_binds_the_current_receipts_and_protects_old_snapshots(example):
    root, key, kb, create = example
    case = create(1)
    waiting = feedback.inspect_case(root, case)
    assert waiting["object_checks"][0]["fact"] == "audit_pending" and waiting["review_block"]
    with pytest.raises(ValueError, match="暂缓"):
        feedback.submit(root, case, decision(waiting), "operator")
    queue.record_object_receipts(root, [audit_row(key, 1, permission="deny")])
    with pytest.raises(ValueError, match="证据已经变化"):
        feedback.submit(root, case, decision(waiting), "operator")
    denied = feedback.inspect_case(root, case)
    with pytest.raises(ValueError, match="不能收录为正常"):
        feedback.submit(root, case, decision(denied), "operator")
    feedback.submit(root, case, feedback.Feedback(snapshot=denied["snapshot"], decision="reject",
                                                  conclusion="授权冲突，拒绝收录。"), "operator")
    assert feedback.statuses()[case]["state"] == "rejected"
    assert not kb.search(QUESTION)


def test_reviewed_unauthorized_read_uses_execution_evidence_not_original_low_risk(example):
    root, key, kb, create = example
    case = create(1)
    folder = root / case
    original = (folder / "hengnao.json").read_bytes()
    queue.record_object_receipts(root, [audit_row(key, 1, permission="deny")])
    snap = feedback.inspect_case(root, case)
    revision = decision(snap).model_copy(update={
        "decision": "correct", "diagnosis": "incorrect", "outcome": "confirmed_attack",
        "error_reason": "仅依据网页响应判断访问已获授权，遗漏应用侧拒绝决定。",
        "conclusion": "应用拒绝授权后仍读取了对象，需继续核对数据暴露范围。",
    })
    feedback.submit(root, case, revision, "operator")
    feedback.process_one(root, root.parent, kb, stream=True)
    item = feedback.statuses()[case]
    assert item["state"] == "published"
    card = kb.store.get("default", item["card_id"], 1)
    assert card["case_details"]["risk_level"] == "high" and card["recommended_action"] == "none"
    assert (folder / "hengnao.json").read_bytes() == original and json.loads(original)["risk_level"] == "LOW"


def test_audit_risk_requires_actual_trigger_or_resolved_receipt():
    keys = [f"LOG-20261228-{i:04d}" for i in range(5)]
    record = {"input": {"evidence_log_ids": keys}, "result": {"risk_level": "HIGH"}}
    assert feedback.audit_risk(record) is None
    assert feedback.audit_risk({**record, "audit_attempt_ids": keys[:4] + [keys[0]]}) is None
    assert feedback.audit_risk({**record, "audit_violation_ids": ["outside"]}) is None
    assert feedback.audit_risk({**record, "audit_attempt_ids": keys}) == "MEDIUM"
    for fact in ("audit_conflict", "allowed_completed", "audit_uncertain", "audit_pending"):
        assert feedback.audit_risk(record, [{"audit_id": keys[0], "fact": fact}]) is None
    assert feedback.audit_risk(record, [{"audit_id": None, "fact": "denied_completed"}]) is None


@pytest.mark.parametrize("permission", ["deny", "unknown", "allow"])
def test_standalone_audit_checks_cannot_be_skipped_by_review(example, permission):
    root, key, _, _ = example
    row = audit_row(key, 1, permission=permission)
    case = "INV-STREAM-" + "e" * 18
    folder = root / case
    folder.mkdir()
    seed = {"case_id": case, "src_ip": row["src_ip"], "asset_id": ASSET, "evidence_log_ids": [row["log_id"]],
            "time_start": START.isoformat(), "time_end": (START + timedelta(hours=1)).isoformat()}
    verdict = {"case_id": case, "is_malicious": True, "attack_type": "Path_Traversal_Privilege", "risk_level": "MEDIUM",
               "attacker_ip": row["src_ip"], "victim_asset": ASSET, "evidence_log_ids": [row["log_id"]],
               "attack_chain_summary": "核对对象授权与执行回执。", "recommended_action": "none",
               "requires_human_approval": False, "unknown_items": ""}
    candidate = stream._candidate(folder, verdict, [row])
    stream.write(folder / "result.json", {"case_id": case, "input": seed, "result": verdict, "candidate": candidate,
                                         "registry_verified": True, "status": "needs_review"})
    snapshot = feedback.inspect_case(root, case)
    assert not snapshot["object_checks"] and row["log_id"] in snapshot["direct_audits"]
    request = decision(snapshot).model_copy(update={"outcome": "confirmed_attack"})
    if permission == "deny":
        feedback.validate(snapshot, request)
        bad = decision(snapshot).model_copy(update={
            "decision": "correct", "diagnosis": "incorrect", "error_reason": "本次属于获准的对象访问。",
        })
        with pytest.raises(ValueError, match="不能收录为正常"):
            feedback.validate(snapshot, bad)
    else:
        with pytest.raises(ValueError, match="暂缓|均已获授权"):
            feedback.validate(snapshot, request)


@pytest.mark.parametrize("phase", ["queued", "indexing", "published"])
def test_conflicting_receipt_prevents_publication_and_reuse(example, phase, monkeypatch):
    root, key, kb, create = example
    case = create(1)
    original = (root / case / "result.json").read_bytes()
    approved = audit_row(key, 1)
    changed = audit_row(key, 1, permission="deny")
    queue.record_object_receipts(root, [approved])
    snap = feedback.inspect_case(root, case)
    feedback.submit(root, case, decision(snap), "operator")
    if phase == "indexing":
        ingest = kb.ingest_files

        def publish_then_change(*args, **kwargs):
            result = ingest(*args, **kwargs)
            assert result[0]["status"] == "published"
            queue.record_object_receipts(root, [changed])
            return result

        monkeypatch.setattr(kb, "ingest_files", publish_then_change)
    if phase == "published":
        feedback.process_one(root, root.parent, kb, stream=True)
        matches = kb.search(QUESTION)
        assert matches and feedback.statuses()[case]["state"] == "published"
        stream_seed = {"case_id": "INV-STREAM-" + "f" * 18, "alert_summary": QUESTION}
        stream._attach_memory(stream_seed, matches)
        assert feedback.current_memory(root, stream_seed["memory"]) == stream_seed["memory"]
        queue.record_object_receipts(root, [approved])
        assert feedback.inspect_case(root, case)["snapshot"] == snap["snapshot"]
        assert feedback.current_memory(root, stream_seed["memory"])
        queue.record_object_receipts(root, [changed])
        stream._check_memory(root, stream_seed)
        assert "memory" not in stream_seed and stream_seed["alert_summary"] == QUESTION
    if phase == "queued":
        queue.record_object_receipts(root, [changed])
    feedback.process_one(root, root.parent, kb, stream=True)
    assert feedback.statuses()[case]["state"] == "recheck"
    assert not kb.search(QUESTION)
    assert (root / case / "result.json").read_bytes() == original
    current = feedback.inspect_case(root, case)
    assert current["object_checks"][0]["fact"] == "audit_conflict"
    with pytest.raises(ValueError, match="冲突"):
        feedback.submit(root, case, decision(current), "second")
    feedback.submit(root, case, feedback.Feedback(snapshot=current["snapshot"], decision="reject",
                                                  conclusion="回执冲突，重新核对。"), "second")
    assert feedback.statuses()[case]["state"] == "rejected"
    with closing(sqlite3.connect(feedback.location())) as db:
        old = db.execute("SELECT reviewer,payload,object_checks FROM superseded_feedback").fetchall()
        assert len(old) == 1 and old[0][0] == "operator"
        assert json.loads(old[0][1])["snapshot"] == snap["snapshot"]
        assert json.loads(old[0][2])[0]["fact"] == "allowed_completed"


def test_only_changed_case_is_excluded_and_closed_database_cannot_supply_memory(example, monkeypatch):
    root, key, kb, create = example
    a, b = create(1), create(2)
    queue.record_object_receipts(root, [audit_row(key, 1), audit_row(key, 2)])
    first, second = publish(root, kb, a), publish(root, kb, b)
    seed = {"case_id": "INV-STREAM-" + "f" * 18, "alert_summary": QUESTION}
    stream._attach_memory(seed, kb.search(QUESTION))
    assert {item["card_id"] for item in seed["memory"]} == {first, second}
    queue.record_object_receipts(root, [audit_row(key, 1, permission="deny")])
    stream._check_memory(root, seed)
    assert [n["card_id"] for n in seed["memory"]] == [second]
    feedback.process_one(root, root.parent, kb, stream=True)
    assert [r["card_id"] for r in kb.search(QUESTION)] == [second]
    monkeypatch.setattr(feedback, "_checks", lambda *_: (_ for _ in ()).throw(sqlite3.OperationalError()))
    stream._check_memory(root, seed)
    assert "memory" not in seed and seed["memory_unavailable"] and seed["alert_summary"] == QUESTION


def test_delayed_cooldown_rechecks_cached_cards_after_local_work(example, monkeypatch):
    root, key, kb, create = example
    case = create(1)
    queue.record_object_receipts(root, [audit_row(key, 1)])
    publish(root, kb, case)
    row = visit(key, 3)
    seed = {"case_id": "INV-STREAM-" + "e" * 18, "run_mode": "evaluation", "alert_summary": QUESTION,
            "src_ip": row["src_ip"], "asset_id": ASSET, "evidence_log_ids": [row["log_id"]],
            "time_start": START.isoformat(), "time_end": (START + timedelta(hours=1)).isoformat()}
    stream._context(kb, seed, [row])
    assert seed.get("memory")
    seed["alert_summary"] += " 保留任务版本"
    monkeypatch.delenv("SECLOG_LATE_REVIEW", raising=False)
    sent = []

    def during_local(*_):
        queue.record_object_receipts(root, [audit_row(key, 1, permission="deny")])
        return {"verified": False}, None

    def send(request, config):
        sent.append(request.copy())
        return {"status": "failed", "error": "platform_rejected", "code": -301}

    monkeypatch.setattr(stream, "_early_check", during_local)
    monkeypatch.setattr(stream.watch, "post_to_hengnao", send)
    result = stream._run(seed, [row], {}, root, None, attempt=2, can_defer=True)
    assert result["phase"] == "cooldown" and "memory" not in result["input"]
    request, = sent
    assert "memory" not in request and request["alert_summary"] == QUESTION + " 保留任务版本"


def test_all_authorized_references_cannot_alone_prove_unauthorized_access(example):
    root, key, _, create = example
    case = create(1)
    queue.record_object_receipts(root, [audit_row(key, 1)])
    snap = feedback.inspect_case(root, case)
    bad = decision(snap).model_copy(update={"decision": "correct", "outcome": "confirmed_attack",
                                           "diagnosis": "incorrect", "error_reason": "仅凭成功响应推测越权"})
    with pytest.raises(ValueError, match="均已获授权"):
        feedback.validate(snap, bad)


def test_missing_ledger_cannot_withdraw_valid_card_or_pass_it_to_agent(example, monkeypatch):
    root, key, kb, create = example
    case = create(1)
    queue.record_object_receipts(root, [audit_row(key, 1)])
    card = publish(root, kb, case)
    monkeypatch.setattr(feedback, "_checks", lambda *_: {})
    assert stream.refresh_memory(kb) == (kb, stream.MEMORY_UNAVAILABLE)
    assert feedback.statuses()[case]["state"] == "published"
    seed = {"case_id": "INV-STREAM-" + "e" * 18, "alert_summary": QUESTION}
    stream._attach_memory(seed, kb.search(QUESTION))
    assert seed["memory"][0]["card_id"] == card
    stream._check_memory(root, seed)
    assert "memory" not in seed


def test_legacy_approval_needs_a_new_review_before_republishing(example):
    root, key, kb, create = example
    case = create(1)
    # 旧版审核只读取原案快照。按旧表结构保存决定，升级后需重新核对授权回执。
    with closing(sqlite3.connect(feedback.location())) as db, db:
        db.execute("""CREATE TABLE feedback(case_id TEXT PRIMARY KEY, reviewer TEXT NOT NULL, created TEXT NOT NULL,
                      decision TEXT NOT NULL, payload TEXT NOT NULL, state TEXT NOT NULL, card_id TEXT, failure TEXT)""")
        db.execute("INSERT INTO feedback VALUES(?,?,?,?,?,?,NULL,NULL)",
                   (case, "old", START.isoformat(), "confirm", decision({"snapshot": "a"*64}).model_dump_json(), "queued"))
    queue.record_object_receipts(root, [audit_row(key, 1)])
    feedback.process_one(root, root.parent, kb, stream=True)
    assert feedback.statuses()[case]["state"] == "recheck" and not kb.search(QUESTION)
    confirmed = publish(root, kb, case)
    assert confirmed.startswith("MEM-HUMAN-" + case + "-")
    assert [r["card_id"] for r in kb.search(QUESTION)] == [confirmed]
    with pytest.raises(sqlite3.IntegrityError):
        feedback.submit(root, case, decision(feedback.inspect_case(root, case)), "duplicate")
