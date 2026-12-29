"""验证流式调查与授权、回执、待审案例、隔离索引之间的联系。"""

import json
import os
import secrets
from datetime import UTC, datetime, timedelta

import pytest

from operations import response_executor
from scripts.ops import patrol_queue as queue
from scripts.ops import stream_response as response
from scripts.ops import stream_watch as stream
from src.config import settings
from src.knowledge.config import KnowledgeConfig
from src.knowledge.search import KnowledgeService
from src.knowledge.tests.conftest import FakeEncoder
from src.operations import case_feedback, rate_evidence


@pytest.fixture
def fixture(tmp_path, monkeypatch):
    monkeypatch.setattr(stream, "ROOT", tmp_path)
    monkeypatch.setenv("SECLOG_STREAM_RESPONSE_ASSET", "web-prod-01")
    monkeypatch.setenv("SECLOG_STATE_DIR", str(tmp_path / "ledger"))
    monkeypatch.delenv("SECLOG_RESPONSE_DB", raising=False)
    monkeypatch.setenv("SECLOG_RESPONSE_MODE", "enforced")
    monkeypatch.setenv("SECLOG_RESPONSE_AUTH_MODE", "token")
    monkeypatch.setenv("SECLOG_RESPONSE_SUBMIT_TOKEN", secrets.token_hex(24))
    reviewer = secrets.token_hex(24)
    monkeypatch.setenv("SECLOG_RESPONSE_APPROVAL_TOKENS_JSON", json.dumps({"test": reviewer}))
    monkeypatch.setenv("SECLOG_FEEDBACK_DATABASE", str(tmp_path / "reviews.sqlite3"))
    root = tmp_path / "stream"
    root.mkdir()
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(root / "investigations.sqlite3"))
    now = datetime.now(UTC).replace(microsecond=0)
    records = [{
        "timestamp": now.isoformat().replace("+00:00", "Z"), "trace_id": f"STREAM-{idx:024x}",
        "log_id": f"LOG-20261221-300{idx}", "asset_id": "web-prod-01",
        "src_ip": "127.0.0.4", "dest_ip": "10.0.0.15", "dest_port": 8080, "action_or_method": "GET",
        "status_code": 404, "uri_or_target": f"/fictional/page-{idx}", "log_source": "nginx_access",
        "attack_stage_hint": "benign",
    } for idx in range(5)]
    (seed, _), = stream.cases(records)
    verdict = {
        "case_id": seed["case_id"], "is_malicious": True, "attack_type": "Scan", "risk_level": "MEDIUM",
        "attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"], "evidence_log_ids": seed["evidence_log_ids"],
        "recommended_action": "rate_limit", "requires_human_approval": False,
        "attack_chain_summary": "同源连续访问不同页面均返回404。", "unknown_items": "尚未观察到成功读取。",
    }
    monkeypatch.setattr(stream.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    return root, seed, records, verdict, {"Authorization": "Bearer " + reviewer}


def test_scan_upload_supplement_does_not_rewrite_action_or_allow_modified_evidence(fixture, client, monkeypatch):
    from src.web_signals import summarize

    root, seed, rows, verdict, reviewer = fixture
    queue.initialize(root)
    start = datetime.fromisoformat(rows[0]["timestamp"])
    for index, row in enumerate(rows):
        row.update(timestamp=(start + timedelta(seconds=index)).isoformat(), dest_port=443)
    upload = dict(rows[0], timestamp=(start + timedelta(seconds=10)).isoformat(), action_or_method="POST",
                  log_id="LOG-20261221-3010", trace_id="STREAM-" + "a" * 24, status_code=200,
                  uri_or_target="/submit", payload_summary=summarize(seed["asset_id"], "/submit", "", "filename=sample.jsp"))
    access = dict(rows[0], timestamp=(start + timedelta(seconds=15)).isoformat(), status_code=200,
                  log_id="LOG-20261221-3011", trace_id="STREAM-" + "b" * 24, uri_or_target="/uploads/sample.jsp")
    rows.extend([upload, access])
    ids = [r["log_id"] for r in rows]
    seed.update(evidence_log_ids=ids)
    verdict.update(attack_type="Malicious_Upload", evidence_log_ids=ids, recommended_action="none",
                   requires_human_approval=True, attack_chain_summary="同名文件访问，需核实执行结果。")
    monkeypatch.setattr(response, "call_api", lambda name, *_: {"verified": name == "verify_results"})
    sent = []

    def submit(folder, actual_seed, original, evidence):
        sent.append((original["attack_type"], original["recommended_action"]))
        return {"status": "no_action"}

    monkeypatch.setattr(response, "submit", submit)
    record = stream._run(seed, rows, {}, root, None)
    assert record["result"] == verdict and sent == [("Malicious_Upload", "none")]
    assert record["diagnosis"] == "Malicious_Upload_After_Scan"
    case = seed["case_id"]
    snapshot = client.get("/review/cases/" + case, headers=reviewer).json()
    assert snapshot["supplement"]["upload_access"] == ids[-2:]
    path = root / case / "evidence.json"
    changed = json.loads(path.read_text("utf-8"))
    changed[0]["uri_or_target"] = changed[1]["uri_or_target"]
    path.write_text(json.dumps(changed), encoding="utf-8")
    with pytest.raises(ValueError, match="上传前探测"):
        case_feedback.inspect_case(root, case)
    assert not case_feedback.statuses()


def test_path_supplement_is_rechecked_before_card_review(fixture, client, monkeypatch):
    root, seed, rows, verdict, reviewer = fixture
    queue.initialize(root)
    stamp = datetime.fromisoformat(rows[0]["timestamp"])
    paths = ["/.git/config", "/demo/../../fixture/red", "/demo/../../fixture/blue", "/demo/../../fixture/red"]
    rows = rows[:4]
    for i, row in enumerate(rows):
        row.update(uri_or_target=paths[i], timestamp=(stamp + timedelta(seconds=10 * i)).isoformat(),
                   status_code=(404, 403, 403, 200)[i], dest_port=443)
    ids = [row["log_id"] for row in rows]
    seed.update(evidence_log_ids=ids)
    verdict.update(attack_type="Path_Traversal_Privilege", evidence_log_ids=ids, recommended_action="none",
                   attack_chain_summary="回访路径返回成功响应，需补查文件访问记录。")
    monkeypatch.setattr(response, "call_api", lambda name, *_: {"verified": name == "verify_results"})
    sent = []

    def submit(folder, actual_seed, original, evidence):
        sent.append((original["attack_type"], original["recommended_action"]))
        return {"status": "no_action"}

    monkeypatch.setattr(response, "submit", submit)
    result = stream._run(seed, rows, {}, root, None)
    assert sent == [("Path_Traversal_Privilege", "none")]
    assert result["diagnosis"] == "Path_Traversal_Privilege_After_Scan" and result["result"] == verdict
    case = seed["case_id"]
    snapshot = client.get("/review/cases/" + case, headers=reviewer).json()
    assert snapshot["supplement"]["path_revisit"]["denied_id"] == ids[1]
    assert snapshot["supplement"]["log_ids"] == ids
    path = root / case / "evidence.json"
    changed = json.loads(path.read_text("utf-8"))
    changed[-1]["dest_port"] = 8080
    path.write_text(json.dumps(changed), encoding="utf-8")
    with pytest.raises(ValueError, match="路径回访补判"):
        case_feedback.inspect_case(root, case)
    assert not case_feedback.statuses()


@pytest.mark.parametrize("paired", [False, True])
def test_login_supplement_is_reviewed_separately_from_the_model_receipt(fixture, client, tmp_path, monkeypatch, paired):
    root, seed, rows, verdict, reviewer = fixture
    queue.initialize(root)
    base = datetime.fromisoformat(rows[0]["timestamp"])
    for offset, row in enumerate(rows):
        row.update(timestamp=(base + timedelta(seconds=offset * 10)).isoformat(), status_code=401,
                   action_or_method="POST", dest_port=443, uri_or_target="/signin", user="service-user")
    marker = {"参数": ["SQL 语句结构"], "结构": ["SQL 语句结构"]}
    rows.append({**rows[0], "log_id": "LOG-20261221-3005", "trace_id": "STREAM-" + "e" * 24,
                 "timestamp": (base + timedelta(seconds=72)).isoformat(), "status_code": 200,
                 "uri_or_target": "/catalog", "payload_summary": json.dumps({"web_v1": marker}, separators=(",", ":"))})
    seed["evidence_log_ids"] = [rows[-1]["log_id"]]
    verdict.update(attack_type="SQL_Injection", recommended_action="none",
                   attack_chain_summary="请求中有异常查询结构，需核对数据库审计。", evidence_log_ids=[r["log_id"] for r in rows])
    if paired:
        # 模型只给出首尾阶段。每次提交返回 200，同一时刻的认证服务另有失败回执。
        for row in rows[:-1]:
            row.update(status_code=200)
        rows[-1]["uri_or_target"] = "/signin"
        for i, post in enumerate(rows[:-1]):
            rows.append({**post, "log_id": f"LOG-20261221-400{i}", "trace_id": f"STREAM-{10+i:024x}",
                         "action_or_method": "login_failure", "log_source": "auth_log", "status_code": None})
            rows.append({**post, "timestamp": (base - timedelta(seconds=20-i)).isoformat(),
                         "log_id": f"LOG-20261221-500{i}", "trace_id": f"STREAM-{20+i:024x}",
                         "status_code": 404, "action_or_method": "GET", "uri_or_target": f"/fictional/page-{i}"})
        verdict.update(attack_type="SQL_Injection_After_Scan", evidence_log_ids=[r["log_id"] for r in rows])
    sent = []
    monkeypatch.setattr(response, "call_api", lambda tool, *_: {"verified": tool == "verify_results"})

    def observe_submission(folder, actual_seed, value, evidence):
        sent.append(value["attack_type"])
        return {"status": "no_action"}

    monkeypatch.setattr(response, "submit", observe_submission)
    record = stream._run(seed, rows, {}, root, None)
    suffix = "_After_Scan" if paired else ""
    assert sent == ["SQL_Injection" + suffix] and record["diagnosis"] == "SQL_Injection_After_Brute_Force" + suffix
    assert record["result"] == verdict and record["result"]["attack_type"] == "SQL_Injection" + suffix
    case = seed["case_id"]
    url = "/review/cases/" + case
    snapshot = client.get(url, headers=reviewer).json()
    assert snapshot["supplement"]["added"] == "Brute_Force" and snapshot["diagnosis"] == "SQL_Injection" + suffix
    if paired:
        assert len(snapshot["supplement"]["login_pairs"]) == 5
        path = root / case / "result.json"
        original = path.read_bytes()
        changed = json.loads(original)
        changed["stage_review"]["supplement"]["login_pairs"][0]["request_id"] = rows[1]["log_id"]
        path.write_text(json.dumps(changed), encoding="utf-8")
        with pytest.raises(ValueError, match="登录补判"):
            case_feedback.inspect_case(root, case)
        path.write_bytes(original)
    body = {
        "snapshot": snapshot["snapshot"], "decision": "correct", "outcome": "confirmed_attack",
        "category": "Brute_Force", "diagnosis": "incorrect", "response": "not_applicable", "evidence": "correct",
        "title": "同一登录入口连续认证失败后出现异常查询",
        "condition": "同一来源短时多次提交登录请求，随后同站查询参数带有异常结构。",
        "conclusion": "先出现口令尝试，随后出现 SQL 注入请求，执行结果待查。",
        "error_reason": "原判遗漏查询前的连续认证失败。",
        "next_step": "核对登录账号、失败次数、后续查询参数和数据库操作审计。",
    }
    for change in ({}, {"stage_decision": "exclude"},
                   {"stage_decision": "include", "diagnosis": "correct", "decision": "confirm", "error_reason": ""},
                   {"stage_decision": "include", "evidence": "incorrect", "retained_evidence": seed["evidence_log_ids"]}):
        assert client.post(url, headers=reviewer, json=body | change).status_code == 422
    assert not case_feedback.statuses()
    case_feedback.validate(snapshot, case_feedback.Feedback(**(body | {
        "stage_decision": "exclude", "decision": "confirm", "diagnosis": "correct",
        "category": "SQL_Injection", "error_reason": "",
    })))
    response_body = client.post(url, headers=reviewer, json=body | {"stage_decision": "include"})
    assert response_body.json()["state"] == "queued"
    kb = KnowledgeService(KnowledgeConfig(sqlite_path=str(tmp_path / "cards.db"),
                                         qdrant_path=str(tmp_path / "index")), encoder=FakeEncoder())
    try:
        case_feedback.process_one(root, tmp_path, kb, stream=True)
        receipt = case_feedback.statuses()[case]
        assert receipt["state"] == "published"
        card = kb.store.get("default", receipt["card_id"], 1)
        assert card["card_type"] == "verified_error_revision"
        related = ["SQL_Injection", "Scan"] if paired else ["SQL_Injection"]
        assert card["attack_category"] == "Brute_Force" and card["related_attack_categories"] == related
        for category in ("Brute_Force", *related):
            matches = kb.search(body["condition"], filters={"attack_category": category})
            assert matches and matches[0]["card_id"] == receipt["card_id"]
            assert not kb.search(body["condition"], filters={"attack_category": category, "exclude_investigation_id": case})
        assert {v["source_id"] for v in card["evidence_refs"]} == set(verdict["evidence_log_ids"])
        assert json.loads((root / case / "hengnao.json").read_text(encoding="utf-8")) == verdict
    finally:
        kb.close()


def test_manual_review_flag_survives_rate_suggestion_without_an_automatic_action(fixture, client, monkeypatch):
    from api.evidence_check import registry

    root, seed, rows, verdict, reviewer = fixture
    case = seed["case_id"]
    verdict["requires_human_approval"] = True
    registry.register(seed["evidence_log_ids"], case_id=case, query_params={"data_source": "clickhouse"},
                      facts={r["log_id"]: (r["asset_id"], (r["src_ip"], r["dest_ip"]), None) for r in rows})
    queue.initialize(root)
    monkeypatch.setattr(response, "call_api", lambda tool, body: client.post("/tools/" + tool, json=body).json())
    monkeypatch.setattr(response, "submit", lambda *_: pytest.fail("不能取消人工复核并执行限速"))
    record = stream._run(seed, rows, {}, root, None, queued_guard={})
    assert record["result"] == verdict and record["diagnosis"] == "Scan"
    assert record["policy_restriction"] == "rate_needs_review"
    assert record["disposition"] == {"status": "blocked_by_policy", "action": "none"}
    assert not record.get("action") and not record.get("approval_id")
    stream._finish(root, case, record)
    visible, = client.get("/review/state", headers=reviewer).json()["stream"]
    assert visible["recommendation"] == "none" and visible["original_recommendation"] == "rate_limit"
    snapshot = client.get("/review/cases/" + case, headers=reviewer).json()
    assert snapshot["blocked_proposal"] and not snapshot["executed"] and snapshot["recommended"] == "rate_limit"


@pytest.mark.parametrize(("deadline", "attempt", "stage"), [
    (80, 1, "before_queue"), (90, 1, "queue"), (99, 2, "before_model"),
    (100, 1, "model"), (119, 1, "model"), (120, 1, "verification"),
])
def test_expiry_uses_the_actual_dispatch_and_completion_times(deadline, attempt, stage):
    timing = {"started": 100, "ended": 120, "queue_seconds": 10}
    assert response.expiry_stage(deadline, timing, attempt) == stage


def test_fresh_recovery_visit_cannot_renew_expired_scan(fixture):
    _, seed, rows, verdict, _ = fixture
    now = datetime.fromisoformat(rows[0]["timestamp"]) + timedelta(seconds=301)
    newer = {**rows[0], "status_code": 200, "log_id": "LOG-20261221-3010", "timestamp": now.isoformat()}
    ids = [*seed["evidence_log_ids"], newer["log_id"]]
    evidence = [*rows, newer]
    timing = {}
    request = {**verdict, "evidence_log_ids": ids}
    assert response.proposal({**seed, "evidence_log_ids": ids}, request, evidence,
                             now=now, freshness=timing) == (None, "stale")
    assert timing["evidence_age_seconds"] == 301
    assert response.proposal({**seed, "evidence_log_ids": [newer["log_id"]]}, request, evidence,
                             now=now) == (None, "no_direct_evidence")


def test_expired_rate_suggestion_is_not_an_action_or_pending_memory(fixture, client, monkeypatch):
    root, seed, rows, verdict, reviewer = fixture
    for item in rows:
        item["timestamp"] = (datetime.fromisoformat(item["timestamp"]) - timedelta(minutes=8)).isoformat()
    queue.initialize(root)

    def verify(name, *args, **kwargs):
        assert name == "verify_results"
        return {"verified": True}

    monkeypatch.setattr(response, "call_api", verify)
    monkeypatch.setattr(stream, "_candidate", lambda *_: pytest.fail("过期建议不能形成待审卡"))
    record = stream._run(seed, rows, {}, root, None, queued_guard={}, queue_seconds=1)
    assert record["disposition"]["status"] == "stale"
    assert record["disposition"]["expired_at_stage"] == "before_queue"
    assert not record.get("candidate") and not record.get("action")
    assert record["result"] == verdict and record["diagnosis"] == "Scan"
    stream._finish(root, seed["case_id"], record)
    visible, = client.get("/review/state", headers=reviewer).json()["stream"]
    assert visible["recommendation"] == "none" and visible["original_recommendation"] == "rate_limit"
    assert visible["expired_at_stage"] == "before_queue" and visible["evidence_age_seconds"] >= 480


def test_response_gates_and_repeat_suppression(fixture, monkeypatch):
    root, seed, rows, verdict, _ = fixture
    now = datetime.now(UTC)
    assert response.proposal(seed, verdict, rows, now=now)[0]["action"] == "rate_limit"
    mismatched = {**seed, "dest_ip": "10.0.0.30"}
    assert response.proposal(mismatched, verdict, rows, now=now) == (None, "scope_mismatch")
    for changes in ({"attacker_ip": "127.0.0.8"}, {"requires_human_approval": True},
                    {"victim_asset": "other"}, {"attack_type": "insufficient_evidence"}):
        assert response.proposal(seed, {**verdict, **changes}, rows, now=now)[0] is None
    assert response.proposal(seed, verdict, rows, now=now + timedelta(minutes=6))[1] == "stale"
    assert response.proposal(seed, verdict, rows[:4], now=now)[0] is None
    assert response.proposal(seed, {**verdict, "attacker_ip": "8.8.8.0"}, rows, now=now)[1] == "masked_source"
    assert response.proposal(seed, {**verdict, "attacker_ip": "172.17.0.1"}, rows, now=now)[1] == "shared_source"
    calls = []
    monkeypatch.setattr(response, "call_api", lambda *a, **kw: calls.append(a) or {})
    for _ in range(2):
        assert response.submit(root, seed, verdict, rows)["status"] == "unknown"
    assert len(calls) == 1
    assert os.environ["SECLOG_RESPONSE_SUBMIT_TOKEN"] not in (root / "disposition.json").read_text()


@pytest.mark.parametrize("mode", ["executed", "revoked", "pending", "approved", "rejected"])
def test_lost_receipt_recovers_only_original_submission(fixture, client, monkeypatch, tmp_path, mode):
    from api.evidence_check import registry

    root, seed, rows, verdict, reviewer = fixture
    case = seed["case_id"]
    approval = mode in {"pending", "approved", "rejected"}
    if approval:
        verdict.update(recommended_action="block_ip_short_term", requires_human_approval=True)
    registry.register(seed["evidence_log_ids"], case_id=case, query_params={"data_source": "clickhouse"},
                      rate_events={r["log_id"]: rate_evidence.event(r) for r in rows},
                      facts={r["log_id"]: (r["asset_id"], (r["src_ip"], r["dest_ip"]), None) for r in rows})
    sent = []
    headers = {"Authorization": "Bearer " + os.environ["SECLOG_RESPONSE_SUBMIT_TOKEN"]}
    monkeypatch.setenv("LAB_TARGET_ACCESS_LOG", str(tmp_path / "visits.log"))

    def lose_first_reply(tool, body, *, token=None):
        reply = client.post("/tools/" + tool, json=body, headers=headers if token else {})
        assert reply.status_code == 200
        if tool == "request_response":
            saved = json.loads((root / case / "disposition.json").read_text(encoding="utf-8"))
            assert saved["status"] == "unknown" and saved["request_ref"] == body["request_ref"]
            sent.append((body, reply.json()))
            return {}
        return reply.json()

    monkeypatch.setattr(response, "call_api", lose_first_reply)
    stream.poll(lambda _: "\n".join(map(json.dumps, rows)), {}, root)
    (body, issued), = sent
    assert issued["status"] == ("approval_required" if approval else "executed")
    before, = client.get("/review/state", headers=reviewer).json()["stream"]
    assert before["receipt_lookup"] and before["disposition"] == "unknown" and not before["receipt_recovered"]
    assert client.post("/tools/request_response", json=body, headers=headers).json()["status"] == "blocked_by_policy"
    url = "/tools/response_receipt"
    query = {"case_id": case, "request_ref": body["request_ref"]}
    assert client.post(url, json=query).status_code == 401
    assert client.post(url, headers=reviewer, json=query).status_code == 401
    for changes, expected in [
        ({"request_ref": "0" * 32}, 404), ({"case_id": "INV-STREAM-" + "e" * 18}, 404),
        ({"action_id": "ACT-another"}, 422), ({"approval_id": "APR-another"}, 422),
        ({"request_ref": "short"}, 422), ({"request_ref": None}, 422),
    ]:
        assert client.post(url, headers=headers, json=query | changes).status_code == expected
    if mode in {"approved", "rejected"}:
        approval_id = issued["approval_id"]
        payload = {"approval_id": approval_id, "case_id": case, "reason": "仅用于本地测试",
                   "decision": "approve" if mode == "approved" else "reject",
                   "expected_effect": "核对目标的访问状态", "rollback_plan": "完成后立即解除"}
        assert client.post("/tools/approve_response", headers=reviewer, json=payload).status_code == 200
    if mode == "revoked":
        response_executor.revoke_action(issued["action_id"], case_id=case, reviewer="test", reason="核实解除")
    stream.recover(root)
    stream.reconcile(root)
    after, = client.get("/review/state", headers=reviewer).json()["stream"]
    assert after["receipt_recovered"] and not after["receipt_lookup"]
    assert after["disposition"] == {"approved": "executed", "pending": "approval_required"}.get(mode, mode)
    assert len(sent) == 1
    if approval:
        assert after["approval_id"] == issued["approval_id"] and len(response_executor.approval_history()) == 1
    if mode in {"executed", "approved", "revoked"}:
        action, = response_executor.list_actions()
        assert after["action_id"] == action["action_id"]
    else:
        assert not after["action_id"] and not response_executor.list_actions()


@pytest.mark.parametrize("reason", ["scope_mismatch", "invalid_target"])
def test_invalid_target_is_a_response_error_not_a_success(fixture, client, monkeypatch, reason):
    root, seed, rows, _, reviewer = fixture
    queue.initialize(root)
    monkeypatch.setattr(response, "call_api", lambda name, *_: {"verified": name == "verify_results"})
    monkeypatch.setattr(response, "submit", lambda *_: {"status": reason})
    record = stream._run(seed, rows, {}, root, None)
    assert record["disposition"]["status"] == reason and not record.get("action")
    snapshot = client.get("/review/cases/" + seed["case_id"], headers=reviewer).json()
    assert snapshot["blocked_proposal"] and not snapshot["executed"]


def test_denied_limit_preserves_scan_diagnosis_as_correction_only(fixture, client, monkeypatch, tmp_path):
    from api.evidence_check import registry

    root, seed, rows, verdict, reviewer = fixture
    case = seed["case_id"]
    seed["src_ip"] = verdict["attacker_ip"] = "10.0.0.77"
    for row in rows:
        row["src_ip"] = seed["src_ip"]
    registry.register(seed["evidence_log_ids"], case_id=case, query_params={"data_source": "clickhouse"},
                      facts={r["log_id"]: (r["asset_id"], (r["src_ip"], r["dest_ip"]), None) for r in rows})
    queue.initialize(root)
    monkeypatch.setattr(response, "call_api", lambda tool, body: client.post("/tools/" + tool, json=body).json())
    monkeypatch.setattr(response, "submit", lambda *_: pytest.fail("白名单保护不允许申请限速"))
    first = response.call_api("verify_results", {"case_id": case, "results": verdict})
    assert first["triage"] == verdict and first["address_policy"]["effective_action"] == "none"
    record = stream._run(seed, rows, {}, root, None)
    assert record["diagnosis"] == "Scan" and record["policy_restriction"] == "allowlist_ip"
    assert record["disposition"]["status"] == "blocked_by_policy"
    stream._finish(root, case, record)
    visible, = client.get("/review/state", headers=reviewer).json()["stream"]
    assert visible["recommendation"] == "none" and visible["address_policy"]["original_action"] == "rate_limit"
    url = "/review/cases/" + case
    snapshot = client.get(url, headers=reviewer).json()
    assert snapshot["blocked_proposal"] and not snapshot["executed"] and snapshot["recommended"] == "rate_limit"
    body = {
        "snapshot": snapshot["snapshot"], "decision": "confirm", "outcome": "confirmed_attack", "category": "Scan",
        "diagnosis": "correct", "evidence": "correct", "response": "not_applicable",
        "title": "受保护扫描器在授权时段外探测多个网站路径",
        "condition": "受保护的地址访问多个不存在的目录，时间不在授权窗口内。",
        "conclusion": "保留扫描告警，按地址保护策略不执行限速。", "next_step": "核实扫描工单和授权时段。",
    }
    assert client.post(url, headers=reviewer, json=body).status_code == 422
    assert not case_feedback.statuses()
    body.update(decision="correct", response="incorrect", error_reason="扫描来源处于限速豁免名单。")
    assert client.post(url, headers=reviewer, json=body).json()["state"] == "queued"
    kb = KnowledgeService(KnowledgeConfig(sqlite_path=str(tmp_path / "cards.db"),
                                         qdrant_path=str(tmp_path / "index")), encoder=FakeEncoder())
    try:
        case_feedback.process_one(root, tmp_path, kb, stream=True)
        receipt = case_feedback.statuses()[case]
        assert receipt["state"] == "published"
        card = kb.store.get("default", receipt["card_id"], 1)
        assert card["card_type"] == "verified_error_revision" and card["recommended_action"] == "none"
        assert card["case_details"]["dimension_labels"]["diagnosis"] == "correct"
        assert card["case_details"]["dimension_labels"]["response"] == "incorrect"
        assert card["case_details"]["error_reason"] == body["error_reason"]
        assert kb.search(body["condition"])[0]["card_id"] == receipt["card_id"]
    finally:
        kb.close()


def test_registry_is_mandatory(fixture, monkeypatch):
    root, seed, rows, _, _ = fixture
    queue.initialize(root)
    calls = []
    monkeypatch.setattr(response, "call_api", lambda tool, body: calls.append(tool) or {"verified": False})
    result = stream._run(seed, rows, {}, root, None)
    assert calls == ["verify_results"] and "candidate" not in result
    assert result["error"] == "unregistered" and not result["registry_verified"]
    stream.recover(root)
    assert not queue.active(root)


def test_auth_failure_without_http_status_requires_consistent_recent_evidence(fixture):
    from src.detection.from_full_chain import to_normalized

    _, _, records, verdict, _ = fixture
    now = datetime.now(UTC).replace(microsecond=0)
    rows = [
        {**records[0], "timestamp": (now - timedelta(seconds=3 * i)).isoformat().replace("+00:00", "Z"),
         "src_ip": "192.0.2.24", "log_id": f"LOG-20261221-70{i:02}", "trace_id": f"STREAM-{i:024x}",
         "log_source": "auth_log", "action_or_method": "login_failure", "user": "test-user",
         "status_code": None, "uri_or_target": "sshd"}
        for i in reversed(range(settings.threshold_ip_fail_5m))
    ]
    assert to_normalized(rows[0]).result == "fail"
    assert to_normalized({**rows[0], "action_or_method": "login_success"}).result == "success"
    (seed, _), = stream.cases(rows)
    assert len(seed["evidence_log_ids"]) == len(rows)
    verdict.update(attack_type="Brute_Force", evidence_log_ids=seed["evidence_log_ids"],
                   case_id=seed["case_id"], attacker_ip=seed["src_ip"])
    assert response.proposal(seed, verdict, rows, now=now)[0]["action"] == "rate_limit"
    assert response.proposal(seed, verdict, rows[1:], now=now)[1] == "requires_review"
    assert response.proposal(seed, verdict, rows, now=now + timedelta(minutes=10))[1] == "stale"


def test_stream_approval_and_case_review(fixture, client, monkeypatch, tmp_path):
    from api.evidence_check import registry

    root, seed, rows, verdict, reviewer = fixture
    case = seed["case_id"]
    registry.register(seed["evidence_log_ids"], case_id=case, query_params={"data_source": "clickhouse"},
                      facts={r["log_id"]: (r["asset_id"], (r["src_ip"], r["dest_ip"]), None) for r in rows})

    def call(tool, body, *, token=None):
        headers = {"Authorization": "Bearer " + token} if token else {}
        return client.post("/tools/" + tool, json=body, headers=headers).json()

    monkeypatch.setattr(response, "call_api", call)
    verdict.update(recommended_action="block_ip_short_term", requires_human_approval=True)
    stream.poll(lambda _: "\n".join(map(json.dumps, rows)), {}, root)
    pending, = response_executor.list_pending()
    assert pending["case_id"] == case
    assert pending["asset_id"] == seed["asset_id"]
    assert client.post("/tools/response_receipt", json={"case_id": case, "approval_id": pending["approval_id"]}).status_code == 401
    record, = client.get("/review/state", headers=reviewer).json()["stream"]
    assert record["approval_id"] == pending["approval_id"] and record["registry_verified"]
    assert record["candidate"] == "MEM-REVIEW-" + case
    url = "/review/cases/" + case
    snapshot = client.get(url, headers=reviewer).json()
    assert snapshot["stream"] and len(snapshot["evidence"]) == 5
    assert len({r["trace_id"] for r in snapshot["evidence"]}) == 5
    assert "attack_stage_hint" not in (root / case / "evidence.json").read_text(encoding="utf-8")
    body = {
        "snapshot": snapshot["snapshot"], "decision": "correct", "category": "Scan", "outcome": "confirmed_attack",
        "diagnosis": "correct", "evidence": "incorrect", "response": "not_applicable",
        "title": "同源多路径访问失败时核对授权范围", "condition": "同一来源短时访问多个不存在的页面。",
        "conclusion": "已观察到多路径探测，未见读取成功。", "error_reason": "未充分说明响应状态。",
        "next_step": "结合授权记录和访问结果确认影响。",
    }
    assert client.post(url, json=body, headers=reviewer).status_code == 422
    response_executor.reject(pending["approval_id"], "test")
    stream.reconcile(root)
    assert client.post(url, json=body, headers=reviewer).status_code == 422
    body["snapshot"] = client.get(url, headers=reviewer).json()["snapshot"]
    for retained in ([], ["LOG-20261221-9999"], [rows[0]["log_id"]] * 2):
        assert client.post(url, json={**body, "retained_evidence": retained}, headers=reviewer).status_code == 422
    body["retained_evidence"] = [r["log_id"] for r in rows[1:]]
    assert client.post(url, json=body, headers=reviewer).status_code == 200
    kb = KnowledgeService(KnowledgeConfig(sqlite_path=str(tmp_path / "cards.db"),
                                         qdrant_path=str(tmp_path / "index")), encoder=FakeEncoder())
    try:
        case_feedback.process_one(root, tmp_path, kb)
        assert case_feedback.statuses()[case]["state"] == "queued"
        case_feedback.process_one(root, tmp_path, kb, stream=True)
        assert case_feedback.statuses()[case]["state"] == "published"
        card = kb.store.get("default", case_feedback.statuses()[case]["card_id"], 1)
        assert card["recommended_action"] == "none"
        assert card["case_details"]["response_result"] == "not_executed"
        assert "审批未通过" in card["case_details"]["response_summary"]
        assert {ref["source_id"] for ref in card["evidence_refs"]} == set(body["retained_evidence"])
        assert rows[0]["trace_id"] in card["origin"]["scenario_ids"]
        assert len(case_feedback.inspect_case(root, case)["evidence"]) == 5
        assert not kb.search(seed["alert_summary"], filters={"exclude_scenario_ids": [rows[0]["trace_id"]]})
        same = {**seed, "case_id": "INV-STREAM-" + "a" * 18}
        stream._context(kb, same, rows)
        assert "memory" not in same
        stream._context(kb, same, [{**r, "trace_id": f"STREAM-{n+100:024x}"} for n, r in enumerate(rows)])
        assert same["memory"][0]["revision"] == body["error_reason"]
        assert set(same["memory"][0]) == {"card_id", "version", "reference", "condition", "steps", "revision"}
        assert same["memory"][0]["reference"] == "urn:seclog:feedback:" + body["snapshot"]
        assert not any(row["log_id"] in json.dumps(same["memory"]) for row in rows)
    finally:
        kb.close()


def test_verified_false_alarm_is_correction_only(fixture, client, monkeypatch, tmp_path):
    root, seed, rows, verdict, reviewer = fixture
    queue.initialize(root)
    case = seed["case_id"]
    for row in rows:
        row["uri_or_target"] = "/fictional/same-missing-page"
    seed["evidence_log_ids"] = seed["evidence_log_ids"][:-1]
    monkeypatch.setattr(response, "call_api", lambda tool, *_: {"verified": tool == "verify_results"})
    monkeypatch.setattr(response, "submit", lambda *_: pytest.fail("争议诊断不能发起处置"))
    record = stream._run(seed, rows, {}, root, None)
    assert record["error"] == "unconfirmed_scan" and record["correction_digest"]
    assert "candidate" not in record and not (root / case / "pending").exists()
    assert not case_feedback.statuses()
    url = "/review/cases/" + case
    assert client.get(url).status_code in (401, 403)
    snapshot = client.get(url, headers=reviewer).json()
    assert snapshot["correction_only"] and snapshot["candidate"] is None
    assert set(snapshot["correction_anchors"]) == set(seed["evidence_log_ids"])
    body = {
        "snapshot": snapshot["snapshot"], "decision": "correct", "category": "Scan", "outcome": "benign",
        "diagnosis": "incorrect", "evidence": "correct", "response": "not_applicable",
        "title": "区分同页重试与多路径探测", "condition": "同一来源重复访问同一失效页面",
        "error_reason": "将同一路径的重复重试计为多个不同路径。", "next_step": "核对去重后的路径和客户端重试记录。",
        "conclusion": "已核对测试客户端的重试记录，五次请求均为正常重试。",
    }
    for invalid in ({"decision": "confirm"}, {"outcome": "confirmed_attack"}, {"category": "XSS"},
                    {"diagnosis": "correct"}, {"error_reason": ""}, {"response": "correct"},
                    {"evidence": "incorrect", "retained_evidence": [rows[-1]["log_id"]]}):
        assert client.post(url, json={**body, **invalid}, headers=reviewer).status_code == 422
    assert not case_feedback.statuses()
    evidence = root / case / "evidence.json"
    original = evidence.read_bytes()
    changed = json.loads(original)
    changed[0]["trace_id"] = "STREAM-" + "a" * 24
    evidence.write_text(json.dumps(changed), encoding="utf-8")
    assert client.get(url, headers=reviewer).status_code == 404
    evidence.write_bytes(original)
    for patch in ({"action": {"status": "executed"}}, {"registry_verified": False}, {"candidate": "other"},
                  {"approval_id": "pending"}, {"diagnosis": "Scan"}, {"error": "unverified_chain"}):
        assert case_feedback.correction_digest({**record, **patch}, json.loads(original)) is None
    assert client.post(url, json=body, headers=reviewer).status_code == 200
    assert client.post(url, json=body, headers=reviewer).status_code == 409
    kb = KnowledgeService(KnowledgeConfig(sqlite_path=str(tmp_path / "cards.db"),
                                         qdrant_path=str(tmp_path / "index")), encoder=FakeEncoder())
    try:
        assert not kb.search(seed["alert_summary"])
        case_feedback.process_one(root, tmp_path, kb, stream=True)
        receipt = case_feedback.statuses()[case]
        assert receipt["state"] == "published"
        card = kb.store.get("default", receipt["card_id"], 1)
        assert card["card_type"] == "verified_error_revision"
        assert card["case_details"]["outcome"] == "benign" and card["case_details"]["risk_level"] == "low"
        assert card["recommended_action"] == "none"
        assert not kb.search(seed["alert_summary"], filters={"exclude_scenario_ids": [rows[0]["trace_id"]]})
        other = {**seed, "case_id": "INV-STREAM-" + "c" * 18}
        stream._context(kb, other, [{**r, "trace_id": f"STREAM-{n+10:024x}"} for n, r in enumerate(rows)])
        assert other["memory"][0]["revision"] == body["error_reason"]
        assert json.loads((root / case / "hengnao.json").read_bytes()) == verdict
    finally:
        kb.close()
