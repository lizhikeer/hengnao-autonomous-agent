"""审批跨进程恢复、竞争结算、授权撤销和巡检数据隔离。"""

import json
import os
import secrets
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from operations import approval_ledger
from operations import response_executor as rx
from scripts.ops import patrol_queue

ORDER = {
    "case_id": "TEST-REVIEW", "target_ip": "192.0.2.18", "action": "block_ip_short_term",
    "evidence_log_ids": ["LOG-20261221-1001"], "expected_effect": "限制异常来源",
    "rollback_plan": "发现正常请求受阻时解除",
}


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("SECLOG_STATE_DIR", str(tmp_path))
    monkeypatch.delenv("SECLOG_RESPONSE_DB", raising=False)
    monkeypatch.delenv("SECLOG_PATROL_DATABASE", raising=False)
    monkeypatch.delenv("SMTP_USER", raising=False)
    monkeypatch.setenv("SECLOG_RESPONSE_MODE", "enforced")
    monkeypatch.setenv("SECLOG_RESPONSE_AUTH_MODE", "token")
    token = secrets.token_hex(24)
    monkeypatch.setenv("SECLOG_RESPONSE_APPROVAL_TOKENS_JSON", json.dumps({"operator": token}))
    monkeypatch.setenv("SECLOG_RESPONSE_SUBMIT_TOKEN", secrets.token_hex(24))
    return {"Authorization": "Bearer " + token}


def submit(now=None):
    return rx.evaluate_action(
        ORDER["action"], "web", ORDER["target_ip"], evidence_log_ids=ORDER["evidence_log_ids"],
        case_id=ORDER["case_id"], now=now,
    )["approval_id"]


def test_cross_process_and_bound_evidence():
    code = (
        "from operations.response_executor import evaluate_action;"
        "print(evaluate_action('block_ip_short_term','web','192.0.2.18',"
        "evidence_log_ids=['LOG-20261221-1001'],case_id='TEST-REVIEW')['approval_id'])"
    )
    src = Path(__file__).resolve().parents[1] / "src"
    created = subprocess.run(
        [sys.executable, "-c", code], check=True, capture_output=True, text=True,
        env={**os.environ, "PYTHONPATH": str(src)},
    ).stdout.strip()
    assert rx.list_pending()[0]["approval_id"] == created
    for change in ({"case_id": "other"}, {"evidence_log_ids": ["LOG-20261221-1002"]}):
        with pytest.raises(rx.ApprovalError):
            rx.approve(created, {**ORDER, **change}, "reviewer")
    assert not rx.list_actions()
    assert rx.approve(created, ORDER, "reviewer")["status"] == rx.EXECUTED


def test_racing_approval_and_sweep():
    pending = submit()

    def approve(num):
        try:
            return rx.approve(pending, ORDER, f"reviewer-{num}")["status"]
        except rx.ApprovalError:
            return "conflict"

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(approve, range(6)))
        assert results.count(rx.EXECUTED) == 1 and results.count("conflict") == 5
        future = datetime.now(UTC) + timedelta(days=1)
        swept = list(pool.map(rx.sweep_expired_actions, [future] * 6))
    assert sum(map(len, swept)) == 1
    assert [r["event"] for r in rx.read_enforcement_records()] == ["executed", "revoked"]


def test_crash_after_audit_append_recovers_once(monkeypatch):
    pending = submit()

    def interrupted(*_):
        raise RuntimeError("interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(approval_ledger, "track", interrupted)
        with pytest.raises(RuntimeError, match="interrupted"):
            rx.approve(pending, ORDER, "operator")
    with pytest.raises(rx.ApprovalError):
        rx.approve(pending, ORDER, "another")
    recovered = rx.get_pending(pending)
    assert recovered["status"] == rx.APPROVED and recovered["approved_by"] == "operator"
    assert len(rx.read_enforcement_records()) == 1
    assert recovered["rollback_plan"] == ORDER["rollback_plan"]


def test_timeout_persists_even_when_approval_raises():
    now = datetime.now(UTC)
    pending = submit(now)
    with pytest.raises(rx.ApprovalError):
        rx.approve(pending, ORDER, "operator", now=now + timedelta(minutes=30))
    assert rx.get_pending(pending)["rejected_by"] == "SYSTEM_TIMEOUT"
    assert not rx.list_actions()


def test_approval_console_auth_and_early_revoke(client, isolated, tmp_path, monkeypatch):
    pending = submit()
    assert client.get("/review/state").status_code == 401
    wrong = {"Authorization": "Bearer " + os.environ["SECLOG_RESPONSE_SUBMIT_TOKEN"]}
    assert client.get("/review/state", headers=wrong).status_code == 401
    state = client.get("/review/state", headers=isolated)
    assert state.headers["Cache-Control"] == "no-store"
    assert state.json()["pending"][0]["approval_id"] == pending
    assert state.json()["patrol"] is None
    body = {"approval_id": pending, "decision": "approve", "reason": "证据一致",
            "expected_effect": ORDER["expected_effect"], "rollback_plan": ORDER["rollback_plan"]}
    assert client.post("/tools/approve_response", json={**body, "case_id": "wrong"}, headers=isolated).status_code == 422
    assert client.post("/tools/approve_response", json=body, headers=isolated).status_code == 200
    active = client.get("/review/state", headers=isolated).json()["active"][0]
    assert active["reason"] == "证据一致"
    undo = {"case_id": ORDER["case_id"], "action_id": active["action_id"], "reason": "影响正常业务"}
    assert client.post("/tools/revoke_response", json=undo, headers=wrong).status_code == 401
    bad = {**undo, "case_id": "wrong"}
    assert client.post("/tools/revoke_response", json=bad, headers=isolated).status_code == 409
    assert client.post("/tools/revoke_response", json=undo, headers=isolated).status_code == 200
    assert client.post("/tools/revoke_response", json=undo, headers=isolated).status_code == 409
    updated = client.get("/review/state", headers=isolated).json()
    assert not updated["active"] and updated["revoked"][0]["revoked_by"] == "operator"
    assert updated["revoked"][0]["revoke_reason"] == undo["reason"]
    assert updated["history"][0]["status"] == rx.APPROVED
    monkeypatch.setenv("SECLOG_RESPONSE_AUTH_MODE", "off")
    assert client.get("/review/state", headers=isolated).status_code == 503
    assert client.post("/tools/revoke_response", json=undo, headers=isolated).status_code == 503


def test_review_backlog_uses_all_cases_and_filters_before_paging(client, isolated, monkeypatch, tmp_path):
    from api import review_console

    patrol_queue.initialize(tmp_path)
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(tmp_path / "investigations.sqlite3"))
    monkeypatch.setenv("SECLOG_FEEDBACK_DATABASE", str(tmp_path / "feedback.db"))
    cases = [f"INV-STREAM-{n:018x}" for n in range(68)]
    with patrol_queue.connect(tmp_path) as db:
        for i, case in enumerate(cases):
            result = {"candidate": "MEM-REVIEW-" + case, "private": "must-stay-private"}
            if i == 3:
                result = {"correction_digest": "digest"}
            if i == 4:
                result = {}
            db.execute("INSERT INTO investigations(case_id,source,started,updated,state,diagnosis,evidence,result)"
                       " VALUES(?,?,?,?,?,?,?,?)", (case, "127.0.0.2", i, i, "needs_review" if i < 5 else "patrol_clear",
                                                     "Scan", "[]", json.dumps(result)))

    reviews = {cases[i]: {"state": s} for i, s in enumerate(["queued", "published", "recheck"])}
    monkeypatch.setattr(review_console.case_feedback, "statuses", lambda: reviews)
    assert client.get("/review/state?case_page=1").status_code == 401
    assert client.get("/review/state?case_page=-1", headers=isolated).status_code == 422
    state = client.get("/review/state", headers=isolated).json()
    assert len(state["stream"]) == 60 and state["case_page"] is None
    seen = []
    for i in [1, 2, 3]:
        result = client.get(f"/review/state?case_page={i}", headers=isolated)
        assert result.status_code == 200 and "must-stay-private" not in result.text
        page = result.json()["case_page"]
        assert (page["total"], page["page"], page["pages"]) == (65, i, 3)
        seen.extend(item["case_id"] for item in page["items"])
    assert seen == [cases[3], cases[2], *cases[5:]]
    reviews.update({case: {"state": "rejected"} for case in cases})
    assert client.get("/review/state?case_page=3", headers=isolated).json()["case_page"] == {
        "total": 0, "page": 1, "pages": 1, "items": [],
    }
    monkeypatch.setattr(review_console.case_feedback, "statuses", lambda: (_ for _ in ()).throw(OSError()))
    state = client.get("/review/state?case_page=1", headers=isolated).json()
    assert state["case_page"] is None and state["stream"][0]["feedback_unavailable"]


def test_patrol_projection(client, isolated, monkeypatch, tmp_path):
    patrol_queue.initialize(tmp_path)
    report = {"case_id": "PATROL-test", "source": "127.0.0.2", "diagnosis": "Scan"}
    patrol_queue.register(tmp_path, report, [{"log_id": "evidence", "asset_id": "lab"}])
    monkeypatch.setenv("SECLOG_PATROL_DATABASE", str(tmp_path / "investigations.sqlite3"))
    response = client.get("/review/state", headers=isolated).json()
    assert response["patrol"][0]["state"] == "investigating"
    patrol_queue.complete(tmp_path, report["case_id"], {
        "case_id": report["case_id"], "status": "verified", "private": "must-stay-private",
        "post_check": {"passed": True}, "effect_review": {"verified": True},
    })
    response = client.get("/review/state", headers=isolated)
    assert "must-stay-private" not in response.text
    assert response.json()["patrol"][0]["model_effect"] is True


@pytest.mark.parametrize("change", [
    {"asset_id": "nas-host-01"}, {"asset_id": None}, {"target_ip": "192.0.2.55"},
    {"target_ip": "10.0.0.15"}, {"target_ip": "invalid"}, {"target_ip": "8.8.8.0"},
    {"evidence_log_ids": ["A", "B"]}, {"evidence_log_ids": ["MOCK"]},
    {"target_ip": None, "target_user": "someone-else", "action": "isolate_account"},
])
def test_target_and_asset_binding_before_action(client, change):
    from api.evidence_check import registry

    registry.register(["A", "B"], case_id=ORDER["case_id"], query_params={"data_source": "clickhouse"}, facts={
        "A": ("web-prod-01", (ORDER["target_ip"], "10.0.0.15", "8.8.8.0"), "person"),
        "B": ("nas-host-01", ("192.0.2.55",), "someone-else"),
    })
    registry.register(["MOCK"], case_id=ORDER["case_id"], query_params={"data_source": "mock"},
                      facts={"MOCK": ("web-prod-01", (ORDER["target_ip"],), "person")})
    request = {
        "case_id": ORDER["case_id"], "asset_id": "web-prod-01", "target_ip": ORDER["target_ip"],
        "evidence_log_ids": ["A"], "action": "rate_limit", "reason": "隔离测试审批证据范围", **change,
    }
    token = os.environ["SECLOG_RESPONSE_SUBMIT_TOKEN"]
    response = client.post("/tools/request_response", json=request, headers={"Authorization": "Bearer " + token})
    assert response.json()["status"] == "blocked_by_policy"
    assert not rx.list_actions() and not rx.list_pending()


def test_bound_evidence_from_real_query(client, replay_backend):
    case = "INV-EXACT-ADDRESS"
    query = client.post("/tools/query_logs", json={"case_id": case, "trace_id": "CHAIN-CASE-01"}).json()
    row = next(r for r in query["items"] if r["src_ip"] == "198.51.100.23")
    request = {
        "case_id": case, "asset_id": row["asset_id"], "target_ip": row["src_ip"],
        "evidence_log_ids": [row["log_id"]], "action": "rate_limit", "reason": "演练来源与资产核对",
    }
    token = os.environ["SECLOG_RESPONSE_SUBMIT_TOKEN"]
    response = client.post("/tools/request_response", json=request, headers={"Authorization": "Bearer " + token})
    assert response.json()["status"] == "executed" and len(rx.list_actions()) == 1
