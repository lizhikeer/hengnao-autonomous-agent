"""在独立案例库核验人工复核、证据变化、纠错与拒绝发布。"""

import json
import secrets
from pathlib import Path

import pytest

from operations import case_feedback as feedback
from scripts.ops import patrol_lab as lab
from src.knowledge.config import KnowledgeConfig
from src.knowledge.search import KnowledgeService
from src.knowledge.tests.conftest import FakeEncoder


@pytest.fixture
def candidate(tmp_path, monkeypatch):
    data = lab.read(lab.ROOT / "docs/iterations/patrol_lab/effect.json")
    case = data["scan"]["case_id"]
    monkeypatch.setattr(lab, "ROOT", tmp_path)
    folder = tmp_path / "patrol" / case
    lab.save(folder / "evidence.json", data["inputs"]["rows"])
    record = {**data["scan"], "status": "needs_review"}
    lab.draft_pending(folder, record)
    lab.save(folder / "result.json", record)
    token = secrets.token_hex(24)
    monkeypatch.setenv("SECLOG_PATROL_DATABASE", str(folder.parent / "investigations.sqlite3"))
    monkeypatch.setenv("SECLOG_FEEDBACK_DATABASE", str(tmp_path / "review.sqlite3"))
    monkeypatch.setenv("SECLOG_RESPONSE_MODE", "enforced")
    monkeypatch.setenv("SECLOG_RESPONSE_AUTH_MODE", "token")
    monkeypatch.setenv("SECLOG_RESPONSE_APPROVAL_TOKENS_JSON", json.dumps({"test-reviewer": token}))
    monkeypatch.setenv("SECLOG_RESPONSE_SUBMIT_TOKEN", secrets.token_hex(24))
    return folder, "/review/cases/" + case, {"Authorization": "Bearer " + token}


def decision(snapshot):
    return {
        "snapshot": snapshot, "decision": "confirm", "outcome": "confirmed_attack",
        "diagnosis": "correct", "evidence": "correct", "response": "correct",
        "title": "多路径探测后核对目标和正常访客的访问结果",
        "condition": "单一来源在三十秒内连续请求五个不同的失效路径。",
        "conclusion": "同源探测五个页面，均未成功读取资源，限速期间正常访客可访问。",
        "next_step": "排除授权检查，核对处置单、拒绝响应和解除后的访问结果。",
    }


@pytest.mark.parametrize("mode", ["confirm", "correct", "reject"])
def test_decision_to_index(client, candidate, mode, tmp_path):
    folder, url, headers = candidate
    assert client.get(url).status_code == 401
    snapshot = client.get(url, headers=headers).json()
    assert len(snapshot["evidence"]) == 5 and snapshot["executed"]
    body = decision(snapshot["snapshot"])
    body["decision"] = mode
    if mode == "correct":
        body.update(outcome="benign", diagnosis="incorrect", response="incorrect",
                    error_reason="未核对已批准的演练时段", conclusion="本次是授权访问，限速会误伤正常测试。")
    assert client.post(url, json=body).status_code == 401
    assert client.post(url, json=body, headers=headers).status_code == 200
    assert client.post(url, json=body, headers=headers).status_code == 409
    instance = KnowledgeService(KnowledgeConfig(
        sqlite_path=str(tmp_path / "cards.sqlite3"), qdrant_path=str(tmp_path / "index"),
    ), encoder=FakeEncoder())
    try:
        if mode == "reject":
            feedback.process_one(folder.parent, tmp_path, instance)
            assert feedback.statuses()[folder.name]["state"] == "rejected"
            assert not instance.store.get("default", "MEM-HUMAN-" + folder.name, 1)
            return
        with feedback._db() as db:
            row = db.execute("select * from feedback").fetchone()
        card_id = feedback._publish(folder.parent, tmp_path, instance, row)
        feedback.process_one(folder.parent, tmp_path, instance)
        assert feedback.statuses()[folder.name]["state"] == "published"
        record = instance.store.get("default", card_id, 1)
        assert record["reviewed_by"] == "test-reviewer" and record["review_status"] == "approved"
        assert record["case_details"]["verification"]["method"] == "human_evidence_review"
        assert record["card_type"] == ("verified_correct_case" if mode == "confirm" else "verified_error_revision")
        if mode == "correct":
            assert record["case_details"]["error_reason"] == body["error_reason"]
            assert record["recommended_action"] == "none"
        assert not instance.search("多路径探测", filters={"exclude_scenario_ids": [folder.name]})
        assert instance.search("多路径探测")[0]["card_id"] == card_id
    finally:
        instance.close()


def test_changed_evidence_and_wrong_labels(client, candidate):
    folder, url, headers = candidate
    body = decision(client.get(url, headers=headers).json()["snapshot"])
    for changes in ({"response": "not_applicable"}, {"diagnosis": "incorrect"}, {"decision": "correct"}):
        assert client.post(url, json={**body, **changes}, headers=headers).status_code == 422
    rows = lab.read(folder / "evidence.json")
    rows[0]["uri_or_target"] = "/fictional/page-500"
    lab.save(folder / "evidence.json", rows)
    assert client.post(url, json=body, headers=headers).status_code == 422
    rows[0]["trace_id"] = "unrelated"
    lab.save(folder / "evidence.json", rows)
    assert client.get(url, headers=headers).status_code == 404
    assert not feedback.statuses()
    assert not Path(feedback.location()).exists()
