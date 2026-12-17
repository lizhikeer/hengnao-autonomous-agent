"""Issue #82 · W6 亮点：候选案例卡自进化、盲测集门禁与审批前后检索对照。"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from scripts.ops import propose_case_memory as propose
from src.knowledge.config import KnowledgeConfig
from src.knowledge.loader import SourceManifest
from src.knowledge.schema import CardValidator
from src.knowledge.search import KnowledgeService

HOLDOUT = [f"CHAIN-CASE-{number:02d}" for number in range(13, 21)]


class _FakeEncoder:
    """仅用于离线验证流程的 512 维测试编码器（不依赖 BGE 权重）。"""

    profile = "test-only:512:v1"

    def split(self, text: str) -> list[str]:
        return [text]

    def count_tokens(self, text: str) -> int:
        return len(text)

    def encode_documents(self, texts: list[str]) -> list[list[float]]:
        return [self.encode_query(text) for text in texts]

    def encode_query(self, text: str) -> list[float]:
        index = 0 if ("注入" in text or "UNION" in text) else 1
        return [float(i == index) for i in range(512)]


def _write(path: Path, payload) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) if not isinstance(payload, str) else payload,
        encoding="utf-8",
    )
    return path


@pytest.fixture()
def env_root(tmp_path):
    """构造最小项目根：数据集清单、盲测日志、案例记忆主库清单、原始日志与调查输出。"""
    root = tmp_path / "repo"
    logs = root / "data" / "full_chain_logs"
    _write(
        logs / "chain_case_06_test.json",
        [
            {
                "log_id": "LOG-20261104-0602",
                "trace_id": "CHAIN-CASE-06",
                "timestamp": "2026-11-04T02:10:03Z",
                "log_source": "auth_log",
                "asset_id": "nas-host-01",
                "src_ip": "198.51.100.99",
                "dest_ip": "10.0.0.20",
                "dest_port": 22,
                "action_or_method": "login_failure",
                "user": "root",
                "user_name": "root",
                "uri_or_target": "sshd",
                "payload_summary": "reason=invalid_password",
                "status_code": 401,
                "bytes_out": 0,
            },
            {
                "log_id": "LOG-20261104-0613",
                "trace_id": "CHAIN-CASE-06",
                "timestamp": "2026-11-04T02:13:10Z",
                "log_source": "auth_log",
                "asset_id": "nas-host-01",
                "src_ip": "198.51.100.99",
                "dest_ip": "10.0.0.20",
                "dest_port": 22,
                "action_or_method": "login_success",
                "user": "ops",
                "user_name": "ops",
                "uri_or_target": "sshd",
                "payload_summary": "session opened password=topsecret",
                "status_code": 200,
                "bytes_out": 1024,
            },
        ],
    )
    _write(
        logs / "chain_case_14_test.json",
        [
            {
                "log_id": "LOG-20261111-1401",
                "trace_id": "CHAIN-CASE-14",
                "timestamp": "2026-11-11T03:00:00Z",
                "log_source": "nginx_access",
                "asset_id": "web-prod-01",
                "src_ip": "45.77.128.203",
                "dest_ip": "10.0.0.15",
                "payload_summary": "id=1' UNION SELECT 1",
                "status_code": 200,
                "bytes_out": 120,
            }
        ],
    )
    _write(
        logs / "dataset_manifest.json",
        {
            "splits": {"holdout_test": HOLDOUT},
            "cases": [
                {
                    "case_id": "CHAIN-CASE-06",
                    "split": "dev",
                    "log_file": "data/full_chain_logs/chain_case_06_test.json",
                },
                {
                    "case_id": "CHAIN-CASE-14",
                    "split": "holdout_test",
                    "log_file": "data/full_chain_logs/chain_case_14_test.json",
                },
            ],
        },
    )
    _write(
        root / "data" / "case_memories" / "manifest.json",
        {"version": 1, "excluded_scenario_ids": HOLDOUT, "files": {}},
    )
    trace = _write(
        root / "data" / "agent_traces" / "v3" / "platform" / "2026-11-29" / "CHAIN-CASE-06.json",
        {
            "case_id": "CHAIN-CASE-06",
            "is_malicious": True,
            "attack_type": "Brute_Force",
            "risk_level": "HIGH",
            "attacker_ip": "198.51.100.99",
            "victim_asset": "nas-host-01",
            "evidence_log_ids": ["LOG-20261104-0602", "LOG-20261104-0613"],
            "attack_chain_summary": "同源对多个账号 SSH 暴力破解后使用 ops 登录成功并建立会话。",
            "recommended_action": "block_ip_short_term",
            "requires_human_approval": True,
            "unknown_items": "外连目的未知",
        },
    )
    review = _write(
        root / "data" / "reviews" / "CHAIN-CASE-06-review.json",
        {
            "title": "SSH 暴力破解纠偏与持久会话证据补全",
            "summary": "人工复核确认暴力破解成立，并纠正原调查把全部失败归因单一账号的错误。",
            "card_type": "verified_error_revision",
            "attack_category": "brute_force",
            "mitre_id": "T1110",
            "risk_level": "high",
            "outcome": "confirmed_attack",
            "original_judgement": "原调查把失败尝试误归因单一账号。",
            "final_judgement": "应按源 IP 聚类多账号失败并区分成功登录会话。",
            "error_reason": "原判定未区分失败尝试与成功登录会话，导致处置范围偏宽。",
            "corrected_steps": [
                "按源 IP 聚合多账号 SSH 登录失败事件",
                "核对成功登录后的持久会话记录",
            ],
            "dimension_labels": {
                "diagnosis": "incorrect",
                "evidence": "correct",
                "response": "correct",
            },
            "response_result": "effective",
            "response_summary": "人工审批后短时封禁攻击源，正常业务 200 无影响。",
            "verification": {
                "method": "human_evidence_review",
                "reference": "docs/reviews/CHAIN-CASE-06-review.md",
                "notes": "人工逐条核对 auth_log 与调查输出。",
            },
            "keywords": ["SSH 暴力破解", "证据纠偏", "未知项"],
            "disposition_receipt": {
                "action": "block_ip_short_term",
                "action_id": "ACT-W6-0001",
                "approved_by": "lizhikeer",
            },
        },
    )
    return {"root": root, "trace": trace, "review": review}


def test_propose_generates_pending_1_1_card_with_redacted_evidence_and_manifest(env_root):
    root = env_root["root"]
    report = propose.propose_case_memory(
        env_root["trace"],
        env_root["review"],
        root=root,
        card_id="MEM-DEV-901",
    )
    assert report["review_status"] == "pending"
    assert report["card_type"] == "verified_error_revision"
    card_path = Path(report["card_path"])
    assert card_path.exists()
    card = json.loads(card_path.read_text(encoding="utf-8"))
    assert card["schema_version"] == "1.1"
    assert card["review_status"] == "pending"
    assert card["reviewed_by"] is None and card["reviewed_at"] is None
    assert card["dataset_split"] == "development"
    assert card["error_revision_note"]
    assert card["case_details"]["corrected_steps"]
    assert card["origin"]["case_id"] == "CHAIN-CASE-06"
    assert card["origin"]["scenario_ids"] == ["CHAIN-CASE-06"]
    CardValidator().validate(card)

    refs = card["evidence_refs"]
    assert [item["source_id"] for item in refs] == ["LOG-20261104-0602", "LOG-20261104-0613"]
    for item in refs:
        expected = hashlib.sha256(item["snapshot_summary"].encode("utf-8")).hexdigest()
        assert item["snapshot_sha256"] == expected
        assert item["source_table"] == "security_logs"
        assert item["observed_at"].endswith("Z")
    assert "topsecret" not in json.dumps(card, ensure_ascii=False)
    assert "password=***" in refs[1]["snapshot_summary"]

    manifest_path = Path(report["manifest_path"])
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    relative = report["relative_card_path"]
    record = manifest["files"][relative]
    assert record["card_ids"] == ["MEM-DEV-901"]
    assert record["scenario_ids"] == ["CHAIN-CASE-06"]
    assert record["dataset_split"] == "development"
    assert record["sha256"] == hashlib.sha256(card_path.read_bytes()).hexdigest()
    assert set(HOLDOUT) <= set(manifest["excluded_scenario_ids"])
    assert "--approve-by" in report["approve_command"]


def test_holdout_trace_is_blocked_with_exit_code_3_and_nothing_written(env_root, capsys):
    root = env_root["root"]
    holdout_trace = _write(
        root / "data" / "agent_traces" / "v3" / "CHAIN-CASE-14.json",
        {
            "case_id": "CHAIN-CASE-14",
            "is_malicious": True,
            "attack_type": "SQL_Injection",
            "risk_level": "high",
            "attacker_ip": "45.77.128.203",
            "victim_asset": "web-prod-01",
            "evidence_log_ids": ["LOG-20261111-1401"],
            "attack_chain_summary": "holdout probe",
            "recommended_action": "block_ip",
            "requires_human_approval": True,
            "unknown_items": "n/a",
        },
    )
    code = propose.main(
        [
            "--trace",
            str(holdout_trace),
            "--review",
            str(env_root["review"]),
            "--project-root",
            str(root),
            "--card-id",
            "MEM-DEV-902",
        ]
    )
    assert code == 3
    error = json.loads(capsys.readouterr().err)
    assert error["error"] == "holdout_contamination_blocked"
    assert error["written"] is False
    assert any("14" in hit for hit in error["hits"])
    assert not (root / "data" / "case_memories_pending").exists()


def test_holdout_log_id_hidden_in_review_is_blocked(env_root):
    root = env_root["root"]
    trace = {
        "case_id": "CHAIN-CASE-06",
        "is_malicious": True,
        "attack_type": "Brute_Force",
        "risk_level": "high",
        "attacker_ip": "198.51.100.99",
        "victim_asset": "nas-host-01",
        "evidence_log_ids": ["LOG-20261104-0602"],
        "attack_chain_summary": "summary",
        "recommended_action": "block_ip_short_term",
        "requires_human_approval": True,
        "unknown_items": "n/a",
    }
    review = json.loads(env_root["review"].read_text(encoding="utf-8"))
    review["summary"] = "误引用盲测证据 LOG-20261111-1401 作为参考"
    trace_path = _write(root / "data" / "reviews" / "trace_06.json", trace)
    review_path = _write(root / "data" / "reviews" / "review_06_bad.json", review)
    with pytest.raises(propose.HoldoutContaminationError) as excinfo:
        propose.propose_case_memory(
            trace_path, review_path, root=root, card_id="MEM-DEV-903"
        )
    assert "LOG-20261111-1401" in excinfo.value.hits


def test_pending_output_dir_must_stay_inside_project_root(env_root, tmp_path):
    with pytest.raises(ValueError, match="项目根目录"):
        propose.propose_case_memory(
            env_root["trace"],
            env_root["review"],
            root=env_root["root"],
            output_dir=tmp_path / "outside_pending",
        )


def test_pending_card_not_searchable_until_admin_approval(env_root, tmp_path):
    root = env_root["root"]
    propose.propose_case_memory(
        env_root["trace"], env_root["review"], root=root, card_id="MEM-DEV-901"
    )
    pending_dir = root / "data" / "case_memories_pending"
    card_path = pending_dir / "MEM-DEV-901.json"
    assert card_path.exists()

    config = KnowledgeConfig(
        sqlite_path=str(tmp_path / "kb.sqlite3"),
        qdrant_path=str(tmp_path / "qdrant"),
    )
    service = KnowledgeService(config, encoder=_FakeEncoder())
    query = "SSH 暴力破解 纠偏 证据"
    try:
        before = service.search(query, top_k=3)
        assert all(item["card_id"] != "MEM-DEV-901" for item in before)

        manifest = SourceManifest(pending_dir / "manifest.json", root)
        result = service.ingest_files([card_path], manifest=manifest, reviewed_by="lizhikeer")
        assert len(result) == 1
        assert result[0]["card_id"] == "MEM-DEV-901"
        assert result[0]["status"] == "published"

        after = service.search(query, top_k=3)
        assert after and after[0]["card_id"] == "MEM-DEV-901"
        assert after[0]["review_status"] == "approved"
        assert after[0]["reviewed_by"] == "lizhikeer"
        assert after[0]["card_type"] == "verified_error_revision"
    finally:
        service.close()
