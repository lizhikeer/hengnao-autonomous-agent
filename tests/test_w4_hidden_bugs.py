"""W4 隐形 bug 修复回归测试。

覆盖本轮排查并修复的 5 类问题：
1. ``notify_bridge.state_dir`` 仅设 ``SECLOG_RESPONSE_DB`` 时与执行器路径分家；
2. ``response_executor.run_post_check`` 原 O(n²) 判等导致大批量性能退化、重复字典误判、且未匹配账号动作；
3. ``run_e2e_pipeline.load_scenarios`` 缺失 truth 静默当良性，以及 ``run_eval_stage`` 硬编码 ``DEFAULT_LOG_DIR``；
4. ``ingest_clickhouse.verify_counts`` 把已脱敏的 ``password=***`` 误报为明文口令；
5. ``detect_clues._is_private_ip`` 漏掉 ``172.16.0.0/12`` 私网段。
"""

from __future__ import annotations

import importlib.util
import inspect
import json
from pathlib import Path

import pytest

from operations import notify_bridge
from operations import response_executor as rx

REPO = Path(__file__).resolve().parents[1]


def _load_script(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, REPO / rel_path)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)
    return module


@pytest.fixture(autouse=True)
def _reset_executor():
    rx.reset_cache()
    rx.reset_pending()
    yield
    rx.reset_pending()
    rx.reset_cache()


# ---------------------------------------------------------------------------
# 1. notify_bridge 与 response_executor 状态目录对齐
# ---------------------------------------------------------------------------
def test_notify_bridge_follows_response_db_parent_when_state_dir_unset(tmp_path, monkeypatch):
    monkeypatch.delenv("SECLOG_STATE_DIR", raising=False)
    db_path = tmp_path / "custom_audit" / "audit.jsonl"
    monkeypatch.setenv("SECLOG_RESPONSE_DB", str(db_path))

    assert rx.enforcement_log_path() == db_path
    assert notify_bridge.outbox_path() == db_path.parent / notify_bridge.OUTBOX_FILENAME


def test_notify_bridge_prefers_explicit_state_dir(tmp_path, monkeypatch):
    state_dir = tmp_path / "explicit_state"
    db_path = tmp_path / "other_dir" / "audit.jsonl"
    monkeypatch.setenv("SECLOG_STATE_DIR", str(state_dir))
    monkeypatch.setenv("SECLOG_RESPONSE_DB", str(db_path))

    assert notify_bridge.outbox_path() == state_dir / notify_bridge.OUTBOX_FILENAME


# ---------------------------------------------------------------------------
# 2. run_post_check 划分性能与重复字典/账号动作
# ---------------------------------------------------------------------------
def test_run_post_check_large_log_batch_and_duplicates(tmp_path, monkeypatch):
    monkeypatch.setenv("SECLOG_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("SECLOG_RESPONSE_DB", raising=False)

    res = rx.evaluate_action(
        "rate_limit",
        target_type="web",
        target_ip="198.51.100.23",
        evidence_log_ids=["LOG-001"],
        case_id="CASE-W4-POST-01",
    )
    dup_target = {"src_ip": "198.51.100.23", "dest_ip": "10.0.0.15", "status_code": 403}
    dup_other = {"src_ip": "10.0.0.66", "dest_ip": "10.0.0.15", "status_code": 200}
    logs = [dict(dup_target) for _ in range(500)] + [dict(dup_other) for _ in range(4500)]

    check = rx.run_post_check(res["action_id"], logs)
    assert check["effect_verification"]["target_requests"] == 500
    assert check["effect_verification"]["malicious_requests"] == 500
    assert check["effect_verification"]["passed"] is False
    assert check["business_impact"]["non_target_requests"] == 4500
    assert check["business_impact"]["server_errors"] == 0
    assert check["business_impact"]["passed"] is True


def test_run_post_check_isolate_account_matches_user(tmp_path, monkeypatch):
    monkeypatch.setenv("SECLOG_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("SECLOG_RESPONSE_DB", raising=False)

    res = rx.evaluate_action(
        "isolate_account",
        target_type="host",
        target_user="compromised_user",
        evidence_log_ids=["LOG-002"],
        case_id="CASE-W4-POST-02",
    )
    order = {
        "case_id": "CASE-W4-POST-02",
        "action": "isolate_account",
        "target_ip": "10.0.0.25",  # 待审批单校验占位（见已知问题清单 #1）
        "evidence_log_ids": ["LOG-002"],
        "expected_effect": "账号会话被阻断",
        "rollback_plan": "到期自动恢复",
    }
    # 修改内部 pending 以在单测中直接构造 isolate_account 审批场景
    rx._pending[res["approval_id"]]["target_ip"] = "10.0.0.25"
    approved = rx.approve(res["approval_id"], order, "ops_zhang")

    logs = [
        {"user": "compromised_user", "status_code": 401},
        {"user_name": "compromised_user", "status_code": 403},
        {"user": "normal_user", "status_code": 500},
    ]
    check = rx.run_post_check(approved["action_id"], logs)
    assert check["effect_verification"]["target_requests"] == 2
    assert check["effect_verification"]["malicious_requests"] == 2
    assert check["business_impact"]["non_target_requests"] == 1
    assert check["business_impact"]["server_errors"] == 1


# ---------------------------------------------------------------------------
# 3. run_e2e_pipeline: truth 缺失 fail-closed 与 log_dir 透传
# ---------------------------------------------------------------------------
def test_load_scenarios_raises_on_missing_truth(tmp_path):
    e2e = _load_script("run_e2e_pipeline_test", "scripts/run_e2e_pipeline.py")
    (tmp_path / "chain_case_99.json").write_text(
        json.dumps([{"log_id": "LOG-9901", "trace_id": "CHAIN-CASE-99", "timestamp": "2026-11-29T00:00:00Z"}]),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="CHAIN-CASE-99"):
        e2e.load_scenarios(tmp_path)


def test_run_eval_stage_accepts_log_dir(tmp_path, monkeypatch):
    e2e = _load_script("run_e2e_pipeline_eval_test", "scripts/run_e2e_pipeline.py")
    sig = inspect.signature(e2e.run_eval_stage)
    assert "log_dir" in sig.parameters

    captured: dict = {}

    def _fake_run_eval(**kwargs):
        captured.update(kwargs)
        return "# ok"

    import scripts.eval_runner as eval_runner

    monkeypatch.setattr(eval_runner, "run_eval", _fake_run_eval)
    custom_dir = tmp_path / "logs"
    custom_dir.mkdir()
    cases = [{"case_id": "CHAIN-CASE-01", "logs": [{"log_id": "L1"}]}]
    out = e2e.run_eval_stage(cases, {"CHAIN-CASE-01": {"results": {"case_id": "CHAIN-CASE-01"}}}, tmp_path / "out", log_dir=custom_dir)

    assert out["ok"] is True
    assert captured["truth_paths"] == [str(custom_dir)]
    assert captured["logs_dir"] == custom_dir


# ---------------------------------------------------------------------------
# 4. ingest_clickhouse: verify_counts 区分已脱敏与真明文
# ---------------------------------------------------------------------------
def test_verify_counts_ignores_redacted_password_and_flags_plaintext(tmp_path, monkeypatch):
    ingest = _load_script("ingest_clickhouse_test", "scripts/ingest_clickhouse.py")

    log_dir = tmp_path / "data" / "full_chain_logs"
    log_dir.mkdir(parents=True)
    (log_dir / "case1.json").write_text(
        json.dumps([{"log_id": "L1", "trace_id": "CHAIN-CASE-01"}]),
        encoding="utf-8",
    )

    def _fake_query_factory(payload_rows):
        def _fake_query(_env, sql):
            if "GROUP BY trace_id" in sql:
                return json.dumps({"trace_id": "CHAIN-CASE-01", "n": 1}) + "\n"
            if "v_session_summary" in sql or "v_attack_chain_timeline" in sql:
                return json.dumps({"n": 1}) + "\n"
            return "\n".join(json.dumps({"payload_summary": p}) for p in payload_rows)

        return _fake_query

    monkeypatch.setattr(ingest, "ch_query", _fake_query_factory(["user=admin&password=***", "passwd=***"]))
    assert ingest.verify_counts({}, "log_ai.full_chain_logs", tmp_path) == 0

    monkeypatch.setattr(ingest, "ch_query", _fake_query_factory(["user=admin&password=DummySecret123"]))
    assert ingest.verify_counts({}, "log_ai.full_chain_logs", tmp_path) == 1


# ---------------------------------------------------------------------------
# 5. detect_clues._is_private_ip 覆盖 RFC1918 全段
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "ip,expected",
    [
        ("10.0.0.1", True),
        ("172.16.0.5", True),
        ("172.31.255.254", True),
        ("192.168.1.1", True),
        ("127.0.0.1", True),
        ("172.15.255.254", False),
        ("172.32.0.1", False),
        ("198.51.100.23", False),
        ("", False),
        ("not-an-ip", False),
    ],
)
def test_detect_clues_is_private_ip_covers_rfc1918(ip, expected):
    detect = _load_script("detect_clues_test", "scripts/detect_clues.py")
    assert detect._is_private_ip(ip) is expected
