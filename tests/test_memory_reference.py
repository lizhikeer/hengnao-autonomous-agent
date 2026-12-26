"""检查实时调查的案例长度、纠错步骤选择及恒脑明确引用的版本。"""

import json
import sqlite3
from unittest.mock import Mock

import pytest

from scripts.ops import stream_watch as stream


def card(number):
    return {
        "review_status": "approved", "card_type": "verified_error_revision",
        "card_id": f"MEM-HUMAN-{number}", "version": 2,
        "case_details": {"verification": {"reference": "urn:seclog:feedback:1"},
                         "corrected_steps": ["按请求时间和路径去重", "分开核对限速后的响应"]},
        "trigger_conditions": ["同源多路径访问失败"],
        "investigation_steps": ["只检查状态码"],
        "error_revision_note": "曾将网站和抓包中的同一请求重复计数",
    }


def test_long_alert_keeps_original_text_and_only_uses_production_memory():
    text = "认证失败" + "多来源记录" * 110 + "后续访问同名脚本"
    seed = {"case_id": "case", "alert_summary": text, "evidence_log_ids": ["click"]}
    kb = Mock()
    verified = {**card(3), "dataset_split": "production"}
    verified["case_details"]["verification"]["method"] = "human_evidence_review"
    kb.search.return_value = [{**card(2), "dataset_split": "development"}, verified]
    stream._context(kb, seed, [{"log_id": "click", "trace_id": "original", "log_source": "auth_log"}])
    question = kb.search.call_args.args[0]
    assert len(question) <= 420 and question.startswith("认证失败") and question.endswith("后续访问同名脚本")
    assert seed["alert_summary"].startswith(text)
    assert [r["card_id"] for r in seed["memory"]] == ["MEM-HUMAN-3"]
    assert kb.search.call_args.kwargs["filters"]["exclude_scenario_ids"] == ["original"]


@pytest.mark.parametrize("mode", ["verified", "inactive", "wrong", "unverified", "private", "benign"])
def test_agent_sees_only_verified_response_history(mode):
    sample = card(4)
    summary = "限速期限 30 分钟，实际生效 5 秒后解除。仅保留本次记录，不复用常规限速建议。"
    sample["case_details"].update(
        outcome="benign" if mode == "benign" else "confirmed_attack",
        response_summary=summary + ("LOG-20261226-0005" if mode == "private" else ""),
        response_result="not_executed" if mode == "inactive" else "effective",
        dimension_labels={"response": "incorrect" if mode == "wrong" else "correct"},
    )
    if mode != "unverified":
        sample["case_details"]["verification"]["method"] = "human_evidence_review"
    seed = {"alert_summary": "核对限速"}
    stream._attach_memory(seed, [sample])
    note, = seed["memory"]
    assert note.get("prior_response") == (summary if mode == "verified" else None)
    assert ("独立核实目标" in seed["alert_summary"]) == (mode == "verified")
    assert "LOG-" not in str(note) and note["revision"] == sample["error_revision_note"]


def test_refresh_failure_does_not_reuse_stale_cards_and_recovers_next_poll(monkeypatch):
    kb = Mock()
    statuses = Mock(side_effect=[sqlite3.OperationalError(), {}, {"INV-OK": {"state": "published"}}])
    process = Mock()
    monkeypatch.setattr(stream.case_feedback, "statuses", statuses)
    monkeypatch.setattr(stream.case_feedback, "process_one", process)
    assert stream.refresh_memory(kb) == (kb, stream.MEMORY_UNAVAILABLE)
    assert stream.refresh_memory(kb) == (kb, None)
    process.assert_not_called()
    assert stream.refresh_memory(kb) == (kb, kb)
    process.assert_called_once()


def test_complete_revision_and_context_budget():
    seed = {"alert_summary": "核对访问"}
    items = [dict(card(0), review_status="pending"), dict(card(1), error_revision_note="长" * 1801)]
    stream._attach_memory(seed, [*items, *(card(n) for n in range(2, 7))])
    assert [m["card_id"] for m in seed["memory"]] == ["MEM-HUMAN-2", "MEM-HUMAN-3", "MEM-HUMAN-4"]
    assert seed["memory"][0]["steps"] == card(2)["case_details"]["corrected_steps"]
    assert len(json.dumps(seed["memory"], ensure_ascii=False)) <= 1800


@pytest.mark.parametrize("phrase", [
    "未采用[MEM-HUMAN-1@v2]", "没有已采用[MEM-HUMAN-1@v2]", "已采用[MEM-HUMAN-1@v21]",
    "已采用[MEM-HUMAN-11@v2]", "参考 MEM-HUMAN-1@v2", "已采用[MEM-OTHER@v2]",
])
def test_mention_is_not_confirmation(phrase):
    seed = {"alert_summary": "核对访问"}
    stream._attach_memory(seed, [card(1)])
    assert not stream._cited_memory(seed, {"unknown_items": phrase})


def test_explicit_citation_matches_only_supplied_version():
    seed = {"alert_summary": "核对访问"}
    stream._attach_memory(seed, [card(1), card(2)])
    verdict = {"unknown_items": "已采用[MEM-HUMAN-2@v2] 核对网站记录。已采用[MEM-HUMAN-2@v2] 核对抓包。"}
    assert stream._cited_memory(seed, verdict) == ["MEM-HUMAN-2@v2"]
