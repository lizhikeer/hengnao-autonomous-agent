"""检查实时调查的案例长度、纠错步骤选择及恒脑明确引用的版本。"""

import json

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
