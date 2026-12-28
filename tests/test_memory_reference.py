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


@pytest.mark.parametrize("mode", [
    "scan", "login", "other_source", "other_service", "duplicate", "partial", "mixed",
    "missing_revisit", "revisit", "early", "outside", "foreign", "port", "asset", "session", "only_steps",
])
def test_scanning_memory_requires_corresponding_probe_logs(mode):
    kb = Mock()
    note = dict(card(1), attack_category="Scan", dataset_split="production")
    note["case_details"].update(outcome="confirmed_attack", verification={"method": "human_evidence_review",
                                                                       "reference": "urn:seclog:feedback:1"})
    rows = [{"src_ip": "192.0.2.32", "dest_ip": "10.0.0.15", "dest_port": 443, "asset_id": "web",
             "log_id": str(i), "trace_id": "trace-" + str(i), "timestamp": f"2026-12-28T01:02:0{i}Z",
             "log_source": "nginx_access", "status_code": 404, "uri_or_target": f"/page-{i}"} for i in range(5)]
    seed = {"alert_summary": "核对网站访问失败", "asset_id": "web", "src_ip": rows[0]["src_ip"], "case_id": "case",
            "evidence_log_ids": [r["log_id"] for r in rows]}
    if mode in {"login", "mixed"}:
        for row in rows:
            row.update(status_code=401, uri_or_target="/login")
    if mode == "mixed":
        note["related_attack_categories"] = ["Brute_Force"]
    if mode == "other_source":
        rows[-1]["src_ip"] = "192.0.2.33"
    if mode == "other_service":
        rows[-1]["dest_port"] = 8080
    if mode == "duplicate":
        rows[-1]["uri_or_target"] = rows[0]["uri_or_target"]
    if mode == "partial":
        seed["evidence_log_ids"].pop()
    if mode == "only_steps":
        note["case_details"]["corrected_steps"] = ["核实是否存在后续 HTTP 429"]
    if mode in {"missing_revisit", "revisit", "early", "outside", "foreign", "port", "asset", "session"}:
        seed.update(time_start="2026-12-28T01:02:00Z", time_end="2026-12-28T01:03:00Z")
        note["trigger_conditions"] = ["同源不同路径先返回 404，随后出现 429。"]
        changes = {
            "early": {"timestamp": rows[1]["timestamp"]}, "outside": {"timestamp": seed["time_end"]},
            "foreign": {"src_ip": "192.0.2.55"}, "port": {"dest_port": 80},
            "asset": {"asset_id": "other"}, "session": {"session_id": "different"},
        }
        if mode != "missing_revisit":
            rows.append({**rows[0], "log_id": "later", "status_code": 429,
                         "timestamp": "2026-12-28T01:02:10Z", **changes.get(mode, {})})
    kb.search.return_value = [note]
    stream._context(kb, seed, rows)
    assert "memory_unavailable" not in seed
    assert bool(seed.get("memory")) == (mode in {"scan", "mixed", "revisit", "only_steps"})


def test_explicit_citation_matches_only_supplied_version():
    seed = {"alert_summary": "核对访问"}
    stream._attach_memory(seed, [card(1), card(2)])
    verdict = {"unknown_items": "已采用[MEM-HUMAN-2@v2] 核对网站记录。已采用[MEM-HUMAN-2@v2] 核对抓包。"}
    assert stream._cited_memory(seed, verdict) == ["MEM-HUMAN-2@v2"]


def test_prompt_tracks_one_remaining_version_then_withdrawal(monkeypatch, tmp_path):
    seed = {"case_id": "INV-STREAM-" + "e" * 18, "alert_summary": "独立核查"}
    stream._attach_memory(seed, [card(1), card(2)])
    assert stream.MEMORY_INSTRUCTION in seed["alert_summary"] and "MEM-HUMAN-" not in seed["alert_summary"]
    seed["alert_summary"] += " 任务版本"
    keep = [seed["memory"][1]]
    monkeypatch.setattr(stream.case_feedback, "current_memory", Mock(side_effect=[keep, keep, []]))
    for _ in range(2):
        stream._check_memory(tmp_path, seed)
        assert seed["alert_summary"].count("已采用[MEM-HUMAN-2@v2]") == 1
        assert "MEM-HUMAN-1" not in seed["alert_summary"]
        assert "省略卡号和采用标记" in seed["alert_summary"]
    stream._check_memory(tmp_path, seed)
    assert "memory" not in seed and seed["alert_summary"] == "独立核查 任务版本"


def test_previous_queued_instruction_upgrades_without_changing_evidence(monkeypatch, tmp_path):
    seed = {"case_id": "INV-STREAM-" + "d" * 18, "alert_summary": "本案", "evidence_log_ids": ["log"]}
    stream._attach_memory(seed, [card(5)])
    assert "已采用[MEM-HUMAN-5@v2]" in seed["alert_summary"]
    seed["alert_summary"] = "本案" + stream.MEMORY_INSTRUCTION
    monkeypatch.setattr(stream.case_feedback, "current_memory", lambda _root, notes: notes)
    stream._check_memory(tmp_path, seed)
    assert "已采用[MEM-HUMAN-5@v2]" in seed["alert_summary"] and seed["evidence_log_ids"] == ["log"]
    assert not stream._cited_memory(seed, {"unknown_items": "没有采用历史案例"})


@pytest.mark.parametrize("identifier,version", [("MEM-1]额外说明", 1), ("MEM-2", -1), ("MEM-3", True)])
def test_invalid_reference_cannot_change_instruction(identifier, version):
    assert stream.memory_instruction([{"card_id": identifier, "version": version}]) == stream.MEMORY_INSTRUCTION
