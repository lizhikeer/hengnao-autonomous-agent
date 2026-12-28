"""用两次已归档的断网演练验证证据纠错与后续引用。隔离测试审核与只读恒脑复查分开执行。"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from scripts.ops import patrol_lab as lab
from scripts.ops import stream_watch as stream
from src.operations import case_feedback

FIRST = "INV-STREAM-4ebd7b15b5dfedf3fe"
SECOND = "INV-STREAM-64320165b0cc09bea4"
REVISIT = "LOG-20261222-4786"


def prepare(archive, work):
    """在只读挂载之外拷贝单案，使用独立的审核库、向量索引和词面索引。"""
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("模拟审核必须在断网环境执行")
    lab.DATA = work / "index"
    lab.DATA.mkdir()
    os.environ["SECLOG_FEEDBACK_DATABASE"] = str(work / "feedback.sqlite3")
    folder = work / FIRST
    shutil.copytree(archive / FIRST, folder)
    snapshot = case_feedback.inspect_case(work, FIRST)
    before = lab.read(folder / "evidence.json")
    removed, = [r for r in before if r["log_id"] == REVISIT]
    if (len(before) != 16 or removed["status_code"] != 429 or removed["log_source"] != "nginx_access"
            or removed["uri_or_target"] != "/" or not snapshot["effect"] or snapshot["recovery"] != "restored"):
        raise ValueError("原演练的重访或恢复证据不符")
    kept = [r["log_id"] for r in before if r["log_id"] != REVISIT]
    feedback = case_feedback.Feedback(
        snapshot=snapshot["snapshot"], decision="correct", diagnosis="correct", response="correct",
        evidence="incorrect", retained_evidence=kept, outcome="confirmed_attack", category="Scan",
        title="连续 404 后出现 429，如何区分目录探测与限速后的重访",
        condition="同一来源短时访问多个不同路径收到 404，之后出现 429。",
        error_reason="统计探测次数时混入限速后的 429 重访会重复计算。",
        conclusion="目录探测只统计处置前的不同路径，处置后的重访单独核对限速效果。",
        next_step="按时间和路径核对网站与 Zeek 日志。同一请求只计一次，将后续 429 与初始 404 分开统计。",
    )
    case_feedback.submit(work, FIRST, feedback, "isolated-review-fixture")
    kb = lab.indexed_library()
    try:
        case_feedback.process_one(work, lab.ROOT, kb, stream=True)
        item = case_feedback.statuses()[FIRST]
        if item["state"] != "published":
            raise RuntimeError("隔离审核未完成")
        card = kb.store.get("default", item["card_id"], 1)
        if (card["card_type"] != "verified_error_revision"
                or {ref["source_id"] for ref in card["evidence_refs"]} != set(kept)
                or lab.read(folder / "evidence.json") != before):
            raise RuntimeError("纠错卡证据或原记录发生异常")
        for exclude in ({"exclude_investigation_id": FIRST}, {"exclude_scenario_ids": [removed["trace_id"]]}):
            if any(x["card_id"] == item["card_id"] for x in kb.search(lab.QUESTION, filters=exclude)):
                raise RuntimeError("原案或被移除证据链仍能检索到同案")
        seed = lab.read(archive / SECOND / "seed.json")
        evidence = lab.read(archive / SECOND / "evidence.json")
        if seed["case_id"] != SECOND or {r["trace_id"] for r in evidence} & {r["trace_id"] for r in before}:
            raise RuntimeError("复查样本不是独立调查")
        stream._context(kb, seed, evidence)
        notes = seed.get("memory", [])
        if len(notes) != 1 or notes[0]["card_id"] != item["card_id"] or notes[0]["steps"] != [feedback.next_step]:
            raise RuntimeError("新调查未收到完整纠错步骤")
        return {"source": FIRST, "new_case": SECOND, "verification": "isolated_review_fixture",
                "original": len(before), "retained": len(kept), "excluded": REVISIT,
                "same_case_excluded": True, "excluded_trace_blocked": True, "base": lab.read(lab.DATA / "base.json")["cards"],
                "memory": notes}
    finally:
        kb.close()


def replay(report):
    """用新会话请求真实模型。只提交脱敏的查证方法，禁止进入执行与入库分支。"""
    if (report["source"] != FIRST or report["new_case"] != SECOND or os.getenv("SECLOG_RESPONSE_SUBMIT_TOKEN")
            or report["memory"][0]["card_id"] != "MEM-HUMAN-" + FIRST):
        raise RuntimeError("测试来源不符或存在处置凭据")
    config = stream.watch.openapi_config()
    if not config or config["base_url"] != "https://www.das-ai.com":
        raise RuntimeError("缺少恒脑配置")
    seed = lab.read(stream.STATE / SECOND / "seed.json")
    seed["case_id"] = "INV-STREAM-" + uuid4().hex[:18]
    seed["memory"] = report["memory"]
    seed["alert_summary"] += stream.memory_instruction(seed["memory"])
    reply = stream.watch.post_to_hengnao(seed, config)
    result = reply.get("result") or {}
    ids = result.get("evidence_log_ids", [])
    rows = stream._supplement(seed, [], result, lambda sql: stream.ch.ch_query(stream.ch.load_env(stream.ROOT), sql))
    known = {r["log_id"] for r in rows}
    checked = (
        reply.get("status") == "sent" and len(known) == len(rows)
        and set(seed["evidence_log_ids"]) <= set(ids)
        and stream.verify_triage(result, evidence_log_ids=list(known), case_id=seed["case_id"]).ok
        and result["victim_asset"] == seed["asset_id"] and result["attacker_ip"] == seed["src_ip"]
        and stream.stream_response.call_api("verify_results", {"case_id": seed["case_id"], "results": result}).get("verified") is True
    )
    mentions = stream._cited_memory(seed, result) if checked else []
    # 将引文与实际查询结果独立比对。只从本案事实统计请求，不把模型文本当作实验真值。
    paths = {r["uri_or_target"] for r in rows if r["log_source"] == "nginx_access" and r["status_code"] == 404}
    pcap_paths = {r["uri_or_target"] for r in rows if r["log_source"] == "zeek_http" and r["status_code"] == 404}
    revisits = [r for r in rows if r["log_source"] == "nginx_access" and r["status_code"] == 429]
    return {"time": datetime.now(UTC).isoformat(), "replay": seed["case_id"], "mode": "read_only",
            "error": reply.get("error"), "registered": checked, "references": mentions,
            "log_ids": ids if checked else [], "diagnosis": result.get("attack_type") if checked else None,
            "corroborated_paths": len(paths & pcap_paths) if checked else None,
            "revisits": len(revisits) if checked else None,
            "summary": result["attack_chain_summary"] if checked else None}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--replay", action="store_true")
    if cli.parse_args().replay:
        print(json.dumps(replay(json.load(sys.stdin))))
    else:
        with tempfile.TemporaryDirectory(dir=lab.ROOT / "work") as directory:
            print(json.dumps(prepare(Path("/archive/stream"), Path(directory)), ensure_ascii=False))
