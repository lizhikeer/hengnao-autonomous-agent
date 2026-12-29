"""临时台账验证流式调查。使用固定测试判定，HTTP 访问、审批接口、回读、BGE 索引均实跑。"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import tempfile
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from scripts.ops import stream_ingest, stream_response, stream_watch
from scripts.ops import verify_review as lab
from src.operations import case_feedback


def run(root, *, lose_reply=False):
    token = secrets.token_hex(24)
    reviewer = secrets.token_hex(24)
    directory = root / "stream"
    directory.mkdir()
    logs = root / "logs"
    logs.mkdir()
    access = root / "access.log"
    os.environ.update(
        SECLOG_RESPONSE_MODE="enforced", SECLOG_RESPONSE_AUTH_MODE="token", SECLOG_DATA_SOURCE="dataset_replay",
        SECLOG_RESPONSE_SUBMIT_TOKEN=token, SECLOG_RESPONSE_APPROVAL_TOKENS_JSON=json.dumps({"fixture": reviewer}),
        SECLOG_RESPONSE_ADMIN_TOKEN="", SECLOG_STATE_DIR=str(root), SECLOG_RESPONSE_DB="",
        SECLOG_DATASET_DIR=str(logs), SMTP_USER="", SMTP_PASS="", SECLOG_REAL_BACKEND="0",
        SECLOG_STREAM_RESPONSE_ASSET="web-prod-01", SECLOG_STREAM_DATABASE=str(directory / "investigations.sqlite3"),
        SECLOG_FEEDBACK_DATABASE=str(root / "feedback.sqlite3"), LAB_TARGET_ACCESS_LOG=str(access),
        SECLOG_RESPONSE_OUTBOX="sqlite",
    )
    stream_watch.STATE = directory
    stream_response.SERVICE = "127.0.0.1:18085"
    app = lab.watch.lab_target.TargetApp(access_log=access, missing_prefix="/fictional/")
    with lab.make_server("127.0.0.1", 18084, app=app, proxy_protocol=False) as target:
        threading.Thread(target=target.serve_forever, daemon=True).start()
        try:
            misses = [lab.visit(lab.SOURCE, f"/fictional/page-{n}")[0] for n in range(5)]
            rows = []
            for n, line in enumerate(access.read_text(encoding="utf-8").splitlines()):
                event = {
                    "fields": {"asset_id": "web-prod-01", "asset_ip": "10.0.0.15"},
                    "message": line, "log": {"file": {"path": "/logs/access.log"}, "offset": n},
                }
                row = stream_ingest.parse_event(event)["row"]
                day = row["timestamp"][:10].replace("-", "")
                rows.append({**row, "log_id": f"LOG-{day}-600{n}"})
            if len(rows) != 5 or misses != [404] * 5:
                raise RuntimeError("访问日志采集不完整")
            (logs / "events.json").write_text(json.dumps(rows), encoding="utf-8")
            with lab.service() as first:
                if not lose_reply:
                    investigate(directory, rows, reviewer, polls=2)
                    return verify(directory, rows, reviewer)
                sent = []
                call = stream_response.call_api

                def drop_receipt(tool, body, **options):
                    reply = call(tool, body, **options)
                    if tool == "request_response":
                        sent.append(reply.get("action_id"))
                        return {}
                    return reply

                with patch.object(stream_response, "call_api", drop_receipt):
                    investigate(directory, rows, reviewer, polls=1)
                before, = lab.api("/review/state", reviewer)["stream"]
                if not before["receipt_lookup"] or len(sent) != 1 or not sent[0]:
                    raise RuntimeError("未能复现执行完成后丢失回执")
            # API 重启清空内存登记，巡检端只能用磁盘上的请求编号查回，不允许再次申请。
            with lab.service() as second:
                def read_only(tool, body, **options):
                    if tool == "request_response":
                        raise RuntimeError("重启后重复申请处置")
                    return call(tool, body, **options)

                with patch.object(stream_response, "call_api", read_only):
                    stream_watch.recover(directory)
                    investigate(directory, rows, reviewer, polls=1)
                    after, = lab.api("/review/state", reviewer)["stream"]
                    if first == second or after["action_id"] != sent[0] or not after["receipt_recovered"]:
                        raise RuntimeError("重启后未查到原处置单")
                    report = verify(directory, rows, reviewer)
                    return {**report, "lost_reply": True, "api_restarted": True, "submissions": len(sent),
                            "original_action_matched": True}
        finally:
            target.shutdown()


def investigate(directory, rows, reviewer, *, polls):
    def fixture(seed, config):
        evidence = lab.api("/tools/query_logs", reviewer, {
            k: seed[k] for k in ("case_id", "src_ip", "time_start", "time_end")
        })
        return {"status": "sent", "result": {
            "case_id": seed["case_id"], "is_malicious": True, "attack_type": "Scan", "risk_level": "MEDIUM",
            "attacker_ip": lab.SOURCE, "victim_asset": seed["asset_id"], "recommended_action": "rate_limit",
            "evidence_log_ids": [r["log_id"] for r in evidence["items"]], "requires_human_approval": False,
            "attack_chain_summary": "隔离测试使用固定结果验证动作链。", "unknown_items": "不评价模型准确率。",
        }}

    with patch.object(stream_watch.watch, "post_to_hengnao", fixture):
        for _ in range(polls):
            stream_watch.poll(lambda _: "\n".join(map(json.dumps, rows)), {}, directory)


def verify(directory, rows, reviewer):
    entry, = lab.api("/review/state", reviewer)["stream"]
    case = entry["case_id"]
    if not entry["candidate"] or entry["disposition"] != "executed":
        raise RuntimeError(f"调查未完成，状态 {entry['disposition']}，错误 {entry['stream_error']}")
    time.sleep(1.2)
    current = [lab.visit(ip) for ip in (lab.SOURCE, lab.CONTROL)]
    if [r[0] for r in current] != [429, 200] or current[0][1] != entry["action_id"]:
        raise RuntimeError("处置单与访客响应不符")
    # 靶机日志精度为秒，保证解除时刻与最后一次重试不在同一秒。
    time.sleep(1.1)
    lab.api("/tools/revoke_response", reviewer, {
        "case_id": case, "action_id": entry["action_id"], "reason": "隔离测试完成",
    })
    stream_watch.reconcile(directory)
    pending, = lab.api("/review/state", reviewer)["stream"]
    if pending["recovery"]["state"] != "waiting":
        raise RuntimeError("没有重访证据时不应判定已恢复")
    time.sleep(1.1)
    after = [lab.visit(ip)[0] for ip in (lab.SOURCE, lab.CONTROL)]
    stream_watch.reconcile(directory)
    state = lab.api("/review/state", reviewer)
    final, = state["stream"]
    if (final["effect"] is not True or final["disposition"] != "revoked" or after != [200, 200]
            or final["recovery"]["state"] != "restored"):
        raise RuntimeError(f"处置结果未核实 {final['effect']} {final['disposition']} {after}")
    url = "/review/cases/" + case
    snapshot = lab.api(url, reviewer)
    lab.api(url, reviewer, {
        "snapshot": snapshot["snapshot"], "decision": "confirm", "outcome": "confirmed_attack",
        "diagnosis": "correct", "evidence": "correct", "response": "correct", "category": "Scan",
        "title": "连续请求不同失效路径时核对目录探测与限速效果",
        "condition": "相同来源短时请求多个不同路径，均收到404。",
        "conclusion": "测试源被限速，对照访客保持正常，解除后恢复访问。",
        "next_step": "按路径去重，核对授权时段和实际响应。",
    })
    kb = stream_watch.memory()
    try:
        case_feedback.process_one(directory, stream_watch.ROOT, kb, stream=True)
        feedback = case_feedback.statuses()[case]
        if feedback["state"] != "published":
            raise RuntimeError("测试复核未建立可用索引")
        query = {"alert_summary": "相同来源多次访问失效路径，如何核对限速？",
                 "case_id": "INV-" + secrets.token_hex(9), "evidence_log_ids": [r["log_id"] for r in rows]}
        stream_watch._context(kb, query, rows)
        if query.get("memory"):
            raise RuntimeError("同一批日志重复召回自己的结论")
        new_rows = [{**r, "trace_id": "STREAM-" + secrets.token_hex(12)} for r in rows]
        stream_watch._context(kb, query, new_rows)
        if query["memory"][0]["card_id"] != feedback["card_id"]:
            raise RuntimeError("新调查未召回已审案例")
        saved = kb.store.get("default", feedback["card_id"], 1)
        history = snapshot.get("rate_history")
        if (not history or history["active_seconds"] >= history["minutes"] * 60
                or not snapshot["paired_recovery"] or saved["recommended_action"] != "none"
                or query["memory"][0].get("prior_response") != saved["case_details"]["response_summary"]):
            raise RuntimeError("提前解除应保留实际效果，不复用原限速期限")
        return {
            "time": datetime.now(UTC).isoformat(), "model": "fixed_verdict", "reviewer": "isolated_fixture",
            "http_evidence": len(snapshot["evidence"]), "actual_queries_verified": entry["registry_verified"],
            "polls": 2, "actions": len(state["revoked"]), "during": [r[0] for r in current], "after": after,
            "disposition": final["disposition"], "post_check": final["effect"], "index": kb.encoder.profile,
            "before_revisit": pending["recovery"]["state"], "recovery": final["recovery"],
            "rate_history": history, "recommendation": saved["recommended_action"], "history_recalled": True,
            "same_evidence_excluded": True, "new_investigation_recall": True,
        }
    finally:
        kb.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lose-reply", action="store_true", help="丢弃已执行回执并重启隔离 API")
    args = parser.parse_args()
    work = stream_watch.ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as directory:
        print(json.dumps(run(Path(directory), lose_reply=args.lose_reply)))
