"""在处置解除后由恒脑独立复查。只读查询和结果核验使用不同会话，不提交新动作。"""

from __future__ import annotations

import json
import os
import re
import time
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from uuid import uuid4

from scripts.ops import patrol_queue as queue
from scripts.ops import realtime_watch_trigger as watch
from scripts.ops import stream_response
from src.ai_engine.verify import verify_triage


def prepare(record, control):
    """从源日志挑选处置前、处置中和解除后的对照，不把判定或响应码交给模型。"""
    receipt = record["disposition"]
    source = str(ip_address(receipt["target"]))
    control = str(ip_address(control))
    asset = record["input"]["asset_id"]
    if source == control or source != record["input"]["src_ip"] or receipt["action"] != "rate_limit":
        raise ValueError("目标或对照不符")
    start = datetime.fromisoformat(receipt["executed_at"])
    recovery = receipt["post_check"]["recovery"]
    end = datetime.fromisoformat(recovery["ended_at"])
    first = max(start - timedelta(minutes=10), datetime.fromisoformat(record["input"]["time_start"]))
    last = min(end + timedelta(minutes=5), datetime.now(UTC))
    span = {"time_start": first.isoformat(), "time_end": last.isoformat()}
    evidence = {}
    # 程序独立预查，另建编号，避免程序查到的证据替代恒脑自己的工具调用。
    probe = "INV-STREAM-" + uuid4().hex[:18]
    for visitor in (source, control):
        response = stream_response.call_api("query_logs", {
            **span, "case_id": probe, "src_ip": visitor, "log_source": "all", "limit": 200,
        })
        meta = response.get("meta") or {}
        rows = response.get("items", [])
        if meta.get("data_source") != "clickhouse" or meta.get("total") != len(rows):
            raise ValueError("取证不完整")
        for row in rows:
            stamp = datetime.fromisoformat(row["timestamp"])
            if (row["asset_id"] != asset or row["src_ip"] != visitor or not first <= stamp <= last
                    or row["log_source"] not in {"nginx_access", "zeek_http", "zeek_conn"}):
                continue
            if row["log_id"] in evidence:
                raise ValueError("重复证据")
            evidence[row["log_id"]] = row

    original = set(record["input"]["evidence_log_ids"])
    if not original or not original <= evidence.keys() or any(evidence[i]["src_ip"] != source for i in original):
        raise ValueError("未找全原始证据")
    phases = {}
    for key, row in evidence.items():
        stamp = datetime.fromisoformat(row["timestamp"])
        if row["log_source"] != "nginx_access" or row["action_or_method"] != "GET" or row["uri_or_target"] != "/":
            continue
        slot = "during" if start < stamp < end else "after" if stamp > end else None
        if slot:
            phases.setdefault((slot, row["src_ip"]), []).append((stamp, key))
    if len(phases) != 4:
        raise ValueError("缺少处置前后对照")
    # 优先使用最接近解除时刻的两组重访。
    matched = {
        pair: (max(items) if pair[0] == "during" else min(items))[1]
        for pair, items in phases.items()
    }
    expected = {
        ("during", source): 429, ("during", control): 200,
        ("after", source): 200, ("after", control): 200,
    }
    observed = {key: evidence[value]["status_code"] for key, value in matched.items()}
    passed = observed == expected and recovery["state"] == "restored" and receipt["post_check"]["passed"] is True
    seed = {
        **span, "case_id": "INV-STREAM-" + uuid4().hex[:18], "src_ip": source, "asset_id": asset,
        "run_mode": "evaluation", "evidence_log_ids": sorted(original | set(matched.values())),
        "alert_summary": (
            f"只读效果复核。来源 {source} 的限速起止时间为 {start.isoformat()} 至 {end.isoformat()}。"
            f"请按来源和目标资产地址查询原始访问及关联网络记录，并用 nginx_access 补查对照访客 {control}。"
            "请逐一核对所给编号的原始访问、限速中和解除后两位访客的首页响应。"
            "将核对过的编号全部列入 evidence_log_ids。在 unknown_items 中明确写出一个判断和依据："
            "EFFECT_OK（生效且恢复）、EFFECT_ADJUST（存在异常）或 EFFECT_UNKNOWN（证据不足）。"
            "复核已结束的处置，若无需追加干预，recommended_action 填 none。"
        ),
    }
    return seed, passed, set(evidence)


def review(record, control, config):
    seed, passed, known = prepare(record, control)
    response = watch.post_to_hengnao(seed, config)
    verdict = response.get("result") or {}
    expected = set(seed["evidence_log_ids"])
    checked = verify_triage(verdict, evidence_log_ids=list(known), case_id=seed["case_id"])
    verified = (
        response.get("status") == "sent" and checked.ok
        and verdict["victim_asset"] == seed["asset_id"] and verdict["attacker_ip"] == seed["src_ip"]
        and expected <= set(verdict["evidence_log_ids"])
        and stream_response.call_api("verify_results", {
            "case_id": seed["case_id"], "results": verdict,
        }).get("verified") is True
    )
    labels = set(re.findall(r"\bEFFECT_(?:OK|ADJUST|UNKNOWN)\b", verdict.get("unknown_items") or "", re.ASCII))
    conclusion = next(iter(labels)) if verified and len(labels) == 1 else "EFFECT_UNKNOWN"
    consistent = (
        conclusion == "EFFECT_OK" and passed and verdict["recommended_action"] == "none"
        and verdict["requires_human_approval"] is False
    )
    return {
        "case_id": seed["case_id"], "verified": consistent, "registry_verified": verified,
        "judgement": conclusion, "evidence_log_ids": sorted(verdict["evidence_log_ids"]) if verified else [],
        "status": "effective" if consistent else "manual_only",
        "error": response.get("error"), "platform_code": response.get("code"),
    }


def _run(directory, case, record, control, config):
    try:
        result = review(record, control, config)
    except Exception as exc:  # noqa: BLE001 - 复查失败不重发请求，不影响处置到期
        result = {"verified": False, "status": "manual_only", "error": type(exc).__name__}
    with queue.connect(directory) as db:
        db.execute("UPDATE effect_checks SET result=? WHERE case_id=?", (json.dumps(result), case))
    print(case, "effect", result["status"], flush=True)


def schedule(directory, workers, config):
    control = os.getenv("SECLOG_STREAM_CONTROL_IP")
    asset = os.getenv("SECLOG_STREAM_RESPONSE_ASSET")
    if not control or not asset:
        return None
    with queue.connect(directory) as db:
        jobs = db.execute(
            """SELECT case_id,result FROM investigations
               WHERE updated>=? AND json_extract(result,'$.disposition.status')='revoked'
               AND json_extract(result,'$.input.asset_id')=? AND json_extract(result,'$.disposition.action')='rate_limit'
               AND json_extract(result,'$.post_check.recovery.state') IN ('restored','denied','impact','insufficient')
               AND NOT EXISTS (SELECT 1 FROM effect_checks e WHERE e.case_id=investigations.case_id)
               ORDER BY updated""", (time.time() - 1800, asset),
        ).fetchall()
        for job in jobs:
            record = json.loads(job["result"])
            end = datetime.fromisoformat(record["post_check"]["recovery"]["ended_at"]).timestamp()
            if not 60 <= time.time() - end < 1800 or record.get("registry_verified") is not True:
                continue
            # 先持久登记，避免重启后对不确定是否已受理的请求重复计费。
            case = job["case_id"]
            if db.execute("INSERT OR IGNORE INTO effect_checks(case_id) VALUES(?)", (case,)).rowcount:
                break
        else:
            return None
    return workers.submit(_run, directory, case, record, control, config)
