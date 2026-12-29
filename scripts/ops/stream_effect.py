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


class EffectGap(ValueError):
    """只向工作台返回固定的证据缺口，避免异常信息泄漏访问内容。"""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _paired_visits(evidence, source, control, receipt, start, end):
    """四条对照必须对应同一主机、方法和路径，优先复查存在异常的完整对照。"""
    action_id = receipt["action_id"]
    expected = {
        ("during", source): 429, ("during", control): 200,
        ("after", source): 200, ("after", control): 200,
    }
    groups = {}
    mismatch = False
    for key, row in evidence.items():
        path = row.get("uri_or_target")
        if row["log_source"] != "nginx_access" or row.get("action_or_method") != "GET" or not path:
            continue
        if not row.get("dest_ip") or row["src_ip"] not in {source, control}:
            continue
        stamp = datetime.fromisoformat(row["timestamp"])
        marker = row.get("payload_summary") or ""
        owner = marker == "action_id=" + action_id
        restricted = row["src_ip"] == source and row.get("status_code") == 429
        # 秒级时间无法区分先后，只有本单号对应的 429 可以证明执行当秒已限速。
        if stamp < start or stamp == end or (stamp == start and not (owner and restricted)):
            continue
        during = stamp < end
        if marker.startswith(("guard=", '{"object_audit_v1":')):
            continue
        if marker.startswith("action_id=") and not (owner and restricted and during):
            mismatch = True
            continue
        if during and restricted and not owner:
            mismatch = True
            continue
        slot = ("during" if during else "after", row["src_ip"])
        valid = row.get("status_code") == expected[slot]
        # 同一路径有相反响应时必须保留异常，不能只选恰好成功的一次。
        distance = abs((end - stamp).total_seconds())
        group = groups.setdefault((row["dest_ip"], row.get("dest_port"), path), {})
        group[slot] = min(group.get(slot, (True, float("inf"), "")), (valid, distance, key))
    complete = [g for g in groups.values() if g.keys() == expected.keys()]
    if not complete:
        if mismatch:
            raise EffectGap("effect_order_mismatch", "缺少与处置单相符的响应")
        raise EffectGap("effect_missing_pair", "缺少同一接口处置期间与解除后的目标及对照重访")
    matched = min(complete, key=lambda g: (all(item[0] for item in g.values()),
                                          sum(item[1] for item in g.values()), sorted(v[2] for v in g.values())))
    return {v[2] for v in matched.values()}, all(v[0] for v in matched.values()) and not mismatch


def prepare(record, control):
    """从源日志挑选处置前、处置中和解除后的对照，不把判定或响应码交给模型。"""
    receipt = record["disposition"]
    source = str(ip_address(receipt["target"]))
    control = str(ip_address(control))
    asset = record["input"]["asset_id"]
    if (source == control or source != record["input"]["src_ip"] or receipt["action"] != "rate_limit"
            or receipt.get("asset_id") != asset or not receipt.get("action_id") or receipt.get("status") != "revoked"):
        raise EffectGap("effect_scope_mismatch", "处置单、目标或资产不符")
    start = datetime.fromisoformat(receipt["executed_at"])
    recovery = receipt["post_check"]["recovery"]
    end = datetime.fromisoformat(recovery["ended_at"])
    if not start < end <= datetime.fromisoformat(receipt["expires_at"]):
        raise EffectGap("effect_scope_mismatch", "处置时间不符")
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
            raise EffectGap("effect_query_incomplete", "取证不完整")
        for row in rows:
            stamp = datetime.fromisoformat(row["timestamp"])
            if (row["asset_id"] != asset or row["src_ip"] != visitor or not first <= stamp <= last
                    or row["log_source"] not in {"nginx_access", "zeek_http", "zeek_conn"}):
                continue
            if row["log_id"] in evidence:
                raise EffectGap("effect_query_incomplete", "重复证据")
            evidence[row["log_id"]] = row

    original = set(record["input"]["evidence_log_ids"])
    if not original or not original <= evidence.keys() or any(evidence[i]["src_ip"] != source for i in original):
        raise EffectGap("effect_missing_original", "未找全原始证据")
    matched, observed = _paired_visits(evidence, source, control, receipt, start, end)
    passed = observed and recovery["state"] == "restored" and receipt["post_check"]["passed"] is True
    seed = {
        **span, "case_id": "INV-STREAM-" + uuid4().hex[:18], "src_ip": source, "asset_id": asset,
        "run_mode": "evaluation", "evidence_log_ids": sorted(original | matched),
        "alert_summary": (
            f"只读效果复核。来源 {source} 的限速起止时间为 {start.isoformat()} 至 {end.isoformat()}。"
            f"请按来源和目标资产地址查询原始访问及关联网络记录，并用 nginx_access 补查对照访客 {control}。"
            "请逐一核对所给编号的原始访问、限速中和解除后两位访客对同一接口的响应。"
            "将核对过的编号全部列入 evidence_log_ids。在 unknown_items 中明确写出一个判断和依据："
            "EFFECT_OK（生效且恢复）、EFFECT_ADJUST（存在异常）或 EFFECT_UNKNOWN（证据不足）。"
            "复核已结束的处置，若无需追加干预，recommended_action 填 none。"
        ),
    }
    return seed, passed, set(evidence)


def review(record, control, config):
    seed, passed, known = prepare(record, control)
    started = time.monotonic()
    response = watch.post_to_hengnao(seed, config)
    seconds = round(time.monotonic() - started, 3)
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
        "case_id": seed["case_id"], "verified": consistent, "registry_verified": verified, "seconds": seconds,
        "missing_count": len(expected - set(verdict.get("evidence_log_ids", []))),
        "outside_count": len(set(verdict.get("evidence_log_ids", [])) - known),
        "judgement": conclusion, "evidence_log_ids": sorted(verdict["evidence_log_ids"]) if verified else [],
        "status": "effective" if consistent else "manual_only",
        "error": response.get("error"), "platform_code": response.get("code"),
    }


def _run(directory, case, record, control, config):
    try:
        result = review(record, control, config)
    except EffectGap as exc:
        result = {"verified": False, "status": "manual_only", "error": exc.code}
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
