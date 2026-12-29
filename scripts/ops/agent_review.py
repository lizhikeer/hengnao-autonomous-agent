"""按案件原始时段复核候选。独立回读日志，证据充分才提交，重复和待查项保留审核入口。"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

from scripts.ops import patrol_queue
from src.operations import case_feedback
from src.web_signals import audit_fact

# 经验只提供核对步骤。模型的摘要和外部请求内容均不能生成审核规则或处置指令。
GUIDES = {
    "home": (
        "公开首页的单次读取应如何排除扫描误报",
        "同源调查窗口只有一次公开首页 GET 200，未观察到身份、载荷或工具异常。",
        "只观察到公开首页读取，没有多路径探测或登录攻击证据。",
        "查全时段和日志来源，核对路径、响应、认证和载荷。单次读取不计为扫描，出现其他活动时另查。",
    ),
    "icon": (
        "单次读取网站图标不构成目录扫描",
        "同源窗口仅有一次 /favicon.ico GET 200，未见其他访问和异常特征。",
        "未发现多路径枚举或其他攻击证据，本次图标读取无需地址处置。",
        "核对完整窗口内的失败路径数、客户端特征与认证日志。若只有一条普通图标读取，记录未发现攻击。",
    ),
    "page-icon": (
        "首页与网站图标连续返回成功时核对访问范围",
        "同源窗口只有首页和图标的少量 GET 200，无认证失败、异常载荷或其他路径。",
        "这组请求符合公开页面及其图标的读取特征，未发现异常枚举。",
        "按接口去重核对访问范围，检查失败路径、异常载荷和其他服务记录。脱敏来源不能证明是同一访客。",
    ),
    "execution": (
        "应用拒绝授权后仍完成操作的越权判定",
        "同一请求的已验签应用回执同时记录拒绝授权、执行完成和成功响应。",
        "授权拒绝后仍执行，确认存在越权。回执本身不授权封禁地址。",
        "核对请求号、授权决定与执行结果。读取时排查响应内容，写入时核对事务并评估回滚范围。",
    ),
    "lab-scan": (
        "区分靶机多路径探测和同一失效页面重试",
        "隔离靶机同一来源短时访问五个不同测试路径，均返回 404。",
        "受控演练确认多路径探测。历史回执缺少完整的服务端口或期限依据，不复用限速动作。",
        "按请求路径去重并核对授权。自动限速前另查服务端口、会话、近期正常访问和有效期限。",
    ),
    "lab-mirror": (
        "网站与网络日志重复记录同一次路径探测时如何计数",
        "靶机五次不同路径的 404，同时有对应网络访问记录。",
        "确认受控多路径探测。网站与网络副本不能累计成两倍请求数。",
        "按来源、目标、请求方法、路径和时间逐项对照，用网站记录计数，网络记录只作旁证。",
    ),
}


def public_pattern(rows):
    if not 1 <= len(rows) <= 3:
        return None
    if any(row.get("log_source") != "nginx_access" or row.get("action_or_method") != "GET"
           or row.get("status_code") != 200 or type(row.get("bytes_out")) is not int
           or not 0 < row["bytes_out"] <= 65536 or any(row.get(k) for k in
               ("user", "session_id", "payload_summary", "user_agent", "capture_id")) for row in rows):
        return None
    paths = {row.get("uri_or_target") for row in rows}
    if paths == {"/", "/favicon.ico"}:
        return "page-icon"
    if len(rows) == 1 and rows[0].get("dest_port"):
        return {"/": "home", "/favicon.ico": "icon"}.get(rows[0].get("uri_or_target"))
    return None


def applicable(card, seed, rows):
    """自动审核的正常访问经验只供相同形态的抽查使用，不能影响已触发攻击告警的调查。"""
    if not card["card_id"].startswith("MEM-AGENT-"):
        return False
    start, end = (datetime.fromisoformat(seed[k]) for k in ("time_start", "time_end"))
    scoped = [r for r in rows if r.get("asset_id") == seed["asset_id"] and r.get("src_ip") == seed["src_ip"]
              and start <= datetime.fromisoformat(r["timestamp"]) < end]
    if card["card_id"].startswith("MEM-AGENT-execution-"):
        return any(audit_fact(r) == "denied_completed" for r in scoped)
    pattern = public_pattern(scoped)
    return bool(seed.get("patrol") and not seed.get("related_asset_count") and pattern
                and card["card_id"].startswith("MEM-AGENT-" + pattern + "-"))


def _lab(rows, snapshot):
    if not (snapshot["executed"] and snapshot["effect"] is True and snapshot["recovery"] == "restored"
            and snapshot["diagnosis"] == "Scan" and snapshot["executed_action"] == "rate_limit"
            and snapshot["malicious"] and snapshot["disposition"] == "revoked"):
        return None
    web = [r for r in rows if r["log_source"] == "nginx_access"]
    if (len(web) != 5 or any(r["status_code"] != 404 or r.get("action_or_method") != "GET"
                             or not re.fullmatch("/fictional/page-[0-9]+", r.get("uri_or_target") or "")
                             for r in web) or len({r["uri_or_target"] for r in web}) != 5):
        return None
    stamps = [datetime.fromisoformat(r["timestamp"]) for r in rows]
    if max(stamps) - min(stamps) > timedelta(seconds=30):
        return None
    if len(rows) == 5:
        return "lab-scan"
    mirror = [r for r in rows if r["log_source"] == "zeek_http"]
    if len(rows) == 15 and len(mirror) == 5 and sum(r["log_source"] == "zeek_conn" for r in rows) == 5 and all(
        any(m.get("uri_or_target") == r["uri_or_target"] and m.get("action_or_method") == "GET"
            and m.get("status_code") == 404 and abs((datetime.fromisoformat(m["timestamp"])
            - datetime.fromisoformat(r["timestamp"])).total_seconds()) <= 2 for m in mirror) for r in web
    ):
        return "lab-mirror"
    return None


def assess(record, snapshot, stored, window, host):
    """原始回执、触发记录和独立回查必须一致。截断、额外活动或身份冲突时不自动发布。"""
    seed, verdict = record["input"], record["result"]
    if (not host or not seed["case_id"] == record["case_id"] == verdict["case_id"] == snapshot["case_id"]
            or record.get("registry_verified") is not True or record.get("audit_exercise")
            or record.get("evidence_gap") or record.get("approval_id") or record.get("late_review")
            or snapshot.get("review_block") or snapshot.get("supplement") or snapshot.get("blocked_proposal")
            or seed.get("related_asset_count") or seed.get("network_support") or seed.get("profile_deviations")
            or seed.get("profile_only") or seed.get("dest_ip") not in (None, host)
            or verdict.get("attacker_ip") != seed["src_ip"] or verdict.get("victim_asset") != seed["asset_id"]
            or not 0 < len(window) <= 100 or len(window) != len(stored)):
        return None
    start, end = (datetime.fromisoformat(seed[k]) for k in ("time_start", "time_end"))
    if end > datetime.now(UTC) or not start < end:
        return None
    by_id = {r["log_id"]: r for r in window}
    if (len(by_id) != len(window) or len({r["trace_id"] for r in window}) != len(window)
            or set(by_id) != set(verdict["evidence_log_ids"]) or not set(seed["evidence_log_ids"]) <= set(by_id)
            or len(verdict["evidence_log_ids"]) != len(window)
            or any(r.get("src_ip") != seed["src_ip"] or r.get("asset_id") != seed["asset_id"]
                   or r.get("dest_ip") != host or not start <= datetime.fromisoformat(r["timestamp"]) < end
                   or not re.fullmatch("STREAM-[a-f0-9]{24}", r["trace_id"]) for r in window)):
        return None
    def facts(row):
        data = {k: v for k, v in row.items() if k not in {"raw_log", "source_file", "attack_stage_hint"}}
        # 历史网站日志可能没有抓包字段，回读时 ClickHouse 提供空串。有实际抓包编号时仍须逐字相同。
        if data.get("capture_id") in ("", None):
            data.pop("capture_id", None)
        return data

    if any(facts(by_id[r["log_id"]]) != facts(r) for r in stored):
        return None
    ip = ip_address(seed["src_ip"])
    if ip.is_loopback:
        return _lab(window, snapshot) if not record.get("error") else None
    if (snapshot["executed"] or record.get("action") or verdict["recommended_action"] != "none"
            or snapshot["disposition"] not in ("manual_only", "no_action")):
        return None
    if (not record.get("error") and snapshot["diagnosis"] == "Path_Traversal_Privilege"
            and snapshot["malicious"] and all(audit_fact(r) == "denied_completed" and
                json.loads(r["payload_summary"])["object_audit_v1"].get("exercise") is False for r in window)):
        return "execution"
    if (not ip.is_global or not seed.get("patrol") or record.get("local_alert")
            or record.get("audit_attempt_ids") or record.get("audit_violation_ids")):
        return None
    pattern = public_pattern(window)
    if (pattern and record.get("status") == "patrol_clear" and not record.get("error")
            and snapshot["diagnosis"] == "none" and not snapshot["malicious"] and not verdict["requires_human_approval"]):
        return pattern
    if (pattern == "icon" and snapshot["correction_only"] and record.get("error") == "unconfirmed_scan"
            and snapshot["diagnosis"] == "Scan" and snapshot["malicious"]):
        return pattern
    return None


def review(root, case, read_window, assets, *, apply=False):
    snapshot = case_feedback.inspect_case(root, case)
    folder = root / case
    record, stored = [json.loads((folder / f).read_text(encoding="utf-8")) for f in ("result.json", "evidence.json")]
    seed = record["input"]
    # 不沿用模型可能设置的目的地址筛选。核对同一来源在该资产上的全部访问。
    window = read_window({k: v for k, v in seed.items() if k != "dest_ip"})
    kind = assess(record, snapshot, stored, window, assets.get(seed["asset_id"]))
    if not kind:
        return "pending"
    title, condition, conclusion, step = GUIDES[kind]
    correction = snapshot["correction_only"]
    form = case_feedback.Feedback(
        snapshot=snapshot["snapshot"], decision="correct" if correction else "confirm",
        outcome="confirmed_attack" if kind.startswith("lab-") or kind == "execution" else "benign",
        category="Path_Traversal_Privilege" if kind == "execution" else "Scan",
        diagnosis="incorrect" if correction else "correct", evidence="correct",
        response="correct" if snapshot["executed"] else "not_applicable", title=title, condition=condition,
        conclusion=conclusion, next_step=step,
        error_reason="单条图标访问被误判为扫描，未发现支持路径枚举的其他记录。" if correction else "",
    )
    case_feedback.validate(snapshot, form)
    if not apply:
        return kind
    reviewer = f"agent:{kind}:{seed['asset_id']}:{form.decision}"
    return case_feedback._submit(root, case, form, reviewer, deduplicate=True)["state"]


def run(root, read_window, assets, *, apply=False, seen=None):
    """一次处理一批已结束的调查。异常按案隔离，保持原始调查和人工审核入口。"""
    # 常驻线程只看近期新案，历史全量由命令行主动复核。下游审核决定按案件持久化。
    since = time.time() - 7 * 86400 if seen is not None else 0
    with patrol_queue.connect(root) as db:
        tasks = db.execute("""SELECT case_id,updated FROM investigations
            WHERE updated>=? AND state IN ('needs_review','patrol_clear') AND case_id GLOB 'INV-STREAM-*'
            AND (json_extract(result,'$.candidate') IS NOT NULL OR json_extract(result,'$.correction_digest') IS NOT NULL)
            ORDER BY updated DESC""", (since,)).fetchall()
    if seen is not None:
        seen.intersection_update((k, stamp) for k, stamp in tasks)
    existing = case_feedback.statuses()
    totals = Counter()
    for case, updated in tasks:
        if case in existing or (seen is not None and ((case, updated) in seen or time.time() - updated < 1800)):
            continue
        try:
            state = review(root, case, read_window, assets, apply=apply)
            totals[state] += 1
            if seen is not None:
                seen.add((case, updated))
        except (ValueError, OSError, TypeError, KeyError, RuntimeError, sqlite3.Error):
            totals["unavailable"] += 1
        if seen is not None and sum(totals.values()) >= 8:
            break
    return dict(totals)


if __name__ == "__main__":
    from scripts.ops import stream_watch as watch

    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--apply", action="store_true", help="提交已核对的审核决定")
    args = cli.parse_args()
    env = watch.ch.load_env(watch.ROOT)
    print(json.dumps(run(watch.STATE, lambda seed: watch._recheck_window(
        lambda sql: watch.ch.ch_query(env, sql), seed), watch.stream_ingest.asset_registry(), apply=args.apply)))
