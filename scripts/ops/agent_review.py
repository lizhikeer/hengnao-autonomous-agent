"""按案件原始时段复核候选。独立回读日志，证据充分才提交，重复和待查项保留审核入口。"""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

from scripts.ops import (
    patrol_queue,
    stream_effect,
    stream_evidence,
    stream_investigation,
)
from src.operations import case_feedback, rate_evidence
from src.web_signals import audit_fact, confirmed_types

ATTEMPTS = {
    "sql": "SQL_Injection", "script": "XSS", "path": "Path_Traversal_Privilege",
    "upload": "Malicious_Upload", "ssh": "Brute_Force",
}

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
    "sql": (
        "含 SQL 注入特征的请求被拒后，如何排查数据库影响",
        "请求参数或正文存在 SQL 语句结构，网站对这些请求均返回拒绝或参数错误。",
        "确认 SQL 注入尝试。没有证据表明语句执行或数据泄露。",
        "按请求编号核对应用查询记录及数据库审计。若语句实际执行，核对读写对象、返回行数和事务结果。",
    ),
    "script": (
        "含脚本的请求被拒后，如何核查脚本是否进入页面",
        "采集记录确认请求包含脚本结构，网站均返回拒绝或参数错误。",
        "确认跨站脚本尝试。尚未发现脚本在浏览器执行的证据。",
        "核对响应中脚本是否按文本转义，再查内容写入、后续页面读取及浏览器执行报告。",
    ),
    "path": (
        "路径遍历请求被拒后，如何核查受限文件读取",
        "请求中存在访问受限路径的结构，网站均返回拒绝或参数错误。",
        "确认路径探测尝试。尚未证实受限文件已被读取。",
        "逐笔核对解析后的路径、有效权限、文件读取审计和实际响应内容，区分路径探测与文件泄露。",
    ),
    "upload": (
        "脚本上传请求被拒后，如何排查文件写入和执行",
        "上传请求包含服务端脚本特征，网站均返回拒绝或参数错误。",
        "确认可疑脚本上传尝试。文件保存与执行情况仍需分别核实。",
        "按文件标识核对存储写入及后续访问，再查服务进程记录。只有执行证据才能确认代码运行。",
    ),
    "ssh": (
        "SSH 集中认证失败后，如何核查账号是否被登录",
        "同一来源短时内多次访问同一 SSH 服务，失败记录达到爆破阈值，窗口内无成功记录。",
        "确认集中口令尝试。本次窗口未发现成功登录。",
        "按来源、主机、账号和时间匹配后续登录，核对认证方式和运维授权。发现异常会话时追查命令与权限变化。",
    ),
    "lab-recovery": (
        "多路径探测后的 429 是否来自本次限速",
        "靶机连续五个不同路径返回 404，后续 429 携带本次处置单号。",
        "独立复查确认限速期间对照访客仍可访问，解除后双方均恢复。历史日志缺少服务端口依据。",
        "核对处置单号和生效区间，在同一接口比较目标与对照访客的响应。限速产生的 429 不计为新探测。",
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


def _attempt(rows):
    """只复用单一服务的同类尝试，成功访问或混杂活动需要另查。"""
    if not rows or len({(r.get("dest_ip"), r.get("dest_port")) for r in rows}) != 1 or not rows[0].get("dest_ip"):
        return None
    # 系统认证日志可不带服务端口。脱敏地址或共享出口不能用于累计登录失败。
    if (not rate_evidence.protected_source(rows[0]["src_ip"]) and
            all(r["log_source"] == "auth_log" and r.get("uri_or_target") == "sshd"
                and r.get("action_or_method") == "login_failure" and r.get("user") for r in rows)):
        end = max(datetime.fromisoformat(r["timestamp"]) for r in rows)
        ids = rate_evidence.select(map(rate_evidence.event, rows), now=end, category="Brute_Force", for_response=False)
        return "ssh" if len(ids) == len(rows) else None
    if any(r["log_source"] != "nginx_access" or not r.get("dest_port") or r.get("status_code") not in (400, 403, 406, 422)
           or (r.get("payload_summary") or "").startswith(("guard=", "action_id=")) for r in rows):
        return None
    signals = [confirmed_types(r) for r in rows]
    return next((key for key, category in ATTEMPTS.items() if all(s == {category} for s in signals)), None)


def applicable(card, seed, rows):
    """按审核时绑定的资产和当前触发证据复用。正常访问经验只供抽查使用。"""
    reviewer = (card.get("reviewed_by") or "").split(":")
    if (len(reviewer) != 4 or reviewer[0] != "agent" or reviewer[2] != seed["asset_id"]
            or not card["card_id"].startswith("MEM-AGENT-" + reviewer[1] + "-")):
        return False
    start, end = (datetime.fromisoformat(seed[k]) for k in ("time_start", "time_end"))
    scoped = [r for r in rows if r.get("asset_id") == seed["asset_id"] and r.get("src_ip") == seed["src_ip"]
              and start <= datetime.fromisoformat(r["timestamp"]) < end]
    anchors = set(seed["evidence_log_ids"])
    if not anchors or not anchors <= {r["log_id"] for r in scoped}:
        return False
    if reviewer[1] == "execution":
        return any(r["log_id"] in anchors and audit_fact(r) == "denied_completed" for r in scoped)
    if reviewer[1] in ATTEMPTS:
        return not seed.get("related_asset_count") and _attempt(scoped) == reviewer[1]
    pattern = public_pattern(scoped)
    return bool(seed.get("patrol") and not seed.get("related_asset_count") and pattern == reviewer[1])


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


def _recovery(root, record, snapshot, window, host, read_window):
    """核对靶机先行限速。允许晚到的唯一一条恢复访问，另查对照来源及独立效果复核结果。"""
    seed, receipt, local = record["input"], record.get("action") or {}, record.get("local_review") or {}
    post = record.get("post_check") or {}
    control = os.getenv("SECLOG_STREAM_CONTROL_IP")
    source, asset = seed["src_ip"], seed["asset_id"]
    if (not control or control == source or not ip_address(control).is_loopback or not ip_address(source).is_loopback
            or asset != os.getenv("SECLOG_STREAM_RESPONSE_ASSET") or len(window) != 7
            or record.get("early_agreement") is not True or record.get("out_of_scope_count")
            or local.get("recommendation") != "rate_limit" or record["result"].get("recommended_action") != "rate_limit"
            or record["result"].get("requires_human_approval") is not False
            or local.get("verified") is not True or local.get("diagnosis") != "Scan" or local.get("retrieval") != "ok"
            or local.get("evidence_gap") or local.get("failures") or not local.get("case_id")
            or local["case_id"] != receipt.get("local_case_id") or local["case_id"] == seed["case_id"]
            or receipt != record.get("disposition") or receipt.get("post_check") != post
            or any(type(post.get(k)) is not int or post[k] != 1 for k in ("blocked", "control_ok"))
            or receipt.get("target") != source or receipt.get("asset_id") != asset
            or not re.fullmatch(r"ACT-[0-9]{14}-[a-f0-9]{16}", receipt.get("action_id") or "")
            or snapshot.get("rate_history") or snapshot.get("paired_recovery")):
        return False
    with patrol_queue.connect(root) as db:
        row = db.execute("""SELECT e.result FROM effect_checks e JOIN investigations i USING(case_id)
            WHERE e.case_id=? AND i.action_id=?""", (seed["case_id"], receipt["action_id"])).fetchone()
    check = json.loads(row[0]) if row and row[0] else {}
    if (check.get("status") != "effective" or check.get("verified") is not True or check.get("error")
            or check.get("registry_verified") is not True or check.get("judgement") != "EFFECT_OK"
            or not check.get("case_id") or check["case_id"] in (seed["case_id"], local["case_id"])
            or check.get("missing_count") != 0 or check.get("outside_count") != 0):
        return False
    probes = [r for r in window if r.get("status_code") == 404]
    ids = {r["log_id"] for r in probes}
    start = datetime.fromisoformat(receipt["executed_at"])
    end = datetime.fromisoformat(post["recovery"]["ended_at"])
    if (_lab(probes, snapshot) != "lab-scan" or ids != set(seed["evidence_log_ids"])
            or ids != set(local["evidence_log_ids"]) or any(datetime.fromisoformat(r["timestamp"]) >= start for r in probes)
            or not start < end == datetime.fromisoformat(receipt["expires_at"])):
        return False
    controls = read_window({**seed, "src_ip": control, "dest_ip": None})
    rows = window + controls
    evidence = {r["log_id"]: r for r in rows}
    if (len(controls) != 2 or len(evidence) != 9 or len({r["trace_id"] for r in rows}) != 9
            or len({r.get("dest_port") for r in rows}) != 1 or len(check["evidence_log_ids"]) != 9
            or set(check["evidence_log_ids"]) != evidence.keys()
            or any(r["src_ip"] != control for r in controls) or any(r["src_ip"] != source for r in window)):
        return False
    for r in rows:
        if (r["asset_id"] != asset or r["dest_ip"] != host or not re.fullmatch("STREAM-[a-f0-9]{24}", r["trace_id"])
                or not datetime.fromisoformat(seed["time_start"]) <= datetime.fromisoformat(r["timestamp"])
                < datetime.fromisoformat(seed["time_end"]) or r.get("user") or r.get("session_id")
                or (r["status_code"] != 429 and r.get("payload_summary"))):
            return False
    try:
        matched, passed = stream_effect._paired_visits(evidence, source, control, receipt, start, end)
    except stream_effect.EffectGap:
        return False
    if not passed or matched != evidence.keys() - ids:
        return False
    # 旧单据没有服务端口及处置期限字段，只核对两次重访的响应与时间，不从中推断限速时长。
    for role, visitor in (("target", source), ("control", control)):
        visit = post["recovery"].get(role) or {}
        if visit.get("status") != 200 or not visit.get("at"):
            return False
        stamp = datetime.fromisoformat(visit["at"])
        if not end < stamp <= end + timedelta(minutes=5) or not any(
            r["src_ip"] == visitor and datetime.fromisoformat(r["timestamp"]) == stamp for r in rows
        ):
            return False
    return True


def assess(record, snapshot, stored, window, host, *, recovery=None):
    """原始回执、触发记录和独立回查必须一致。截断、额外活动或身份冲突时不自动发布。"""
    seed, verdict = record["input"], record["result"]
    if (not host or not seed["case_id"] == record["case_id"] == verdict["case_id"] == snapshot["case_id"]
            or record.get("registry_verified") is not True or record.get("audit_exercise")
            or record.get("evidence_gap") or record.get("approval_id") or record.get("late_review")
            or snapshot.get("review_block") or snapshot.get("supplement") or snapshot.get("blocked_proposal")
            or seed.get("related_asset_count") or seed.get("network_support") or seed.get("profile_deviations")
            or seed.get("profile_only") or seed.get("dest_ip") not in (None, host)
            or verdict.get("attacker_ip") != seed["src_ip"] or verdict.get("victim_asset") != seed["asset_id"]
            or not 0 < len(window) <= 100):
        return None
    # 只有复核成功的对照实验可补入解除后的访问。原调查仍须逐条引用五次探测及当时的 429。
    paired = len(window) != len(stored)
    if paired:
        if not recovery or len(stored) != 6 or not recovery():
            return None
        window = [r for r in window if r["status_code"] in (404, 429)]
    start, end = (datetime.fromisoformat(seed[k]) for k in ("time_start", "time_end"))
    if end > datetime.now(UTC) or not start < end:
        return None
    by_id = {r["log_id"]: r for r in window}
    if (len(by_id) != len(window) or len({r["trace_id"] for r in window}) != len(window)
            or len(stored) != len(window) or {r["log_id"] for r in stored} != by_id.keys()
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
        if paired:
            return "lab-recovery" if not record.get("error") else None
        return _lab(window, snapshot) if not record.get("error") else None
    if (snapshot["executed"] or record.get("action") or verdict["recommended_action"] != "none"
            or snapshot["disposition"] not in ("manual_only", "no_action")):
        return None
    if (not record.get("error") and snapshot["diagnosis"] == "Path_Traversal_Privilege"
            and snapshot["malicious"] and all(audit_fact(r) == "denied_completed" and
                json.loads(r["payload_summary"])["object_audit_v1"].get("exercise") is False for r in window)):
        return "execution"
    if (ip.is_global and snapshot["malicious"] and not snapshot["correction_only"] and not record.get("error")
            and not verdict["requires_human_approval"] and not record.get("link_signals")
            and not record.get("out_of_scope_count") and not seed.get("ssh_cadence") and not seed.get("patrol")):
        kind = _attempt(window)
        if kind and ATTEMPTS[kind] == snapshot["diagnosis"] == record.get("diagnosis"):
            local = record.get("local_review")
            alert = stream_investigation.current_alert(seed, local, window)
            if (alert and alert["diagnosis"] == snapshot["diagnosis"] and set(alert["log_ids"]) == set(by_id)
                    and not local.get("authorized_scan_ids") and not local.get("original_recommendation")
                    and local.get("recommendation") == "none"):
                triggers = [by_id[key] for key in seed["evidence_log_ids"]]
                conflict, timeline = stream_evidence.review(verdict, window, seed=seed, local=local, triggers=triggers)
                if not conflict and not timeline["omitted"] and len(timeline["stages"]) == 1:
                    return kind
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
    host = assets.get(seed["asset_id"])
    kind = assess(record, snapshot, stored, window, host, recovery=lambda: _recovery(
        root, record, snapshot, window, host, read_window,
    ))
    if not kind:
        return "pending"
    title, condition, conclusion, step = GUIDES[kind]
    correction = snapshot["correction_only"]
    form = case_feedback.Feedback(
        snapshot=snapshot["snapshot"], decision="correct" if correction else "confirm",
        outcome="confirmed_attack" if kind in ATTEMPTS or kind.startswith("lab-") or kind == "execution" else "benign",
        category=ATTEMPTS.get(kind, "Path_Traversal_Privilege" if kind == "execution" else "Scan"),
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
