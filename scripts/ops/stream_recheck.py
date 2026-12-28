"""恒脑超时或引用越界后独立取证一次。只更新复核记录，不申请处置或写入案例。"""

from __future__ import annotations

import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import timedelta
from ipaddress import ip_address
from uuid import uuid4

import yaml

from scripts.ops import (
    hengnao_transport,
    stream_evidence,
    stream_investigation,
    stream_response,
)
from scripts.ops import patrol_queue as queue
from scripts.ops import realtime_watch_trigger as watch
from scripts.ops.stream_ingest import asset_registry
from src.ai_engine.behavior_rules import parse_ts
from src.ai_engine.verify import verify_triage
from src.operations import web_evidence
from src.web_signals import probe_subject

# 与常驻调查的两个名额一一对应。等待原连接期间仍占用原名额，不额外并发提交。
_receivers = ThreadPoolExecutor(max_workers=2, thread_name_prefix="patrol-receive")
# 正常采集窗口为半小时。服务恢复后可回读一天内已获本地核验的原始触发记录。
LIVE_WINDOW = 30 * 60
RECOVERY_WINDOW = 24 * 3600
REVIEW_INTERVAL = 5 * 60


class PlatformBackoff:
    """由调度主线程维护。连续故障时只延后新的平台调用，恢复检测复用下一件正常任务。"""

    def __init__(self):
        self.failures = {}
        self.until = None
        self.probe = None
        self.delay = 30

    def waiting(self):
        return self.probe is not None or (self.until is not None and time.monotonic() < self.until)

    def started(self, case):
        if self.until is not None:
            self.probe = case

    def require_trial(self):
        """入口恢复只说明回访可达。先放行一个真实调查，不缩短已有的平台退避。"""
        if self.until is None:
            self.until = time.monotonic()

    def observe(self, case, record):
        # 同时已有请求在途时，迟到的旧结果不能再次延长等待或抢先宣布恢复。
        if self.until is not None and self.probe != case:
            return
        late = record.get("late_review") or {}
        verified = record.get("registry_verified") or late.get("verified")
        category = record.get("platform_category")
        balance_error = category == "provider_balance"
        unavailable = not verified and (
            balance_error or (record.get("platform_code") == -504 and category not in {"evidence_scope", "workflow_code"})
            or record.get("http_status") in {502, 503, 504}
            or record.get("error") in {"TimeoutError", "URLError"}
        )
        if verified or (not unavailable and self.probe is None):
            if self.probe is not None:
                print("platform_backoff_end", case, flush=True)
            self.failures.clear()
            self.probe = self.until = None
            self.delay = 30
            return
        now = time.monotonic()
        # 两个接收线程都等满首查和迟到窗口需要 330 秒，超过失败统计窗口。
        # 两案均耗尽接收时间就暂停调度，避免第三案结束时前两次失败已经过期。
        if self.probe is None:
            self.failures = {key: item for key, item in self.failures.items() if now - item[0] <= 300}
            expired = record.get("error") == "TimeoutError" and late.get("error") == "late_expired"
            self.failures[case] = (now, expired)
        exhausted = sum(expired for _, expired in self.failures.values()) >= 2
        # 试送遇到拒收、无效回执或另一轮服务故障时，等下一件通过核验后才恢复并发。
        # 明确的余额错误无法靠连续重发解决，首次即采用最长间隔，继续保留本地告警。
        if balance_error:
            self.delay = 120
        if balance_error or self.probe is not None or exhausted or len(self.failures) >= 3:
            self.probe = None
            self.until = now + self.delay
            print("platform_backoff", case, self.delay, flush=True)
            self.delay = min(120, self.delay * 2)


def receive(request, config, directory, attempt, started):
    """240 秒时在工作台登记超时。仅原连接可继续接收，返回实际耗时和是否迟到。"""
    deadline = started + watch.INVESTIGATION_TIMEOUT_SECONDS
    end = deadline + watch.LATE_RECEIVE_SECONDS
    timing = hengnao_transport.TransferTiming()

    def send():
        if time.monotonic() >= deadline:
            return {"status": "failed", "error": "TimeoutError"}, time.monotonic()
        with timing.measure():
            response = watch.post_to_hengnao(request, config, receive_late=True, send_by=deadline)
        return response, time.monotonic()

    future = _receivers.submit(send)
    if not wait([future], timeout=max(0, deadline - time.monotonic())).done:
        with queue.connect(directory) as db:
            db.execute(
                """UPDATE investigations SET updated=?,result=json_set(result,
                    '$.phase','receiving_late','$.error','TimeoutError','$.model_wait_seconds',?,'$.transport',json(?))
                   WHERE case_id=? AND state='investigating' AND json_extract(result,'$.phase')='running'
                    AND json_extract(result,'$.attempts')=?""",
                (time.time(), watch.INVESTIGATION_TIMEOUT_SECONDS, json.dumps(timing.report()), request["case_id"], attempt),
            )
        # HTTP 库的读超时按单次读取计时，另用单调时钟限制整次等待，避免零星数据拖住队列。
        if not wait([future], timeout=max(0, end - time.monotonic())).done:
            future.cancel()
            return {"status": "failed", "error": "late_expired", "transport": timing.report()}, end - started, True
    try:
        reply, finished = future.result()
    except Exception as exc:  # noqa: BLE001 - 在原请求上记录异常类型，不能重新提交
        reply, finished = {"status": "failed", "error": type(exc).__name__}, time.monotonic()
    if finished > end:
        reply = {"status": "failed", "error": "late_expired"}
    if details := timing.report():
        reply = {**reply, "transport": details}
    return reply, finished - started, finished >= deadline


def late_scope(seed, result, rows, host):
    """只允许同案已登记的业务主机对照记录。对照不参与主体归属、诊断或处置。"""
    cited = set(result["evidence_log_ids"])
    triggers = set(seed["evidence_log_ids"])
    source = seed["src_ip"]
    context = []
    peer = False
    for row in rows:
        if row["log_id"] not in cited:
            continue
        if row["asset_id"] != seed["asset_id"]:
            return "asset_mismatch", []
        if seed.get("dest_ip") and row.get("dest_ip") != seed["dest_ip"]:
            return "late_source_mismatch", []
        if row.get("src_ip") != source:
            if (seed.get("subject_only") or seed.get("patrol") or row["log_id"] in triggers or not host
                    or host not in (row.get("src_ip"), row.get("dest_ip"))
                    or (row.get("payload_summary") or "").startswith('{"object_audit_v1":')):
                return "late_source_mismatch", []
            context.append(row["log_id"])
        elif row.get("dest_ip") == result["attacker_ip"] and row["log_source"] in {"zeek_conn", "zeek_http"}:
            peer = True
    if result["attacker_ip"] != source and not (peer and result["attack_type"].split("_After_")[0] == "C2_Exfiltration"):
        return "late_source_mismatch", []
    return None, sorted(context)


def prepare(original, rows):
    """只复用初查范围内、可按通信双方归属的证据。原始模型输出不能成为复核输入。"""
    seed = original["input"]
    if (not re.fullmatch("INV-STREAM-[a-f0-9]{18}", seed["case_id"]) or seed["case_id"] != original["case_id"]
            or seed["run_mode"] != "evaluation" or seed["asset_id"] in ("", "unknown")):
        return None
    # 已被校验或代码节点拒收的结果没有可用引用。补查与空回执一样从原始来源重新取证。
    rejected = (original.get("platform_code") == -504 and original.get("error") == "platform_rejected"
                and original.get("platform_category") in {"evidence_scope", "workflow_code"})
    expired = original.get("error") == "window_elapsed"
    prepared = _focused_request(seed, rows, empty=expired or rejected or original.get("evidence_gap") == "empty_platform_result")
    if expired and prepared:
        prepared[0]["alert_summary"] += "本次仅复核断网期间的历史记录。区分当时的异常与当前状态，动作填 none。"
    return prepared


def _focused_request(seed, rows, *, empty):
    """从原始证据重新生成只读请求，避免将空回执的占位资产、来源带入补查。"""
    start, end = (parse_ts(seed[k]) for k in ("time_start", "time_end"))
    if not start or not end or start >= end:
        return None
    scope = [
        r for r in rows if r["src_ip"] == seed["src_ip"] and r["asset_id"] == seed["asset_id"]
        and (not seed.get("dest_ip") or seed["dest_ip"] == r.get("dest_ip"))
        and start <= parse_ts(r["timestamp"]) < end
    ]
    ids = {r["log_id"] for r in scope}
    required = set(seed["evidence_log_ids"])
    if not required or not required <= ids or len(ids) != len(scope) or len(ids) > 100:
        return None
    stamps = [parse_ts(r["timestamp"]) for r in scope]
    request = {
        "case_id": "INV-STREAM-" + uuid4().hex[:18], "run_mode": "evaluation",
        "asset_id": seed["asset_id"], "src_ip": seed["src_ip"],
        "time_start": max(start, min(stamps) - timedelta(seconds=1)).isoformat(),
        "time_end": min(end, max(stamps) + timedelta(seconds=1)).isoformat(),
        "evidence_log_ids": sorted(required),
        "alert_summary": (
            "仅核查本案指定的来源和资产。查询携带 case_id、src_ip、给定时间窗及已有 dest_ip，limit=100，"
            "核对实际日志和授权，避免重复查询。先区分尝试与已证实的影响，其他来源不计入本案。"
            "证据不足时给出缺口和人工复核建议。最多四次工具调用，摘要限两句。"
        ),
    }
    targets = {r.get("dest_ip") for r in scope}
    if seed.get("subject_only") or empty:
        request["subject_only"] = True
    if empty:
        request["alert_summary"] += (
            "核对本来源所有触发记录，再用 get_context 传本案 asset_id 和触发时刻 at_time 核实资产。"
            "返回一份完整的结构化结果。victim_asset 沿用本案资产，evidence_log_ids 仅引用本次查回的编号。"
        )
        if seed.get("patrol"):
            request["patrol"] = True
    if any(stream_evidence.audit_fact(r) for r in scope):
        request["alert_summary"] += stream_evidence.AUDIT_PROMPT
    if len(targets) == 1 and None not in targets:
        target = targets.pop()
        request["dest_ip"] = target if target == seed["asset_id"] else str(ip_address(target))
    return request, scope


def focus_audit(seed, rows):
    """纯审计调查首轮只查已观察到的事件时段，混有其他日志时保留完整上下文。"""
    if seed.get("related_asset_count") or seed.get("profile_deviations"):
        return
    sources = [r for r in rows if r.get("asset_id") == seed["asset_id"] and r.get("src_ip") == seed["src_ip"]]
    if not sources or not all(stream_evidence.audit_fact(r) for r in sources):
        return
    prepared = prepare({"case_id": seed["case_id"], "input": seed}, sources)
    if not prepared:
        return
    request, selected = prepared
    if len(selected) != len(sources) or not request.get("dest_ip"):
        return
    # 沿用原任务编号、抽查标记和证据清单。额外复查仍须独立编号。
    for key in ("time_start", "time_end", "dest_ip", "alert_summary"):
        seed[key] = request[key]


def empty_category(result):
    """只保留恒脑结构化节点的已知拒收原因，避免将未知响应写入工作台。"""
    reason = result.get("unknown_items")
    if reason == "未能解析唯一完整的结构化调查结果。":
        return "ambiguous_output"
    if reason == "本案未取得可引用的日志证据。":
        return "empty_citations"
    return None


def _observations(request, scope, cited):
    """仅从本次引用与原触发记录的交集重建行为。其他记录只用于排除关联冲突。"""
    ids = set(request["evidence_log_ids"]).intersection(cited)
    if not ids:
        return None
    asset, source = request["asset_id"], request["src_ip"]
    try:
        host = asset_registry().get(asset)
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError):
        # 台账不可用时保留常规补查，不能根据地址外观猜测主机角色。
        return None
    start, end = (parse_ts(request.get(k)) for k in ("time_start", "time_end"))
    rows = [row for row in scope if row.get("log_id") in ids]
    live = request["case_id"].startswith("INV-STREAM-")
    if (not host or not start or not end or len(rows) != len(ids) or {r["log_id"] for r in rows} != ids
            or any(r.get("src_ip") != source or r.get("asset_id") != asset
                   or (live and not re.fullmatch(r"STREAM-[0-9a-f]{24}", str(r.get("trace_id") or "")))
                   or (request.get("dest_ip") and r.get("dest_ip") != request["dest_ip"])
                   or not (stamp := parse_ts(r.get("timestamp"))) or not start <= stamp < end for r in rows)):
        return None
    if source == host:
        groups = stream_evidence.dns_channels(rows, context=scope)
        if len(groups) != 1:
            return None
        group, = groups
        return {"kind": "dns_pattern", "distinct": group["distinct"], "interval": group["interval"],
                "connections": group["connections"], "paired": len(group["session_pairs"]),
                "log_ids": sorted(set(group["query_ids"] + group["flow_ids"]))}

    # 两条独立引用都能对应同一来源和端口时，只展示登录结果，不推断是否获准。
    if live and len(scope) == len(rows) == len(request["evidence_log_ids"]) == 2:
        pair = {r["log_source"]: r for r in rows}
        login, flow = pair.get("auth_log"), pair.get("zeek_conn")
        if (login and flow and login.get("action_or_method") in {"login_success", "login_failure"}
                and login.get("uri_or_target") == "sshd" and login.get("user")
                and login.get("dest_ip") == flow.get("dest_ip") == host
                and login.get("dest_port") in (None, 22) and flow.get("dest_port") == 22
                and str(flow.get("action_or_method")).lower() == "tcp"
                and type(login.get("src_port")) is int and 0 < login["src_port"] <= 65535
                and login["src_port"] == flow.get("src_port")
                and (origin := stream_evidence.ssh_origin(login)) and origin == stream_evidence.ssh_origin(flow)
                and 0 <= (parse_ts(login["timestamp"]) - parse_ts(flow["timestamp"])).total_seconds() <= 10):
            return {"kind": "ssh_pair", "result": login["action_or_method"],
                    "log_ids": [flow["log_id"], login["log_id"]]}

    # 网站响应能证明请求到达，执行结果和数据影响需由独立证据核实。
    signals = {}
    for row in rows:
        port = row.get("dest_port")
        code = row.get("status_code")
        if (row.get("log_source") != "nginx_access" or row.get("dest_ip") != host
                or type(port) is not int or not 1 <= port <= 65535 or type(code) is not int or not 200 <= code < 300
                or stream_evidence.audit_fact(row) or not (visitor := probe_subject(row))):
            continue
        for kind in stream_evidence.WEB_TYPES:
            if web_evidence.supports_request(row, kind):
                signals.setdefault((visitor, kind), []).append(row["log_id"])
    if len(signals) == 1:
        ((_, kind), keys), = signals.items()
        facts = {"kind": "web_request", "category": kind, "log_ids": sorted(keys)}
        # 以每一条已引用请求的发生时间核对台账。时段重合不等于操作获得授权。
        if windows := stream_response.scan_windows(request):
            try:
                facts["in_scan_window"] = sum(
                    any(stream_response.window_matches(w, row["timestamp"]) for w in windows)
                    for row in rows if row["log_id"] in keys
                )
            except (ValueError, TypeError, OverflowError):
                facts["in_scan_window"] = None
        return facts
    return None


def _review_note(request, scope):
    # 授权按实际请求时刻核对。窗口外扫描也要先读台账，不能只按地址白名单判断。
    if stream_response.scan_windows(request):
        ids = set(request["evidence_log_ids"])
        triggers = [r for r in scope if r["log_id"] in ids]
        if (triggers and len(triggers) == len(ids) == len(request["evidence_log_ids"])
                and {r["log_id"] for r in triggers} == ids
                and all(r.get("src_ip") == request["src_ip"] and r.get("asset_id") == request["asset_id"]
                        and r.get("log_source") in {"nginx_access", "zeek_http", "zeek_conn"} for r in scope)
                and any(r.get("log_source") in {"nginx_access", "zeek_http"} for r in triggers)):
            note = stream_response._window_note(request, triggers, scope)
            if note:
                return "本来源有登记的扫描计划。" + note + "仅复核，动作填 none。"
    facts = _observations(request, scope, request["evidence_log_ids"])
    if not facts:
        return ""
    if facts["kind"] == "ssh_pair":
        return (
            "本次只读核对 SSH 连接和登录结果。来源已按网段脱敏，核对资产、来源代号、客户端端口和时间。"
            "本次触发编号对应一条 SSH 服务端认证和一条网络记录。请先按本案时间窗查询 all。"
            "两条记录已同批返回时，无需按日志类型重复查询，缺项再补查。"
            "查回后从结果逐字复制两个 log_id。若两条均已核实，引用集合应与输入的 evidence_log_ids 完全相同。"
            "引用不包含用户代号、来源代号、历史或知识卡编号。动作填 none。"
        )
    if facts["kind"] == "dns_pattern":
        count = len(request["evidence_log_ids"])
        coverage = (f"逐条核对并按时间引用全部 {count} 条触发记录。" if count <= 20
                    else "按时间引用足以重建周期的查询和对应连接。")
        return (
            "区分发起查询的主机和解析器。核对 zeek_dns 中 TXT 名称变化、查询间隔和 zeek_conn 的会话。"
            + coverage + "说明周期通信与业务用途，区分可疑行为和已证实的外传。动作填 none。"
        )
    if "in_scan_window" in facts:
        return (
            "本来源有登记的扫描计划。按触发记录的时间核查来源、资产、窗口和允许的操作，"
            "将超出授权范围的请求单独判断。仅复核，动作填 none。"
        )
    return (
        f"本次触发中有 {len(facts['log_ids'])} 条网站请求带有明确的异常结构并收到成功响应。"
        "核对请求内容和授权，逐条引用编号。若确认攻击尝试，按尝试类型填写 attack_type，"
        "把执行结果及影响中尚待核实的部分写入 unknown_items。仅复核，动作填 none。"
    )


def _verify_review(request, scope, result):
    """补查只信任本案的触发记录与独立登记。返回固定的拒收原因，不记录未经核验的模型原文。"""
    case = request["case_id"]
    if not isinstance(result, dict):
        return "invalid_verdict"
    if result.get("case_id") != case:
        return "case_mismatch"
    ids = result.get("evidence_log_ids")
    if (ids == [] and result.get("attack_type") == "insufficient_evidence"
            and result.get("victim_asset") == result.get("attacker_ip") == "unknown"):
        return empty_category(result) or "empty_platform_result"
    if result.get("victim_asset") != request["asset_id"]:
        return "asset_mismatch"
    known = [row["log_id"] for row in scope]
    if len(set(known)) != len(known):
        return "duplicate_snapshot"
    if not isinstance(ids, list) or not all(isinstance(key, str) for key in ids):
        return "invalid_verdict"
    if not set(ids) <= set(known):
        return "outside_snapshot"
    if not set(request["evidence_log_ids"]).intersection(ids):
        return "missing_trigger"
    if len(scope) == 2 and len(set(ids)) == 1:
        required = _observations(request, scope, request["evidence_log_ids"])
        if required and required["kind"] == "ssh_pair":
            return "incomplete_ssh_pair"
    if not verify_triage(result, case_id=case, evidence_log_ids=known).ok:
        return "invalid_verdict"
    if result["attacker_ip"] != request["src_ip"] and not (
        result["attack_type"].split("_After_")[0] == "C2_Exfiltration"
        and result["attacker_ip"] == request.get("dest_ip")
    ):
        return "recheck_source_mismatch"
    if stream_response.call_api("verify_results", {"case_id": case, "results": result}).get("verified") is not True:
        return "unregistered"
    return None


def review(request, scope, config, *, scan_context=None):
    started = time.monotonic()
    if note := _review_note(request, scope):
        request = {**request, "alert_summary": request.get("alert_summary", "") + note}
    reply = watch.post_to_hengnao(request, config)
    result = reply.get("result") or {}
    case = request["case_id"]
    sent = reply.get("status") == "sent"
    gap = _verify_review(request, scope, result) if sent else None
    verified = sent and not gap
    conflict = None
    authorized = False
    if verified:
        conflict = stream_evidence.review(result, scope, patrol=True, seed=request)[0]
        if scan_context and conflict in {None, "unexplained_activity"}:
            original, local = scan_context
            issue, timeline = stream_evidence.review(result, scope, patrol=True, seed=request, local=local)
            if result["attack_type"] == "none":
                authorized = not issue and stream_investigation.confirmed_scan(
                    request, result, local, scope, timeline, original_seed=original,
                )
                conflict = None if authorized else issue or "incomplete_scan_authorization"
            elif (issue == "authorized_scan_conflict"
                  and stream_investigation.verified_scan_scope(request, local, scope, timeline, original_seed=original)):
                # 已核实的扫描授权与模型告警相冲突时保留双方依据，不能直接判为正常。
                conflict = issue
    reason = gap if gap in {"ambiguous_output", "empty_citations"} else None
    report = {
        "case_id": case, "seconds": round(time.monotonic() - started, 3), "verified": verified,
        "status": "verified" if verified and not conflict else "manual_only",
        "error": conflict or reply.get("error") or reason or (None if verified else "invalid_evidence"),
        "diagnosis": result["attack_type"] if verified and not conflict else None,
        "evidence_log_ids": result["evidence_log_ids"] if verified else [],
    }
    if gap and not reason:
        report["evidence_gap"] = gap
    if authorized:
        report["authorized_scan"] = True
    if verified and (facts := _observations(request, scope, result["evidence_log_ids"])):
        report["observations"] = facts
    if verified and conflict:
        # 保留独立复核不采纳的原判类型，不写入原调查或处置链路。
        report["model_diagnosis"] = result["attack_type"]
    return report


def _local_facts(request, scope):
    """从原触发日志提取可复核的行为，不采用模型返回的编号、分类或处置建议。"""
    ids = set(request["evidence_log_ids"])
    selected = [r for r in scope if r["log_id"] in ids]
    if (not ids or len(ids) != len(request["evidence_log_ids"]) or len(selected) != len(ids)
            or {r["log_id"] for r in selected} != ids or any(stream_evidence.is_audit_exercise(r) for r in scope)):
        return None
    if facts := _observations(request, scope, ids):
        return facts
    # 以认证服务记录为准，连接只证明同一端点在对应时间尝试建立会话。
    if all(r["log_source"] in {"auth_log", "zeek_conn"} for r in selected):
        trails = stream_evidence.authentication_trails(selected, asset_registry(), context=scope)
        if len(trails) == 1:
            trail, = trails
            keys = trail["failure_ids"] + trail["flow_ids"]
            if (trail["source"] == request["src_ip"] and trail["asset"] == request["asset_id"]
                    and set(keys) == ids and len(keys) == len(ids)):
                return {"kind": "login_failures", "log_ids": keys, "accounts": trail["users"],
                        "pairs": len(trail["failure_ids"])}
    return None


def _readback_facts(request, scope, read_window):
    """仅补查未通过时按原范围回读一次。多出、缺少或变更记录都要重新核实。"""
    if (not read_window or not re.fullmatch(r"INV-STREAM-[a-f0-9]{18}", request["case_id"])
            or not 1 <= len(scope) <= 100 or len({r["log_id"] for r in scope}) != len(scope)):
        return None
    facts = _local_facts(request, scope)
    if not facts:
        return None
    reread = _checked_history(request, scope, read_window)
    if reread and len(reread) == len(scope) and _local_facts(request, reread) == facts:
        return facts
    return None


def _run(directory, parent, request, scope, config, *, scan_context=None, read_window=None):
    try:
        options = {"scan_context": scan_context} if scan_context else {}
        result = review(request, scope, config, **options)
    except Exception as exc:  # noqa: BLE001 - 记录异常类型，避免故障触发下一轮重复提交
        result = {"case_id": request["case_id"], "status": "manual_only", "error": type(exc).__name__,
                  "verified": False, "diagnosis": None, "evidence_log_ids": []}
    if (result.get("status") == "manual_only" and result.get("verified") is False
            and result.get("case_id") == request["case_id"] != parent):
        try:
            if facts := _readback_facts(request, scope, read_window):
                result["local_observations"] = facts
        except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OverflowError, yaml.YAMLError):
            result["readback_error"] = True
    result["finished"] = time.time()
    with queue.connect(directory) as db:
        db.execute("UPDATE timeout_reviews SET result=? WHERE case_id=? AND review_id=? AND result IS NULL",
                   (json.dumps(result), parent, request["case_id"]))
    print(parent, "timeout_review", result["status"], flush=True)


def _pending(db, now, *, recovered=False):
    if db.execute("SELECT 1 FROM timeout_reviews WHERE started>? LIMIT 1", (now - REVIEW_INTERVAL,)).fetchone():
        return []
    # 明确的工作流拒收和空回执已结束，无须等迟到结果。平台的 -504 也可表示超时，不能只看错误码。
    # 超时、网络错误和其他证据缺口仍等一分钟，所有补查共用五分钟预算和单案唯一登记。
    recent = db.execute(
        """SELECT case_id,result,0 AS history_only FROM investigations AS i
           WHERE state='needs_review' AND updated BETWEEN ? AND ? AND action_id IS NULL
           AND (updated<=? OR (
               ((json_extract(result,'$.error')='invalid_evidence'
                 AND json_extract(result,'$.evidence_gap')='empty_platform_result'
                 AND json_extract(result,'$.platform_category') IN ('empty_citations','ambiguous_output')
                 AND json_extract(result,'$.platform_code') IS NULL)
                OR (json_extract(result,'$.error')='platform_rejected'
                    AND json_extract(result,'$.platform_code')=-504
                    AND json_extract(result,'$.platform_category') IN ('workflow_code','evidence_scope')))
               AND json_extract(result,'$.late_review') IS NULL
               AND json_extract(result,'$.result') IS NULL))
           AND json_extract(result,'$.candidate') IS NULL
           AND json_extract(result,'$.registry_verified')=0
           AND coalesce(json_extract(result,'$.late_review.verified'),0)=0
           AND coalesce(json_extract(result,'$.platform_category'),'')!='provider_balance'
           AND json_extract(result,'$.disposition.status')='manual_only'
           AND json_extract(result,'$.approval_id') IS NULL AND json_extract(result,'$.action') IS NULL
           AND ((json_extract(result,'$.platform_code')=-504 AND json_extract(result,'$.result') IS NULL)
                OR json_extract(result,'$.error')='TimeoutError'
                OR (json_extract(result,'$.error')='invalid_evidence'
                    AND (json_extract(result,'$.out_of_scope_count')>0 OR
                         (json_extract(result,'$.evidence_gap')='empty_platform_result'
                          AND json_extract(result,'$.result') IS NULL AND json_extract(result,'$.candidate') IS NULL) OR
                         (json_extract(result,'$.input.patrol')=1 AND
                          json_extract(result,'$.evidence_gap') IN ('missing_trigger','patrol_source_mismatch')))))
           AND NOT EXISTS (SELECT 1 FROM timeout_reviews t WHERE t.case_id=i.case_id)
           ORDER BY coalesce(json_extract(result,'$.input.patrol'),0),updated,case_id LIMIT 20""",
        (now - LIVE_WINDOW, now, now - 60),
    ).fetchall()
    if not recovered or len(recent) >= 20:
        return recent
    # 五分钟一次的预算可能让同批失败的后几案滑出采集窗口。历史补查只接受本地已核实、
    # 无处置且没有可用模型回执的案件。明确拒收与普通网络故障分别判断，保留未派发任务的约束。
    history = db.execute(
        """SELECT case_id,result,source,evidence,1 AS history_only FROM investigations AS i
           WHERE state='needs_review' AND started BETWEEN ? AND ? AND action_id IS NULL
           AND ((json_extract(result,'$.error')='window_elapsed'
                 AND coalesce(json_extract(result,'$.attempts'),0)=0
                 AND json_extract(result,'$.local_review.before_dispatch')=1
                 AND json_extract(result,'$.late_review') IS NULL)
                OR (updated<? AND json_extract(result,'$.attempts')>=1
                    AND json_extract(result,'$.disposition.status')='manual_only'
                    AND coalesce(json_extract(result,'$.platform_category'),'')!='provider_balance'
                    AND (json_extract(result,'$.late_review') IS NULL
                         OR (json_extract(result,'$.late_review.verified')=0
                             AND json_extract(result,'$.late_review.error')='late_expired'))
                    AND (json_extract(result,'$.error')='TimeoutError'
                         OR (json_extract(result,'$.error')='invalid_evidence'
                             AND json_extract(result,'$.evidence_gap')='empty_platform_result'
                             AND json_extract(result,'$.platform_category') IN ('empty_citations','ambiguous_output'))
                         OR (json_extract(result,'$.error')='platform_rejected'
                             AND json_extract(result,'$.platform_code')=-504
                             AND json_extract(result,'$.platform_category') IN
                                 ('workflow_code','evidence_scope','remote_timeout')))))
           AND json_extract(result,'$.local_review.verified')=1
           AND json_extract(result,'$.local_review.retrieval')='ok'
           AND coalesce(json_extract(result,'$.registry_verified'),0)=0
           AND json_extract(result,'$.result') IS NULL
           AND json_extract(result,'$.candidate') IS NULL AND json_extract(result,'$.approval_id') IS NULL
           AND json_extract(result,'$.action') IS NULL AND json_extract(result,'$.early') IS NULL
           AND coalesce(json_extract(result,'$.disposition.status'),'manual_only')='manual_only'
           AND NOT EXISTS (SELECT 1 FROM timeout_reviews t WHERE t.case_id=i.case_id)
           ORDER BY coalesce(json_extract(result,'$.input.patrol'),0),started,case_id LIMIT ?""",
        (now - RECOVERY_WINDOW, now, now - LIVE_WINDOW, 20 - len(recent)),
    ).fetchall()
    return recent + history


def _checked_history(request, anchors, read_window):
    """先按原编号定位，再从相同查询范围回读旁证。核验失败时不占用恒脑调用额度。"""
    records = read_window(request)
    if not records or len(records) > 100:
        return None
    start, end = (parse_ts(request[k]) for k in ("time_start", "time_end"))
    by_id = {}
    for row in records:
        key = row["log_id"]
        stamp = parse_ts(row["timestamp"])
        if (key in by_id or not re.fullmatch(r"LOG-[0-9]{8}-[0-9]{4}", key)
                or not re.fullmatch(r"STREAM-[a-f0-9]{24}", row.get("trace_id") or "")
                or not stamp or not start <= stamp < end
                or row["src_ip"] != request["src_ip"] or row["asset_id"] != request["asset_id"]
                or (request.get("dest_ip") and row.get("dest_ip") != request["dest_ip"])):
            return None
        by_id[key] = row
    if any(by_id.get(row["log_id"]) != row for row in anchors):
        return None
    return records


def _prepare_pending(jobs, rows, lookup, directory, read_window=None):
    # 等待期间触发日志可能移出了采集窗口。只补原始触发编号，不追查被模型越界引用的日志。
    visible = {r["log_id"] for r in rows}
    pending, missing = [], set()
    for job in jobs:
        try:
            original = json.loads(job["result"])
            if original["case_id"] != job["case_id"]:
                continue
            ids = set(original["input"]["evidence_log_ids"])
            if not 1 <= len(ids) <= 100:
                continue
            history = job["history_only"]
            # 旧台账没有尝试次数字段。已落盘过发送输入的案件不能按断网未发处理。
            if history and (
                not re.fullmatch(r"INV-STREAM-[a-f0-9]{18}", job["case_id"])
                or (original.get("error") == "window_elapsed" and (directory / job["case_id"] / "seed.json").exists())
                or original["local_review"].get("failures") or original.get("audit_exercise")
                or original["input"]["src_ip"] != job["source"]
                or original["input"].get("trace_id") or len(original["input"]["evidence_log_ids"]) != len(ids)
                or any(not re.fullmatch(r"LOG-[0-9]{8}-[0-9]{4}", key) for key in ids)
                or ids != set(json.loads(job["evidence"]))
                or not ids.intersection(original["local_review"]["evidence_log_ids"])
            ):
                continue
            if history and original.get("error") != "window_elapsed" and not read_window:
                continue
            required = ids if history else ids - visible
            if required and (not lookup or len(required | missing) > 200):
                continue
            missing.update(required)
            pending.append((job, original, required))
        except (ValueError, TypeError, KeyError):
            continue
    extra = []
    if missing:
        try:
            extra = lookup(missing)
        except (OSError, RuntimeError, ValueError, KeyError):
            # 历史查询失败不影响仍有完整证据的任务。
            pass
    for job, original, required in pending:
        try:
            facts = [r for r in extra if r["log_id"] in required]
            history = job["history_only"]
            if history:
                # 历史补查只认实库按原编号回读的记录。禁止借用当前同源活动填补旧案。
                if len(facts) != len(required) or any(
                    not re.fullmatch(r"STREAM-[a-f0-9]{24}", r.get("trace_id") or "") for r in facts
                ):
                    continue
            else:
                facts = rows + facts
            prepared = prepare(original, facts)
        except (ValueError, TypeError, KeyError):
            continue
        if prepared:
            if history and original.get("error") != "window_elapsed":
                request, anchors = prepared
                request["subject_only"] = True
                try:
                    context = _checked_history(request, anchors, read_window)
                except (OSError, RuntimeError, ValueError, TypeError, KeyError, OverflowError):
                    continue
                if not context:
                    continue
                request["alert_summary"] += "本次只复核历史触发记录，说明当时的异常和证据缺口，动作填 none。"
                return job, request, context
            return job, *prepared
    return None


def schedule(directory, workers, config, rows, *, lookup=None, recovered=False, read_window=None):
    """告警和效果复查优先。每五分钟最多复核一件，先登记再调用，进程中断也不重复提交。"""
    if os.getenv("SECLOG_TIMEOUT_REVIEW") != "1":
        return None
    # 历史查询期间不占 SQLite 写锁。登记前复查频率、案情与处置状态。
    with queue.connect(directory) as db:
        jobs = _pending(db, time.time(), recovered=recovered)
    if not jobs:
        return None
    prepared = _prepare_pending(jobs, rows, lookup, directory, read_window)
    if not prepared:
        return None
    job, request, scope = prepared
    original = json.loads(job["result"])
    local = original.get("local_review")
    context = (original["input"], local) if isinstance(local, dict) and local.get("scan_key") else None
    if context:
        request["subject_only"] = True
    with queue.connect(directory) as db:
        db.execute("BEGIN IMMEDIATE")
        now = time.time()
        if not any(dict(row) == dict(job) for row in _pending(db, now, recovered=recovered)):
            return None
        db.execute("INSERT INTO timeout_reviews(case_id,started,review_id) VALUES(?,?,?)",
                   (job["case_id"], now, request["case_id"]))
    return workers.submit(_run, directory, job["case_id"], request, scope, config,
                          scan_context=context, read_window=read_window)
