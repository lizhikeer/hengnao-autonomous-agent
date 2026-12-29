"""SecLog FastAPI 工具服务（Week 1 骨架）。

对外暴露五个能力项，供恒脑平台【API 工具】注册与【插件节点】调用：

===============  ====================================  =========================
方法与路径        能力                                  后端真实状态
===============  ====================================  =========================
GET  /health      健康检查（平台连通性调试准入）        自实现，可直接用
POST /tools/query_logs         全链路关联日志查询        Mock（ClickHouse 未接入）
POST /tools/get_context        用户画像 + 资产上下文     Mock（画像/资产库未接入）
POST /tools/search_knowledge   安全知识卡检索            Mock（Qdrant 未接入）
POST /tools/request_response   处置申请（登录待审批）    未接入权限网关，仅登记
===============  ====================================  =========================

硬约束（来自 Issue #4 与恒脑平台规范）
------------------------------------
* 仅使用 GET / POST —— 平台 API 工具只支持这两种方法。
* 每个参数都有语义 description + examples —— 这是大模型构造请求的唯一依据。
* **Mock 绝不伪装真实**：所有查询响应带 ``meta.mock=true`` /
  ``meta.data_source="mock"`` / ``meta.backend_available=false``；
  需要真实后端时必须显式设置 ``SECLOG_REAL_BACKEND=1``，
  而真实后端尚未接入，此时返回 503 ``backend_unavailable``，不会假装查到了。
* 三类结果严格区分：零结果 200（``total=0``、``items=[]``）、
  参数错误 422（``code=invalid_params``）、后端失败 503（``code=backend_unavailable``）。
* 不提供任意 SQL / 命令执行：过滤字段全部在白名单枚举内。
* 处置接口本周**不产生任何真实副作用**：不封 IP、不改防火墙、不发邮件。

启动：
    .venv/Scripts/python -m uvicorn api.app:app --app-dir src --port 8000
或：
    .venv/Scripts/python src/api/app.py
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import re
import sqlite3
import sys
import threading
import time
from collections import Counter
from contextvars import ContextVar
from functools import wraps
from typing import Any, Optional

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from operations import approval_ledger, mail_queue, rate_evidence

from . import asset_context, datasource, knowledge_adapter, response_http, review_console, tool_history
from .config import (
    ALLOWED_LOG_SOURCES,
    HIGH_RISK_ACTIONS,
    TIME_WINDOW_MIN_MINUTES,
    parse_time_window,
)
from .evidence_check import registry
from .schemas import (
    ApproveResponseRequest,
    ErrorBody,
    GetContextRequest,
    GetContextResponse,
    HealthResponse,
    KnowledgeCard,
    LogItem,
    QueryLogsRequest,
    QueryLogsResponse,
    QueryMeta,
    RequestResponseRequest,
    RequestResponseResponse,
    ResponseActionItem,
    ResponseStatusResponse,
    SearchKnowledgeRequest,
    SearchKnowledgeResponse,
    SweepExpiredResponse,
    VerifyResultsRequest,
)

try:  # 正常跑法：src 在 sys.path 上，包名是 operations
    from operations import notify_bridge, response_executor
except ImportError:  # pragma: no cover - 以 src.api 包形式导入时
    from ..operations import notify_bridge, response_executor

SERVICE_NAME = "seclog-tool-service"
SERVICE_VERSION = "0.3.0"
MOCK_MODE = True  # 第一周骨架固定开启：所有查询走显式 Mock

#: 参数错误状态码。Starlette 1.x 已把 HTTP_422_UNPROCESSABLE_ENTITY 标记弃用，
#: 这里直接用字面量，避免依赖具体版本提供的枚举名。
HTTP_422 = 422

#: 后端不可用状态码：真实数据源/检索缺失时如实返回，绝不用 Mock 数据冒充成功。
HTTP_503 = 503

#: 置 1 表示"我要真实后端"。真实后端尚未接入，因此该开关打开后查询一律 503。
_REAL_BACKEND_REQUESTED = os.getenv("SECLOG_REAL_BACKEND", "0").strip() in {"1", "true", "True"}

app = FastAPI(
    title="SecLog 工具服务（恒脑 API 工具）",
    version=SERVICE_VERSION,
    description=(
        "面向恒脑平台调用的安全日志调查工具服务。第一周骨架：查询类工具返回显式 Mock 数据"
        "（meta.mock=true），处置类工具只登记待审批、不产生真实副作用。"
        "零结果返回 200 空列表；参数错误返回 422；后端不可用返回 503。"
    ),
)

#: 调试开关：置 1 时把每个 POST 的请求头与请求体打到 stderr，用于排查平台侧调用失败。
#: 默认关闭；只在本地联调时打开，生产环境不要开启（会记录请求内容）。
_DEBUG_REQ = os.getenv("SECLOG_DEBUG_REQ", "0").strip() in {"1", "true", "True"}

#: 空请求体探测的响应体。
#: 恒脑平台的「API 工具调试」实测是一个**只发 URL、不带 Content-Type、body 为空**的连通性探测
#: （见 PENDING_CONFIRMATION.md §2.2 的抓包证据）。此时若按业务规则返回 422，
#: 能力项永远无法通过平台调试、在工作流里被置灰。
#: 因此在"请求体完全为空"时返回一个明确的探测响应：既不执行任何查询/处置，也如实说明情况。
_PROBE_BODY: dict[str, Any] = {
    "probe": True,
    "mock": True,
    "service": SERVICE_NAME,
    "version": SERVICE_VERSION,
    "message": (
        "连通性探测：请求体为空，未执行任何查询或处置动作。"
        "恒脑平台的 API 工具调试即为该形态；真实调用时请携带完整 JSON 参数。"
    ),
}


#: 天然不需要请求体的端点：空 body 是正常调用，不能当成平台连通性探测拦掉。
#: ``/tools/sweep_expired`` 是触发式动作（无参数），若被探测兜底拦截，
#: 调用方会收到 200 + probe 响应而误以为回滚执行了。
_EMPTY_BODY_ENDPOINTS = {"/tools/sweep_expired"}


@app.middleware("http")
async def _probe_and_debug(request: Request, call_next):
    """空请求体探测兜底 + 可选请求日志。"""
    if request.method in {"POST", "PUT", "PATCH"} and request.url.path.startswith("/tools/"):
        raw = await request.body()
        if _DEBUG_REQ:
            sys.stderr.write(
                f"[DEBUG_REQ] {request.method} {request.url.path} "
                f"ct={request.headers.get('content-type')} "
                f"ua={request.headers.get('user-agent')} body={raw[:1500]!r}\n"
            )
            sys.stderr.flush()
        if not raw and request.url.path not in _EMPTY_BODY_ENDPOINTS:
            _audit("probe", {"path": request.url.path, "ua": request.headers.get("user-agent")})
            return JSONResponse(status_code=200, content=_PROBE_BODY)
    return await call_next(request)


# ---------------------------------------------------------------------------
# 内部工具
# ---------------------------------------------------------------------------

_audit_lock = threading.Lock()
_audit_log: list[dict[str, Any]] = []
_approval_seq = 0


def _audit(event: str, payload: dict[str, Any]) -> None:
    """进程内审计流水（含时间戳），供验收与排查；不落库。"""
    with _audit_lock:
        _audit_log.append(
            {
                "ts": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
                "event": event,
                **payload,
            }
        )


# 同一进程同时处理恒脑的 MCP 调用、平台校验和本地复核。请求结束即恢复上下文，避免线程复用串案。
tool_channel = ContextVar("tool_channel", default="api")
# 只有受管调查入口明确提供按本案初始来源查询的默认行为。通用 MCP 和 REST 仍要求指定过滤条件。
use_initial_source = ContextVar("use_initial_source", default=False)
replay_tool_format = ContextVar("replay_tool_format", default=None)
_tool_counts = ContextVar("tool_counts", default=None)


def _progress_enabled(case):
    mode = os.getenv("SECLOG_QUERY_PROGRESS")
    return bool(case and case.startswith("INV-") and (
        mode == "all" or (mode == "evaluation" and not case.startswith("INV-STREAM-"))
    ))


def _source_summary(items):
    # 原始记录来自外部，只允许固定来源名和数量进入提示。
    counts = Counter(row.log_source for row in items if row.log_source in ALLOWED_LOG_SOURCES and row.log_source != "all")
    return "、".join(f"{name} {counts[name]} 条" for name in sorted(counts))


def _dns_advice_enabled(case):
    # 对照组只省略说明。工具参数不能选择分组，地址保护和处置权限始终由后端核验。
    view = replay_tool_format.get()
    mode = os.getenv("SECLOG_DNS_POLICY_NOTES")
    if view is not None:
        return view in {"compact", "compact_no_refs", "full", "table"} and mode in {"1", "evaluation"}
    return bool(case and case.startswith("INV-STREAM-") and mode == "1")


def _scan_note(context, source, stamps, *, counts_key):
    """向恒脑说明实际查回的请求与扫描计划的关系，不改变原回执、授权或处置范围。"""
    if rate_evidence.protected_source(source):
        return None, ""
    timing = asset_context.scan_timing(context, source, stamps)
    if not timing:
        return None, ""
    if (counts := _tool_counts.get()) is not None:
        counts[counts_key] = timing["status"]
    covered, outside = timing["inside"], timing["outside"]
    message = f"本案初始来源的已查网站请求中，{covered}条在授权扫描时段内，{outside}条在时段外。"
    if outside:
        message += "时段外的请求不具备本次扫描授权。处置白名单只限制动作，异常探测仍须报告。"
    if covered:
        message += "时段内仍须核对允许操作和禁止豁免项，判为授权扫描时逐条引用请求和关联连接。"
    return timing, message


def _source_limits(asset_id, source, ids, notes):
    """仅说明已查入站来源的处置限制。攻击定性独立判断，执行时仍由后端重新检查。"""
    if not ids or not asset_id or not source:
        return None
    actions = ("rate_limit", "block_ip_short_term", "block_ip")
    common = rate_evidence.protected_source(source)
    blocked = [action for action in actions if common or response_executor.recommendation_restriction(
        action, asset_id, source, ids, requires_approval=True,
    )]
    # 空列表表示已检查地址和资产限制。它不构成处置授权，也不代表已经达到行为阈值。
    if not blocked:
        return {"target": "initial_source", "prohibited_actions": []}
    if (counts := _tool_counts.get()) is not None:
        counts["blocked_source_actions"] = len(blocked)
    if len(blocked) == len(actions):
        notes.append(
            "本案初始来源禁止限速和封禁。对该来源必须使用 recommended_action=none。"
            "is_malicious 和 attack_type 仍按证据判断，时段外的未授权扫描仍须告警。"
        )
    else:
        notes.append("对本案初始来源禁止使用 " + "、".join(blocked) + "。其他动作仍需单独核实依据和审批。")
    return {"target": "initial_source", "prohibited_actions": blocked}


def _scan_context(case, context, notes):
    """按本案已登记证据计算覆盖范围，独立于单次资产查询使用的 at_time。"""
    if not context:
        return context
    # MCP 不展示台账自由备注中的案例编号及其他背景说明。保留可核实的日期、范围和动作。
    def fields(plan):
        if "CHAIN-" in str(plan.get("activity", "")):
            return {k: v for k, v in plan.items() if k != "activity"}
        return dict(plan)

    result = {**context, "maintenance_windows": [fields(w) for w in context.get("maintenance_windows") or []]}
    if context.get("matched_window"):
        result["matched_window"] = fields(context["matched_window"])
    if not case:
        return result
    evidence = [r for r in registry.snapshot(case_id=case)
                if r.scope_anchor is True and r.asset_id == context["asset_id"]
                and len(r.addresses) == 2 and r.addresses[1] == context.get("ip") and r.addresses[0] != r.addresses[1]
                and r.query_params.get("data_source") == "clickhouse"]
    if not evidence or len({r.addresses[0] for r in evidence}) != 1:
        return result
    timing, note = _scan_note(context, evidence[0].addresses[0], [r.observed_at for r in evidence if r.observed_at],
                              counts_key="scan_context")
    if timing:
        result["scan_timing"] = timing
        notes.append(note + "scan_timing 按已查日志逐条计算，in_maintenance_window 只核对 at_time。")
    limits = _source_limits(context["asset_id"], evidence[0].addresses[0], [r.log_id for r in evidence], notes)
    if limits:
        result["source_limits"] = limits
    return result


def _session_citations(rows, direct, eligible, notes):
    """把同页浏览单列为关联证据，保持提交者与浏览者的来源边界。"""
    if len(direct) < 3:
        return
    web = [vars(row) for row in rows if row.log_source == "nginx_access"]
    if len(web) < 4 or not any(r["action_or_method"] in {"POST", "PUT", "PATCH"} for r in web):
        return
    from src.ai_engine.behavior_rules import (
        detect_parameter_enumeration,
        detect_session_reuse,
        web_followups,
    )

    # 沿用同账号、同会话、同服务的换源检查。一次只提示一个可追溯序列，归属和授权由复核端独立核实。
    sessions = detect_session_reuse(web)
    matches = [b for b in detect_parameter_enumeration(web, sessions=sessions)
               if b.get("script_id") in direct and set(b["log_ids"]) <= direct and not b.get("operation_ids")]
    if not matches:
        # 已由会话规则核对同页提交和浏览。只在同一账号、同一服务的后续操作中查找导出。
        scripts = {s["script_id"]: ["XSS"] for s in sessions if s.get("script_id") in direct}
        if not scripts:
            return
        links = web_followups(web, scripts, sessions)
        pairs = [(s, e) for s in links["sessions"] for e in links["exports"]
                 if e["same_session"] and e["request_id"] == s["reuse_ids"][0]
                 and e["export_id"] in s["reuse_ids"] and s["view_id"] in eligible
                 and {e["request_id"], e["export_id"]} <= direct]
        if len(pairs) == 1:
            change, export = pairs[0]
            notes.append(
                f"脚本提交 {change['script_id']}，另一访客浏览同页 {change['view_id']}，"
                f"同一账号和会话换源访问 {export['request_id']}，随后导出 {export['export_id']}。"
                "请引用这四条记录，分别核查脚本提交、会话归属和导出权限。浏览者仅作关联，导出不等于越权。"
            )
            if (counts := _tool_counts.get()) is not None:
                counts["session_export_hint"] = True
        return
    if len(matches) != 1:
        return
    batch = matches[0]
    view = batch["pivot_id"]
    if view not in eligible:
        return
    notes.append(
        f"本批提交 {batch['script_id']} 后，另一访客浏览同页 {view}，随后该会话换源读取多个对象。"
        "核查此线索时，evidence_log_ids 需包括提交、浏览及各次读取编号。浏览仅作关联，不能据此处置浏览者。"
    )
    if (counts := _tool_counts.get()) is not None:
        counts["session_view_hint"] = True


def _probe_citations(rows, direct, notes):
    """只列出本批可复核的时间顺序，不把路径访问直接判为扫描。"""
    if len(direct) < 4:
        return
    from src.web_signals import web_origin, web_probe_context

    web = [vars(row) for row in rows if row.log_source == "nginx_access" and row.log_id in direct]
    steps = [s for s in web_probe_context(web) if s["probe_ids"]]
    if len(steps) != 1 or not all(web_origin(r) for r in web):
        return
    step = steps[0]
    refs = [*step["context_ids"], step["followup_id"]]
    if len(set(refs)) != 4 or not set(refs) <= direct:
        return
    notes.append(
        "本批同一客户端先访问三个不同路径，含敏感配置文件访问失败，随后回访其中一个接口并出现异常输入。"
        "若认定前置探测，按时间核对并引用这四条记录 " + "、".join(refs) + "。单次失败不能证明扫描。"
    )
    if (counts := _tool_counts.get()) is not None:
        counts["probe_context_hint"] = True


def _separate_login_note(rows, direct, notes):
    """早期多账号告警按服务核对次数，不以网站和认证两端的记录总数作出结论。"""
    from src.ai_engine.behavior_rules import assess_authentication
    from src.web_signals import confirmed_types

    events = [r for r in rows if r.log_id in direct]
    failures = [r for r in events if r.log_source == "auth_log" and r.action_or_method == "login_failure"]
    posts = [r for r in events if r.log_source == "nginx_access" and r.action_or_method == "POST" and r.status_code == 401]
    if (len({r.user for r in failures if r.user}) < 3 or not posts or len(events) != len(failures) + len(posts)
            or any(not r.dest_ip or not r.dest_port for r in events)):
        return
    auth_targets = {(r.dest_ip, r.dest_port) for r in failures}
    web_targets = {(r.dest_ip, r.dest_port) for r in posts}
    if len(auth_targets) != 1 or len(web_targets) != 1 or auth_targets == web_targets:
        return
    if (any(confirmed_types(vars(row)) for row in posts)
            or assess_authentication([vars(row) for row in events]).brute_force):
        return
    notes.append(
        f"本批网站返回 401 共 {len(posts)} 条，另一服务认证失败 {len(failures)} 条。两端分别计数，"
        "均未独立满足口令攻击判定条件。保留多账号失败线索，补查关联连接和后续登录。"
        "若仅有这些记录，填 insufficient_evidence、is_malicious=false、recommended_action=none，转人工核查。"
    )
    if (counts := _tool_counts.get()) is not None:
        counts["separate_login_hint"] = True


def _outbound_citations(rows, direct, notes):
    """本机主动外连时，区分网络连接与 HTTP 请求，避免遗漏同一时间段内的连接编号。"""
    from src.ai_engine.behavior_rules import assess_outbound

    groups = [g for g in assess_outbound([vars(r) for r in rows if r.log_id in direct]) if g.corroborated]
    if len(groups) != 1 or not (exchange := groups[0].signals.get("web_exchange")):
        return
    reads, connections, post = exchange["reads"], exchange["connections"], exchange["post"]
    ids = [*reads, *connections, post]
    if len(ids) > 20 or len(set(ids)) != len(ids) or not set(ids) <= direct:
        return
    notes.append(
        "本批同一对端和端口的周期 GET " + "、".join(reads) + "，同期长连接 " + "、".join(connections)
        + f"，后续 POST {post}。如据此报告可疑外连，逐条引用这三类日志。核实监控和备份授权，传输内容另查。"
    )
    if (counts := _tool_counts.get()) is not None:
        counts["outbound_hint"] = True


def _citation_note(case, rows, anchors, notes, *, complete, outbound):
    """按返回顺序列出本批直接证据，防止模型在不连续编号间补号。"""
    eligible = set()
    ids = []
    for row in rows:
        key = row.log_id
        if not re.fullmatch(r"LOG-[0-9]{8}-[0-9]{4}", key):
            continue
        # 同一编号以首次登记为准，不能将此前的对照记录提升为直接证据。
        entry = registry.lookup(case, key)
        if (entry and entry.scope_anchor is (key in anchors) and entry.asset_id == row.asset_id and entry.user == row.user
                and entry.log_source == row.log_source and entry.query_params.get("data_source") == "clickhouse"):
            eligible.add(key)
            if key in anchors:
                ids.append(key)
    if ids:
        # 只给默认一页的编号。补查时仍可引用此前已登记的证据。
        limit = 50
        tail = "，其余见 items 的 log_id" if len(ids) > limit else ""
        notes.append(f"本批初始来源可引用编号（按证据选取，禁止补号{tail}）"
                     + json.dumps(ids[:limit], separators=(",", ":")))
        if complete:
            direct = set(ids)
            _session_citations(rows, direct, eligible, notes)
            if direct == anchors:
                if outbound:
                    _outbound_citations(rows, direct, notes)
                _probe_citations(rows, anchors, notes)
                if len(ids) >= 4 and any(row.log_source == "auth_log" for row in rows):
                    _separate_login_note(rows, anchors, notes)


def _has_login_user(user):
    """占位符不能作为账号键汇总多条登录历史。"""
    return isinstance(user, str) and user.strip().lower() not in {"", "-", "unknown"}


def _login_fingerprint(row):
    fields = (row.trace_id, row.timestamp, row.src_ip, row.src_port, row.dest_ip, row.dest_port,
              row.uri_or_target, row.session_id, row.payload_summary)
    return hashlib.sha256(json.dumps(fields, separators=(",", ":")).encode()).digest()


def _login_examples(rows):
    """最多给两个可补查编号。优先同一账号和服务的先失败后成功，其他账号的成功单列核对。"""
    from src.ai_engine.behavior_rules import _login_after, parse_ts, ssh_origin

    labels = {"login_success": "成功", "login_failure": "失败"}
    last, failures = {}, {}
    pair = None
    events = [(stamp, r) for r in rows if (stamp := parse_ts(r.timestamp))]
    for _, row in sorted(events, key=lambda event: event[0]):
        action = row.action_or_method
        last[action] = row
        origin = ssh_origin(vars(row))
        protected = rate_evidence.protected_source(row.src_ip)
        if (not row.dest_ip or not row.dest_port or not 0 < row.dest_port <= 65535
                or not row.uri_or_target or origin is None
                or (protected and not (protected == "masked_source" and origin))):
            continue
        subject = (row.asset_id, row.src_ip, origin, row.user, row.dest_ip, row.dest_port, row.uri_or_target)
        if action == "login_failure":
            failures[subject] = row
        elif (prior := failures.get(subject)) and _login_after(vars(prior), vars(row)):
            pair = prior, row
    if pair:
        failure, success = pair
        note = f"同一账号和服务先失败 {failure.log_id}，随后成功 {success.log_id}。"
        if any(r.user != success.user for r in rows):
            note += "本批另有其他账号，分别核对，不能把其他账号的成功算作本次重试。"
        return note, 2
    if len(last) == 2 and len({(r.user, r.dest_ip, r.dest_port, r.uri_or_target) for r in last.values()}) > 1:
        failure = last["login_failure"]
        return f"失败 {failure.log_id}。成功记录的账号或服务不同，请分开核查。", 1
    examples = "、".join(f"{labels[action]} {row.log_id}" for action, row in last.items())
    caution = "两个编号只作独立示例，尚未核实同账号同服务先失败后成功。" if len(last) == 2 else ""
    return f"本批可用示例为{examples}。" + caution, len(last)


def _login_index(logins):
    """多账号调查按账号分列本批可补查的认证记录，序号只在本批内有效。"""
    from src.ai_engine.behavior_rules import parse_ts

    if len({row.user for row in logins}) < 3:
        return ""
    # 回执只复用本批已登记编号。限制长度，避免大量失败把后续授权与处置说明挤出上下文。
    ordered = [(stamp, row) for row in logins if (stamp := parse_ts(row.timestamp))]
    if len(ordered) != len(logins):
        return ""
    ordered.sort(key=lambda entry: (entry[0], entry[1].log_id))
    groups = {}
    for _, row in ordered[-8:]:
        label = "成功" if row.action_or_method == "login_success" else "失败"
        groups.setdefault(row.user, []).append(f"{label} {row.log_id}")
    entries = "。".join(f"账号{i} " + "、".join(values) for i, values in enumerate(groups.values(), 1))
    window = "最近8条" if len(logins) > 8 else "全部"
    return (
        f"本批可用的 login_log_id 按账号分组（{window}，账号序号仅限本批）。{entries}。"
        "只在需要核对账号历史时补查，逐字使用对应的认证编号。网页请求、网络连接、会话开关记录只作旁证。"
    )


def _followup_notes(case, rows, anchors, notes, *, auth_query_started=None):
    """仅提示当前批次、本案来源且已登记的编号。补查接口仍独立核对权限和证据。"""
    live = case.startswith("INV-STREAM-")
    logins = []
    options = 0
    captures = {}
    network = False
    # 抓包按文件与端点去重。登录示例只使用本批与首次登记一致的记录。
    for row in reversed(rows):
        if row.log_id not in anchors or not re.fullmatch(r"LOG-[0-9]{8}-[0-9]{4}", row.log_id):
            continue
        if row.log_source in {"zeek_conn", "zeek_http", "zeek_dns"}:
            network = True
            if live and row.capture_id and len(captures) < 2:
                entry = registry.capture_anchor(case, row.log_id)
                if (entry and entry.scope_anchor and entry.asset_id == row.asset_id and entry.capture_id == row.capture_id
                        and entry.addresses == (row.src_ip, row.dest_ip)):
                    captures.setdefault((entry.capture_id, entry.addresses), row.log_id)
        elif row.log_source == "auth_log" and _has_login_user(row.user):
            entry = registry.lookup(case, row.log_id)
            if (entry and entry.scope_anchor and entry.login_action and entry.login_action == row.action_or_method
                    and entry.user == row.user and entry.asset_id == row.asset_id
                    and entry.query_params.get("data_source") == "clickhouse"
                    and entry.login_fingerprint == _login_fingerprint(row)
                    and (entry.stream if live else not entry.stream and entry.replay_login_at == row.timestamp)):
                logins.append(row)
    if logins:
        examples, options = _login_examples(logins)
        if options:
            notes.append("补查登录只传 case_id 和 login_log_id。" + examples)
        # 仅在选错编号后主动重查认证日志时展示一次。综合首查保留原来的引用提示。
        if (auth_query_started is not None and (index := _login_index(logins))
                and registry.consume_login_error(case, auth_query_started)):
            notes.append(index)
            if (counts := _tool_counts.get()) is not None:
                counts["indexed_logins"] = min(8, len(logins))
        failures = [r for r in rows if r.log_id in anchors and r.log_source == "auth_log"
                    and r.action_or_method == "login_failure"]
        web = [r for r in rows if r.log_id in anchors and r.log_source == "nginx_access"
               and r.action_or_method == "POST" and r.status_code == 401]
        if len(failures) >= 5 and len(web) >= 5:
            notes.append(
                f"本批同源认证失败{len(failures)}条，网站 POST 401 共{len(web)}条。分别按服务、账号和时间核对。"
                "判为口令攻击时，在 evidence_log_ids 逐条引用支持判断的两类日志。跨端口不能只按时间合并或累加。"
            )
    if captures:
        notes.append("关联抓包时，capture_log_id 可用 " + "、".join(captures.values()) + "。")
    elif not live:
        notes.append("本次回放没有抓包索引，请省略 capture_log_id。")
    elif network:
        notes.append("本批初始来源没有可用的抓包编号，请省略 capture_log_id。")
    if (counts := _tool_counts.get()) is not None:
        counts.update(login_options=options, capture_options=len(captures), capture_replay=not live)


def _add_dns_advice(notes, rows=()):
    counts = _tool_counts.get()
    if rows:
        from src.ai_engine.behavior_rules import dns_channels

        # 只概括完整返回的本批同源证据，按实际配对数区分会话匹配与时间重叠。
        groups = dns_channels([vars(row) for row in rows])
        if len(groups) == 1:
            group = groups[0]
            matches = len(group["session_pairs"])
            relation = f"{matches} 条连接与查询会话匹配" if matches else "仅有同期连接，未匹配到相同会话"
            notes.append(
                f"本批同源 TXT 查询有 {group['distinct']} 个不同长标签，间隔中位数 {group['interval']:.0f} 秒，"
                f"同期成功连接 {group['connections']} 条，{relation}。"
                "先核实授权与业务基线，再按编号判断可疑周期外连。将控制指令、外传内容和影响的证据单独列出。"
            )
            if counts is not None:
                counts["dns_periodic"] = True
    notes.append(
        "以下约束仅用于选择动作。zeek_dns 和发往 53 端口的 zeek_conn 中，dest_ip 作为 DNS 对端受保护。"
        "对该地址填 recommended_action=none。仅有 DNS 证据时，源地址也不允许限速或封禁。"
        "对其他入站攻击按各自证据选择处置对象。"
    )
    if counts is not None:
        counts["dns_advice"] = True


def _timed_tool(function):
    """REST 和 MCP 直调共用的工具耗时。用案件摘要对照请求，不输出日志原文、查询参数或校验消息。"""
    @wraps(function)
    def measured(req):
        if os.getenv("SECLOG_TOOL_TIMINGS") != "1":
            return function(req)
        wall_started = time.time()
        # 与登录纠错提示使用同一高精度时钟，便于区分相邻的两次工具调用。
        start = time.perf_counter()
        counts = {}
        token = _tool_counts.set(counts)
        result = None
        try:
            result = function(req)
            return result
        finally:
            _tool_counts.reset(token)
            case = getattr(req, "case_id", None)
            record = {
                **counts,
                "channel": tool_channel.get(),
                "tool": function.__name__,
                "ms": round((time.perf_counter() - start) * 1000, 2),
                "status": getattr(result, "status_code", 200 if result is not None else 500),
            }
            if isinstance(result, dict) and "verified" in result:
                record["verified"] = result["verified"] is True
            if function.__name__ == "get_context":
                record["fields"] = [k for k in ("asset_id", "user", "login_log_id", "at_time") if getattr(req, k, None)]
                record["live"] = bool(case and case.startswith("INV-STREAM-"))
                if (record["channel"] == "mcp" and record["status"] == 200 and case and req.login_log_id
                        and registry.match_login_hint(case, req.login_log_id, start)):
                    record["login_retry_matched"] = True
            items = getattr(result, "items", None)
            if isinstance(items, list):
                record["returned"] = len(items)
            tool_history.report(case, record, wall_started)

    return measured


def _error(
    http_status: int,
    code: str,
    message: str,
    details: Optional[dict[str, Any]] = None,
) -> JSONResponse:
    """统一错误响应体（ErrorBody 直接作为顶层，避免再套一层 detail）。"""
    body = ErrorBody(code=code, message=message, details=details)
    return JSONResponse(status_code=http_status, content=body.model_dump())


def _invalid_query(reason: str, message: str, details=None) -> JSONResponse:
    """计时日志只保留调用点指定的原因代码，避免记录账号、地址或错误消息。"""
    if (counts := _tool_counts.get()) is not None:
        counts["parameter_issue"] = reason
    return _error(HTTP_422, "invalid_params", message, details or {})


def _requires_query_scope(req):
    """有范围登记库时，MCP 巡检不能因编号输错而退回普通过滤查询。"""
    key = (req.case_id or "").strip().upper()
    if tool_channel.get() != "mcp" or not key.startswith("INV-"):
        return False
    if key.startswith("INV-STREAM-"):
        return bool(os.getenv("SECLOG_SCOPE_DATABASE"))
    # 固定场景回放用明确的 trace_id 隔离，连通性诊断有独立编号。两者不登记自由调查窗口。
    replay = re.fullmatch(r"INV-[0-9a-f]{16}", req.case_id or "") and re.fullmatch(
        r"CHAIN-CASE-[0-9]{2}", req.trace_id or ""
    )
    diagnostic = re.fullmatch(r"INV-OPENAPI-[0-9a-f]{12}", req.case_id or "")
    return bool(os.getenv("SECLOG_EVAL_SCOPE_DATABASE") and not replay and not diagnostic)


def _mock_meta(total: int) -> QueryMeta:
    return QueryMeta(total=total, data_source="mock", mock=True, backend_available=False)


def _next_approval_id() -> str:
    global _approval_seq
    with _audit_lock:
        _approval_seq += 1
        seq = _approval_seq
    return f"APPR-{_dt.datetime.now():%Y%m%d}-{seq:04d}"


def _real_backend_guard() -> Optional[JSONResponse]:
    """真实后端未接入时的统一 503。Mock 模式（默认）不触发。"""
    if not _REAL_BACKEND_REQUESTED:
        return None
    return _error(
        status.HTTP_503_SERVICE_UNAVAILABLE,
        "backend_unavailable",
        "已要求使用真实后端，但 ClickHouse / Qdrant / 权限网关本周尚未接入；"
        "为使下游可区分，本次查询不返回任何 Mock 数据冒充结果",
        {"backend_available": False, "requested": "real"},
    )


# ---------------------------------------------------------------------------
# 处置执行器接线（SECLOG_RESPONSE_MODE）
# ---------------------------------------------------------------------------
def _response_mode() -> str:
    """处置运行模式。

    * ``legacy``（默认）：沿用 W2 的「只登记、不执行」语义，保证既有测试与平台联调不变；
    * ``enforced``：接 ``operations.response_executor`` 的真实状态机（模拟落盘，不碰真实设备）。
    """
    return os.getenv("SECLOG_RESPONSE_MODE", "legacy").strip().lower()


def _safe_notify(event: str, payload: dict[str, Any]) -> dict[str, Any]:
    """通知是旁路：任何异常都吞掉并记进返回值，绝不影响处置结论。"""
    try:
        if mail_queue.enabled():
            # 审批、执行、解除与超时已在状态机的同一事务写入。策略拒绝没有执行记录。
            if event == "blocked":
                with approval_ledger.transaction(response_executor.enforcement_log_path()) as db:
                    mail_queue.enqueue(db, event, payload)
            return {"status": "queued", "event": event}
        return notify_bridge.notify_response_event(event, payload)
    except Exception as exc:  # pragma: no cover - 兜底，正常路径已在通知桥内部处理
        return {"status": "skipped", "reason": f"{type(exc).__name__}: {exc}"}


def _expiry_changed():
    """通知服务重新计算最近截止时间，调用方无需持有事件循环。"""
    wake = getattr(app.state, "expiry_changed", None)
    if wake:
        wake()


def _request_response_enforced(req: RequestResponseRequest, *, authenticated=False) -> RequestResponseResponse:
    """enforced 模式：证据校验 → ABAC/状态机 → 返回真实生命周期。"""
    if req.action == "none":
        result = response_executor.evaluate_action("none", case_id=req.case_id)
        _audit("request_response:none", {"case_id": req.case_id, "mode": "enforced"})
        return RequestResponseResponse(
            status="no_action",
            detail="action=none 表示本案例无需处置，未产生任何副作用",
            policy_reason=result.get("policy_reason"),
        )

    check = registry.check(req.evidence_log_ids, case_id=req.case_id)
    if not check.ok:
        rejected = check.unknown + check.foreign
        _audit(
            "request_response:rejected",
            {"case_id": req.case_id, "action": req.action, "unknown": check.unknown,
             "foreign": check.foreign, "mode": "enforced"},
        )
        return RequestResponseResponse(
            status="rejected",
            detail=(
                "证据校验未通过，处置请求已拒绝（未产生任何副作用）。"
                "请先用 /tools/query_logs 在本 case 下查询并引用真实返回的 log_id。"
            ),
            rejected_evidence_ids=rejected,
        )

    binding = response_http.bound_target(req)
    if not binding:
        _audit("request_response:scope_rejected", {"case_id": req.case_id, "action": req.action})
        return RequestResponseResponse(
            status="blocked_by_policy", policy_reason="unverified_asset_or_target",
            detail="请提供同一资产的本案证据，至少一条须包含完整目标地址或账号。脱敏网段不能作为单一目标。",
        )
    asset, target_ip, target_user = binding
    target_type = asset.get("role") or asset.get("type") or ""
    result = response_executor.evaluate_action(
        req.action,
        asset_id=asset["asset_id"],
        target_type=target_type,
        target_ip=target_ip,
        target_user=target_user,
        evidence_log_ids=req.evidence_log_ids,
        case_id=req.case_id,
        authenticated=authenticated,
        provisional=req.provisional,
        request_ref=req.request_ref,
        block_basis=response_http.block_basis(req, asset["asset_id"], target_ip),
    )
    state = result.get("status")
    payload = {
        "case_id": req.case_id,
        "asset_id": asset["asset_id"],
        "action": result.get("action") or req.action,
        "target": result.get("target") or req.target_ip or req.target_user,
        "target_type": target_type,
        "evidence_log_ids": req.evidence_log_ids,
        "policy_reason": result.get("policy_reason"),
        "approval_id": result.get("approval_id"),
        "detail": req.reason,
    }

    if state == response_executor.BLOCKED:
        _audit("request_response:blocked", {**payload, "mode": "enforced"})
        if result.get("policy_reason") in {
            "BLOCKED_BY_POLICY:duplicate_pending_block", "BLOCKED_BY_POLICY:duplicate_active_block",
        }:
            # 原申请已经通知审批人。重复回执仅返回状态，不泄露其他调查的单号或发送重复通知。
            return RequestResponseResponse(
                status="blocked_by_policy", policy_reason=result["policy_reason"],
                detail="同一目标与证据已有待批或生效封禁，本次未新增处置。",
            )
        _safe_notify("blocked", payload)
        return RequestResponseResponse(
            status="blocked_by_policy",
            detail=f"策略网关拦截：{result.get('policy_reason')}；未产生任何副作用",
            policy_reason=result.get("policy_reason"),
        )

    if state == response_executor.EXECUTED:
        _expiry_changed()
        _audit("request_response:executed", {**payload, "mode": "enforced"})
        _safe_notify("executed", payload)
        expires_at = result.get("expires_at")
        return RequestResponseResponse(
            status="executed",
            executed=True,
            detail=(
                f"动作 {result.get('action')} 已由状态机执行并写入审计，"
                f"到期时间 {expires_at or '未设置（不自动解除）'}。"
                "本项目为模拟处置，未调用真实网络设备。"
            ),
            policy_reason=result.get("policy_reason"),
            action_id=result.get("action_id"),
            expires_at=expires_at or None,
        )

    # 其余一律是待审批：高危动作、风险未知、auto_execute=false
    _expiry_changed()
    _audit("request_response:approval_required", {**payload, "mode": "enforced"})
    _safe_notify("approval_required", payload)
    return RequestResponseResponse(
        status="approval_required",
        approval_id=result.get("approval_id"),
        detail=(
            f"动作 {result.get('action')} 已登记为待审批单 {result.get('approval_id')}，"
            f"截止 {result.get('deadline')}；超时按 on_timeout=reject 自动拒批。"
            "审批通过前未产生任何副作用。"
        ),
        policy_reason=result.get("policy_reason"),
        deadline=result.get("deadline"),
    )


# 数据源按模式缓存：数据集回放只在首次查询时读盘，后续复用内存索引。
_SOURCE_CACHE: dict[str, Any] = {}
_source_lock = threading.Lock()


def _log_source() -> Any:
    """按 ``SECLOG_DATA_SOURCE`` 解析日志数据源（auto / clickhouse / dataset_replay / mock）。"""
    mode = datasource.resolve_mode()
    with _source_lock:
        if mode not in _SOURCE_CACHE:
            _SOURCE_CACHE[mode] = datasource.get_log_source(mode)
        return _SOURCE_CACHE[mode]


def reset_source_cache() -> None:
    """清空数据源缓存。测试或运行时切换 ``SECLOG_DATA_SOURCE`` 后需要调用。"""
    with _source_lock:
        _SOURCE_CACHE.clear()


def _asset_context_label() -> str:
    """资产配置对外展示用相对路径，不把本机绝对路径写进响应。"""
    path = asset_context.config_path()
    try:
        return str(path.relative_to(datasource.PROJECT_ROOT)).replace("\\", "/")
    except ValueError:
        return str(path).replace("\\", "/")


@app.exception_handler(RequestValidationError)
async def _validation_error_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    """把 FastAPI 默认 422 转成项目统一的 ErrorBody(invalid_params)。"""
    errors = []
    for err in exc.errors():
        loc = ".".join(str(x) for x in err.get("loc", ()) if x not in ("body", "query", "path"))
        errors.append({"field": loc or "<body>", "message": err.get("msg", ""), "type": err.get("type", "")})
    return _error(
        HTTP_422,
        "invalid_params",
        "请求参数校验失败，请按字段说明修正后重试",
        {"errors": errors},
    )


def _resolve_window_minutes(req: QueryLogsRequest) -> int:
    """合并 time_window / time_window_minutes，返回最终回溯分钟数。

    两者都给出且不一致时抛 ``ValueError``（→ 422）。
    """
    from_str = parse_time_window(req.time_window) if req.time_window else None
    from_int = req.time_window_minutes
    if from_str is not None and from_int is not None:
        if from_str != from_int:
            raise ValueError(
                f"time_window={req.time_window!r}({from_str} 分钟) 与 "
                f"time_window_minutes={from_int} 冲突，请只保留一个"
            )
        return from_str
    if from_str is not None:
        return from_str
    if from_int is not None:
        return from_int
    return TIME_WINDOW_MIN_MINUTES * 60  # 默认 1 小时


# ---------------------------------------------------------------------------
# 1. 健康检查
# ---------------------------------------------------------------------------


@app.get(
    "/health",
    response_model=HealthResponse,
    summary="服务健康检查（恒脑平台 API 工具连通性调试用）",
    description=(
        "恒脑平台注册 API 工具时必须先调试通过（HTTP 200）才能在工作流节点中选用。"
        "本接口无参数、无外部依赖，是首周打通公网隧道的验收点。"
    ),
    tags=["基础"],
)
def health() -> HealthResponse:
    return HealthResponse(
        status="ok",
        service=SERVICE_NAME,
        version=SERVICE_VERSION,
        mock_mode=(datasource.resolve_mode() == "mock"),
    )


# ---------------------------------------------------------------------------
# 2. 全链路关联日志查询
# ---------------------------------------------------------------------------


@app.post(
    "/tools/query_logs",
    response_model=QueryLogsResponse,
    summary="按源/目的 IP、trace_id、日志来源与时间窗查询全链路关联日志",
    description=(
        "用于攻击溯源：给定可疑源 IP 或 trace_id，拉取同一攻击故事链的多阶段日志"
        "（认证爆破 → Web 利用 → 网络外连）。返回的每条 log_id 是 Agent 引用证据的唯一合法来源。"
        "网络证据含抓包摘要时，可传 capture_log_id 关联同一抓包内的记录。零结果返回 200 且 total=0。"
    ),
    tags=["调查工具"],
)
@_timed_tool
def query_logs(req: QueryLogsRequest):
    auth_query_started = time.perf_counter() if req.log_source == "auth_log" else None
    # 至少一个过滤条件，避免无界全量查询。
    # case_id 若本身就是场景标识（CHAIN-xxx），等价于给了 trace_id。
    filters = [k for k in ("src_ip", "dest_ip", "trace_id", "capture_log_id") if getattr(req, k)]
    anchor = None
    if req.capture_log_id:
        anchor = registry.capture_anchor(req.case_id or "", req.capture_log_id)
        if not anchor:
            # 回放库没有现场抓包索引。区分能力缺失与选错记录，避免换用多个普通编号重试。
            if not (req.case_id or "").startswith("INV-STREAM-"):
                return _invalid_query(
                    "capture_missing", "本次查询不支持抓包关联。请省略 capture_log_id，按已查日志判断。"
                    "仍缺网络证据时沿用原案地址和时间窗查询网络日志。")
            return _invalid_query(
                "capture_missing", "该编号无法关联抓包。只有本案已查回且带 capture_id 的网络记录才能用其 log_id 补查。"
                "若没有这类记录，请省略 capture_log_id，保留证据缺口。")
        if (req.src_ip and req.src_ip != anchor.addresses[0]) or (req.dest_ip and req.dest_ip != anchor.addresses[1]):
            return _invalid_query("capture_endpoint", "通信端点与本案抓包证据不一致")
        # 历史抓包常早于默认回溯窗口。未重新给定时间时沿用首次取证范围。
        if not any((req.time_start, req.time_end, req.time_window, req.time_window_minutes)):
            req = req.model_copy(update={
                "time_start": anchor.query_params.get("time_start"),
                "time_end": anchor.query_params.get("time_end"),
                "time_window_minutes": anchor.query_params.get("window_minutes"),
            })
    case_as_scenario = bool(req.case_id and req.case_id.upper().startswith("CHAIN-"))
    needs_source = not filters and req.log_source == "all" and not case_as_scenario
    # 无筛选查询只在 MCP 入口尝试绑定，须先查到当前案件的来源和时段。
    if needs_source and (tool_channel.get() != "mcp" or not re.fullmatch(
            r"INV-(?:STREAM-[0-9a-f]{18}|[0-9a-f]{16})", req.case_id or "")):
        return _invalid_query(
            "missing_filter",
            "至少提供一个过滤条件。查询全部日志来源时请沿用本案 src_ip 和起止时间，或指定单一 log_source。",
            {"provided": req.model_dump(exclude_none=True)},
        )

    # 绝对时间窗（复核历史场景）与相对回溯互斥
    start_time = end_time = None
    window: _dt.timedelta | None
    if req.time_start or req.time_end:
        if req.time_window or req.time_window_minutes:
            return _invalid_query(
                "mixed_windows",
                "time_start/time_end 与 time_window/time_window_minutes 互斥，请只用一种",
                {"time_start": req.time_start, "time_window": req.time_window},
            )
        if not req.time_start:
            return _invalid_query("missing_start", "填写 time_end 时请同时提供本案的 time_start。")
        try:
            start_time = _dt.datetime.fromisoformat(str(req.time_start).replace("Z", "+00:00"))
            if start_time.tzinfo is None:
                start_time = start_time.replace(tzinfo=_dt.timezone.utc)
            if req.time_end:
                end_time = _dt.datetime.fromisoformat(str(req.time_end).replace("Z", "+00:00"))
                if end_time.tzinfo is None:
                    end_time = end_time.replace(tzinfo=_dt.timezone.utc)
            else:
                end_time = start_time + _dt.timedelta(hours=1)
        except ValueError:
            return _invalid_query(
                "invalid_timestamp",
                "请沿用原告警的 time_start 和 time_end，使用 ISO8601 时间。",
                {"reason": "invalid_timestamp"},
            )
        if end_time <= start_time:
            return _invalid_query(
                "window_order",
                "time_end 必须晚于 time_start。请沿用原告警的起止时间，避免把同一条日志的时间填入两端。",
                {"reason": "window_order"},
            )
        window = None
    else:
        try:
            window_minutes = _resolve_window_minutes(req)
        except ValueError as exc:
            return _invalid_query(
                "relative_window",
                str(exc),
                {"time_window": req.time_window, "time_window_minutes": req.time_window_minutes},
            )
        window = _dt.timedelta(minutes=window_minutes)
        start_time = end_time = None

    try:
        source = _log_source()
    except ValueError as exc:
        return _invalid_query("source_config", str(exc))

    scope = None
    host = None
    if os.getenv("SECLOG_SCOPE_DATABASE") or os.getenv("SECLOG_EVAL_SCOPE_DATABASE"):
        from src import investigation_scope

        try:
            scope = investigation_scope.lookup(req.case_id)
            if scope is None and _requires_query_scope(req):
                return _invalid_query(
                    "unregistered_case", "当前 case_id 未登记。请逐字复制原告警中的 case_id，保留筛选条件重新查询。"
                )
            if scope:
                info = asset_context.get_asset_context(scope.asset, at_time=scope.start.isoformat()) or {}
                host = info.get("ip")
                if source.name != "clickhouse" or not host or info.get("asset_id") != scope.asset:
                    raise ValueError("无有效资产或实库")
                # 只在原案时间窗内补查。历史调查缺少明确时间时，采用已登记的绝对时间窗。
                start_time = max(start_time or scope.start, scope.start)
                end_time = min(end_time or scope.end, scope.end)
                window = None
                if end_time < start_time:
                    return _invalid_query("outside_case", "补查时间超出本案范围，请沿用本案的 time_start 和 time_end。")
        except (OSError, sqlite3.Error, TypeError, ValueError, asset_context.AssetContextUnavailable):
            return _error(HTTP_503, "backend_unavailable", "调查范围暂不可用", {})

    if needs_source:
        if not scope or not scope.source or not (scope.subject_only or use_initial_source.get()):
            return _invalid_query("missing_filter", "请保留原告警的 src_ip，或指定一类 log_source，如 nginx_access。")
        req = req.model_copy(update={"src_ip": scope.source})
        filters.append("src_ip")
        if (counts := _tool_counts.get()) is not None:
            counts["bound_source"] = True

    try:
        if anchor and source.name != "clickhouse":
            return _error(HTTP_503, "backend_unavailable", "抓包补查需要 ClickHouse", {})
        result = source.query(
            datasource.LogQuery(
                case_id=req.case_id,
                trace_id=req.trace_id,
                src_ip=anchor.addresses[0] if anchor else req.src_ip,
                dest_ip=anchor.addresses[1] if anchor else req.dest_ip,
                capture_id=anchor.capture_id if anchor else None,
                capture_asset=anchor.asset_id if anchor else None,
                scope_asset=scope.asset if scope else None,
                scope_source=scope.source if scope else None,
                trigger_ids=scope.trigger_ids if scope else (),
                subject_only=bool(scope and scope.subject_only),
                scope_host=host,
                scope_end=scope.end if scope else None,
                log_source=req.log_source,
                window=window,
                start_time=start_time,
                end_time=end_time,
                limit=req.limit,
            )
        )
    except datasource.BackendUnavailable as exc:
        # 真实数据源不可用时如实报 503，绝不返回 Mock 数据冒充成功
        _audit(
            "query_logs:backend_unavailable",
            {"backend": exc.backend, "reason": exc.reason, "case_id": req.case_id},
        )
        return _error(
            HTTP_503,
            "backend_unavailable",
            str(exc),
            {"backend": exc.backend, "reason": exc.reason, "backend_available": False, **exc.details},
        )
    except ValueError as exc:
        return _invalid_query("backend_params", str(exc))

    # 单来源抽查与反向查询没有交集。保留后端可用性检查，区分范围限制和真正查无日志。
    other_source = bool(scope and scope.subject_only and req.src_ip and req.src_ip != scope.source)
    # 整批校验成功后才登记，失败响应不能留下可引用证据。
    try:
        # 阶段标注仅留给评分端。REST 与 MCP 共用此出口，不能把标注传给被测模型。
        # Mock 固定样例保留旧展示格式，正式查询保留字段并将值置空。
        validated_items = [
            LogItem(**(row if result.data_source == "mock" else {**row, "attack_stage_hint": None}))
            for row in result.items
        ]
        if any(not item.log_id.strip() for item in validated_items):
            raise ValueError("日志编号不能为空白")
        if scope and len({item.log_id for item in validated_items}) != len(validated_items):
            raise ValueError("同批日志编号重复，无法确定补查对象")
        if other_source and (validated_items or result.total):
            raise ValueError("查询来源与本案范围无交集，后端却返回了记录")
        if needs_source and any(item.src_ip != scope.source for item in validated_items):
            raise ValueError("默认查询仅允许本案初始来源")
        if scope and (result.data_source != "clickhouse" or any(
            not scope.contains(item, host) for item in validated_items
        )):
            raise ValueError("补查结果超出已登记范围")
        if anchor and (result.data_source != "clickhouse" or any(
            item.capture_id != anchor.capture_id or item.asset_id != anchor.asset_id
            or (item.src_ip, item.dest_ip) != anchor.addresses or not item.log_source.startswith("zeek_")
            for item in validated_items
        )):
            raise ValueError("抓包补查结果超出本案范围")
    except ValueError as exc:
        return _error(HTTP_503, "backend_unavailable", "日志后端返回无效记录", {"reason": str(exc)})

    anchors = None
    login_actions = {}
    failure_tags = {}
    notes = list(result.notes or [])
    dns_peers = response_http.dns_peers(validated_items)
    if other_source:
        notes.append("本次指定的 src_ip 超出单来源抽查范围。返回 0 条仅表示范围无交集，"
                     "无法据此排除资产外连。请在报告中注明未覆盖的方向。")
        if (counts := _tool_counts.get()) is not None:
            counts["outside_source"] = True
    elif needs_source and scope.subject_only:
        notes.append("本次按调查编号绑定的唯一来源、资产和时段查询，仅返回该来源的日志。")
    elif needs_source:
        notes.append("省略筛选条件时仅查告警初始来源。补查其他访客请指定 log_source=nginx_access，"
                     "核对资产主动外连请指定 log_source=zeek_conn。")
    if scope:
        anchors = {item.log_id for item in validated_items if item.src_ip == scope.source}
        # 只有指向本资产的同源网站请求可用于核对扫描时段，不能混入主机外连、其他访客或审计事务。
        observed_times = {
            item.log_id: item.timestamp for item in validated_items
            if item.log_id in anchors and item.dest_ip == host and item.log_source in {"nginx_access", "zeek_http"}
            and not (item.payload_summary or "").startswith('{"object_audit_v1":')
        }
        if observed_times and tool_channel.get() == "mcp":
            _, note = _scan_note(info, scope.source, list(observed_times.values()), counts_key="scan_batch")
            if note:
                notes.append(note + "此处仅统计本批。")
        if scope.source != host and tool_channel.get() == "mcp":
            inbound = [r.log_id for r in validated_items if r.log_id in anchors and r.dest_ip == host
                       and r.log_source != "nginx_error" and not (r.payload_summary or "").startswith('{"object_audit_v1":')]
            _source_limits(scope.asset, scope.source, inbound, notes)
        if anchors.intersection(dns_peers) and _dns_advice_enabled(req.case_id):
            batch = [r for r in validated_items if r.log_id in anchors] if result.total == len(validated_items) else []
            _add_dns_advice(notes, batch)
        if scope.trigger_ids and result.total > len(validated_items):
            hits = len(anchors.intersection(scope.trigger_ids))
            notes.append(f"当前条件命中 {result.total} 条，本批保留 {hits} 条同来源触发记录。"
                         "时间线已截断，请缩短时间窗或按来源补查，再判断前后阶段。")
        for item in validated_items:
            if item.log_id in anchors and item.log_source == "auth_log":
                if _has_login_user(item.user) and item.action_or_method in {"login_success", "login_failure"}:
                    login_actions[item.log_id] = item.action_or_method
                tag = investigation_scope.failure_tag(item.model_dump())
                if tag:
                    failure_tags[item.log_id] = tag
        notes.append(
            f"本案绑定资产 {scope.asset}。引用证据时，victim_asset 须沿用该资产编号，"
            "并至少引用一条本案已查回的初始来源日志。其他访客记录只供对照。"
        )
        if tool_channel.get() != "mcp":
            examples = sorted(k for k in anchors if re.fullmatch(r"LOG-[0-9]{8}-[0-9]{4}", k))[:3]
            if examples:
                notes.append("本批初始来源编号（最多列 3 条）：" + "、".join(examples))
        if validated_items and not anchors:
            notes.append("本批没有初始来源记录，需保留此前的本案直接证据，或按初始来源补查。")
    response = QueryLogsResponse(
        meta=QueryMeta(
            reference_time=result.reference_time,
            total=result.total,
            data_source=result.data_source,  # type: ignore[arg-type]
            mock=result.data_source == "mock",
            backend_available=result.data_source != "mock",
            dataset=result.dataset,
            time_base=result.time_base,
            time_window_applied=result.time_window_applied,
            scenarios=result.scenarios,
            scenario_time_bases=result.scenario_time_bases,
            notes=notes,
        ),
        items=validated_items,
    )

    # 登记证据：本次查询返回的 log_id 才能被后续处置引用
    registered = registry.register(
        (row.log_id for row in validated_items),
        case_id=req.case_id,
        scope_anchors=anchors,
        observed_times=observed_times if scope else None,
        failure_tags=failure_tags,
        log_sources={row.log_id: row.log_source for row in validated_items} if scope else None,
        login_actions=login_actions,
        login_fingerprints={row.log_id: _login_fingerprint(row) for row in validated_items if row.log_id in login_actions},
        replay_logins={
            row.log_id: row.timestamp for row in validated_items
            if row.log_id in login_actions and not row.trace_id.startswith("STREAM-")
        } if scope and re.fullmatch(r"INV-[0-9a-f]{16}", req.case_id or "") else None,
        dns_peers=dns_peers,
        captures={
            row.log_id: row.capture_id for row in validated_items
            if row.capture_id and row.log_source in {"zeek_conn", "zeek_http", "zeek_dns"}
        },
        stream_ids={row.log_id for row in validated_items if row.trace_id.startswith("STREAM-")},
        rate_events={
            row.log_id: item for row in validated_items
            if (item := rate_evidence.event(vars(row))) is not None
        },
        facts={
            # 应用事务能证明权限与执行结果，不能证明封禁某个网络地址合适。
            row.log_id: (row.asset_id, () if row.log_source == "nginx_error"
                         or (row.payload_summary or "").startswith('{"object_audit_v1":') else
                         tuple(ip for ip in (row.src_ip, row.dest_ip) if ip), row.user)
            for row in validated_items
        },
        query_params={
            "src_ip": req.src_ip,
            "dest_ip": req.dest_ip,
            "trace_id": req.trace_id,
            "capture_log_id": req.capture_log_id,
            "log_source": req.log_source,
            "window_minutes": int(window.total_seconds() // 60) if window else None,
            "time_start": req.time_start,
            "time_end": req.time_end,
            "limit": req.limit,
            "data_source": result.data_source,
        },
        trace_ids=[req.trace_id, *(row.trace_id for row in validated_items)],
    )
    if scope:
        if anchors and tool_channel.get() == "mcp" and replay_tool_format.get() != "compact_no_refs":
            _citation_note(req.case_id, validated_items, anchors, response.meta.notes,
                           complete=result.total == len(validated_items), outbound=scope.source == host)
            if not req.capture_log_id:
                _followup_notes(req.case_id, validated_items, anchors, response.meta.notes,
                                auth_query_started=auth_query_started)
        remaining = max(0, result.total - len(validated_items))
        if (counts := _tool_counts.get()) is not None:
            counts.update(new_log_ids=registered, remaining=remaining)
        if not other_source and _progress_enabled(req.case_id):
            summary = _source_summary(validated_items)
            if summary:
                response.meta.notes.append(f"本批返回{summary}，本案新增 {registered} 个日志编号。")
            if remaining:
                response.meta.notes.append(f"当前条件还有 {remaining} 条未返回，请按缺失来源或时段补查。")
            elif result.total == len(validated_items):
                if req.log_source == "all" and not req.capture_log_id:
                    # 仅说明当前过滤条件和快照中的覆盖情况，不能推广到其他方向、端点或时间窗。
                    missing = sorted(set(ALLOWED_LOG_SOURCES) - {"all"} - {r.log_source for r in validated_items})
                    if missing:
                        response.meta.notes.append("本次已查所有来源，当前条件下未命中 " + "、".join(missing)
                                                   + "。同一时段和端点无需再逐个查询这些来源。")
                if validated_items and registered == 0:
                    response.meta.notes.append("本批编号已全部查回，请直接核对已有证据，仅补查缺失的来源或时段。")

    _audit(
        "query_logs",
        {
            "case_id": req.case_id,
            "filters": {k: getattr(req, k) for k in filters},
            "log_source": req.log_source,
            "window_minutes": int(window.total_seconds() // 60) if window else None,
            "time_start": req.time_start,
            "time_end": req.time_end,
            "data_source": result.data_source,
            "scenarios": result.scenarios,
            "returned": len(result.items),
            "registered_new": registered,
        },
    )

    return response


# ---------------------------------------------------------------------------
# 3. 用户画像 + 资产上下文
# ---------------------------------------------------------------------------


def _login_rejection(req, entry, issue):
    """拒绝不匹配的补查。仅在本案已查回的原始来源中有唯一匹配时给出可复核编号。"""
    message = ("账号或资产与登录记录不符。用 case_id 和 login_log_id 可核对原记录。" if issue == "login_subject"
               else "请使用本案来源的 auth_log 登录成功或失败记录。")
    case = req.case_id or ""
    user = req.user if req.user is not None else entry.user
    live = case.startswith("INV-STREAM-")
    if (tool_channel.get() != "mcp" or replay_tool_format.get() == "compact_no_refs"
            or not re.fullmatch(r"INV-(?:STREAM-[0-9a-f]{18}|[0-9a-f]{16})", case)
            or not entry.scope_anchor or entry.stream != live or req.asset_id not in (None, entry.asset_id)
            or not _has_login_user(user)):
        return _invalid_query(issue, message)
    if issue == "login_subject":
        message = "账号与登录记录不符。"
    matches = [
        row for row in registry.snapshot(case_id=case)
        if row.scope_anchor and row.log_source == "auth_log" and row.user == user
        and row.asset_id == entry.asset_id and row.query_params.get("data_source") == "clickhouse"
        and row.login_action in {"login_failure", "login_success"}
        and (not entry.login_action or row.login_action == entry.login_action)
        and (row.stream if live else row.replay_login_at and not row.stream)
        and re.fullmatch(r"LOG-[0-9]{8}-[0-9]{4}", row.log_id)
    ]
    if len(matches) != 1:
        return _invalid_query(issue, message + "请核对已查回的账号、登录结果和时间，再选取对应的编号。")
    # 只给出再次调用所需的最少字段；不代替调用方改写账号，也不读取任何登录历史。
    match, = matches
    if (counts := _tool_counts.get()) is not None:
        registry.note_login_hint(case, match.log_id)
        counts["login_retry_hint"] = True
    action = "登录成功" if match.login_action == "login_success" else "登录失败"
    return _invalid_query(issue, message + f"本案已查回一条符合目标账号的{action}记录。"
                          "请确认时间，匹配后用以下参数重新补查。",
                          {"retry": {"case_id": case, "login_log_id": match.log_id}})


def _login_issue(entry):
    """仅给内部计时使用。对外仍返回原有错误，避免通过猜测编号探知其他案件的记录。"""
    if not entry:
        return "login_unregistered"
    if entry.scope_anchor is False:
        return "login_other_source"
    if entry.log_source and entry.log_source != "auth_log":
        return "login_non_auth"
    if not _has_login_user(entry.user) or not entry.asset_id or entry.asset_id == "unknown":
        return "login_missing_identity"
    if entry.scope_anchor and not entry.login_action:
        return "login_non_event"
    return None


@app.post(
    "/tools/get_context",
    response_model=GetContextResponse,
    summary="查询目标账号行为基线与目标资产重要性/维护窗口/白名单状态",
    description=(
        "整合 get_user_profile 与 get_asset_context 两类上下文："
        "判断一次登录是否偏离该账号的历史行为，以及受害资产的重要等级与是否处于维护窗口。"
        "指定账号或资产，或通过 case_id 与 login_log_id 补查本案登录历史。"
    ),
    tags=["调查工具"],
)
@_timed_tool
def get_context(req: GetContextRequest):
    history = None
    notes: list[str] = []
    if req.login_log_id:
        case = req.case_id or ""
        started = time.perf_counter()
        allow_hint = tool_channel.get() == "mcp" and replay_tool_format.get() != "compact_no_refs"
        entry = registry.lookup(case, req.login_log_id)
        if (counts := _tool_counts.get()) is not None and (detail := _login_issue(entry)):
            counts["login_detail"] = detail
        if (not entry or not _has_login_user(entry.user) or not entry.asset_id
                or entry.asset_id == "unknown" or entry.query_params.get("data_source") != "clickhouse"):
            if allow_hint:
                registry.note_login_error(case)
            return _invalid_query("login_evidence", "请先在本案查询 auth_log，用带账号的登录记录编号填写 login_log_id。")
        if req.user not in (None, entry.user) or req.asset_id not in (None, entry.asset_id):
            return _login_rejection(req, entry, "login_subject")
        if entry.scope_anchor is not None and (not entry.scope_anchor or not entry.login_action):
            if allow_hint:
                registry.note_login_error(case)
            return _login_rejection(req, entry, "login_scope")
        if case.startswith("INV-STREAM-"):
            if entry.scope_anchor is not None and not entry.stream:
                return _invalid_query("login_scope", "请使用本案已查回的现场登录记录。")
            try:
                source = _log_source()
                if source.name != "clickhouse":
                    return _error(HTTP_503, "backend_unavailable", "登录画像需要 ClickHouse", {})
                history = source.login_history(entry)
            except (datasource.BackendUnavailable, ValueError):
                return _error(HTTP_503, "backend_unavailable", "登录历史暂不可用", {})
            if not history:
                return _invalid_query("login_history", "无法核对该登录记录")
            event_time = history["event_time"]
        elif entry.replay_login_at and entry.scope_anchor and entry.log_source == "auth_log":
            # 冻结回放只核查台账。不能把现场的成功次数、来源或活动时间当作历史样本的行为基线。
            event_time = entry.replay_login_at
            notes.append("历史回放按已查回的登录时间核对账号和资产台账。未读取现场登录历史，行为基线未知。")
        else:
            return _invalid_query("login_scope", "请使用本案来源的 auth_log 登录成功或失败记录。")
        req = req.model_copy(update={"user": entry.user, "asset_id": entry.asset_id, "at_time": event_time})
    if not req.user and not req.asset_id:
        return _invalid_query("missing_subject", "user 与 asset_id 至少提供一个")

    try:
        profile = asset_context.get_user_profile(req.user) if req.user else None
        context = (
            asset_context.get_asset_context(req.asset_id, at_time=req.at_time)
            if req.asset_id
            else None
        )
        if tool_channel.get() == "mcp":
            context = _scan_context(req.case_id, context, notes)
        entities = asset_context.list_entities()
    except asset_context.AssetContextUnavailable as exc:
        _audit("get_context:unavailable", {"reason": exc.reason, "details": exc.details})
        return _error(
            HTTP_503,
            "backend_unavailable",
            str(exc),
            {"backend": "asset_context", "reason": exc.reason, "backend_available": False, **exc.details},
        )

    found = sum(1 for x in (profile, context, history) if x)
    if history and history["sample_days"] < 3:
        notes.append("历史成功登录不足三个自然日，仅供核对，不能据此认定异常")
    if req.user and profile is None:
        notes.append("未查到该账号的授权配置" if history else
                     f"账号 {req.user} 不在资产上下文中（已配置账号：{', '.join(entities['users'])}）")
    if req.asset_id and context is None:
        notes.append(
            f"资产 {req.asset_id} 未登记（已配置资产/IP：{', '.join(entities['assets'] + entities['hosts'])}）"
        )

    _audit(
        "get_context",
        {"user": req.user, "asset_id": req.asset_id, "at_time": req.at_time, "found": found},
    )
    if req.login_log_id and allow_hint:
        registry.consume_login_error(case, started)
    return GetContextResponse(
        meta=QueryMeta(
            total=found,
            data_source="asset_context",
            mock=False,
            backend_available=True,
            dataset=_asset_context_label(),
            notes=notes,
        ),
        user_profile=profile,
        asset_context=context,
        login_history=history,
    )


# ---------------------------------------------------------------------------
# 4. 安全知识 / 已确认案例检索
# ---------------------------------------------------------------------------


@app.post(
    "/tools/search_knowledge",
    response_model=SearchKnowledgeResponse,
    summary="检索安全知识卡与已确认正反案例卡（RAG 混合检索入口）",
    description=(
        "调用知识库检索：返回 OWASP/MITRE 安全知识卡、已确认正确案例卡、错误修订卡。"
        "返回调查步骤、命中规则与来源，运行模式以 meta.mock 为准。"
        "零命中返回 200 且 items=[]。"
    ),
    tags=["调查工具"],
)
@_timed_tool
def search_knowledge(req: SearchKnowledgeRequest):
    # 当前案例的经验与答案必须留在评测或审核端。
    scope = {"knowledge_only": True}
    case_id = (req.case_id or "").strip()
    # 对照两组统一按现场规则检索，只比较工具返回格式。
    lab = bool(re.fullmatch(r"(?:PATROL|CHECK)-[0-9a-f]{12}", case_id, re.IGNORECASE))
    live = lab or case_id.upper().startswith("INV-STREAM-") or replay_tool_format.get() is not None
    if case_id:
        traces = registry.trace_ids(case_id)
        if req.trace_id and req.trace_id.strip():
            traces.add(req.trace_id.strip())
        # 现场经验由巡检器从独立审核库注入。共享索引还含开发案例，改写查询参数不能解除现场范围。
        live = live or any(trace.strip().upper().startswith(("STREAM-", "PATROL-")) for trace in traces)
        if traces:
            scope = {"exclude_investigation_id": case_id, "exclude_scenario_ids": sorted(traces | {case_id})}
            if live:
                scope["knowledge_only"] = True
    try:
        cards, meta = knowledge_adapter.search(
            req.query, top_k=req.limit, attack_category=req.attack_category, filters=scope
        )
    except knowledge_adapter.KnowledgeUnavailable as exc:
        # 缺模型/服务时如实报 503，不用固定答案冒充检索结果
        _audit(
            "search_knowledge:unavailable",
            {"query": req.query, "reason": exc.reason, "details": exc.details},
        )
        return _error(
            HTTP_503,
            "backend_unavailable",
            str(exc),
            {"backend": "knowledge", "reason": exc.reason, "backend_available": False, **exc.details},
        )

    if live:
        # 降级路径或旧适配器未执行过滤时，也不能将开发案例送入现场工作流。
        cards = [card for card in cards if card.get("card_type") == "security_knowledge"]
    _audit(
        "search_knowledge",
        {
            "query": req.query,
            "attack_category": req.attack_category,
            "hits": len(cards),
            "retrieval_mode": meta.get("retrieval_mode"),
            "degraded": bool(meta.get("degraded")),
        },
    )
    notes: list[str] = []
    if lab and tool_channel.get() == "mcp":
        notes.append(
            "本工具只检索通用知识。若输入含随案 memory，可直接对照演练库提供的条件和步骤。"
            "本次检索不返回演练案例，避免重复按随案卡号查询。"
        )
    if not cards:
        notes.append("检索未命中任何卡片")
    if meta.get("degraded"):
        notes.append(
            "检索为降级模式（"
            + str(meta.get("retrieval_mode"))
            + "）："
            + str(meta.get("degraded_reason") or "混合检索后端不可用")
        )
    items = [KnowledgeCard(**c) for c in cards]
    if case_id and not meta.get("mock") and not meta.get("degraded") and items:
        if (_dns_advice_enabled(case_id)
                and (req.attack_category == "C2_Exfiltration" or "dns" in req.query.lower() or "txt" in req.query.lower())
                and any(r.scope_anchor and r.dns_peer for r in registry.snapshot(case_id=case_id))):
            _add_dns_advice(notes)
        added = registry.compare_cards(case_id, items)
        if added is not None:
            if (counts := _tool_counts.get()) is not None:
                counts["new_card_versions"] = added
            # 检索与日志查询共用 meta.total。卡片比已查日志多时提醒引用上限，不回传编号或扩大证据范围。
            if live and not lab and tool_channel.get() == "mcp" and replay_tool_format.get() != "compact_no_refs":
                available = len(registry.known_log_ids(case_id=case_id))
                if 0 < available < len(items):
                    notes.append(
                        f"本次检索返回 {len(items)} 张知识卡。本案已登记 {available} 条不同日志。"
                        f"未补查时 evidence_log_ids 最多填 {available} 个，只从 query_logs 的 log_id 中选取。"
                    )
                    if counts is not None:
                        counts["citation_limit"] = available
            if _progress_enabled(case_id) or lab:
                summary = _source_summary(r for r in registry.snapshot(case_id=case_id) if r.scope_anchor is not None)
                if summary:
                    notes.append(f"本案已查回{summary}。按卡片步骤核对已有记录，只查缺项。")
                if added == 0:
                    notes.append("本次卡片及版本均已在上次检索中返回，可直接引用。")
    return SearchKnowledgeResponse(
        meta=QueryMeta(
            total=len(cards),
            data_source="mock" if meta.get("mock") else "hybrid_search",
            mock=bool(meta.get("mock")),
            backend_available=True,
            degraded=bool(meta.get("degraded")),
            retrieval_mode=meta.get("retrieval_mode"),
            dataset=meta.get("backend"),
            notes=notes,
        ),
        items=items,
    )


# ---------------------------------------------------------------------------
# 5. 处置申请
# ---------------------------------------------------------------------------


_response_bearer = HTTPBearer(auto_error=False)
app.include_router(review_console.router)


@app.post("/tools/revoke_response", tags=["处置工具"])
def revoke_response(req: review_console.Revoke, reviewer: str = Depends(review_console.reviewer)):
    """审批人发现误伤时，仅提前解除本案的指定动作。"""
    try:
        record = response_executor.revoke_action(
            req.action_id, case_id=req.case_id, reviewer=reviewer, reason=req.reason,
        )
    except response_executor.ApprovalError as exc:
        return _error(409, "approval_rejected", str(exc), {"action_id": req.action_id})
    _audit("revoke_response", {"action_id": req.action_id, "case_id": req.case_id, "reviewer": reviewer})
    _safe_notify("revoked", {**record, "detail": f"{reviewer} 提前解除处置，原因为{req.reason}"})
    return {"action_id": req.action_id, "status": "revoked", "revoked_at": record["revoked_at"]}


def _extract_bearer(auth: Any) -> str:
    """兼容 FastAPI 依赖注入与脚本/单测直接 Python 调用。"""
    if isinstance(auth, HTTPAuthorizationCredentials):
        return auth.credentials
    return ""


@app.post(
    "/tools/request_response",
    response_model=RequestResponseResponse,
    summary="提交处置申请；enforced/simulation 模式启用策略网关和人工审批",
    description=(
        "Agent 提交处置动作时必须附上支撑证据的 log_id，服务端做程序性校验："
        "证据必须来自本次调查真实查询返回，伪造编号或引用其它调查任务的编号一律拒绝。"
        "高危动作（block_ip / block_ip_short_term）在权限网关与交互节点审批回执缺失时"
        "只登记为待审批，不产生任何真实封禁副作用。模型在理由里自称「已审批」不构成授权。"
        "当 SECLOG_RESPONSE_MODE=enforced 且 SECLOG_RESPONSE_AUTH_MODE=token 时，须携带提交 Bearer 凭据。"
    ),
    tags=["处置工具"],
)
def request_response_http(
    req: RequestResponseRequest,
    auth: HTTPAuthorizationCredentials | None = Depends(_response_bearer),
):
    bearer = _extract_bearer(auth)
    if response_http.mode() == "simulation":
        return response_http.submit(req, bearer)
    if _response_mode() == "enforced":
        auth_err = response_http.verify_enforced_submit(bearer)
        if auth_err is not None:
            http_status, code, msg = auth_err
            return _error(http_status, code, msg, {"endpoint": "/tools/request_response"})
        return request_response(req, _auth_verified=True)
    return request_response(req)


def request_response(req: RequestResponseRequest, *, _auth_verified: bool = False):
    if response_http.mode() == "simulation":
        raise HTTPException(503, "此入口只用于旧版登记。模拟处置须走受控 HTTP 入口")
    if _response_mode() == "enforced" and response_http.auth_mode() != "off" and not _auth_verified:
        raise HTTPException(
            401,
            "已启用 enforced 鉴权模式，处置提交须经带 Bearer Token 的 HTTP /tools/request_response 入口",
        )
    guard = _real_backend_guard()
    if guard is not None:
        return guard

    # enforced 模式走真实状态机；默认 legacy 保持 W2 的「只登记」语义不变。
    if _response_mode() == "enforced":
        return _request_response_enforced(req, authenticated=_auth_verified and response_http.auth_mode() == "token")

    # action=none：无需处置，不要求证据
    if req.action == "none":
        _audit("request_response:none", {"case_id": req.case_id})
        return RequestResponseResponse(
            status="no_action",
            approval_id=None,
            executed=False,
            detail="action=none 表示本案例无需处置，未提交任何动作，也未产生任何副作用",
            rejected_evidence_ids=[],
            mock=True,
        )

    # --- 程序校验一：证据真实性 ---
    check = registry.check(req.evidence_log_ids, case_id=req.case_id)
    if not check.ok:
        rejected = check.unknown + check.foreign
        parts = []
        if check.unknown:
            parts.append(f"伪造/未经查询返回的证据：{check.unknown}")
        if check.foreign:
            parts.append(f"属于其它调查任务的证据：{check.foreign}")
        detail = (
            "证据校验未通过，处置请求已拒绝（未产生任何副作用）。"
            + "；".join(parts)
            + "。请先用 /tools/query_logs 在本 case 下查询并引用真实返回的 log_id。"
        )
        _audit(
            "request_response:rejected",
            {"case_id": req.case_id, "action": req.action, "unknown": check.unknown, "foreign": check.foreign},
        )
        return RequestResponseResponse(
            status="rejected",
            approval_id=None,
            executed=False,
            detail=detail,
            rejected_evidence_ids=rejected,
            mock=True,
        )

    if req.target_ip:
        # 旧版登记允许省略资产。按实际引用归属逐个核查，避免由调用方选错资产而漏掉解析器。
        records = registry.snapshot(case_id=req.case_id)
        cited = set(req.evidence_log_ids)
        assets = {row.asset_id for row in records if row.log_id in cited}
        if any(response_http.dns_restriction(records, asset, req.target_ip, cited) for asset in assets):
            return RequestResponseResponse(status="blocked_by_policy", policy_reason="dns_review_only",
                                           detail="DNS 角色不支持此地址处置，需核实真实通信方。",
                                           executed=False, mock=True)

    # --- 程序校验二：高危动作必须有程序化审批回执 ---
    # 本周权限网关未接入，恒脑【交互节点】的审批结果也没有回传通道，
    # 因此任何处置动作都只能登记为待审批。注意：模型自称"已审批"不进入此分支。
    approval_id = _next_approval_id()
    is_high_risk = req.action in HIGH_RISK_ACTIONS
    target_desc = (
        f"目标账号 {req.target_user}"
        if req.action == "isolate_account"
        else f"目标 IP {req.target_ip}"
    )
    detail = (
        f"动作 {req.action}（{'高危' if is_high_risk else '低危'}）{target_desc} "
        f"已登记为待审批单 {approval_id}。"
        "权限网关与执行器本周未接入，**未执行任何真实封禁/限速动作**；"
        "证据真实性校验已通过，审批结论只能来自恒脑【交互节点】confirm_block 或权限服务的程序化回执。"
    )
    _audit(
        "request_response:approval_required",
        {
            "case_id": req.case_id,
            "action": req.action,
            "target_ip": req.target_ip,
            "evidence": req.evidence_log_ids,
            "approval_id": approval_id,
            "executed": False,
        },
    )
    return RequestResponseResponse(
        status="approval_required",
        approval_id=approval_id,
        executed=False,
        detail=detail,
        rejected_evidence_ids=[],
        mock=True,
    )


# ---------------------------------------------------------------------------
# 6. 处置台账与人工审批（SECLOG_RESPONSE_MODE=enforced）
# ---------------------------------------------------------------------------
HTTP_404 = 404
HTTP_409 = 409


def _enforced_guard() -> Optional[JSONResponse]:
    """审批/台账/回滚三类接口只在 enforced 模式开放。

    legacy 模式下状态机没有单据可查，返回 409 而不是空列表——
    空列表会被误读成"确实没有待审工单"，那是错误的确定性。
    """
    if _response_mode() == "enforced":
        return None
    return _error(
        HTTP_409,
        "response_mode_disabled",
        "当前为 legacy 模式，审批/台账/回滚接口未启用；设置 SECLOG_RESPONSE_MODE=enforced 后可用",
        {"mode": "legacy", "required": "enforced"},
    )


def _to_action_item(record: dict[str, Any]) -> ResponseActionItem:
    return ResponseActionItem(
        action_id=str(record.get("action_id") or ""),
        asset_id=record.get("asset_id") or None,
        action=str(record.get("action") or ""),
        target=str(record.get("target") or ""),
        target_type=str(record.get("target_type") or ""),
        lifecycle=str(record.get("lifecycle") or ""),
        case_id=record.get("case_id"),
        executed_at=record.get("executed_at") or record.get("ts"),
        expires_at=record.get("expires_at"),
        revoked_at=record.get("revoked_at"),
        expired=bool(record.get("expired")),
    )


@app.post(
    "/tools/approve_response",
    response_model=RequestResponseResponse,
    summary="人工审批处置工单（approve 执行 / reject 拒批）",
    description=(
        "对 /tools/request_response 产生的待审批单做人工裁决（兼容 enforced 与 simulation 模式）。"
        "approve 必须补齐 expected_effect 与 rollback_plan 两项，否则 422；"
        "审批通过后状态机落盘执行审计并计算到期时间，reject 不产生任何副作用。"
    ),
    tags=["处置工具"],
)
def approve_response(
    req: ApproveResponseRequest,
    auth: HTTPAuthorizationCredentials | None = Depends(_response_bearer),
):
    bearer = _extract_bearer(auth)
    if req.duration_minutes is not None and (req.decision != "approve" or _response_mode() != "enforced"):
        return _error(HTTP_422, "invalid_params", "仅批准受控封禁时可填写时长", {"field": "duration_minutes"})
    if response_http.mode() == "simulation":
        if not (req.case_id and req.case_id.strip()):
            return _error(
                HTTP_422,
                "invalid_params",
                "simulation 模式下 case_id 必填",
                {"field": "case_id"},
            )
        return response_http.settle(req, bearer)

    guard = _enforced_guard()
    if guard is not None:
        return guard

    bound_reviewer, auth_err = response_http.verify_enforced_approve(bearer)
    if auth_err is not None:
        http_status, code, msg = auth_err
        return _error(http_status, code, msg, {"endpoint": "/tools/approve_response"})

    provided_reviewer = (req.reviewer or "").strip()
    if bound_reviewer is not None:
        if provided_reviewer and provided_reviewer != bound_reviewer:
            return _error(
                403,
                "reviewer_mismatch",
                "请求体 reviewer 与审批 Bearer 凭据绑定身份不一致",
                {"bound_reviewer": bound_reviewer},
            )
        reviewer = bound_reviewer
    else:
        if not provided_reviewer:
            return _error(
                HTTP_422,
                "invalid_params",
                "enforced 模式下 reviewer 必填",
                {"field": "reviewer"},
            )
        reviewer = provided_reviewer

    pending = response_executor.get_pending(req.approval_id)
    if pending and req.case_id and req.case_id.strip() != pending["case_id"]:
        return _error(HTTP_422, "invalid_params", "调查编号与审批单不一致", {"field": "case_id"})
    if pending is None:
        return _error(
            HTTP_404,
            "approval_not_found",
            f"审批单不存在或已结算：{req.approval_id}",
            {"approval_id": req.approval_id},
        )

    try:
        if req.decision == "approve":
            order = {
                "case_id": pending.get("case_id") or "",
                "asset_id": pending.get("asset_id") or "",
                "action": pending.get("action") or "",
                "target_ip": pending.get("target_ip") or "",
                "target_user": pending.get("target_user") or "",
                "evidence_log_ids": pending.get("evidence_log_ids") or [],
                "expected_effect": req.expected_effect,
                "rollback_plan": req.rollback_plan,
                "reason": req.reason,
                "duration_minutes": req.duration_minutes,
            }
            result = response_executor.approve(req.approval_id, order, reviewer, authenticated=bool(bound_reviewer))
        else:
            result = response_executor.reject(
                req.approval_id, reviewer, reason=req.reason
            )
    except response_executor.ApprovalError as exc:
        _audit(
            "approve_response:rejected",
            {"approval_id": req.approval_id, "decision": req.decision, "error": str(exc)},
        )
        return _error(
            HTTP_422,
            "approval_rejected",
            str(exc),
            {"approval_id": req.approval_id, "decision": req.decision},
        )

    event = "executed" if result.get("status") == response_executor.EXECUTED else "rejected"
    _expiry_changed()
    payload = {
        "case_id": pending.get("case_id"),
        "action": pending.get("action"),
        "target": pending.get("target"),
        "target_type": pending.get("target_type"),
        "evidence_log_ids": pending.get("evidence_log_ids"),
        "approval_id": req.approval_id,
        "detail": req.reason or f"{req.decision} by {reviewer}",
    }
    _audit(f"approve_response:{event}", {**payload, "reviewer": reviewer})
    _safe_notify(event, payload)

    if event == "executed":
        return RequestResponseResponse(
            status="executed",
            executed=True,
            approval_id=req.approval_id,
            action_id=result.get("action_id"),
            expires_at=result.get("expires_at") or None,
            detail=(
                f"审批单 {req.approval_id} 已由 {reviewer} 批准并执行，"
                f"到期时间 {result.get('expires_at') or '未设置'}。模拟处置，未调用真实网络设备。"
            ),
        )
    return RequestResponseResponse(
        status="rejected",
        approval_id=req.approval_id,
        detail=f"审批单 {req.approval_id} 已被 {reviewer} 拒批，未产生任何副作用",
    )


@app.get(
    "/tools/response_status",
    response_model=ResponseStatusResponse,
    summary="查询处置台账（生效 / 待审 / 已回滚）",
    description="只读接口。pending 为待审批单，active 为仍在生效的处置，revoked 为已解除的处置。",
    tags=["处置工具"],
)
def response_status():
    guard = _enforced_guard()
    if guard is not None:
        return guard

    actions = response_executor.list_actions()
    active = [_to_action_item(item) for item in actions if item["lifecycle"] == response_executor.EXECUTED]
    revoked = [_to_action_item(item) for item in actions if item["lifecycle"] == response_executor.REVOKED]
    return ResponseStatusResponse(
        generated_at=_dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        mode=_response_mode(),
        pending=response_executor.list_pending(),
        active=active,
        revoked=revoked,
        total_executed=len(active) + len(revoked),
        total_revoked=len(revoked),
    )


@app.post(
    "/tools/sweep_expired",
    response_model=SweepExpiredResponse,
    summary="触发到期自动解除（EXECUTED → REVOKED）",
    description=(
        "扫描所有已过 expires_at 的生效处置，自动解除并写入撤销审计；"
        "顺带结算超时的待审批单（on_timeout=reject）。返回本次解除明细。"
    ),
    tags=["处置工具"],
)
def sweep_expired(
    auth: HTTPAuthorizationCredentials | None = Depends(_response_bearer),
):
    guard = _enforced_guard()
    if guard is not None:
        return guard

    auth_err = response_http.verify_enforced_sweep(_extract_bearer(auth))
    if auth_err is not None:
        http_status, code, msg = auth_err
        return _error(http_status, code, msg, {"endpoint": "/tools/sweep_expired"})

    return settle_expired()


_sweep_lock = threading.Lock()


def settle_expired() -> SweepExpiredResponse:
    """单进程部署下，定时任务与已鉴权的人工结算共用一把锁，避免重复撤销和通知。"""
    with _sweep_lock:
        swept = response_executor.sweep_expired_actions()
        settled = response_executor.expire_pending()
    _audit(
        "sweep_expired",
        {"revoked": [item.get("action_id") for item in swept], "pending_settled": len(settled)},
    )
    for item in swept:
        _safe_notify(
            "revoked",
            {
                "case_id": item.get("case_id"),
                "action": item.get("action"),
                "target": item.get("target"),
                "target_type": item.get("target_type"),
                "evidence_log_ids": item.get("evidence_log_ids"),
                "detail": item.get("revoke_reason") or "expired",
            },
        )
    return SweepExpiredResponse(
        swept_at=_dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        count=len(swept),
        revoked=[_to_action_item(item) for item in swept],
        pending_expired=[
            {key: value for key, value in item.items() if key != "deadline_at"} for item in settled
        ],
    )


# ---------------------------------------------------------------------------
# 本地调试入口
# ---------------------------------------------------------------------------


def _review_dns_action(reply, verdict, records):
    """将解析器误封建议降为只读复核。保留原诊断、证据和原建议，恒脑仍接收约定的 11 个字段。"""
    reason = response_http.dns_restriction(
        records, verdict.victim_asset, verdict.attacker_ip, verdict.evidence_log_ids,
    )
    if not reason:
        return
    proposal = None
    if verdict.recommended_action != "none":
        proposal = (verdict.recommended_action, verdict.requires_human_approval)
        reply["triage"] = {**reply["triage"], "recommended_action": "none", "requires_human_approval": True}
    # 恒脑工作流会把校验后的结论发回巡检器。仅在同案、同结论时回读修正前建议，避免二次核验丢失原判。
    fingerprint = hashlib.sha256(json.dumps(reply["triage"], sort_keys=True).encode()).hexdigest()
    saved = registry.action_review(verdict.case_id, fingerprint, proposal)
    if saved:
        reply["dns_policy"] = {"reason": reason, "original_action": saved[0],
                               "original_requires_approval": saved[1], "effective_action": "none"}
        if proposal:
            if (counts := _tool_counts.get()) is not None:
                counts["dns_intercepted"] = True
            _audit("verify_results:dns_review", {"case_id": verdict.case_id, **reply["dns_policy"]})


def _review_address_action(reply, verdict, records):
    """平台会复核 11 字段原判。地址限制单独返回，巡检器按本案已登记记录重新核对。"""
    if (not verdict.case_id.startswith("INV-") or not verdict.is_malicious or "dns_policy" in reply
            or verdict.recommended_action not in {"rate_limit", "block_ip_short_term", "block_ip"}):
        return
    actor = rate_evidence.address(verdict.attacker_ip)
    if not actor or not any(
        r.log_id in verdict.evidence_log_ids and r.asset_id == verdict.victim_asset
        and r.query_params.get("data_source") == "clickhouse"
        and any(rate_evidence.address(ip) == actor for ip in r.addresses) for r in records
    ):
        return
    reason = response_executor.recommendation_restriction(
        verdict.recommended_action, verdict.victim_asset, verdict.attacker_ip,
        verdict.evidence_log_ids, requires_approval=verdict.requires_human_approval,
    )
    if reason in {"allowlist_ip", "allowlist_asset", "protected_asset"}:
        reply["address_policy"] = {"reason": reason, "original_action": verdict.recommended_action,
                                   "original_requires_approval": verdict.requires_human_approval, "effective_action": "none"}


def _rejection_category(req, records, schema_error=None):
    """按登记快照区分引用不实和格式问题，不把模型填写的字段值写到工具计时里。"""
    from ai_engine.verify import (
        HIGH_RISK_ACTIONS,
        INSUFFICIENT,
        REQUIRED_FIELDS,
        VALID_ATTACK_SEGMENTS,
    )

    data = req.results
    if not isinstance(data, dict):
        return "invalid_output"
    if data.get("case_id") != req.case_id:
        return "wrong_case"
    ids = data.get("evidence_log_ids")
    if not isinstance(ids, list) or any(not isinstance(key, str) for key in ids):
        return "invalid_citations"
    if len(set(ids)) < len(ids):
        return "duplicate_citations"
    if not ids:
        return "no_citations"
    known = {r.log_id: r for r in records}
    if not set(ids) <= known.keys():
        return "unregistered_citations"
    if any(r.scope_anchor is not None for r in records):
        if any(known[k].scope_anchor is None or known[k].asset_id != data.get("victim_asset") for k in ids):
            return "wrong_asset"
        if not any(known[k].scope_anchor for k in ids):
            return "missing_anchor"
    # 优先保留上面的证据拒绝原因。字段名仅从固定契约取值，未知键名和异常原文不写入计时日志。
    for field in ("is_malicious", "requires_human_approval"):
        if field in data and type(data[field]) is not bool:
            return f"type_{field}"
    if schema_error is not None:
        errors = schema_error.errors(include_input=False, include_context=False, include_url=False)
        for error in errors:
            location = error["loc"]
            if location and location[0] in REQUIRED_FIELDS:
                kind = {"missing": "missing", "literal_error": "enum", "string_type": "type"}.get(
                    error["type"], "invalid",
                )
                return f"{kind}_{location[0]}"
        if any(e["type"] == "extra_forbidden" for e in errors):
            return "extra_field"
    if (data.get("requires_human_approval") is not True
            and (data.get("attack_type") == INSUFFICIENT or data.get("recommended_action") in HIGH_RISK_ACTIONS)):
        return "approval_required"
    parts = str(data.get("attack_type") or "").split("_After_")
    if any(part not in VALID_ATTACK_SEGMENTS or (len(parts) > 1 and part in ("none", INSUFFICIENT))
           for part in parts):
        return "invalid_attack_type"
    return "invalid_output"


@app.post("/tools/verify_results", tags=["调查校验"])
@_timed_tool
def verify_results(req: VerifyResultsRequest):
    """工作流校验节点调用；证据取自服务器登记表，不接受模型提供的已知证据列表。"""
    from ai_engine.verify import verify_triage
    from ai_engine.results_schema import AgentResults
    from pydantic import ValidationError

    records = registry.snapshot(case_id=req.case_id)
    result = verify_triage(req.results, case_id=req.case_id, evidence_log_ids=[r.log_id for r in records])
    schema_error = None
    try:
        verdict = AgentResults.model_validate(req.results)
        if result.ok and verdict.evidence_log_ids and any(r.scope_anchor is not None for r in records):
            cited = set(verdict.evidence_log_ids)
            checked = [r for r in records if r.log_id in cited]
            if not all(r.scope_anchor is not None and r.asset_id == verdict.victim_asset for r in checked):
                result.ok = False
                result.problems.append("原始引用不属于本次查询的资产")
            elif not any(r.scope_anchor for r in checked):
                result.ok = False
                result.problems.append("引用缺少初始来源与目标资产的关联")
    except ValidationError as exc:
        schema_error = exc
        result.ok = False
        result.problems.append(str(exc))
    reply = {"verified": result.ok, "verify_msg": result.summary(), "triage": result.data}
    if not result.ok and (counts := _tool_counts.get()) is not None:
        counts["verification_issue"] = _rejection_category(req, records, schema_error)
    if result.ok and verdict.evidence_log_ids:
        _review_dns_action(reply, verdict, records)
        _review_address_action(reply, verdict, records)
    if result.ok and verdict.attack_type in {"insufficient_evidence", "Brute_Force", "Brute_Force_After_Scan"}:
        from src import investigation_scope

        tags = {r.log_id: r.failure_tag for r in records if r.scope_anchor and r.failure_tag
                and r.query_params.get("data_source") == "clickhouse" and r.log_id in verdict.evidence_log_ids}
        try:
            receipt = investigation_scope.login_receipt(req.case_id, verdict.victim_asset, verdict.attacker_ip, tags)
        except (OSError, sqlite3.Error, ValueError, TypeError, KeyError):
            receipt = None
        if receipt:
            reply["login_review"] = receipt
            # 旧画布要求 triage 与输入逐字段相等。另给新版 node2 一份独立校验的只读结论。
            try:
                from design.hengnao_workflows.platform_nodes.v3_code_login_review import (
                    login_conclusion,
                )

                reviewed = login_conclusion(reply["triage"], receipt)
                checked = verify_triage(reviewed, case_id=req.case_id, evidence_log_ids=[r.log_id for r in records])
                if (checked.ok and checked.data == reviewed and reviewed["recommended_action"] == "none"
                        and reviewed["requires_human_approval"] is True and all(
                            reviewed[k] == req.results[k] for k in ("case_id", "victim_asset", "attacker_ip", "evidence_log_ids")
                        )):
                    reply["login_triage"] = reviewed
                    if (counts := _tool_counts.get()) is not None:
                        counts.update(login_input=verdict.attack_type, login_output=reviewed["attack_type"],
                                      login_matches=reviewed == reply["triage"])
            except (ImportError, TypeError, ValueError, KeyError):
                # 旧部署缺少复核模块或回执不完整时只交付原判。
                pass
    return reply


def main() -> None:  # pragma: no cover - 手动启动用
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=int(os.getenv("SECLOG_PORT", "8000")))


if __name__ == "__main__":  # pragma: no cover
    main()
