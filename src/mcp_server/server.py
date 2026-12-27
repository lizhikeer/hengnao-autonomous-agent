"""SecLog MCP 服务（Week 1 骨架）。

概念区分（Issue #4 第 4 条明确要求，勿混为一谈）
------------------------------------------------
* ``src/api/app.py`` 是 **FastAPI 路由**：恒脑平台用【API 工具】+【插件节点】以 HTTP 方式调用。
* 本文件是 **MCP 服务**：用 MCP 官方 Python SDK（``mcp`` 包）暴露工具，供支持 MCP 的客户端
  （恒脑【自规划节点】、Claude Desktop、Codex 等）做 ``tools/list`` 发现与 ``tools/call`` 调用。
* 两者共用同一份业务逻辑与同一份证据登记表（都是 ``src/api`` 下的实现），
  但一个是 REST 接口、一个是 MCP 协议端点。**把 FastAPI 路由称作 MCP 服务是错误的。**

传输方式
--------
* ``stdio``：本地子进程直连（默认）。恒脑 SaaS 云端**无法**直连本地 stdio 进程。
* ``streamable-http``：MCP 的 HTTP 传输。恒脑平台实际支持哪种 MCP 传输方式，
  目前**未在平台上验证**（见 week1_acceptance.md 的"未验证"清单），
  因此第一周对外只承诺 HTTP API 工具这条主线，MCP 作为兼容性预留。

启动：
    .venv/Scripts/python -m mcp_server.server                  # stdio
    .venv/Scripts/python -m mcp_server.server --transport http # streamable-http
需在 ``src`` 目录下运行，或把 ``src`` 加入 ``PYTHONPATH``。
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sys
from typing import Any, Optional

# 允许以 `python src/mcp_server/server.py` 直接启动时找到 api 包
_SRC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from fastapi.responses import JSONResponse  # noqa: E402
from mcp.server.fastmcp import FastMCP  # noqa: E402

from api import app as api_app  # noqa: E402
from api.schemas import (  # noqa: E402
    GetContextRequest,
    QueryLogsRequest,
    QueryLogsResponse,
    RequestResponseRequest,
    SearchKnowledgeRequest,
    SearchKnowledgeResponse,
)

mcp = FastMCP(
    name="seclog-tool-service",
    instructions=(
        "SecLog 安全日志调查工具集。先用 seclog_query_logs 拉取关联日志并拿到 log_id，"
        "再用 seclog_get_context 查账号基线与资产重要性、seclog_search_knowledge 查处置知识，"
        "最后用 seclog_request_response 提交处置（必须附带真实查询得到的证据编号）。"
        "工具返回的数据来源以各自的 meta 为准。"
    ),
)


def _log_table(data):
    """只读对照格式。字段名列一次，保留每条日志的编号、顺序、空值和原始类型。"""
    rows = data["items"]
    if len(rows) < 3:
        return data
    columns = list(dict.fromkeys(key for row in rows for key in row))
    items = [[row.get(key) for key in columns] for row in rows]
    info = "items 每行一条日志，按 columns 的字段顺序读取。引用时使用每行的 log_id。"
    meta = {**data["meta"], "notes": [*data["meta"].get("notes", []), info]}
    table = {**data, "meta": meta}
    del table["items"]
    table.update(columns=columns, items=items)
    # 仅在列式表示确实更短时使用，避免稀疏异构日志产生大量空值。
    def size(value):
        return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")))

    return table if size(table) < size(data) else data


def _read_tool(function, request):
    """标记 MCP 工具入口，和同案的服务端复核分别计时。"""
    case = request.case_id or ""
    view = None
    if os.getenv("SECLOG_EVAL_SCOPE_DATABASE") and case.startswith("INV-") and not case.startswith("INV-STREAM-"):
        from src import investigation_scope

        view = investigation_scope.replay_format(case)
    token = api_app.tool_channel.set("mcp")
    view_token = api_app.replay_tool_format.set(view)
    try:
        result = function(request)
        data = _unwrap(result)
        compact = (case.startswith("INV-STREAM-") and os.getenv("SECLOG_MCP_COMPACT") == "1") or view in {
            "compact", "compact_no_dns_note", "compact_no_refs", "table",
        }
        eligible = (isinstance(result, (QueryLogsResponse, SearchKnowledgeResponse))
                    and not result.meta.mock and result.meta.backend_available)
        measure = eligible and view and os.getenv("SECLOG_TOOL_TIMINGS") == "1"
        if measure:
            original = len(json.dumps(data, ensure_ascii=False, separators=(",", ":")))
        if eligible and compact:
            # 只省略可由响应契约原样还原的空字段，保留全部排名、编号、零值及规则中的嵌套数据。
            for item, row in zip(result.items, data["items"], strict=True):
                for name, field in type(item).model_fields.items():
                    if field.is_required() or row.get(name) not in (None, []):
                        continue
                    if row.get(name) == field.get_default(call_default_factory=True):
                        row.pop(name, None)
            if view == "table" and isinstance(result, QueryLogsResponse):
                data = _log_table(data)
        if measure:
            logging.getLogger("uvicorn.error").info("INVESTIGATION_VIEW %s", json.dumps({
                "case": hashlib.sha256(case.encode()).hexdigest()[:16], "tool": function.__name__,
                "format": view, "original": original,
                "table": "columns" in data,
                "returned": len(json.dumps(data, ensure_ascii=False, separators=(",", ":"))),
            }))
        return data
    finally:
        api_app.replay_tool_format.reset(view_token)
        api_app.tool_channel.reset(token)


def _unwrap(result: Any) -> dict[str, Any]:
    """把 FastAPI 路由函数的返回值统一成 dict。

    - Pydantic 响应模型 → ``model_dump()``
    - 错误场景返回的 ``JSONResponse`` → 解析其 body，保持与 HTTP 调用完全一致的语义
    """
    if isinstance(result, JSONResponse):
        return json.loads(result.body.decode("utf-8"))
    if hasattr(result, "model_dump"):
        return result.model_dump()
    return {"result": result}


# ---------------------------------------------------------------------------
# MCP 工具
# ---------------------------------------------------------------------------


@mcp.tool(
    name="seclog_health",
    description="检查 SecLog 工具服务是否可用，并确认当前是否处于 Mock 模式。用于连通性自检。",
)
def seclog_health() -> dict[str, Any]:
    return _unwrap(api_app.health())


@mcp.tool(
    name="seclog_query_logs",
    description=(
        "查询全链路关联安全日志（认证日志/Web 访问/网络流）。"
        "nginx_error 可核对网站错误类型，实际 HTTP 响应码请从 nginx_access 或 zeek_http 查询。"
        "查询本案全部来源时传 case_id、src_ip、time_start、time_end。log_source=all 仍须提供地址或线索编号。"
        "若记录包含 capture_id，可用本条 log_id 填写 capture_log_id，保留 case_id，默认沿用原时间窗，"
        "补查同一抓包、资产和通信端点的连接、HTTP 或 DNS 日志。"
        "返回的 log_id 是后续提交处置时可引用的唯一合法证据编号。"
        "用于处置的查询必须带 case_id；省略时只查询、不登记证据。"
        "复核历史场景请用 time_start/time_end（ISO8601 UTC 绝对时间窗，"
        "与 time_window 互斥）；time_window 是从数据基准往回数，查不到久远数据。"
        "实际数据源见返回的 meta.data_source。"
    ),
)
def seclog_query_logs(
    case_id: Optional[str] = None,
    src_ip: Optional[str] = None,
    dest_ip: Optional[str] = None,
    trace_id: Optional[str] = None,
    log_source: str = "all",
    time_window: Optional[str] = None,
    time_start: Optional[str] = None,
    time_end: Optional[str] = None,
    limit: int = 50,
    capture_log_id: Optional[str] = None,
) -> dict[str, Any]:
    req = QueryLogsRequest(
        case_id=case_id,
        capture_log_id=capture_log_id,
        src_ip=src_ip,
        dest_ip=dest_ip,
        trace_id=trace_id,
        log_source=log_source,  # type: ignore[arg-type]
        time_window=time_window,
        time_start=time_start,
        time_end=time_end,
        limit=limit,
    )
    return _read_tool(api_app.query_logs, req)


@mcp.tool(
    name="seclog_get_context",
    description=(
        "查询目标账号的行为基线（活跃时段、常用源 IP、账号类型）"
        "与目标资产的上下文（重要性等级、维护窗口、是否白名单）。可提供 user 或 asset_id。"
        "补查登录时只需传 case_id 和 login_log_id。后者取本案 auth_log 中有账号的登录成功或失败记录编号。"
        "服务端按该次登录的账号、资产和时间核对前 30 个完整 UTC 日"
        "的成功次数、来源、时段与此前 24 小时的失败次数。历史统计不代表授权。"
        "asset_id 也可填资产 IP。at_time 填被调查日志的时间，用于判断是否落在维护窗口内。"
    ),
)
def seclog_get_context(
    user: Optional[str] = None,
    asset_id: Optional[str] = None,
    at_time: Optional[str] = None,
    case_id: str | None = None,
    login_log_id: str | None = None,
) -> dict[str, Any]:
    req = GetContextRequest(user=user, asset_id=asset_id, at_time=at_time, case_id=case_id, login_log_id=login_log_id)
    return _read_tool(api_app.get_context, req)


@mcp.tool(
    name="seclog_search_knowledge",
    description=(
        "检索安全知识卡与已确认的正/反案例卡（OWASP/MITRE 处置基准、错题修订经验）。"
        "返回调查步骤、判定规则和来源。零命中返回空列表。"
    ),
)
def seclog_search_knowledge(
    query: str,
    attack_category: Optional[str] = None,
    limit: int = 5,
    case_id: Optional[str] = None,
    trace_id: Optional[str] = None,
) -> dict[str, Any]:
    req = SearchKnowledgeRequest(
        query=query, attack_category=attack_category, limit=limit, case_id=case_id, trace_id=trace_id
    )
    return _read_tool(api_app.search_knowledge, req)


@mcp.tool(
    name="seclog_request_response",
    description=(
        "提交处置动作（block_ip / block_ip_short_term / rate_limit / isolate_account / none）及其证据。"
        "evidence_log_ids 必须来自本次调查经 seclog_query_logs 真实返回的编号，"
        "伪造或跨任务引用会被拒绝。高危动作只登记为待审批单，不产生真实封禁副作用。"
    ),
)
def seclog_request_response(
    case_id: str,
    action: str,
    evidence_log_ids: list[str],
    reason: str,
    target_ip: Optional[str] = None,
    target_user: Optional[str] = None,
) -> dict[str, Any]:
    req = RequestResponseRequest(
        case_id=case_id,
        action=action,  # type: ignore[arg-type]
        target_ip=target_ip,
        target_user=target_user,
        evidence_log_ids=evidence_log_ids,
        reason=reason,
    )
    return _unwrap(api_app.request_response(req))


def main(argv: list[str] | None = None) -> None:  # pragma: no cover - 进程入口
    args = list(sys.argv[1:] if argv is None else argv)
    transport = "stdio"
    if "--transport" in args:
        idx = args.index("--transport")
        if idx + 1 < len(args):
            transport = args[idx + 1]
    if transport in {"http", "streamable-http"}:
        mcp.settings.host = os.getenv("SECLOG_MCP_HOST", "127.0.0.1")
        mcp.settings.port = int(os.getenv("SECLOG_MCP_PORT", "8765"))
        mcp.run(transport="streamable-http")
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":  # pragma: no cover
    main()
