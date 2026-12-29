"""SecLog MCP 工具服务。恒脑调查入口只注册读取工具，与 REST 共用取证逻辑和证据登记表。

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
import time
from typing import Any, Optional

# 允许以 `python src/mcp_server/server.py` 直接启动时找到 api 包
_SRC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from fastapi.responses import JSONResponse
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import CallToolResult, TextContent
from pydantic import ValidationError

from api import app as api_app
from api import tool_history
from api.config import ALLOWED_LOG_SOURCES, LIMIT_MAX, LIMIT_MIN
from api.schemas import (
    GetContextRequest,
    QueryLogsRequest,
    QueryLogsResponse,
    RequestResponseRequest,
    SearchKnowledgeRequest,
    SearchKnowledgeResponse,
)

_READ_REQUESTS = {
    "seclog_query_logs": QueryLogsRequest,
    "seclog_get_context": GetContextRequest,
    "seclog_search_knowledge": SearchKnowledgeRequest,
}


def _input_error(name, error):
    """只说明需要修改的字段和约束，避免把异常中的参数值带回模型或诊断库。"""
    errors = error.errors(include_input=False, include_context=False, include_url=False)
    field = next((e["loc"][0] for e in errors if e["loc"]), None)
    if field == "limit":
        low, high = (LIMIT_MIN, LIMIT_MAX) if name == "seclog_query_logs" else (1, 20)
        return "invalid_limit", f"limit 须为 {low} 到 {high} 的整数，或省略该字段。"
    return {
        "log_source": ("invalid_source", "log_source 只能选一个值，可用 " + "、".join(ALLOWED_LOG_SOURCES) + "。"),
        "time_window": ("relative_window", "time_window 可填 30m、1h 等。按告警起止时间查询时请省略此字段。"),
        "capture_log_id": ("invalid_capture", "请填写带 capture_id 的网络日志的 log_id，无抓包时省略 capture_log_id。"),
        "login_log_id": ("login_evidence", "请填写本案认证日志的 log_id，查普通资产时省略 login_log_id。"),
        "query": ("invalid_query_text", "query 须为 2 至 500 字的检索文本。"),
    }.get(field, ("invalid_input", "参数格式错误，请按工具定义填写，未使用的可选字段直接省略。"))


class SecLogMCP(FastMCP):
    """两个 MCP 入口共用参数约束。输入校验失败时补记一次调用，正常请求仍由 API 计时。"""

    def __init__(self, *args, investigation=False, **kwargs):
        super().__init__(*args, **kwargs)
        self._investigation = investigation

    def _requires_case(self, name):
        return (self._investigation and name == "seclog_query_logs"
                and bool(os.getenv("SECLOG_SCOPE_DATABASE") or os.getenv("SECLOG_EVAL_SCOPE_DATABASE")))

    async def list_tools(self):
        tools = await super().list_tools()
        for tool in tools:
            model = _READ_REQUESTS.get(tool.name)
            if model is None:
                continue
            fields = model.model_json_schema()["properties"]
            properties = tool.inputSchema["properties"]
            # 只覆盖 MCP 原有字段，不把 REST 独有参数和示例复制进平台工具。
            for key in ("log_source", "limit", "query", "time_window", "capture_log_id", "login_log_id"):
                if key in properties and key in fields:
                    properties[key] = {k: v for k, v in fields[key].items() if k not in {"description", "examples"}}
            if self._requires_case(tool.name):
                tool.description += (
                    " 本入口省略地址、线索编号和日志类型时，只查告警初始来源。"
                    "对照其他访客或主机外连时，保留 case_id 并指定单一 log_source。"
                )
                properties["case_id"] = {"type": "string", "description": "每次查询均须传入原告警的 case_id。"}
                required = tool.inputSchema.setdefault("required", [])
                if "case_id" not in required:
                    required.append("case_id")
        return tools

    async def call_tool(self, name, arguments):
        wall_started = time.time()
        started = time.monotonic()
        case = arguments.get("case_id") if isinstance(arguments, dict) else None
        managed = self._requires_case(name)
        if managed and (not isinstance(case, str) or not case.strip()):
            issue, message = "missing_case", "缺少调查编号。沿用原告警 case_id 和查询条件重新调用。"
        else:
            # SDK 会忽略额外参数。未知筛选词、相对时间和空字符串均不能被解释成默认来源查询。
            default_source = managed and all(
                key in {"case_id", "log_source", "limit"}
                or (key in {"time_start", "time_end"} and value != "")
                or (key in {"src_ip", "dest_ip", "trace_id", "capture_log_id", "time_window"} and value is None)
                for key, value in arguments.items()
            )
            token = api_app.use_initial_source.set(default_source)
            try:
                return await super().call_tool(name, arguments)
            except ToolError as exc:
                model = _READ_REQUESTS.get(name)
                error = exc.__cause__
                # FastMCP 先核对函数签名，再由工具构造 API 请求。两处都可能在业务计时开始前拒绝输入。
                if (not model or not isinstance(error, ValidationError)
                        or error.title not in {name + "Arguments", model.__name__}):
                    raise
                issue, message = _input_error(name, error)
            finally:
                api_app.use_initial_source.reset(token)
        if os.getenv("SECLOG_TOOL_TIMINGS") == "1":
            tool_history.report(case if isinstance(case, str) else None, {
                "tool": name.removeprefix("seclog_"), "channel": "mcp", "status": 422,
                "phase": "input", "parameter_issue": issue, "ms": round((time.monotonic() - started) * 1000, 2),
            }, wall_started)
        body = {"code": "invalid_params", "message": message, "details": {"reason": issue}}
        return CallToolResult(isError=True, structuredContent=body,
                              content=[TextContent(type="text", text=json.dumps(body, ensure_ascii=False))])


mcp = SecLogMCP(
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


@mcp.tool()
def seclog_health() -> dict[str, Any]:
    """检查 SecLog 工具服务是否可用，并返回当前数据源模式。"""
    return _unwrap(api_app.health())


@mcp.tool()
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
    """查询本案日志。首查传 case_id、src_ip、time_start、time_end，log_source 默认为 all。
    查询全部来源时保留告警的 src_ip。查其他来源时可单独指定一类 log_source。
    沿用告警的起止时间，time_end 须晚于 time_start，省略 time_window。limit 为 1 至 200 的整数。
    网站状态码查 nginx_access 或 zeek_http，网站错误查 nginx_error。
    仅当网络记录有 capture_id 时，用其 log_id 填 capture_log_id 补查同一抓包和端点。
    只引用本次调查实际查回的 log_id。"""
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


@mcp.tool()
def seclog_get_context(
    user: Optional[str] = None,
    asset_id: Optional[str] = None,
    at_time: Optional[str] = None,
    case_id: str | None = None,
    login_log_id: str | None = None,
) -> dict[str, Any]:
    """查询资产角色、授权时段或账号基线。传 asset_id 或 user，at_time 填日志时间。
    补查登录传 case_id 和该账号在本案 auth_log 中登录成功或失败记录的 login_log_id。
    服务端按资产和账号核对过去 30 个完整 UTC 日的成功登录及前 24 小时的失败记录。"""
    req = GetContextRequest(user=user, asset_id=asset_id, at_time=at_time, case_id=case_id, login_log_id=login_log_id)
    return _read_tool(api_app.get_context, req)


@mcp.tool()
def seclog_search_knowledge(
    query: str,
    attack_category: Optional[str] = None,
    limit: int = 5,
    case_id: Optional[str] = None,
    trace_id: Optional[str] = None,
) -> dict[str, Any]:
    """查询安全知识和可用的已审案例。query 填 2 至 500 字，limit 为 1 至 20 的整数。
    返回调查步骤、判定依据和来源，未命中时返回空列表。"""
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
