"""第二周：REST 与 MCP 必须复用同一业务逻辑、同一数据源、同一证据校验。

这里直接调用 ``src/mcp_server/server.py`` 里注册给 MCP 的工具函数（进程内），
与 ``/tools/*`` 的 REST 结果逐字段比对，避免两套实现漂移。
"""

from __future__ import annotations

import asyncio
import importlib
import logging
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
for candidate in (str(REPO / "src"), str(REPO)):
    if candidate not in sys.path:
        sys.path.insert(0, candidate)


@pytest.fixture()
def mcp_tools(monkeypatch):
    monkeypatch.setenv("SECLOG_DATA_SOURCE", "dataset_replay")
    api_app = importlib.import_module("api.app")
    api_app.reset_source_cache()
    server = importlib.import_module("mcp_server.server")
    yield server, api_app
    api_app.reset_source_cache()


def test_query_logs_matches_rest(mcp_tools):
    server, api_app = mcp_tools
    from api.schemas import QueryLogsRequest

    rest = api_app.query_logs(
        QueryLogsRequest(case_id="MCP-CASE-1", trace_id="CHAIN-CASE-01", limit=10)
    )
    tool = server.seclog_query_logs(case_id="MCP-CASE-1", trace_id="CHAIN-CASE-01", limit=10)

    assert tool["meta"]["data_source"] == rest.meta.data_source == "dataset_replay"
    assert tool["meta"]["total"] == rest.meta.total
    assert [i["log_id"] for i in tool["items"]] == [i.log_id for i in rest.items]


def test_get_context_matches_rest(mcp_tools):
    server, api_app = mcp_tools
    from api.schemas import GetContextRequest

    rest = api_app.get_context(
        GetContextRequest(user="ops_zhang", asset_id="web-prod-01", at_time="2026-10-29T18:10:00Z")
    )
    tool = server.seclog_get_context(
        user="ops_zhang", asset_id="web-prod-01", at_time="2026-10-29T18:10:00Z"
    )

    assert tool["meta"]["data_source"] == rest.meta.data_source == "asset_context"
    assert tool["asset_context"]["in_maintenance_window"] is True
    assert rest.asset_context["in_maintenance_window"] is True
    assert tool["user_profile"]["account_type"] == rest.user_profile["account_type"]


def test_evidence_check_applies_on_mcp_path_too(mcp_tools):
    """MCP 通道同样要拦伪造证据，不能因为是另一条入口就放松。"""
    server, _ = mcp_tools
    server.seclog_query_logs(case_id="MCP-CASE-2", trace_id="CHAIN-CASE-01", limit=5)
    out = server.seclog_request_response(
        case_id="MCP-CASE-2",
        action="block_ip",
        target_ip="198.51.100.23",
        evidence_log_ids=["LOG-19990101-0001"],
        reason="MCP 通道伪造证据测试",
    )
    assert out["status"] == "rejected"
    assert out["rejected_evidence_ids"] == ["LOG-19990101-0001"]


def test_mcp_unavailable_backend_reports_diagnosis(mcp_tools, monkeypatch):
    server, api_app = mcp_tools
    monkeypatch.setenv("SECLOG_DATA_SOURCE", "clickhouse")
    api_app.reset_source_cache()
    out = server.seclog_query_logs(case_id="MCP-CASE-3", trace_id="CHAIN-CASE-01")
    assert out["code"] == "backend_unavailable"
    assert out["details"]["backend"] == "clickhouse"
    api_app.reset_source_cache()


# ---------------------------------------------------------------------------
# MCP 历史时间窗：用独立进程起双通道服务，走真实 tools/call
# ---------------------------------------------------------------------------
# 不用 TestClient：MCP 的 StreamableHTTPSessionManager 一个实例只能 run() 一次，
# 在进程内反复进出 lifespan 会报错。起独立进程最接近部署形态，也没有这个限制。

import json as _json  # noqa: E402
import os as _os  # noqa: E402
import subprocess  # noqa: E402
import sys as _sys  # noqa: E402
import time as _time  # noqa: E402
import urllib.error  # noqa: E402
import urllib.request  # noqa: E402


def _http_json(url: str, payload: dict, host: str) -> tuple[int, str]:
    data = _json.dumps(payload).encode()
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2024-11-05",
            "Host": host,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _sse_payload(body: str) -> dict:
    for line in body.splitlines():
        if line.startswith("data: "):
            return _json.loads(line[6:])
    return _json.loads(body)


@pytest.fixture(scope="module")
def mcp_service():
    """起一次真实进程，供本模块的 MCP 端到端用例复用。"""
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    root = str(REPO)
    env = dict(_os.environ)
    env["PYTHONPATH"] = f"{root}{_os.pathsep}{root}{_os.pathsep}{root + _os.sep + 'src'}"
    env["SECLOG_DATA_SOURCE"] = "dataset_replay"
    env["SECLOG_PUBLIC_HOST"] = "seclog.91666.icu,seclog.91666.icu:18443"
    proc = subprocess.Popen(
        [_sys.executable, "-m", "uvicorn", "src.api.service:app", "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"],
        cwd=root,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    base = f"http://127.0.0.1:{port}"
    for _ in range(40):
        try:
            with urllib.request.urlopen(f"{base}/health", timeout=2) as resp:
                if resp.status == 200:
                    break
        except Exception:
            _time.sleep(0.25)
    else:
        proc.terminate()
        pytest.skip("双通道服务未能启动")
    yield base
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()


def _mcp_call(base: str, path: str, name: str, args: dict) -> dict:
    _http_json(
        f"{base}{path}",
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "pytest", "version": "1"},
            },
        },
        "seclog.91666.icu",
    )
    status, body = _http_json(
        f"{base}{path}",
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name, "arguments": args}},
        "seclog.91666.icu",
    )
    assert status == 200, body[:200]
    result = _sse_payload(body)["result"]
    return result.get("structuredContent") or result


def test_mcp_absolute_window_matches_rest(mcp_service):
    """11 月窗口：REST 与 MCP 都应为 0 条（修复前 MCP 忽略 time_start，返回 29 条）。"""
    base = mcp_service
    status, body = _http_json(
        f"{base}/tools/query_logs",
        {"trace_id": "CHAIN-CASE-01", "time_start": "2026-11-01T00:00:00Z", "limit": 200},
        "seclog.91666.icu",
    )
    assert status == 200, body[:200]
    rest = _json.loads(body)

    for path in ("/mcp/", "/investigation/"):
        mcp = _mcp_call(
            base, path, "seclog_query_logs",
            {"trace_id": "CHAIN-CASE-01", "time_start": "2026-11-01T00:00:00Z", "limit": 200},
        )
        assert mcp["meta"]["total"] == rest["meta"]["total"] == 0
        assert mcp["meta"]["time_base"] == rest["meta"]["time_base"] == "absolute"


def test_mcp_historical_window_returns_same_log_ids(mcp_service):
    """10 月窗口：条数、证据 ID、time_base 三者 REST 与 MCP 必须一致。"""
    base = mcp_service
    args = {
        "trace_id": "CHAIN-CASE-01",
        "time_start": "2026-10-27T14:00:00Z",
        "time_end": "2026-10-27T15:00:00Z",
        "limit": 200,
    }
    _, body = _http_json(f"{base}/tools/query_logs", args, "seclog.91666.icu")
    rest = _json.loads(body)
    mcp = _mcp_call(base, "/mcp/", "seclog_query_logs", args)

    assert rest["meta"]["total"] > 0
    assert mcp["meta"]["total"] == rest["meta"]["total"]
    assert mcp["meta"]["time_base"] == rest["meta"]["time_base"]
    assert [i["log_id"] for i in mcp["items"]] == [i["log_id"] for i in rest["items"]]


def test_investigation_entry_exposes_read_only_tools(mcp_service):
    """只读入口在公网 Host 下可列工具，且只有 4 个调查工具。"""
    base = mcp_service
    for path, expected in (
        ("/mcp/", {"seclog_health", "seclog_query_logs", "seclog_get_context", "seclog_search_knowledge", "seclog_request_response"}),
        ("/investigation/", {"seclog_health", "seclog_query_logs", "seclog_get_context", "seclog_search_knowledge"}),
    ):
        _http_json(
            f"{base}{path}",
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "p", "version": "1"}}},
            "seclog.91666.icu",
        )
        status, body = _http_json(
            f"{base}{path}", {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, "seclog.91666.icu"
        )
        assert status == 200, body[:200]
        tools = {t["name"]: t for t in _sse_payload(body)["result"]["tools"]}
        assert set(tools) == expected, path
        assert all(t.get("description", "").strip() for t in tools.values())
        from api.schemas import QueryLogsRequest, SearchKnowledgeRequest

        for name, model in [("seclog_query_logs", QueryLogsRequest), ("seclog_search_knowledge", SearchKnowledgeRequest)]:
            props = tools[name]["inputSchema"]["properties"]
            reference = model.model_json_schema()["properties"]
            for key in ("log_source", "time_window", "capture_log_id", "limit", "query"):
                if key in reference:
                    assert props[key] == {k: v for k, v in reference[key].items() if k not in {"description", "examples"}}
            assert "time_window_minutes" not in props


@pytest.mark.parametrize(("tool", "args", "issue"), [
    ("query_logs", {"log_source": "private-unsupported"}, "invalid_source"),
    ("query_logs", {"limit": 201}, "invalid_limit"),
    ("query_logs", {"limit": None}, "invalid_limit"),
    ("query_logs", {"time_window": "private-duration"}, "relative_window"),
    ("query_logs", {"capture_log_id": "private-id"}, "invalid_capture"),
    ("get_context", {"login_log_id": "private-id"}, "login_evidence"),
    ("search_knowledge", {"query": "x"}, "invalid_query_text"),
    ("search_knowledge", {"query": "private-question", "limit": 21}, "invalid_limit"),
    ("search_knowledge", {}, "invalid_query_text"),
])
def test_invalid_mcp_input_is_counted_once_without_logging_arguments(
    tool, args, issue, monkeypatch, tmp_path, caplog,
):
    from api import app, service, tool_history

    case = "INV-STREAM-" + "b" * 18
    database = tmp_path / "metrics.db"
    monkeypatch.setenv("SECLOG_TOOL_TIMINGS", "1")
    monkeypatch.setenv("SECLOG_TOOL_HISTORY", str(database))
    monkeypatch.setattr(app, tool, lambda *_: pytest.fail("无效参数不得进入业务处理"))
    with caplog.at_level(logging.INFO, logger="uvicorn.error"):
        result = asyncio.run(service.investigation_mcp.call_tool("seclog_" + tool, {**args, "case_id": case}))
    assert result.isError and result.structuredContent["details"]["reason"] == issue
    event, = [_json.loads(record.message.partition(" ")[2]) for record in caplog.records
              if record.message.startswith("INVESTIGATION_TOOL ")]
    assert event["tool"] == tool and event["phase"] == "input" and event["status"] == 422
    assert event["parameter_issue"] == issue and event["channel"] == "mcp"
    audit, = tool_history.recent([case])[case]
    assert audit["issue"] == issue
    for value in ("private-", case):
        assert value not in caplog.text and value not in str(result) and value.encode() not in database.read_bytes()


@pytest.mark.parametrize("setting", ["SECLOG_SCOPE_DATABASE", "SECLOG_EVAL_SCOPE_DATABASE"])
def test_managed_tool_requires_case_and_keeps_general_entry_compatible(setting, monkeypatch, caplog, tmp_path):
    from api import app, service

    monkeypatch.setenv(setting, str(tmp_path / "scope.db"))
    monkeypatch.setenv("SECLOG_TOOL_TIMINGS", "1")
    monkeypatch.setenv("SECLOG_DATA_SOURCE", "dataset_replay")
    app.reset_source_cache()
    args = {"trace_id": "CHAIN-CASE-01", "limit": 2}

    async def check():
        limited = service.investigation_mcp
        definition = next(t for t in await limited.list_tools() if t.name == "seclog_query_logs")
        assert "case_id" in definition.inputSchema["required"]
        original = next(t for t in await service.mcp.list_tools() if t.name == "seclog_query_logs")
        assert "case_id" not in original.inputSchema.get("required", [])
        for extra in ({}, {"case_id": None}, {"case_id": " "}):
            reply = await limited.call_tool("seclog_query_logs", {**args, **extra})
            assert reply.isError and reply.structuredContent["details"]["reason"] == "missing_case"
        assert not app.registry.known_log_ids(case_id="")
        _, reply = await service.mcp.call_tool("seclog_query_logs", args)
        assert len(reply["items"]) == 2
        _, failure = await limited.call_tool("seclog_query_logs", {"case_id": "ordinary"})
        assert failure["code"] == "invalid_params"

    app.registry.clear()
    try:
        with caplog.at_level(logging.INFO, logger="uvicorn.error"):
            asyncio.run(check())
        logs = [_json.loads(r.message.partition(" ")[2]) for r in caplog.records if r.message.startswith("INVESTIGATION_TOOL ")]
        assert [e.get("parameter_issue") for e in logs] == ["missing_case"] * 3 + [None, "missing_filter"]
    finally:
        app.registry.clear()
        app.reset_source_cache()


def test_transport_returns_actionable_errors_without_untrusted_values(mcp_service):
    for path in ("/investigation/", "/mcp/"):
        reply = _mcp_call(mcp_service, path, "seclog_query_logs", {"log_source": "private-invalid-source"})
        assert reply["code"] == "invalid_params" and reply["details"]["reason"] == "invalid_source"
        assert "private-invalid-source" not in str(reply) and "nginx_access" in reply["message"]
        retry = _mcp_call(mcp_service, path, "seclog_query_logs", {"trace_id": "CHAIN-CASE-01", "limit": 1})
        assert len(retry["items"]) == 1


@pytest.mark.parametrize(("end", "issue"), [
    ("private-invalid-time", "invalid_timestamp"),
    ("2026-12-26T10:00:00Z", "window_order"),
    ("2026-12-26T09:59:59Z", "window_order"),
])
def test_invalid_log_window_points_to_original_alert_without_echoing_values(mcp_service, end, issue):
    reply = _mcp_call(mcp_service, "/investigation/", "seclog_query_logs", {
        "time_start": "2026-12-26T10:00:00Z", "time_end": end, "log_source": "auth_log",
    })
    assert reply["code"] == "invalid_params" and reply["details"]["reason"] == issue
    assert "原告警" in reply["message"] and end not in str(reply)


def test_public_host_registration_covers_port_variants():
    """配置单个域名时，带端口的 Host 也要放行；陌生 Host 不进白名单。"""
    from api import service

    registered = service.register_public_hosts(
        service.mcp, env_value="seclog.91666.icu,seclog.91666.icu:18443"
    )
    assert "seclog.91666.icu:18443" in registered
    assert "seclog.91666.icu" in registered
    assert "evil.example.com" not in registered
