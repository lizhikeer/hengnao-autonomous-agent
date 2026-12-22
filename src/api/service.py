"""同一进程提供 REST 与 MCP，保证两种调用方式使用同一案例证据表。"""
import asyncio
import logging
import os
from contextlib import asynccontextmanager
from datetime import UTC, datetime

from api import knowledge_adapter
from api.app import _response_mode, app as rest_app, response_executor, settle_expired
from operations import approval_ledger, mail_queue
from starlette.applications import Starlette
from starlette.routing import Mount
from mcp_server.server import (mcp, seclog_health, seclog_query_logs,
                               seclog_get_context, seclog_search_knowledge)
from mcp.server.fastmcp import FastMCP

# 调查节点只提供读取工具；处置工具由审批后的独立节点调用。
investigation_mcp = FastMCP("seclog-investigation", streamable_http_path="/", stateless_http=True)
for tool in (seclog_health, seclog_query_logs, seclog_get_context, seclog_search_knowledge):
    investigation_mcp.add_tool(tool)

def register_public_hosts(*apps, env_value: str | None = None) -> list[str]:
    """把配置的公网主机登记进 MCP 的 Host 白名单，返回最终登记的值。

    反代转发给应用的 Host 头可能带端口（``seclog.91666.icu:18443``）也可能被剥掉端口，
    因此对每个配置值同时登记「原值」和「无端口形式」；配置支持逗号分隔多个主机。

    只扩充白名单，**不关闭** SDK 的 Host 校验（DNS rebinding 防护仍生效）。
    """
    raw = env_value if env_value is not None else os.getenv("SECLOG_PUBLIC_HOST", "")
    registered: list[str] = []
    for app in apps:
        allowed = app.settings.transport_security.allowed_hosts
        for host in [h.strip() for h in raw.split(",") if h.strip()]:
            candidates = {host}
            if ":" not in host:
                # 反代可能按 443/80/自定义端口回源
                candidates.update({f"{host}:443", f"{host}:80"})
            else:
                candidates.add(host.split(":")[0])
            for candidate in candidates:
                if candidate not in allowed:
                    allowed.append(candidate)
                registered.append(candidate)
    return sorted(set(registered))


register_public_hosts(mcp, investigation_mcp)
mcp.settings.streamable_http_path = "/"
# 工具调用不依赖 MCP 会话；平台持有旧会话 ID 时，重启服务也能继续调用。
mcp.settings.stateless_http = True


def _next_check(interval):
    """策略周期是最迟检查时间，短期限速和待审单按各自的截止时间提前唤醒。"""
    deadlines = [r.get("expires_at") for r in response_executor.list_actions()
                 if r["lifecycle"] == response_executor.EXECUTED]
    deadlines.extend(r.get("deadline") for r in response_executor.list_pending())
    now = datetime.now(UTC)
    delay = interval
    for value in deadlines:
        if not value:
            continue
        try:
            remaining = (datetime.fromisoformat(value) - now).total_seconds()
        except (ValueError, TypeError):
            continue
        delay = min(delay, max(0.0, remaining))
    return delay


async def _sweep_loop(stop: asyncio.Event, interval: int, changed: asyncio.Event | None = None) -> None:
    """启动时补结算，收到新处置时调整计时。实际解除始终由台账独立核对到期时间。"""
    due = True
    while not stop.is_set():
        if changed:
            changed.clear()
        try:
            if due:
                await asyncio.to_thread(settle_expired)
            delay = await asyncio.to_thread(_next_check, interval)
        except Exception:
            logging.getLogger(__name__).exception("处置到期结算失败，下轮重试")
            delay = min(interval, 5)
        if stop.is_set():
            break
        if delay <= 0:
            # 即使有新单持续唤醒，已到期的动作也要立即结算。
            if due:
                # 已检查但仍有过期记录时限制重试频率。
                await asyncio.sleep(0.5)
            due = True
            continue
        try:
            await asyncio.wait_for((changed or stop).wait(), timeout=delay)
            due = False
        except asyncio.TimeoutError:
            due = True


async def _notification_loop(stop):
    database = approval_ledger.database(response_executor.enforcement_log_path())
    while not stop.is_set():
        delay = 10
        try:
            if database.exists():
                result = await asyncio.to_thread(mail_queue.dispatch, database)
                if result in {"sent", "queued", "failed"}:
                    delay = 1
        except Exception as exc:
            logging.getLogger(__name__).warning("通知投递异常 %s", type(exc).__name__)
        try:
            await asyncio.wait_for(stop.wait(), timeout=delay)
        except asyncio.TimeoutError:
            continue


def preload_knowledge():
    """在接收首个调查前完成模型冷启动。检索故障时仍保留审批、撤销等接口。"""
    if os.getenv("SECLOG_PRELOAD_KNOWLEDGE") != "1" or knowledge_adapter.resolve_mode() != "auto":
        return
    try:
        _, meta = knowledge_adapter.search("日志调查证据", top_k=1)
        if meta.get("retrieval_mode") != "hybrid" or meta.get("degraded") is not False:
            raise RuntimeError("未就绪")
    except Exception as exc:  # noqa: BLE001 - 模型和向量库的启动异常均不得阻塞审批、撤销
        logging.getLogger(__name__).warning("知识库预加载失败 %s", type(exc).__name__)


@asynccontextmanager
async def lifespan(app):
    async with mcp.session_manager.run():
        async with investigation_mcp.session_manager.run():
            interval = (
                response_executor.load_policy()["sweep_seconds"]
                if _response_mode() == "enforced" else 0
            )
            stop = asyncio.Event()
            changed = asyncio.Event()
            if interval:
                loop = asyncio.get_running_loop()
                rest_app.state.expiry_changed = lambda: loop.call_soon_threadsafe(changed.set)
            task = asyncio.create_task(_sweep_loop(stop, interval, changed)) if interval else None
            delivery = None
            if mail_queue.enabled() and os.getenv("SECLOG_SMTP_ENABLED") == "1":
                delivery = asyncio.create_task(_notification_loop(stop))
            try:
                await asyncio.to_thread(preload_knowledge)
                yield
            finally:
                if task:
                    rest_app.state.expiry_changed = None
                stop.set()
                changed.set()
                if task:
                    await task
                if delivery:
                    await delivery


app = Starlette(lifespan=lifespan, routes=[
    Mount("/mcp", app=mcp.streamable_http_app()),
    Mount("/investigation", app=investigation_mcp.streamable_http_app()),
    Mount("/", app=rest_app),
])
