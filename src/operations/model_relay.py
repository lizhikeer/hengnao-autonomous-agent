"""为只能访问 IPv4 的恒脑转发单个模型的对话请求。仅在 NAS 回环地址提供服务。"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from starlette.applications import Starlette
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse, StreamingResponse
from starlette.routing import Route

MAX_BODY = 4 * 1024 * 1024
PATH = "/model/v1/chat/completions"
# 一次调查会调用多次模型。为工具查询、输出核验和平台回传保留时间，不由中转重复提交请求。
MODEL_WAIT_SECONDS = 90
MODEL_TOTAL_SECONDS = 120
_log = logging.getLogger("uvicorn.error")


def _error(code, reason):
    return JSONResponse({"error": {"message": reason}}, status_code=code, headers={"Cache-Control": "no-store"})


def _unique(items):
    record = dict(items)
    if len(record) != len(items):
        raise ValueError("请求含重复字段")
    return record


def _target(base):
    url = urlsplit(base)
    if (url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None
            or url.path.rstrip("/") != "/v1" or url.query or url.fragment):
        raise ValueError("需配置固定的 HTTPS 模型地址，路径为 /v1")
    return base.rstrip("/") + "/chat/completions"


@asynccontextmanager
async def lifespan(app):
    # 只挂载高熵令牌的摘要。上游凭据由通过校验的请求提供，不从日志、URL 或其他请求头读取。
    digest = Path(os.environ["SECLOG_RELAY_DIGEST_FILE"]).read_text(encoding="ascii").strip()
    model = os.environ["SECLOG_RELAY_MODEL"].strip()
    if not re.fullmatch("[0-9a-f]{64}", digest) or not model:
        raise ValueError("缺少模型或密钥摘要")
    app.state.digest = digest
    app.state.model = model
    app.state.target = _target(os.environ["SECLOG_RELAY_ORIGIN"])
    app.state.thinking = os.getenv("SECLOG_RELAY_THINKING", "inherit")
    if app.state.thinking not in {"inherit", "disabled"}:
        raise ValueError("中转思考模式应为 inherit 或 disabled")
    async with httpx.AsyncClient(timeout=httpx.Timeout(MODEL_WAIT_SECONDS, connect=10), trust_env=False, follow_redirects=False) as client:
        app.state.client = client
        yield


def _report(started, stats, status, outcome):
    # 只输出计时、字节数和固定枚举。错误响应、异常正文、模型输入与身份信息不进入诊断日志。
    _log.info("MODEL_CALL %s", json.dumps({
        **stats, "status": status, "outcome": outcome,
        "ms": round((time.monotonic() - started) * 1000),
    }))


class Completion(StreamingResponse):
    """客户端提前断开或上游中断时，均归还上游连接。"""

    def __init__(self, upstream, media, first, chunks, started, stats):
        self.upstream = upstream
        self.started = started
        self.stats = stats
        self.outcome = "disconnected"
        super().__init__(self._chunks(first, chunks), media_type=media, headers={"Cache-Control": "no-store"})

    async def _chunks(self, first, chunks):
        self.stats["bytes"] = len(first)
        yield first
        try:
            async for part in chunks:
                self.stats["bytes"] += len(part)
                yield part
            self.outcome = "complete"
        except httpx.HTTPError as exc:
            # HTTP 状态已发出，保留断流事实，不能把半截工具调用包装成完整回答。
            self.outcome = "body_timeout" if isinstance(exc, httpx.TimeoutException) else "body_error"
            raise RuntimeError("Upstream stream interrupted") from None

    async def __call__(self, scope, receive, send):
        try:
            # 按整次模型调用计时。上游定期发心跳时，单次读取超时不会触发。
            left = self.started + MODEL_TOTAL_SECONDS - time.monotonic()
            async with asyncio.timeout(max(0, left)):
                await super().__call__(scope, receive, send)
        except TimeoutError:
            self.outcome = "body_deadline"
            raise RuntimeError("Upstream response exceeded deadline") from None
        finally:
            await self.upstream.aclose()
            _report(self.started, self.stats, 200, self.outcome)


async def chat(request: Request):
    state = request.app.state
    credentials = request.headers.getlist("authorization")
    auth = credentials[0] if len(credentials) == 1 else ""
    scheme, _, key = auth.partition(" ")
    if (scheme.lower() != "bearer" or not key or not key.isascii()
            or not hmac.compare_digest(hashlib.sha256(key.encode()).hexdigest(), state.digest)):
        return _error(401, "Unauthorized")
    if request.url.query or request.headers.get("content-type", "").partition(";")[0].strip().lower() != "application/json":
        return _error(400, "Expected JSON body without query parameters")
    body = bytearray()
    try:
        async for chunk in request.stream():
            if len(body) + len(chunk) > MAX_BODY:
                return _error(413, "Request too large")
            body.extend(chunk)
        data = json.loads(body.decode("utf-8"), object_pairs_hook=_unique)
        if not isinstance(data, dict) or not isinstance(data.get("messages"), list) or not data["messages"]:
            return _error(400, "Missing messages")
        if data.get("model") != state.model:
            return _error(403, "Model not allowed")
        # 仅在配置为普通模式时显式关闭上游默认思考，保留工具定义和完整消息。
        if state.thinking == "disabled":
            data["thinking"] = {"type": "disabled"}
            data.pop("reasoning_effort", None)
        # 重新编码校验后的对象，禁止重复 model 键造成前后端解析结果不一致。
        payload = json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    except (ClientDisconnect, ValueError, RecursionError):
        return _error(400, "Invalid JSON")

    # 明确构造新请求，不继承客户端 Host、Cookie、代理地址或重定向目标。
    upstream = httpx.Request("POST", state.target, content=payload, headers={
        "Authorization": "Bearer " + key, "Content-Type": "application/json",
        "Accept": "text/event-stream" if data.get("stream") else "application/json",
    })
    return await _forward(state.client, upstream, bool(data.get("stream")))


async def _forward(client, upstream, stream):
    started = time.monotonic()
    stats = {"stream": stream, "headers_ms": None, "first_byte_ms": None, "bytes": 0}
    response = None
    handed_off = False
    try:
        # 先读到首段内容再向平台返回 200。响应头与首段正文共用截止时间，避免分别耗尽两次预算。
        async with asyncio.timeout(MODEL_WAIT_SECONDS):
            response = await client.send(upstream, stream=True, follow_redirects=False)
            stats["headers_ms"] = round((time.monotonic() - started) * 1000)
            media = response.headers.get("content-type", "").partition(";")[0].strip().lower()
            if response.status_code != 200 or media not in {"application/json", "text/event-stream"}:
                code = response.status_code if 400 <= response.status_code < 600 else 502
                _report(started, stats, code, "rejected")
                return _error(code, "Insufficient Balance" if code == 402 else "Upstream request failed")
            chunks = response.aiter_bytes()
            first = await anext(chunks, None)
            if not first:
                _report(started, stats, 502, "empty")
                return _error(502, "Empty upstream response")
            stats["first_byte_ms"] = round((time.monotonic() - started) * 1000)
        reply = Completion(response, media, first, chunks, started, stats)
        handed_off = True
        return reply
    except (TimeoutError, httpx.TimeoutException):
        _report(started, stats, 504, "headers_timeout" if response is None else "first_byte_timeout")
        return _error(504, "Upstream timeout")
    except httpx.HTTPError:
        _report(started, stats, 502, "connection_error")
        return _error(502, "Upstream connection failed")
    finally:
        if response is not None and not handed_off:
            await response.aclose()


app = Starlette(routes=[Route(PATH, chat, methods=["POST"])], lifespan=lifespan)
app.router.redirect_slashes = False
