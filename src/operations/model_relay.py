"""为只能访问 IPv4 的恒脑转发单个模型的对话请求。仅在 NAS 回环地址提供服务。"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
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
    async with httpx.AsyncClient(timeout=httpx.Timeout(240, connect=10), trust_env=False, follow_redirects=False) as client:
        app.state.client = client
        yield


class Completion(StreamingResponse):
    """客户端提前断开或上游中断时，均归还上游连接。"""

    def __init__(self, upstream, media):
        self.upstream = upstream
        super().__init__(upstream.aiter_bytes(), media_type=media, headers={"Cache-Control": "no-store"})

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            await self.upstream.aclose()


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
    try:
        response = await state.client.send(upstream, stream=True, follow_redirects=False)
    except httpx.TimeoutException:
        return _error(504, "Upstream timeout")
    except httpx.HTTPError:
        return _error(502, "Upstream connection failed")
    media = response.headers.get("content-type", "").partition(";")[0].strip().lower()
    if response.status_code == 200 and media in {"application/json", "text/event-stream"}:
        return Completion(response, media)
    code = response.status_code if 400 <= response.status_code < 600 else 502
    await response.aclose()
    return _error(code, "Insufficient Balance" if code == 402 else "Upstream request failed")


app = Starlette(routes=[Route(PATH, chat, methods=["POST"])], lifespan=lifespan)
app.router.redirect_slashes = False
