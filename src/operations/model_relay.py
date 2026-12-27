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
from itertools import islice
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
# 只对冻结回放检查结构。限制每次请求的观察量，超过上限仍按原样转发。
OBSERVATION_LIMIT = 512 * 1024
_RESULT_FIELDS = {
    "case_id", "is_malicious", "attack_type", "risk_level", "victim_asset", "evidence_log_ids",
    "attack_chain_summary", "recommended_action", "requires_human_approval",
}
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


def _evaluation_tag(payload):
    """与查询工具沿用同一案件摘要。现场调查、无编号和多案请求不观察正文。"""
    if b"INV-STREAM-" in payload or b"evidence_log_ids" not in payload:
        return None
    found = re.finditer(rb"(?<![A-Za-z0-9_-])INV-[0-9a-f]{16}(?![A-Za-z0-9_-])", payload)
    first = next(found, None)
    if first and all(m[0] == first[0] for m in found):
        return hashlib.sha256(first[0]).hexdigest()[:16]
    return None


def _result_shape(text):
    """比对平台提取规则，只返回枚举和数量。缺字段、无引用与多份结果分开计数。"""
    if not text.strip():
        return {"shape": "empty"}
    decoder = json.JSONDecoder()
    candidate = None
    missing = _RESULT_FIELDS
    for match in islice(re.finditer(r"\{", text), 32):
        try:
            value, end = decoder.raw_decode(text, match.start())
        except (ValueError, RecursionError):
            continue
        absent = _RESULT_FIELDS.difference(value)
        if not absent:
            if candidate:
                return {"shape": "multiple"}
            refs = value["evidence_log_ids"]
            exact = not (text[:match.start()].strip() or text[end:].strip())
            candidate = {"shape": "object" if exact else "wrapped",
                         "citations": len(refs) if isinstance(refs, list) else -1}
        elif len(absent) < len(missing):
            missing = absent
    if candidate:
        return candidate
    if len(missing) == len(_RESULT_FIELDS):
        return {"shape": "invalid_json" if "{" in text else "plain_text"}
    return {"shape": "missing_fields", "missing": sorted(missing)}


def _output_stats(raw, media):
    """在转发完毕后解析流式分片，忽略推理内容、工具参数和原始文本。"""
    events = [raw] if media == "application/json" else [
        line[5:].strip() for line in raw.splitlines() if line.startswith(b"data:")
    ]
    parts = []
    finish, tool, done = "unknown", False, False
    for event in events:
        if event == b"[DONE]":
            done = True
            break
        if not event:
            continue
        for choice in json.loads(event).get("choices", []):
            if choice.get("index", 0) != 0:
                continue
            delta = choice.get("delta") or choice.get("message") or {}
            tool |= bool(delta.get("tool_calls") or delta.get("function_call"))
            if isinstance(delta.get("content"), str):
                parts.append(delta["content"])
            reason = choice.get("finish_reason")
            if reason in ("stop", "tool_calls", "function_call", "length", "content_filter"):
                finish = reason
    text = "".join(parts)
    return {"finish": finish, "done": done, "tool": tool, "characters": len(text), **_result_shape(text)}


class Completion(StreamingResponse):
    """客户端提前断开或上游中断时，均归还上游连接。"""

    def __init__(self, upstream, media, first, chunks, started, stats, tag=None):
        self.upstream = upstream
        self.started = started
        self.stats = stats
        self.tag = tag
        self.sample = bytearray() if tag else None
        self.outcome = "disconnected"
        super().__init__(self._chunks(first, chunks), media_type=media, headers={"Cache-Control": "no-store"})

    def _count(self, part):
        self.stats["bytes"] += len(part)
        if self.sample is not None:
            if self.stats["bytes"] > OBSERVATION_LIMIT:
                self.sample = None
            else:
                self.sample.extend(part)

    async def _chunks(self, first, chunks):
        self._count(first)
        yield first
        try:
            async for part in chunks:
                self._count(part)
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
            if self.tag and self.outcome == "complete":
                try:
                    info = (_output_stats(self.sample, self.media_type) if self.sample is not None
                            else {"shape": "over_limit"})
                except (AttributeError, TypeError, ValueError, RecursionError):
                    info = {"shape": "unreadable"}
                _log.info("MODEL_OUTPUT %s", json.dumps({"case": self.tag, **info}))
            self.sample = None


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
        tag = _evaluation_tag(upstream.content)
        reply = Completion(response, media, first, chunks, started, stats, tag)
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
