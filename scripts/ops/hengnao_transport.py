"""恒脑 HTTP 传输。连接、响应头和正文共用截止时间，超时取消原请求并关闭连接。"""

from __future__ import annotations

import asyncio
import atexit
import json
import ssl
import threading
import time
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field

import httpx

# 非流式响应包含平台封装；流式响应只保留当前行，避免心跳和中间节点不断占用内存。
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
# 域名解析、TLS 握手与请求头发送共用建连时限。正文开始发送后仍沿用原调查时限。
CONNECT_SECONDS = 10.0
_lock = threading.Lock()
_loop = None
_measurement = ContextVar("hengnao_measurement", default=None)


@dataclass
class TransferTiming:
    """每次请求独立计时。上层可在首查到期时读取快照，无需持有请求、响应或凭据。"""

    started: float | None = None
    ready: threading.Event = field(default_factory=threading.Event)
    sending: float | None = None
    sent: float | None = None
    headers: float | None = None
    completed: float | None = None
    ended: float | None = None

    @contextmanager
    def measure(self):
        token = _measurement.set(self)
        try:
            yield
        finally:
            _measurement.reset(token)

    def report(self):
        previous = self.started
        if previous is None:
            return None
        result = {}
        for phase, stamp in (("connect", self.sending), ("send", self.sent),
                             ("headers", self.headers), ("body", self.completed)):
            until = stamp if stamp is not None else self.ended or time.monotonic()
            result[phase] = round(until - previous, 3)
            if stamp is None:
                result["phase"] = phase
                break
            previous = stamp
        else:
            result["phase"] = "complete"
        return result


class ResponseTooLarge(ValueError):
    """响应超过允许的缓存大小，拒绝使用不完整结果。"""


def _requests_loop():
    """复用进程内的网络循环，避免每次超时都同步等待系统域名解析线程退出。"""
    global _loop
    with _lock:
        if _loop is None:
            loop = asyncio.new_event_loop()
            loop.set_default_executor(ThreadPoolExecutor(max_workers=2, thread_name_prefix="hengnao-resolve"))

            def serve():
                try:
                    loop.run_forever()
                finally:
                    pending = asyncio.all_tasks(loop)
                    for task in pending:
                        task.cancel()
                    if pending:
                        loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                    loop.close()

            thread = threading.Thread(target=serve, name="hengnao-http", daemon=True)
            thread.start()

            def stop():
                if thread.is_alive():
                    loop.call_soon_threadsafe(loop.stop)
                    thread.join(timeout=1)

            atexit.register(stop)
            _loop = loop
        return _loop


async def _payload(response, decoder, deadline):
    events = decoder is not None and "text/event-stream" in response.headers.get("Content-Type", "").lower()
    pending = bytearray()
    async for chunk in response.aiter_bytes():
        if time.monotonic() >= deadline:
            raise TimeoutError
        if not events:
            if len(pending) + len(chunk) > MAX_RESPONSE_BYTES:
                raise ResponseTooLarge("平台回执超长")
            pending.extend(chunk)
            continue
        # 字节流可能在中文字符中间断开。取得完整行后才解码，收到结束标志立即停止读取。
        for i, piece in enumerate(chunk.split(b"\n")):
            if i:
                result = decoder.feed(pending)
                if result is not None:
                    return result
                pending.clear()
            if len(pending) + len(piece) > MAX_RESPONSE_BYTES:
                raise ResponseTooLarge("平台事件行超长")
            pending.extend(piece)
    if events:
        result = decoder.feed(pending)
        return result if result is not None else decoder.finish()
    return json.loads(pending.decode("utf-8", "replace"))


async def _exchange(request, decoder, open_by, deadline, transfer):
    async def content():
        # 域名解析和 TLS 握手都可能耗尽首查时间，发出调查正文前再核对一次。
        now = time.monotonic()
        if now >= open_by:
            raise TimeoutError
        transfer.sending = now
        transfer.ready.set()
        yield request.data
        transfer.sent = time.monotonic()

    if time.monotonic() >= open_by:
        raise TimeoutError
    context = ssl.create_default_context()
    async with httpx.AsyncClient(verify=context, follow_redirects=False) as client:
        if time.monotonic() >= open_by:
            raise TimeoutError
        # 迟到窗口只接收已发出的请求。禁用跳转，不向其他地址转发签名或调查输入。
        headers = dict(request.header_items())
        headers["Content-Length"] = str(len(request.data))
        remaining = open_by - time.monotonic()
        timeout = httpx.Timeout(remaining, read=deadline - time.monotonic())
        async with client.stream("POST", request.full_url, headers=headers, content=content(), timeout=timeout) as response:
            transfer.headers = time.monotonic()
            response.raise_for_status()
            payload = await _payload(response, decoder, deadline)
            transfer.completed = time.monotonic()
            return payload


async def _receive(request, decoder, open_by, deadline, transfer):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    try:
        # 单次 read 超时不足以约束持续到达的小片段。取消整个异步操作才会释放底层连接。
        return await asyncio.wait_for(_exchange(request, decoder, open_by, deadline, transfer), timeout=remaining)
    except httpx.TimeoutException as exc:
        raise TimeoutError from exc
    except httpx.HTTPStatusError as exc:
        raise urllib.error.HTTPError(request.full_url, exc.response.status_code, "", {}, None) from exc
    except (httpx.RequestError, httpx.InvalidURL) as exc:
        raise urllib.error.URLError("平台连接失败") from exc


def receive(request, *, decoder, send_by, deadline):
    """在巡检工作线程中只发起一次请求，沿用调用方的时钟与错误分类。"""
    transfer = _measurement.get() or TransferTiming()
    transfer.started = time.monotonic()
    open_by = min(send_by, transfer.started + CONNECT_SECONDS)
    loop = _requests_loop()
    task = asyncio.run_coroutine_threadsafe(_receive(request, decoder, open_by, deadline, transfer), loop)
    task.add_done_callback(lambda _: transfer.ready.set())
    try:
        # 连接失败也会唤醒调用方。不要分段重置 DNS、TCP 和 TLS 的预算。
        if not transfer.ready.wait(timeout=max(0, open_by - time.monotonic())):
            raise TimeoutError
        return task.result(timeout=max(0, deadline - time.monotonic()))
    except TimeoutError:
        task.cancel()
        raise
    finally:
        transfer.ended = time.monotonic()
