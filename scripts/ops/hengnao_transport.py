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

import httpx

# 非流式响应包含平台封装；流式响应只保留当前行，避免心跳和中间节点不断占用内存。
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
_lock = threading.Lock()
_loop = None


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


async def _exchange(request, decoder, send_by, deadline):
    async def content():
        # 域名解析和 TLS 握手都可能耗尽首查时间，发出调查正文前再核对一次。
        if time.monotonic() >= send_by:
            raise TimeoutError
        yield request.data

    if time.monotonic() >= send_by:
        raise TimeoutError
    context = ssl.create_default_context()
    async with httpx.AsyncClient(verify=context, follow_redirects=False) as client:
        if time.monotonic() >= send_by:
            raise TimeoutError
        # 迟到窗口只接收已发出的请求。禁用跳转，不向其他地址转发签名或调查输入。
        headers = dict(request.header_items())
        headers["Content-Length"] = str(len(request.data))
        remaining = send_by - time.monotonic()
        timeout = httpx.Timeout(remaining, read=deadline - time.monotonic())
        async with client.stream("POST", request.full_url, headers=headers, content=content(), timeout=timeout) as response:
            response.raise_for_status()
            return await _payload(response, decoder, deadline)


async def _receive(request, decoder, send_by, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    try:
        # 单次 read 超时不足以约束持续到达的小片段。取消整个异步操作才会释放底层连接。
        return await asyncio.wait_for(_exchange(request, decoder, send_by, deadline), timeout=remaining)
    except httpx.TimeoutException as exc:
        raise TimeoutError from exc
    except httpx.HTTPStatusError as exc:
        raise urllib.error.HTTPError(request.full_url, exc.response.status_code, "", {}, None) from exc
    except (httpx.RequestError, httpx.InvalidURL) as exc:
        raise urllib.error.URLError("平台连接失败") from exc


def receive(request, *, decoder, send_by, deadline):
    """在巡检工作线程中只发起一次请求，沿用调用方的时钟与错误分类。"""
    loop = _requests_loop()
    task = asyncio.run_coroutine_threadsafe(_receive(request, decoder, send_by, deadline), loop)
    try:
        return task.result(timeout=max(0, deadline - time.monotonic()))
    except TimeoutError:
        task.cancel()
        raise
