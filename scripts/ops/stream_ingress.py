"""从调查容器检查恒脑回访 NAS 的公网入口。只传健康检查请求，不携带案件或平台凭据。"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import httpx

# 恒脑按 IPv4 访问这个站点。回环健康检查无法发现公网转发中断。
URL = "https://seclog.91666.icu:18443/health"
INTERVAL = 20
RETRY = 5
DEADLINE = 10
_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="ingress")


def _check_http():
    """确认 TLS、服务身份和真实日志后端配置。跳转、错误页或模拟数据均不能证明入口可用。"""
    deadline = time.monotonic() + DEADLINE
    try:
        transport = httpx.HTTPTransport(local_address="0.0.0.0", trust_env=False)
        with (
            httpx.Client(transport=transport, trust_env=False, timeout=3, follow_redirects=False) as client,
            client.stream("GET", URL, headers={"Accept": "application/json", "Accept-Encoding": "identity"}) as response,
        ):
            if response.status_code != 200:
                return "http_error"
            if response.headers.get("content-encoding", "identity").lower() != "identity":
                return "invalid_response"
            body = bytearray()
            for chunk in response.iter_bytes():
                # 连续返回零碎字节可能一直不触发单次读取超时，须及时释放唯一的检查线程。
                if time.monotonic() >= deadline:
                    return "timeout"
                if len(body) + len(chunk) > 4096:
                    return "invalid_response"
                body.extend(chunk)
            data = json.loads(body)
    except httpx.TimeoutException:
        return "timeout"
    except httpx.HTTPError:
        return "connection_error"
    except (ValueError, RecursionError):
        return "invalid_response"
    if (isinstance(data, dict) and data.get("service") == "seclog-tool-service"
            and data.get("status") == "ok" and data.get("mock_mode") is False):
        return "ok"
    return "invalid_response"


def check():
    """把域名解析和响应头读取也纳入总时限，避免一次卡住后再也无法检查恢复。"""
    # 单次读超时会被零星字节重置，线程取消也不能打断系统解析。仅隔离无凭据的健康检查。
    try:
        probe = subprocess.run(
            [sys.executable, "-I", "-B", __file__], timeout=DEADLINE,
            env={k: os.environ[k] for k in ("SystemRoot", "WINDIR") if k in os.environ},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), check=True,
        )
    except subprocess.TimeoutExpired:
        return "timeout"
    except (OSError, subprocess.CalledProcessError):
        return "connection_error"
    status = probe.stdout.strip().decode("ascii", errors="replace")
    return status if status in {"ok", "timeout", "connection_error", "http_error", "invalid_response"} else "invalid_response"


class IngressMonitor:
    """只由调度主线程更新状态。独立线程负责网络等待，同一时刻最多检查一次。"""

    def __init__(self):
        self.enabled = os.getenv("SECLOG_STREAM_INGRESS_CHECK") == "1"
        self.status = "checking"
        self.future = None
        self.started = self.due = 0.0

    @property
    def waiting(self):
        return self.enabled and (self.future is not None or self.status != "ok")

    def _save(self, directory, status):
        from scripts.ops.patrol_hengnao import write

        if self.status != status:
            print("stream_ingress", status, flush=True)
        self.status = status
        try:
            write(directory / "ingress.json", {"status": status, "checked": time.time()})
        except OSError:
            # 状态展示失败不阻断本地告警。
            print("stream_ingress_status_unavailable", flush=True)

    def tick(self, directory):
        """恢复时通知调度器先试送一件。正在执行的请求始终沿用原连接和原有时限。"""
        if not self.enabled:
            if self.status != "disabled":
                self.status = "disabled"
                if (directory / "ingress.json").exists():
                    self._save(directory, "disabled")
            return False
        now = time.monotonic()
        if self.future is None:
            if now >= self.due:
                self.started = now
                self.future = _pool.submit(check)
            return False
        if not self.future.done():
            if now - self.started >= DEADLINE and self.status != "timeout":
                self._save(directory, "timeout")
            return False
        try:
            outcome = self.future.result()
        except Exception:  # noqa: BLE001 - 后台检查异常不能中断巡检或打印连接详情。
            outcome = "connection_error"
        self.future = None
        if now - self.started >= DEADLINE:
            outcome = "timeout"
        recovered = self.status not in {"checking", "ok"} and outcome == "ok"
        self.due = now + (RETRY if outcome != "ok" and self.status in {"checking", "ok"} else INTERVAL)
        self._save(directory, outcome)
        return recovered


if __name__ == "__main__":
    print(_check_http())
