#!/usr/bin/env python3
"""独立隔离靶机 HTTP 服务入口（标准库实现，零第三方依赖）。

运行：
    python scripts/ops/lab_target_server.py --host 127.0.0.1 --port 18082
    # NAS 独立容器内可监听 0.0.0.0:8080，仅由 compose 映射到宿主机回环端口，
    # 避开 NAS 宿主机已占用的 18080/18081，不触碰 NAS 宿主机 SSH 与校园物理防火墙。

行为（每请求实时读取 response_executor.list_actions()）：
    block_ip / block_ip_short_term 生效 → 403（Blocked by SecLog-Agent / Action ID / Expires UTC）
    rate_limit 生效                     → 429 Too Many Requests
    其他正常访客                        → 200 OK
    到期 sweep_expired 后               → 恢复 200 OK
"""

from __future__ import annotations

import argparse
import os
import socket
import struct
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from operations import lab_target  # noqa: E402

PROXY_V2_SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("connection closed while reading PROXY protocol header")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_proxy_protocol_v2(sock: socket.socket) -> tuple[str, int] | None:
    """尝试从连接读取 frp 下发的 PROXY protocol v2 头并返回真实来源地址。

    没有 PROXY 头（直连、本地 SSH 隧道等）时直接返回 ``None``，不消费任何字节。
    """
    try:
        peeked = sock.recv(16, socket.MSG_PEEK)
    except OSError:
        return None
    if not peeked:
        return None
    if len(peeked) < len(PROXY_V2_SIGNATURE):
        if not PROXY_V2_SIGNATURE.startswith(peeked):
            return None
        # 极少数情况下请求行不足 12 字节，短暂等待后重试
        deadline = time.monotonic() + 0.5
        while len(peeked) < len(PROXY_V2_SIGNATURE) and time.monotonic() < deadline:
            time.sleep(0.01)
            try:
                peeked = sock.recv(16, socket.MSG_PEEK)
            except OSError:
                return None
        if len(peeked) < len(PROXY_V2_SIGNATURE):
            return None
    if not peeked.startswith(PROXY_V2_SIGNATURE):
        return None

    header = _recv_exact(sock, 16)
    version = header[12] >> 4
    command = header[12] & 0x0F
    family = header[13]
    (length,) = struct.unpack("!H", header[14:16])
    payload = _recv_exact(sock, length) if length else b""
    if version != 2:
        raise ValueError(f"unsupported PROXY protocol version {version}")
    if command == 0:  # LOCAL：健康检查/本机探活，沿用真实 TCP 对端地址
        return None
    if command != 1:
        raise ValueError(f"unsupported PROXY protocol command {command}")
    if family == 0x11 and len(payload) >= 12:  # TCP over IPv4
        return socket.inet_ntop(socket.AF_INET, payload[0:4]), int.from_bytes(payload[8:10], "big")
    if family == 0x21 and len(payload) >= 36:  # TCP over IPv6
        return socket.inet_ntop(socket.AF_INET6, payload[0:16]), int.from_bytes(payload[32:34], "big")
    return None


class LabTargetHTTPServer(ThreadingHTTPServer):
    """支持 frp PROXY protocol v2 的线程化 HTTP 服务。

    frpc 开启 ``transport.proxyProtocolVersion = "v2"`` 后，真实访客/攻击源 IP
    由 PROXY 头携带进来；靶机据此读取台账判定 403/429/200，避免经由隧道后
    所有流量都退化成 127.0.0.1。
    """

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, handler, *, proxy_protocol: bool = True):
        self.proxy_protocol = proxy_protocol
        super().__init__(server_address, handler)

    def process_request_thread(self, request, client_address):  # type: ignore[override]
        if self.proxy_protocol:
            try:
                real = read_proxy_protocol_v2(request)
            except Exception:
                try:
                    request.close()
                except OSError:
                    pass
                return
            if real is not None:
                client_address = real
        super().process_request_thread(request, client_address)


class LabTargetHandler(BaseHTTPRequestHandler):
    server_version = "SecLogLabTarget/1.0"

    def _serve(self) -> None:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self.send_error(400)
            return
        if length < 0 or len(self.headers.get_all("Content-Length", [])) > 1 or self.headers.get("Transfer-Encoding"):
            self.send_error(400)
            return
        if length > 1024 * 1024:
            self.send_error(413)
            return
        body = self.rfile.read(length) if length > 0 else b""
        if len(body) != length:
            self.send_error(400)
            return
        headers = {key: value for key, value in self.headers.items()}
        status, response_headers, payload = self.server.app.handle(  # type: ignore[attr-defined]
            self.command, self.path, self.client_address[0], headers, body, server_port=self.server.server_port
        )
        self.send_response(status)
        for key, value in response_headers.items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    do_GET = _serve
    do_POST = _serve
    do_PUT = _serve
    do_PATCH = _serve
    do_DELETE = _serve
    do_HEAD = _serve

    def log_message(self, fmt: str, *args) -> None:  # 访问日志由 lab_target 统一落盘
        return


def make_server(
    host: str = "127.0.0.1",
    port: int = 18082,
    *,
    app: lab_target.TargetApp | None = None,
    proxy_protocol: bool = True,
) -> LabTargetHTTPServer:
    server = LabTargetHTTPServer((host, int(port)), LabTargetHandler, proxy_protocol=proxy_protocol)
    server.app = app or lab_target.TargetApp()  # type: ignore[attr-defined]
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SecLog-Agent 独立隔离靶机服务")
    parser.add_argument("--host", default=os.getenv("LAB_TARGET_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.getenv("LAB_TARGET_PORT", "18082")))
    parser.add_argument("--access-log", default=None, help="访问日志路径，默认状态目录下 lab_target_access.log")
    parser.add_argument("--asset-id", default=os.getenv("LAB_TARGET_ASSET_ID", "web-prod-01"))
    parser.add_argument(
        "--no-proxy-protocol",
        dest="proxy_protocol",
        action="store_false",
        default=os.getenv("LAB_TARGET_PROXY_PROTOCOL", "1").lower() not in {"0", "false", "no"},
        help="禁用 frp PROXY protocol v2 解析（默认自动识别：无 PROXY 头时按直连处理）",
    )
    args = parser.parse_args(argv)

    app = lab_target.TargetApp(
        access_log=Path(args.access_log) if args.access_log else None,
        asset_id=args.asset_id,
    )
    server = make_server(args.host, args.port, app=app, proxy_protocol=args.proxy_protocol)
    print(f"[lab-target] listening on http://{args.host}:{args.port} asset={app.asset_id}", flush=True)
    print(f"[lab-target] access log: {app.access_log}", flush=True)
    print(f"[lab-target] proxy_protocol={args.proxy_protocol}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
