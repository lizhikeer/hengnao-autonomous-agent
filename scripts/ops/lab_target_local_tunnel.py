#!/usr/bin/env python3
"""本机回环隧道端口：把 127.0.0.1:<listen-port> 转发到靶机公网隧道入口。

用于在 Windows / Linux 工作站上提供固定本地入口（默认 http://127.0.0.1:18082），
由本机主动连接靶机隧道，因此靶机看到的来源 IP 仍然是该工作站出口 IP（而非 127.0.0.1）。
转发时会把 Host 重写为上游隧道域名，避免上游网关对回环 Host 的 SSRF 防护拦截。

零第三方依赖，仅标准库：

    python scripts/ops/lab_target_local_tunnel.py \
        --listen-host 127.0.0.1 --listen-port 18082 \
        --upstream-host frp.9188888.cn --upstream-port 18082

响应状态码（200/403/429）、X-SecLog-Action-Id、Retry-After 与响应体均原样透传。
"""

from __future__ import annotations

import argparse
import http.client
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)


class LocalTunnelHandler(BaseHTTPRequestHandler):
    server_version = "SecLogLabTunnel/1.0"

    def _forward(self) -> None:
        cfg = self.server.config  # type: ignore[attr-defined]
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length > 0 else None
        headers = {}
        for key, value in self.headers.items():
            if key.lower() in HOP_BY_HOP or key.lower() in {"host", "content-length"}:
                continue
            headers[key] = value
        headers["Host"] = cfg["host_header"]
        headers["X-Forwarded-For"] = self.client_address[0]
        if body is not None:
            headers["Content-Length"] = str(len(body))
        conn = http.client.HTTPConnection(
            cfg["upstream_host"], cfg["upstream_port"], timeout=cfg["timeout"]
        )
        try:
            conn.request(self.command, self.path, body=body, headers=headers)
            response = conn.getresponse()
            payload = response.read()
            self.send_response(response.status, response.reason)
            for key, value in response.getheaders():
                if key.lower() in HOP_BY_HOP or key.lower() == "content-length":
                    continue
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)
        except OSError as exc:
            message = f"tunnel upstream unavailable: {exc}".encode("utf-8")
            self.send_response(502, "Bad Gateway")
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(message)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(message)
        finally:
            conn.close()

    do_GET = _forward
    do_POST = _forward
    do_PUT = _forward
    do_PATCH = _forward
    do_DELETE = _forward
    do_HEAD = _forward

    def log_message(self, fmt: str, *args) -> None:
        return


class LocalTunnelServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, *, config: dict):
        self.config = config
        super().__init__(address, handler)


def make_server(
    listen_host: str,
    listen_port: int,
    *,
    upstream_host: str,
    upstream_port: int,
    host_header: str | None = None,
    timeout: float = 10.0,
) -> LocalTunnelServer:
    config = {
        "upstream_host": upstream_host,
        "upstream_port": int(upstream_port),
        "host_header": host_header or f"{upstream_host}:{int(upstream_port)}",
        "timeout": float(timeout),
    }
    return LocalTunnelServer((listen_host, int(listen_port)), LocalTunnelHandler, config=config)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SecLog-Agent 靶机本机回环隧道（HTTP 透明转发）")
    parser.add_argument("--listen-host", default="127.0.0.1")
    parser.add_argument("--listen-port", type=int, default=18082)
    parser.add_argument("--upstream-host", default="frp.9188888.cn")
    parser.add_argument("--upstream-port", type=int, default=18082)
    parser.add_argument("--host-header", default=None, help="转发时写入的 Host 头，默认 upstream_host:upstream_port")
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args(argv)
    server = make_server(
        args.listen_host,
        args.listen_port,
        upstream_host=args.upstream_host,
        upstream_port=args.upstream_port,
        host_header=args.host_header,
        timeout=args.timeout,
    )
    print(
        f"[lab-tunnel] listening on http://{args.listen_host}:{args.listen_port} -> "
        f"http://{args.upstream_host}:{args.upstream_port} (Host: {server.config['host_header']})",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
