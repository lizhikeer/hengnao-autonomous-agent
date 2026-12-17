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
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from operations import lab_target  # noqa: E402


class LabTargetHandler(BaseHTTPRequestHandler):
    server_version = "SecLogLabTarget/1.0"

    def _serve(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length > 0 else b""
        headers = {key: value for key, value in self.headers.items()}
        status, response_headers, payload = self.server.app.handle(  # type: ignore[attr-defined]
            self.command, self.path, self.client_address[0], headers, body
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
) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, int(port)), LabTargetHandler)
    server.app = app or lab_target.TargetApp()  # type: ignore[attr-defined]
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SecLog-Agent 独立隔离靶机服务")
    parser.add_argument("--host", default=os.getenv("LAB_TARGET_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.getenv("LAB_TARGET_PORT", "18082")))
    parser.add_argument("--access-log", default=None, help="访问日志路径，默认状态目录下 lab_target_access.log")
    parser.add_argument("--asset-id", default=os.getenv("LAB_TARGET_ASSET_ID", "web-prod-01"))
    args = parser.parse_args(argv)

    app = lab_target.TargetApp(
        access_log=Path(args.access_log) if args.access_log else None,
        asset_id=args.asset_id,
    )
    server = make_server(args.host, args.port, app=app)
    print(f"[lab-target] listening on http://{args.host}:{args.port} asset={app.asset_id}", flush=True)
    print(f"[lab-target] access log: {app.access_log}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
