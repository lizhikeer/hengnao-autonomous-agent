"""断网靶机的实流量核验。生成五次虚构页面访问及其抓包，处置前后仅访问首页。"""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from http.client import HTTPConnection
from pathlib import Path

from operations import lab_target
from scripts.ops.lab_target_server import make_server

HOST = "10.0.0.15"
PORT = 18087
SOURCE = "127.0.0.14"
CONTROL = "127.0.0.15"


def visit(ip, path):
    conn = HTTPConnection(HOST, PORT, timeout=5, source_address=(ip, 0))
    try:
        conn.request("GET", path)
        reply = conn.getresponse()
        reply.read()
        return {"status": reply.status, "action_id": reply.getheader("X-SecLog-Action-Id")}
    finally:
        conn.close()


def sample(folder):
    capture = folder / "site.pcap"
    with subprocess.Popen([
        sys.executable, "-m", "scripts.sample_env.pcap_capture", "--iface", "lo",
        "--port", str(PORT), "--duration", "4", "--output", str(capture),
    ], stdout=subprocess.DEVNULL) as proc:
        for _ in range(60):
            if capture.exists():
                break
            if proc.poll() is not None:
                raise RuntimeError("本机回环抓包未启动")
            time.sleep(0.05)
        else:
            raise TimeoutError("等待回环采集超时")
        visits = [visit(SOURCE, f"/fictional/page-{i}") for i in range(5)]
        if proc.wait(timeout=9) or [v["status"] for v in visits] != [404] * 5:
            raise RuntimeError("测试日志不完整或该来源仍有处置生效")
    return visits


def run(folder=None, *, live_log=None):
    # 仅允许独立容器的回环接口，服务绑定该接口上的演练资产别名，无宿主机端口映射。
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("需要独立断网容器")
    if live_log and (not folder or not live_log.is_file()):
        raise ValueError("直接采集需要已挂载的演练访问日志和独立抓包目录")
    if folder and any((folder / name).exists() for name in ("site.pcap", "access.log")):
        raise ValueError("请使用新的采集目录")
    app = lab_target.TargetApp(
        access_log=live_log or (folder / "access.log" if folder else None), missing_prefix="/fictional/",
    )
    with make_server(HOST, PORT, app=app, proxy_protocol=False) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            now = datetime.now(UTC).isoformat()
            if folder:
                return {"time": now, "sample": sample(folder)}
            return {"time": now, "source": visit(SOURCE, "/"), "control": visit(CONTROL, "/")}
        finally:
            server.shutdown()


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--capture", type=Path)
    cli.add_argument("--live-log", type=Path, help="靶机专用的 Filebeat 输入文件，保留已有内容")
    cli.add_argument("--client", choices=("14", "18", "19", "20", "21"), default="14", help="断网演练使用的回环来源尾号")
    args = cli.parse_args()
    SOURCE = "127.0.0." + args.client
    print(json.dumps(run(args.capture, live_log=args.live_log)))
