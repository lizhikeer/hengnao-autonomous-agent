"""仅在断网的 Linux 测试容器内采集三次普通回环访问，验证 PCAP 归档与结构化日志关联。"""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from scripts.ops import import_capture


class TestHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *_args):
        pass


def offline_sample(capture, output):
    """仅验证本项目自带的单包 HTTP 解析器，不能据此认定已运行 Zeek。"""
    subprocess.run([
        sys.executable, "-m", "scripts.sample_env.pcap_to_zeek", "--pcap", str(capture),
        "--outdir", str(output),
    ], capture_output=True, check=True, timeout=30)
    for name in ("conn.log", "http.log"):
        path = output / name
        lines = path.read_text(encoding="utf-8").splitlines()
        columns = next(line for line in lines if line.startswith("#fields")).split("\t")[1:]
        with path.open("w", encoding="utf-8") as stream:
            for line in lines:
                if not line.startswith("#"):
                    data = dict(zip(columns, line.split("\t"), strict=True))
                    stream.write(json.dumps(data) + "\n")


def capture(root):
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("只允许在 network_mode=none 的独立测试容器中执行")
    with tempfile.TemporaryDirectory() as data, HTTPServer(("127.0.0.1", 18087), TestHandler) as http:
        sample = Path(data) / "sample.pcap"
        threading.Thread(target=http.serve_forever, daemon=True).start()
        try:
            with subprocess.Popen([
                sys.executable, "-m", "scripts.sample_env.pcap_capture", "--iface", "lo", "--port", "18087",
                "--duration", "4", "--output", str(sample),
            ], stdout=subprocess.DEVNULL) as proc:
                for _ in range(50):
                    if sample.exists():
                        break
                    if proc.poll() is not None:
                        raise RuntimeError("抓包进程未启动")
                    time.sleep(0.05)
                for page in ("/", "/about", "/help"):
                    conn = HTTPConnection("127.0.0.1", 18087, timeout=3, source_address=("127.0.0.2", 0))
                    try:
                        conn.request("GET", page)
                        response = conn.getresponse()
                        if response.status != 200 or response.read() != b"ok":
                            raise RuntimeError("普通 HTTP 请求未完成")
                    finally:
                        conn.close()
                if proc.wait(timeout=8):
                    raise RuntimeError("采集未完成")
        finally:
            http.shutdown()
        report = import_capture.publish(sample, root / "archive", root / "logs", parser=offline_sample)
        if report != import_capture.publish(sample, root / "archive", root / "logs", parser=offline_sample):
            raise ValueError("重复导入不一致")
        if any(report["logs"][name]["count"] != 3 for name in ("conn.log", "http.log")):
            raise ValueError("连接与请求数量不一致")
        return report


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("root", type=Path)
    print(json.dumps(capture(cli.parse_args().root)))
