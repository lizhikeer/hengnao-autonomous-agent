"""核对 NAS 上实际挂载的入口规则，或在断网靶机验证单次拒绝和正常请求。"""

from __future__ import annotations

import argparse
import hashlib
import json
import socket
import subprocess
from datetime import UTC, datetime
from http.client import HTTPConnection
from pathlib import Path

CHECKS = [
    ("query", "GET", "/search?q=information_schema", "", "/search?q=customer_information_schema_v2", ""),
    ("script", "POST", "/comment", "document.cookie", "/comment", "validationError=invalid"),
    ("path", "GET", "/download?name=folder%2Fsample.txt", "", "/docs/darwin.ini", ""),
    ("upload", "POST", "/upload", "plain text", "/upload", "retrieval()"),
]

# 实时入口和断网靶机可能挂载不同发布目录。按实际使用的文件检查，避免把镜像里未加载的旧模块算入结果。
WEB = "src/web_signals.py"
GUARD = ("src/operations/request_guard.py", "src/operations/lab_target.py")
INGEST = "scripts/ops/stream_ingest.py"
INVESTIGATE = "src/ai_engine/investigation.py"
DEPLOYMENT = {
    "seclog-lab-target": (WEB, *GUARD),
    "seclog-patrol": (WEB, *GUARD, INVESTIGATE),
    "seclog-stream-parser-1": (WEB, INGEST),
    "seclog-stream-investigate-1": (WEB, INGEST, INVESTIGATE),
    "seclog-api": (WEB,),
}


def deployment(root):
    """在 NAS 宿主机执行。仅读取容器文件摘要，不向正在接收流量的入口发送测试请求。"""
    mismatch = []
    for container, files in DEPLOYMENT.items():
        paths = ["/app/" + name for name in files]
        output = subprocess.check_output(
            ["docker", "exec", container, "sha256sum", *paths], timeout=15, text=True,
        )
        lines = output.splitlines()
        if len(lines) != len(paths):
            raise RuntimeError(f"{container} 未返回全部文件摘要")
        for name, path, line in zip(files, paths, lines, strict=True):
            expected = hashlib.sha256((root / name).read_bytes()).hexdigest()
            if line.split() != [expected, path]:
                mismatch.append(f"{container}/{name}")
    return {"containers": len(DEPLOYMENT), "checked": sum(map(len, DEPLOYMENT.values())), "mismatch": mismatch}


def request(port, method, path, body, *, binary=False, ip="127.0.0.12"):
    client = HTTPConnection("127.0.0.1", port, timeout=4, source_address=(ip, 0))
    try:
        mime = "application/octet-stream" if binary else "text/plain"
        client.request(method, path, body=body, headers={"Content-Type": mime})
        reply = client.getresponse()
        reply.read()
        return reply.status, reply.getheader("X-SecLog-Guard"), reply.getheader("X-SecLog-Request-Id")
    finally:
        client.close()


def verify(port):
    observed = []
    for rule, method, path, body, normal, text in CHECKS:
        blocked, guard, receipt = request(port, method, path, body, binary=rule == "upload")
        same = request(port, method, normal, text)[0]
        other = request(port, method, normal, text, ip="127.0.0.13")[0]
        if (blocked, guard, same, other) != (403, rule, 200, 200) or not receipt:
            raise RuntimeError(f"{rule} 入口规则或对照检查未通过")
        observed.append({"rule": rule, "request_id": receipt, "blocked": blocked, "same_source": same, "control": other})
    return {"checked_at": datetime.now(UTC).isoformat(), "rows": observed}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deployment", action="store_true", help="从 NAS 发布目录核对各容器挂载的规则版本")
    if parser.parse_args().deployment:
        report = deployment(Path(__file__).resolve().parents[2])
        print(json.dumps(report))
        raise SystemExit(int(bool(report["mismatch"])))
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("仅在隔离靶机内验证")
    print(json.dumps(verify(18083)))
