"""在断网容器内生成三个固定的域名查询与响应。使用保留测试域名，采集回环流量供 Zeek 核验。"""

from __future__ import annotations

import argparse
import json
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

from scripts.ops.import_capture import fingerprint

HOST = "10.0.0.15"
SERVER = ("127.0.0.53", 53)
MARKER = b"private-dns-fixture"
SAMPLES = (
    ("site.test", 1, socket.inet_aton("192.0.2.12")),
    ("missing.test", 1, None),
    ("text.test", 16, bytes([len(MARKER)]) + MARKER),
)


def exercise(path: Path):
    if {name for _, name in socket.if_nameindex()} != {"lo"} or path.exists():
        raise RuntimeError("仅允许在独立断网容器内写入新抓包")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(SERVER)
        server.settimeout(2)
        with subprocess.Popen([
            sys.executable, "-m", "scripts.sample_env.pcap_capture", "--iface", "lo", "--dns",
            "--port", "53", "--duration", "3", "--output", str(path),
        ], stdout=subprocess.DEVNULL) as capture:
            for _ in range(60):
                if path.exists():
                    break
                if capture.poll() is not None:
                    raise RuntimeError("采集进程启动失败")
                time.sleep(0.05)
            else:
                raise TimeoutError("采集进程未就绪")
            for index, (domain, kind, answer) in enumerate(SAMPLES, 1):
                # 每次使用独立源端口，确保查询与连接可以按会话编号一一对应。
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.settimeout(2)
                    client.bind((HOST, 54080 + index))
                    name = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\0"
                    question = name + struct.pack("!HH", kind, 1)
                    request = struct.pack("!6H", index, 0x0100, 1, 0, 0, 0) + question
                    client.sendto(request, SERVER)
                    data, sender = server.recvfrom(512)
                    if data != request or sender != client.getsockname():
                        raise RuntimeError("请求与固定演练不符")
                    if answer is None:
                        response = struct.pack("!6H", index, 0x8183, 1, 0, 0, 0) + question
                    else:
                        response = (struct.pack("!6H", index, 0x8180, 1, 1, 0, 0) + question
                                    + name + struct.pack("!HHIH", kind, 1, 60, len(answer)) + answer)
                    server.sendto(response, sender)
                    if client.recvfrom(512) != (response, SERVER):
                        raise RuntimeError("回环响应与测试用例不符")
            if capture.wait(timeout=7):
                raise RuntimeError("抓包失败")
    if MARKER not in path.read_bytes():
        raise ValueError("原始抓包缺少 TXT 对照标记")
    return {"capture_id": fingerprint(path), "queries": len(SAMPLES), "network": "none", "marker_in_original": True}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    print(json.dumps(exercise(cli.parse_args().output)))
