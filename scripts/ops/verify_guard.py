"""在断网靶机上用无执行效果的字符串检查路由规则、正常请求和单次拒绝范围。"""

from __future__ import annotations

import json
import socket
from datetime import UTC, datetime
from http.client import HTTPConnection

CHECKS = [
    ("query", "GET", "/search?q=information_schema", "", "/search?q=report", ""),
    ("script", "POST", "/comment", "document.cookie", "/comment", "hello"),
    ("path", "GET", "/download?name=folder%2Fsample.txt", "", "/download?name=sample.txt", ""),
    ("upload", "POST", "/upload", "plain text", "/upload", "plain text"),
]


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
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("仅在隔离靶机内验证")
    print(json.dumps(verify(18083)))
