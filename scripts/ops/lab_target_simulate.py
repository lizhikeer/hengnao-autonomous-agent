#!/usr/bin/env python3
"""靶机模拟访问/探测脚本（用于答辩录制前实机演练）。

攻击流量与正常访客流量分开：
    --mode attack  发送 /.env、SQL 注入、路径遍历、XSS 等模拟探测路径
    --mode normal  发送正常业务请求（首页 / 关于页）
    --mode burst   高频刷新首页（可配合 --count）

示例：
    python3 lab_target_simulate.py --url http://frp.9188888.cn:18082 --mode attack
    python3 lab_target_simulate.py --url http://frp.9188888.cn:18082 --mode normal
    python3 lab_target_simulate.py --url http://frp.9188888.cn:18082 --mode burst --count 20

零第三方依赖，仅使用标准库；直接建立 TCP 连接（不读取 HTTP_PROXY 环境变量）。
"""

from __future__ import annotations

import argparse
import http.client
import json
import sys
import time
from urllib.parse import urlsplit

ATTACK_PATHS = (
    ("敏感文件探测", "/.env"),
    ("SQL 注入探测", "/search?id=1%27%20UNION%20SELECT%201,2,3--"),
    ("路径遍历探测", "/../../etc/passwd"),
    ("XSS 探测", "/comment?q=%3Cscript%3Ealert(1)%3C/script%3E"),
)
NORMAL_PATHS = (
    ("正常首页", "/"),
    ("正常业务页", "/about"),
)


def _request(base_url: str, path: str, timeout: float = 8.0) -> tuple[int, dict[str, str], str]:
    parts = urlsplit(base_url if "://" in base_url else f"http://{base_url}")
    host = parts.hostname or "127.0.0.1"
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if parts.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, timeout=timeout)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Host": f"{host}:{port}", "User-Agent": "SecLog-W6-Simulator/1.0"})
        response = conn.getresponse()
        body = response.read().decode("utf-8", "replace")
        headers = {key.lower(): value for key, value in response.getheaders()}
        return response.status, headers, body
    finally:
        conn.close()


def simulate(base_url: str, mode: str = "attack", count: int = 3) -> list[dict]:
    results: list[dict] = []
    if mode == "burst":
        for index in range(max(1, count)):
            status, headers, _ = _request(base_url, "/")
            results.append(
                {
                    "label": f"高频刷新 #{index + 1}",
                    "path": "/",
                    "status": status,
                    "action_id": headers.get("x-seclog-action-id", ""),
                }
            )
        return results
    paths = ATTACK_PATHS if mode == "attack" else NORMAL_PATHS
    for label, path in paths:
        status, headers, _ = _request(base_url, path)
        results.append(
            {
                "label": label,
                "path": path,
                "status": status,
                "action_id": headers.get("x-seclog-action-id", ""),
            }
        )
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SecLog W6 靶机模拟访问/探测")
    parser.add_argument("--url", default="http://frp.9188888.cn:18082", help="靶机入口，如 http://frp.9188888.cn:18082")
    parser.add_argument("--mode", choices=("attack", "normal", "burst"), default="attack")
    parser.add_argument("--count", type=int, default=20, help="burst 模式请求次数")
    parser.add_argument("--json", action="store_true", help="以 JSON 输出结果")
    parser.add_argument("--delay", type=float, default=0.0, help="burst 模式每次间隔秒数")
    args = parser.parse_args(argv)
    if args.mode == "burst" and args.delay > 0:
        results = []
        for index in range(max(1, args.count)):
            status, headers, _ = _request(args.url, "/")
            results.append(
                {
                    "label": f"高频刷新 #{index + 1}",
                    "path": "/",
                    "status": status,
                    "action_id": headers.get("x-seclog-action-id", ""),
                }
            )
            time.sleep(args.delay)
    else:
        results = simulate(args.url, args.mode, args.count)
    if args.json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
    else:
        for item in results:
            suffix = f"  X-SecLog-Action-Id={item['action_id']}" if item.get("action_id") else ""
            print(f"HTTP {item['status']} | {item['label']} | {item['path']}{suffix}")
    return 0 if all(item["status"] < 500 for item in results) else 1


if __name__ == "__main__":
    sys.exit(main())
