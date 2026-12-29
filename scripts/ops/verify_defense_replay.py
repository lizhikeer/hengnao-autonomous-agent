"""在隔离靶机内逐案回放入口规则。只输出命中数量，不发送网络请求或保存载荷。"""

from __future__ import annotations

import json
import socket
import tempfile
from collections import Counter
from pathlib import Path

from scripts.ops import holdout_regression as gate
from src.operations.lab_target import TargetApp


def replay_web(rows, directory, *, use_summary=False):
    """原始 URI 单独计分。正文摘要只用于规则覆盖测试，不能替代原始请求体。"""
    receipts = []
    app = TargetApp(access_log=directory / "site.log", asset_id="web-prod-01", request_guard=True,
                    actions_fn=lambda _: [], on_block=receipts.append)
    rules = Counter()
    requests = summarized = 0
    for row in rows:
        if row.get("log_source") != "nginx_access" or row.get("asset_id") != app.asset_id:
            continue
        method, path = row.get("action_or_method"), row.get("uri_or_target")
        if not method or not path:
            continue
        requests += 1
        content = row.get("payload_summary") if use_summary and method in {"POST", "PUT", "PATCH"} else None
        headers = {}
        if content:
            summarized += 1
            headers["content-type"] = ("multipart/form-data" if "filename=" in content
                                       else "application/x-www-form-urlencoded")
        status, response, _ = app.handle(method, path, "127.0.0.33", headers, (content or "").encode())
        if status == 403:
            code = response.get("X-SecLog-Guard")
            if not code or not receipts or receipts[-1]["request_id"] != response.get("X-SecLog-Request-Id"):
                raise RuntimeError("拒绝响应与入口回执不匹配")
            rules[code] += 1
            # 当前请求被拒后，原客户端和对照客户端均应还能正常访问。
            for client in ("127.0.0.33", "127.0.0.34"):
                if app.handle("GET", "/", client)[0] != 200:
                    raise RuntimeError("单次拒绝影响了后续访问")
        elif status != 200:
            raise RuntimeError("隔离靶机出现额外响应")
    if len(receipts) != sum(rules.values()):
        raise RuntimeError("拒绝记录数量不一致")
    return {"requests": requests, "summarized": summarized, "rules": dict(rules),
            "blocked": len(receipts), "controls_ok": len(receipts) * 2}


def run():
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("全量入口回放仅允许断网容器")
    manifest = json.loads(gate.MANIFEST.read_text(encoding="utf-8"))["cases"]
    results = []
    with tempfile.TemporaryDirectory() as directory:
        for entry in manifest:
            rows = gate.read_frozen(entry, "log")
            results.append({
                "scene": entry["case_id"], "logs": len(rows),
                "uri": replay_web(rows, Path(directory)),
                "with_summary": replay_web(rows, Path(directory), use_summary=True),
            })
    # 完成全部防御判定后才读取参考答案，避免把场景标签当成攻击证据。
    for result, entry in zip(results, manifest, strict=True):
        truth = gate.read_frozen(entry, "truth")
        result["category"] = truth["attack_type"]
        result["malicious"] = truth["is_malicious"]
    return {"manifest": gate.digest(gate.MANIFEST), "cases": results}


if __name__ == "__main__":
    print(json.dumps(run(), ensure_ascii=False))
