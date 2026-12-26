"""只读核对现场知识检索。沿用已完成抽查的时间窗，另开独立会话，不调用恒脑或处置入口。"""

from __future__ import annotations

import argparse
import json
import re
import sys
from http.client import HTTPConnection
from pathlib import Path
from uuid import uuid4

from api.schemas import KnowledgeCard, LogItem
from scripts.ops import stream_response
from src import investigation_scope


def _mcp(tool, arguments):
    if tool not in {"query_logs", "search_knowledge"}:
        raise ValueError("只支持日志和知识查询")
    client = HTTPConnection("api", 8000, timeout=30)
    try:
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "seclog_" + tool, "arguments": arguments}}
        client.request("POST", "/investigation/", json.dumps(body), {
            "Host": "127.0.0.1:8000", "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2024-11-05",
        })
        response = client.getresponse()
        if response.status != 200:
            raise RuntimeError(f"MCP 调用失败，HTTP {response.status}")
        raw = response.read().decode()
        payload = next((line[6:] for line in raw.splitlines() if line.startswith("data: ")), raw)
        return json.loads(payload)["result"]["structuredContent"]
    finally:
        client.close()


def _size(result):
    return len(json.dumps(result, separators=(",", ":"), ensure_ascii=False))


def _compare(tool, arguments, model):
    full = stream_response.call_api(tool, arguments)
    compact = _mcp(tool, arguments)
    restored = [model.model_validate(item).model_dump(mode="json") for item in compact["items"]]
    if not full["items"] or restored != full["items"]:
        raise ValueError("两路查询的条目、次序或字段不一致")
    for key in ("total", "data_source", "degraded", "retrieval_mode", "mock", "backend_available"):
        if compact["meta"].get(key) != full["meta"].get(key):
            raise ValueError("两路查询的检索状态不一致")
    return full, _size(full), _size(compact)


def verify(case, questions):
    if not re.fullmatch("INV-STREAM-[a-f0-9]{18}", case):
        raise ValueError("需指定已完成的现场抽查编号")
    root = Path(__file__).resolve().parents[2] / "work" / "stream"
    record = json.loads((root / (case + ".json")).read_text(encoding="utf-8"))
    seed = record["input"]
    if (record["case_id"] != case or seed["case_id"] != case or record["status"] != "patrol_clear"
            or not record["registry_verified"] or not seed.get("subject_only") or not seed.get("patrol")):
        raise ValueError("只允许使用已核验的正常单来源抽查")
    session = "INV-STREAM-" + uuid4().hex[:18]
    investigation_scope.bind({**seed, "case_id": session})
    query = {key: seed[key] for key in ("time_start", "time_end", "src_ip")}
    logs, full_size, compact_size = _compare("query_logs", {**query, "case_id": session}, LogItem)
    if (logs["meta"]["data_source"] != "clickhouse" or not set(seed["evidence_log_ids"])
            <= {row["log_id"] for row in logs["items"]}):
        raise ValueError("现场日志无法复现")
    checks = []
    for index, item in enumerate(questions, 1):
        for filtered in (False, True):
            params = {"query": item["query"], "limit": 10, "case_id": session}
            if filtered:
                params["attack_category"] = item["category"]
            result, full, compact = _compare("search_knowledge", params, KnowledgeCard)
            cards = result["items"]
            if (result["meta"]["retrieval_mode"] != "hybrid" or result["meta"]["degraded"] is not False
                    or any(c["card_type"] != "security_knowledge" for c in cards)):
                raise ValueError("检索降级或共享接口返回了案例")
            ids = [c["card_id"] for c in cards]
            checks.append({"q": index, "filter": filtered, "cards": len(ids),
                           "rank": ids.index(item["expected"]) + 1 if item["expected"] in ids else None,
                           "full": full, "compact": compact})
    return {"session": session, "logs": {"full": full_size, "compact": compact_size}, "checks": checks}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case")
    print(json.dumps(verify(parser.parse_args().case, json.load(sys.stdin))))
