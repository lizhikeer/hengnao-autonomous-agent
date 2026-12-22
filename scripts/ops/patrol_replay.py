"""在恒脑只读回放十组开发日志。输入只取日志索引，评分端单独读取标准答案。"""

from __future__ import annotations

import json
import time
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from scripts import ingest_clickhouse as ch
from scripts.ops import realtime_watch_trigger as watch
from scripts.ops.patrol_hengnao import EXCHANGE, write

TRACES = tuple(f"CHAIN-CASE-{i:02}" for i in range(1, 11))
BASE_REQUEST = "该资产出现连续活动。请跨日志源核查来源、授权和实际影响，区分入站请求与出站连接。"
REQUEST_SUFFIXES = {
    "baseline": "",
    "timeline": (
        "先按资产、方向、会话和时间还原行为。同一请求的多份日志只计一次，"
        "分开判断初始行为、访问结果与处置后的重访。核实授权依据，列明支持和反对假设的事实。"
        "只引用本次工具查询返回的编号，区分已证实影响与未知事项。"
        "无干预依据时建议 none，证据不足转人工。证据充分时停止补查。"
    ),
}


def make_seed(trace, rows):
    """从同一时间窗最活跃的来源与资产开始，允许 Agent 查找真正的攻击方。"""
    if trace not in TRACES or not rows or any(row["trace_id"] != trace for row in rows):
        raise ValueError("日志不属于本次开发集回放")
    return {**free_seed(rows), "trace_id": trace}


def free_seed(rows, *, prompt="baseline"):
    """仅根据日志时间及实体确定起点，不把场景编号、阶段标注或答案交给模型。"""
    if len({row["log_id"] for row in rows}) != len(rows):
        raise ValueError("编号冲突")
    pairs = Counter((row["src_ip"], row["asset_id"]) for row in rows if row["src_ip"])
    source, asset = pairs.most_common(1)[0][0]
    times = [datetime.fromisoformat(row["ts"]) for row in rows]
    return {
        "case_id": "INV-" + uuid4().hex[:16],
        "src_ip": source,
        "asset_id": asset,
        "time_start": (min(times) - timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "time_end": (max(times) + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "run_mode": "evaluation",
        "alert_summary": BASE_REQUEST + REQUEST_SUFFIXES[prompt],
    }


def verify_references(case_id, result):
    """只核对工具调用已登记的证据，不补查日志。失败时保留原回执供排查。"""
    request = urllib.request.Request(
        "http://api:8000/tools/verify_results",
        data=json.dumps({"case_id": case_id, "results": result}).encode(),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return json.load(response).get("verified") is True
    except (OSError, ValueError, AttributeError):
        return False


def replay(trace, folder, config):
    if trace not in TRACES:
        raise ValueError("超出开发集范围")
    query = (
        "SELECT trace_id,log_id,src_ip,asset_id,toString(timestamp,'UTC') AS ts "
        f"FROM log_ai.full_chain_logs WHERE trace_id='{trace}' ORDER BY timestamp,log_id FORMAT JSONEachRow"
    )
    rows = [json.loads(line) for line in ch.ch_query(ch.load_env(Path("/app")), query).splitlines()]
    seed = make_seed(trace, rows)
    return investigate(seed, rows, config, folder / f"{trace}.json")


def investigate(seed, rows, config, path, *, stream=False):
    if seed["run_mode"] != "evaluation":
        raise ValueError("评测只允许只读调查")
    started = time.monotonic()
    receipt = watch.post_to_hengnao(seed, config, stream=stream)
    result = receipt.get("result", {})
    ids = result.get("evidence_log_ids", [])
    record = {
        "seed": seed,
        "checked_at": datetime.now(UTC).isoformat(),
        "seconds": round(time.monotonic() - started, 2),
        "receipt": receipt,
        "verified_by_registry": bool(result) and verify_references(seed["case_id"], result),
        "ids_in_trace": bool(ids) and len(set(ids)) == len(ids)
        and set(ids) <= {row["log_id"] for row in rows},
    }
    write(path, record)
    print(path.stem, receipt["status"], record["ids_in_trace"], record["verified_by_registry"], flush=True)
    return record


def main():
    config = watch.openapi_config()
    if not config or config["base_url"] != "https://www.das-ai.com":
        raise RuntimeError("检查恒脑开放服务配置")
    folder = EXCHANGE / ("dev-" + uuid4().hex[:12])
    folder.mkdir(mode=0o700)
    print(folder, flush=True)
    with ThreadPoolExecutor(max_workers=2) as workers:
        list(workers.map(lambda trace: replay(trace, folder, config), TRACES))


if __name__ == "__main__":
    main()
