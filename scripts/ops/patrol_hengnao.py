"""从独立交换卷读取靶机调查，写入实验日志并异步调用恒脑。只返回核实过的调查回执。"""

from __future__ import annotations

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

from scripts import ingest_clickhouse as ch
from scripts.ops import realtime_watch_trigger

EXCHANGE = Path("/exchange")
CASE = re.compile(r"PATROL-[a-f0-9]{12}")


def write(path, item):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(item, ensure_ascii=False), encoding="utf-8")
    temp.replace(path)


def prepare(case, rows):
    """只接收容器内虚构页面的 404 日志，保留真实时间、来源和跨系统证据编号。"""
    if not CASE.fullmatch(case) or not 5 <= len(rows) <= 50:
        raise ValueError("非法调查编号或证据数量")
    source = rows[0]["src_ip"]
    if source not in {"127.0.0.2", "127.0.0.3", "127.0.0.4"}:
        raise ValueError("非演练来源")
    clean = []
    for index, row in enumerate(rows, 1):
        if not (
            row["trace_id"] == case and row["src_ip"] == source
            and row["asset_id"] == "web-prod-01" and row["status_code"] == 404
            and row["log_source"] == "nginx_access" and row["action_or_method"] == "GET"
            and re.fullmatch(r"/fictional/(page-\d+|same-missing-page)", row["uri_or_target"])
            and re.fullmatch(r"LOG-\d{8}-8\d{3}", row["log_id"])
        ):
            raise ValueError("靶机证据不符合预期")
        # 严格限制可写入的列，排除原始请求载荷、账号及会话内容。
        record = {key: row[key] for key in (
            "log_id", "trace_id", "src_ip", "timestamp", "log_source", "asset_id",
            "action_or_method", "uri_or_target", "status_code", "bytes_out",
        )}
        record.update(dest_ip="10.0.0.15", dest_port=80, attack_stage_hint="unknown")
        item, error = ch.validate_row(record, index, "isolated-patrol/" + case)
        if error:
            raise ValueError(error)
        clean.append(item)
    if len({r["log_id"] for r in clean}) != len(clean):
        raise ValueError("重复证据编号")
    times = [datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00")) for row in rows]
    return clean, {
        "case_id": case, "trace_id": case, "src_ip": source, "asset_id": "web-prod-01",
        "time_start": (min(times) - timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "time_end": (max(times) + timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "run_mode": "evaluation",
        "alert_summary": "隔离靶机短时间内多次返回404。请按路径去重，对照来源、访问时间和授权，核实是否存在目录探测及实际影响。",
    }


def ensure_logs(rows):
    """取证前确认编号可用。已存在的相同实验可续查，冲突时停止。"""
    env = ch.load_env(Path("/app"))
    ids = ",".join("'" + row["log_id"] + "'" for row in rows)
    sql = (
        "SELECT log_id,trace_id,src_ip,uri_or_target FROM log_ai.full_chain_logs "
        f"WHERE log_id IN ({ids}) FORMAT JSONEachRow"
    )
    expected = {row["log_id"]: row for row in rows}
    existing = [json.loads(line) for line in ch.ch_query(env, sql).splitlines()]
    for item in existing:
        original = expected.pop(item["log_id"], None)
        if not original or any(original[key] != value for key, value in item.items()):
            raise ValueError("证据编号冲突")
    if expected:
        body = "\n".join(json.dumps(row, ensure_ascii=False) for row in expected.values())
        ch.ch_query(env, f"INSERT INTO log_ai.full_chain_logs ({','.join(ch.INSERT_COLUMNS)}) FORMAT JSONEachRow\n{body}")


def process(path, config):
    case = path.stem
    rows = json.loads(path.read_text(encoding="utf-8"))
    logs, seed = prepare(case, rows)
    ensure_logs(logs)
    started = time.monotonic()
    print(case, "submitted", flush=True)
    receipt = realtime_watch_trigger.post_to_hengnao(seed, config)
    if receipt.get("status") != "sent" or "result" not in receipt:
        write(path.with_suffix(".response"), {"status": "review", "error": receipt.get("error")})
        print(case, "review", receipt.get("error"), flush=True)
        return
    result = receipt["result"]
    citations = set(result["evidence_log_ids"])
    if not citations <= {r["log_id"] for r in rows} or result["victim_asset"] != seed["asset_id"]:
        raise ValueError("回执证据或资产与调查不一致")
    if result["is_malicious"] and result["attacker_ip"] != seed["src_ip"]:
        raise ValueError("回执来源不一致")
    write(path.with_suffix(".response"), {
        "status": "completed", "result": result, "elapsed_seconds": round(time.monotonic() - started, 2),
        "checked_at": datetime.now(UTC).isoformat(),
    })
    print(case, "completed", result["attack_type"], len(citations), flush=True)


def handle(path, config):
    try:
        process(path, config)
    except Exception as exc:
        # 只保留错误类型，避免将开放服务或数据库的敏感内容写入日志。
        write(path.with_suffix(".response"), {"status": "review", "error": type(exc).__name__})
        print(path.stem, type(exc).__name__, flush=True)


def main():
    config = realtime_watch_trigger.openapi_config()
    if not config or config["base_url"] != "https://www.das-ai.com":
        raise RuntimeError("检查恒脑开放服务配置")
    # 两组只读复核可并行等待，轮询与处置由独立靶机进程持续执行。
    running = {}
    with ThreadPoolExecutor(max_workers=2) as workers:
        while True:
            for path in list(running):
                if running[path].done():
                    running.pop(path).result()
            for path in sorted(EXCHANGE.glob("PATROL-*.request")):
                if len(running) >= 2:
                    break
                if path not in running and not path.with_suffix(".response").exists():
                    running[path] = workers.submit(handle, path, config)
            time.sleep(1)


if __name__ == "__main__":
    main()
