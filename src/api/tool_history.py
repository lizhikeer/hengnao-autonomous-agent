"""记录实时调查的 MCP 耗时。只写工具类别和计数，按调查摘要及本次请求起止时间关联。"""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import threading
import time
from collections import defaultdict
from contextlib import closing
from pathlib import Path

TOOLS = {"query_logs", "get_context", "search_knowledge"}
MAX_EVENTS = 50_000
RETENTION = 7 * 86400
_writer = threading.Lock()


def record(case, call, started):
    """诊断库独立于审批台账。争锁或磁盘不可用时放弃本次计时，工具仍返回原始结果。"""
    path = os.getenv("SECLOG_TOOL_HISTORY")
    if (not path or call["channel"] != "mcp" or call["tool"] not in TOOLS
            or not re.fullmatch("INV-STREAM-[0-9a-f]{18}", case or "")):
        return
    # 同一进程内先排队，避免 SQLite 退避时被下一次调用抢先。长时间争锁仍优先返回调查结果。
    if not _writer.acquire(timeout=0.015):
        return
    try:
        with closing(sqlite3.connect(path, timeout=0.015)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS calls(
                id INTEGER PRIMARY KEY, tag TEXT NOT NULL, started REAL NOT NULL, ms REAL NOT NULL,
                tool TEXT NOT NULL, status INTEGER NOT NULL, returned INTEGER, fresh INTEGER)""")
            db.execute("CREATE INDEX IF NOT EXISTS call_scope ON calls(tag,started)")
            db.execute("CREATE INDEX IF NOT EXISTS call_age ON calls(started)")
            cursor = db.execute(
                "INSERT INTO calls(tag,started,ms,tool,status,returned,fresh) VALUES(?,?,?,?,?,?,?)",
                (_tag(case), started, call["ms"], call["tool"], call["status"], call.get("returned"),
                 call.get("new_log_ids", call.get("new_card_versions"))),
            )
            db.execute("DELETE FROM calls WHERE id<=?", (cursor.lastrowid - MAX_EVENTS,))
            db.execute("DELETE FROM calls WHERE started<?", (time.time() - RETENTION,))
    except (sqlite3.Error, OSError):
        return
    finally:
        _writer.release()


def _tag(case):
    return hashlib.sha256(case.encode()).hexdigest()[:32]


def recent(cases):
    """只读近七天的现场调用。无记录时保持空白，不据此判断平台是否已受理调查。"""
    path = os.getenv("SECLOG_TOOL_HISTORY")
    if not path or not cases:
        return {}
    tags = {_tag(case): case for case in cases}
    calls = defaultdict(list)
    try:
        uri = Path(path).resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=0.05)) as db:
            db.row_factory = sqlite3.Row
            markers = ",".join("?" for _ in tags)
            for row in db.execute(f"SELECT * FROM calls WHERE tag IN ({markers}) AND started>=? ORDER BY started,id",
                                  (*tags, time.time() - RETENTION)):
                calls[tags[row["tag"]]].append(row)
    except (sqlite3.Error, OSError):
        return {}
    return calls


def summarize(calls, timing):
    """只归入本次调用。并发工具的重叠时段只算一次，工具之间的空档包含平台处理和网络往返。"""
    start = timing.get("started")
    if start is None:
        return None
    stop = timing.get("ended", time.time())
    # 时钟分辨率较低时，短请求可能在同一刻度内完成，保留该刻度的调用次数。
    selected = [r for r in calls if start <= r["started"] < stop or start == stop == r["started"]]
    if not selected:
        return None
    latest = start
    active = longest = 0.0
    for row in selected:
        begin = row["started"]
        end = min(stop, begin + row["ms"] / 1000)
        if latest > start:
            longest = max(longest, begin - latest)
        active += max(0, end - max(latest, begin))
        latest = max(latest, end)
    logs = [r for r in selected if r["tool"] == "query_logs" and r["status"] == 200]
    # 新编号按本案登记表计算。第二次扩大范围返回的已知行也占用上下文，单独统计部分重叠。
    # 历史记录可能缺少登记计数。未知不等同于零新增。
    measured = [(r["returned"], r["fresh"]) for r in logs
                if type(r["returned"]) is int and type(r["fresh"]) is int and 0 <= r["fresh"] <= r["returned"]]
    returned = sum(count for count, _ in measured)
    fresh = sum(new for _, new in measured)
    return {
        "calls": len(selected), "log_queries": len(logs), "failed": sum(r["status"] != 200 for r in selected),
        "empty": sum(r["returned"] == 0 for r in logs),
        "repeated": sum(count > 0 and new == 0 for count, new in measured),
        "partial": sum(0 < new < count for count, new in measured),
        "measured": len(measured), "rows": returned, "new_ids": fresh, "known_rows": returned - fresh,
        "first_seconds": round(selected[0]["started"] - start, 3),
        "active_seconds": round(active, 3), "longest_gap": round(longest, 3),
        "tail_seconds": round(stop - latest, 3),
    }
