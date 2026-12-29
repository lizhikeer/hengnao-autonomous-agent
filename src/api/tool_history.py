"""按实时调查编号摘要和调用时间记录 MCP 耗时与结果拒收原因，两者分开统计。"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sqlite3
import threading
import time
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path

if __package__ == "src.api":
    from ..ai_engine.verify import REQUIRED_FIELDS
else:
    from ai_engine.verify import REQUIRED_FIELDS

TOOLS = {"query_logs", "get_context", "search_knowledge"}
LOGIN_DETAILS = {"login_unregistered", "login_other_source", "login_non_auth", "login_non_event",
                 "login_missing_identity"}
# 只存工具定义的固定分类，避免参数、账号和地址通过错误消息进入诊断库。
ISSUES = {
    "query_logs": {"capture_missing", "capture_endpoint", "missing_filter", "mixed_windows", "invalid_timestamp",
                   "missing_start", "window_order", "relative_window", "outside_case", "source_config", "backend_params",
                   "unregistered_case", "missing_case", "invalid_source", "invalid_limit", "invalid_capture", "invalid_input"},
    "get_context": {"login_evidence", "login_subject", "login_history", "login_scope", "missing_subject",
                    "invalid_input"} | LOGIN_DETAILS,
    "search_knowledge": {"invalid_query_text", "invalid_limit", "invalid_input"},
}
REJECTIONS = {
    "wrong_case", "invalid_citations", "duplicate_citations", "no_citations", "unregistered_citations",
    "wrong_asset", "missing_anchor", "extra_field", "approval_required", "invalid_output",
} | {f"{kind}_{field}" for kind in ("missing", "type", "enum", "invalid") for field in REQUIRED_FIELDS}
MAX_EVENTS = 50_000
RETENTION = 7 * 86400
_writer = threading.Lock()


def report(case, call, started):
    """工具入口和业务处理共用同一计时格式，关联键只保留调查编号的摘要。"""
    payload = {**call, "case": hashlib.sha256(case.encode()).hexdigest()[:16] if case else None}
    logging.getLogger("uvicorn.error").info("INVESTIGATION_TOOL %s", json.dumps(payload))
    record(case, payload, started)


def record(case, call, started):
    """诊断库独立于审批台账。争锁或磁盘不可用时放弃本次计时，工具仍返回原始结果。"""
    path = os.getenv("SECLOG_TOOL_HISTORY")
    if not path or not re.fullmatch("INV-STREAM-[0-9a-f]{18}", case or ""):
        return
    if call["channel"] == "api" and call["tool"] == "verify_results" and call.get("verified") is False:
        # 校验接口的 HTTP 200 只代表接口返回，拒收原因来自程序分类，不能存完整错误或模型输入。
        issue = call.get("verification_issue")
        if not isinstance(issue, str) or issue not in REJECTIONS:
            return
    elif call["channel"] == "mcp" and call["tool"] in TOOLS:
        issue = call.get("parameter_issue")
        if call["status"] != 422 or not isinstance(issue, str) or issue not in ISSUES.get(call["tool"], ()):
            issue = None
        elif (call["tool"] == "get_context" and issue in {"login_evidence", "login_scope"}
              and isinstance(detail := call.get("login_detail"), str) and detail in LOGIN_DETAILS):
            issue = detail
    else:
        return
    # 同一进程内先排队，避免 SQLite 退避时被下一次调用抢先。长时间争锁仍优先返回调查结果。
    if not _writer.acquire(timeout=0.015):
        return
    try:
        with closing(sqlite3.connect(path, timeout=0.015)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS calls(
                id INTEGER PRIMARY KEY, tag TEXT NOT NULL, started REAL NOT NULL, ms REAL NOT NULL,
                tool TEXT NOT NULL, status INTEGER NOT NULL, returned INTEGER, fresh INTEGER, issue TEXT)""")
            # 旧库第一次写入时补列，原记录保留未知原因。
            if not any(row[1] == "issue" for row in db.execute("PRAGMA table_info(calls)")):
                db.execute("ALTER TABLE calls ADD COLUMN issue TEXT")
            db.execute("CREATE INDEX IF NOT EXISTS call_scope ON calls(tag,started)")
            db.execute("CREATE INDEX IF NOT EXISTS call_age ON calls(started)")
            cursor = db.execute(
                "INSERT INTO calls(tag,started,ms,tool,status,returned,fresh,issue) VALUES(?,?,?,?,?,?,?,?)",
                (_tag(case), started, call["ms"], call["tool"], call["status"], call.get("returned"),
                 call.get("new_log_ids", call.get("new_card_versions")), issue),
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
    ended = timing.get("ended")
    stop = time.time() if ended is None else ended
    # 进行中的调查要计入当前时钟刻度。已结束的调查排除下一次重试的起点，零时长仍保留本刻度。
    inclusive = ended is None or start == stop
    selected = [r for r in calls if start <= r["started"] <= stop and (inclusive or r["started"] < stop)]
    rejected = Counter(code for r in selected if r["tool"] == "verify_results"
                       and (code := dict(r).get("issue")) in REJECTIONS)
    selected = [r for r in selected if r["tool"] in TOOLS]
    if not selected:
        return {"rejections": dict(rejected)} if rejected else None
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
    # 未升级的只读快照没有 issue 列。sqlite3.Row 的成员检测比较值，按列名读取需先转为字典。
    issues = Counter(code for r in selected if r["status"] == 422
                     and (code := dict(r).get("issue")) in ISSUES.get(r["tool"], ()))
    return {
        **({"rejections": dict(rejected)} if rejected else {}),
        **({"parameter_issues": dict(issues)} if issues else {}),
        "calls": len(selected), "log_queries": len(logs), "failed": sum(r["status"] != 200 for r in selected),
        "empty": sum(r["returned"] == 0 for r in logs),
        "repeated": sum(count > 0 and new == 0 for count, new in measured),
        "partial": sum(0 < new < count for count, new in measured),
        "measured": len(measured), "rows": returned, "new_ids": fresh, "known_rows": returned - fresh,
        "first_seconds": round(selected[0]["started"] - start, 3),
        "active_seconds": round(active, 3), "longest_gap": round(longest, 3),
        "tail_seconds": round(stop - latest, 3),
    }
