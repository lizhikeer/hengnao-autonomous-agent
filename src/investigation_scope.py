"""巡检端登记只读调查的对象和时间窗，API 端仅能读取。登记不包含日志、结论或标准答案。"""

from __future__ import annotations

import os
import re
import sqlite3
import threading
import time
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path

# 同进程的两条调查线程排队短写，避免 SQLite 忙等待导致某一线程反复让出写锁。
# 跨进程仍由数据库事务保持同一编号的唯一约束。
_writer = threading.Lock()


@dataclass(frozen=True)
class Scope:
    asset: str
    source: str
    start: datetime
    end: datetime
    subject_only: bool = False

    def contains(self, item, host):
        stamp = datetime.fromisoformat(item.timestamp)
        if self.subject_only and item.src_ip != self.source:
            return False
        # 同一网站可能同时处理多个账号的事务。其他来源的授权记录不得进入当前会话。
        if (getattr(item, "payload_summary", None) or "").startswith('{"object_audit_v1":') and item.src_ip != self.source:
            return False
        return (item.asset_id == self.asset and self.start <= stamp < self.end
                and (item.src_ip in (self.source, host) or item.dest_ip == host))


def _utc(value):
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        raise ValueError("调查时间必须带时区")
    return stamp.astimezone(UTC)


def initialize(db):
    db.execute("CREATE TABLE IF NOT EXISTS scopes (case_id TEXT PRIMARY KEY, asset TEXT NOT NULL,"
               " source TEXT NOT NULL, start TEXT NOT NULL, end TEXT NOT NULL, created INTEGER NOT NULL)")
    db.execute("CREATE INDEX IF NOT EXISTS scope_age ON scopes(created)")
    # 保留原表列数，兼容仍在运行的采集进程。只给单来源抽查附加约束。
    db.execute("CREATE TABLE IF NOT EXISTS direct_queries (case_id TEXT PRIMARY KEY)")


def bind(seed):
    """固定同一编号的范围。重复受理只能复用原范围，禁止先查证据再扩大范围。"""
    path = os.getenv("SECLOG_SCOPE_DATABASE")
    if not path or seed.get("run_mode") != "evaluation" or seed.get("trace_id"):
        return
    case = seed.get("case_id", "")
    if not re.fullmatch(r"INV-(?:STREAM-[a-f0-9]{18}|[a-f0-9]{16})", case):
        raise ValueError("需要独立调查编号")
    asset, source = seed["asset_id"], str(ip_address(seed["src_ip"]))
    start, end = _utc(seed["time_start"]), _utc(seed["time_end"])
    if end <= start or not asset or asset == "unknown":
        raise ValueError("调查范围不完整")
    fields = (asset, source, start.isoformat(), end.isoformat())
    direct = seed.get("subject_only") is True
    with _writer, closing(sqlite3.connect(path, timeout=3)) as db, db:
        initialize(db)
        now = int(time.time())
        db.execute("DELETE FROM direct_queries WHERE case_id IN (SELECT case_id FROM scopes WHERE created < ?)",
                   (now - 7 * 86400,))
        db.execute("DELETE FROM scopes WHERE created < ?", (now - 7 * 86400,))
        added = db.execute("INSERT OR IGNORE INTO scopes VALUES (?,?,?,?,?,?)", (case, *fields, now)).rowcount
        if added and direct:
            db.execute("INSERT INTO direct_queries VALUES (?)", (case,))
        current = db.execute("SELECT asset,source,start,end FROM scopes WHERE case_id=?", (case,)).fetchone()
        bound = db.execute("SELECT 1 FROM direct_queries WHERE case_id=?", (case,)).fetchone()
        if current != fields or bool(bound) != direct:
            raise ValueError("调查编号已经绑定其他范围")


def lookup(case):
    """已有的普通日志查询继续按显式过滤项执行。读取异常上报给 API，不能退回无范围查询。"""
    channel = "SECLOG_SCOPE_DATABASE" if (case or "").startswith("INV-STREAM-") else "SECLOG_EVAL_SCOPE_DATABASE"
    path = os.getenv(channel)
    if not path or not case or not case.startswith("INV-"):
        return None
    with closing(sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        row = db.execute(
            """SELECT asset,source,start,end,d.case_id IS NOT NULL
               FROM scopes s LEFT JOIN direct_queries d USING(case_id) WHERE s.case_id=?""", (case,)
        ).fetchone()
    if not row:
        return None
    return Scope(row[0], row[1], _utc(row[2]), _utc(row[3]), bool(row[4]))


if __name__ == "__main__":
    with closing(sqlite3.connect(os.environ["SECLOG_SCOPE_DATABASE"])) as db, db:
        initialize(db)
