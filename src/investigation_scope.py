"""巡检端登记只读调查的对象、时间窗和触发编号，API 端只读。登记不包含日志正文、结论或答案。"""

from __future__ import annotations

import hashlib
import json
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
    trigger_ids: tuple[str, ...] = ()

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
    db.execute("CREATE TABLE IF NOT EXISTS login_checks (case_id TEXT PRIMARY KEY, summary TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS replay_formats (case_id TEXT PRIMARY KEY, view TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS stream_triggers (case_id TEXT PRIMARY KEY, ids TEXT NOT NULL)")


def failure_tag(row):
    """两次读取必须命中同一条认证失败。摘要不包含网络采集点的原始引用。"""
    if row.get("log_source") != "auth_log" or row.get("action_or_method") != "login_failure" or not row.get("user"):
        return None
    fields = [row[k] for k in ("log_id", "asset_id", "src_ip", "dest_ip", "user")]
    fields.extend([row.get("src_port"), row.get("dest_port"), _utc(row["timestamp"]).isoformat()])
    return hashlib.sha256(json.dumps(fields).encode()).hexdigest()


def _login_summary(seed, observations):
    # 只由巡检端独立回读并重新匹配后调用。单独传入模型字段不会生成核验回执。
    support = seed["network_support"]
    keys = set(support["failure_ids"])
    start, end = (_utc(seed[k]) for k in ("time_start", "time_end"))
    failures = [row for row in observations if row["log_id"] in keys]
    tags = {row["log_id"]: failure_tag(row) for row in failures}
    probed = support["probed_ports"]
    users = len({row["user"] for row in failures})
    if (not keys or len(failures) != len(keys) or set(tags) != keys or not all(tags.values())
            or not keys.issubset(seed["evidence_log_ids"]) or len(keys) != support["pairs"]
            or users != support["accounts"] or users < (3 if probed >= 4 else 6)
            or any(row["src_ip"] != seed["src_ip"] or row["asset_id"] != seed["asset_id"]
                   or not start <= _utc(row["timestamp"]) < end for row in failures)):
        raise ValueError("认证记录与独立核对结果不一致")
    return json.dumps({"tags": tags, "accounts": users, "paired": len(keys), "probed_ports": probed,
                       "service_port": support["port"], "elapsed_seconds": support["elapsed_seconds"]}, sort_keys=True)


def bind(seed, *, verified_rows=None, replay_format=None):
    """固定同一编号的范围。重复受理只能复用原范围，禁止先查证据再扩大范围。"""
    path = os.getenv("SECLOG_SCOPE_DATABASE")
    if replay_format is not None and (
        replay_format not in {"full", "compact", "compact_no_dns_note", "compact_no_refs", "table"}
        or not path or seed.get("trace_id")
        or seed.get("run_mode") != "evaluation" or not re.fullmatch(r"INV-[0-9a-f]{16}", seed.get("case_id", ""))
    ):
        raise ValueError("格式对照仅用于独立只读回放")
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
    summary = _login_summary(seed, verified_rows) if verified_rows is not None else None
    direct = seed.get("subject_only") is True
    triggers = ()
    if case.startswith("INV-STREAM-") and seed.get("evidence_log_ids"):
        refs = seed["evidence_log_ids"]
        if not isinstance(refs, list) or not all(
            isinstance(key, str) and re.fullmatch(r"LOG-[0-9]{8}-[0-9]{4}", key) for key in refs
        ):
            raise ValueError("巡检触发编号无效")
        triggers = tuple(sorted(set(refs)))
    with _writer, closing(sqlite3.connect(path, timeout=3)) as db, db:
        initialize(db)
        now = int(time.time())
        db.execute("DELETE FROM stream_triggers WHERE case_id IN (SELECT case_id FROM scopes WHERE created < ?)",
                   (now - 7 * 86400,))
        db.execute("DELETE FROM replay_formats WHERE case_id IN (SELECT case_id FROM scopes WHERE created < ?)",
                   (now - 7 * 86400,))
        db.execute("DELETE FROM login_checks WHERE case_id IN (SELECT case_id FROM scopes WHERE created < ?)",
                   (now - 7 * 86400,))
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
        if triggers:
            packed = json.dumps(triggers)
            if added:
                db.execute("INSERT INTO stream_triggers VALUES (?,?)", (case, packed))
            saved = db.execute("SELECT ids FROM stream_triggers WHERE case_id=?", (case,)).fetchone()
            if saved != (packed,):
                raise ValueError("同一调查的触发编号不可替换")
        if replay_format:
            # 先登记再提交，平台重复绑定只读范围时不得覆盖已经分配的格式。
            if added:
                db.execute("INSERT INTO replay_formats VALUES (?,?)", (case, replay_format))
            if db.execute("SELECT view FROM replay_formats WHERE case_id=?", (case,)).fetchone() != (replay_format,):
                raise ValueError("同一调查的回放格式不可替换")
        if summary:
            db.execute("INSERT OR IGNORE INTO login_checks VALUES (?,?)", (case, summary))
            if db.execute("SELECT summary FROM login_checks WHERE case_id=?", (case,)).fetchone()[0] != summary:
                raise ValueError("同一调查的登录核验结果不可替换")


def replay_format(case):
    """只从独立评测库读取预登记的格式，不信任工具参数，也不影响现场案件。"""
    path = os.getenv("SECLOG_EVAL_SCOPE_DATABASE")
    if not path or not re.fullmatch(r"INV-[0-9a-f]{16}", case or ""):
        return None
    with closing(sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='replay_formats'").fetchone():
            return None
        row = db.execute(
            "SELECT view FROM replay_formats JOIN scopes USING(case_id) WHERE case_id=? AND created>=?",
            (case, int(time.time()) - 7 * 86400),
        ).fetchone()
    return row[0] if row else None


def login_receipt(case, asset, source, cited_tags):
    """只读校验附加信息，必须由当前调查已登记、且本次实际引用的认证记录覆盖全部配对。"""
    if not case or not cited_tags:
        return None
    channel = "SECLOG_SCOPE_DATABASE" if case.startswith("INV-STREAM-") else "SECLOG_EVAL_SCOPE_DATABASE"
    path = os.getenv(channel)
    if not path:
        return None
    with closing(sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        row = db.execute(
            """SELECT c.summary FROM login_checks c JOIN scopes s USING(case_id)
               WHERE s.case_id=? AND s.asset=? AND s.source=? AND s.created>=?""",
            (case, asset, source, int(time.time()) - 7 * 86400),
        ).fetchone()
    if not row:
        return None
    data = json.loads(row[0])
    tags = data.pop("tags")
    if not tags or not all(tag and cited_tags.get(key) == tag for key, tag in tags.items()):
        return None
    return {"case_id": case, "checked": True, "read_only": True, **data}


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
        triggers = ()
        # 旧版只读库没有该表，仍按原来的范围查询。数据库异常由调用方拒绝，不能退回无范围查询。
        if case.startswith("INV-STREAM-") and db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='stream_triggers'"
        ).fetchone():
            record = db.execute("SELECT ids FROM stream_triggers WHERE case_id=?", (case,)).fetchone()
            if record:
                triggers = tuple(json.loads(record[0]))
    return Scope(row[0], row[1], _utc(row[2]), _utc(row[3]), bool(row[4]), triggers)


if __name__ == "__main__":
    with closing(sqlite3.connect(os.environ["SECLOG_SCOPE_DATABASE"])) as db, db:
        initialize(db)
