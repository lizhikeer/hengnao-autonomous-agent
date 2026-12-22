"""持久化巡检进度、事件和通知。处置进程只写本地队列，通知由独立进程投递。"""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path

from src.operations import mail_queue


@contextmanager
def connect(root: Path):
    with closing(sqlite3.connect(root / "investigations.sqlite3", timeout=3)) as db:
        db.row_factory = sqlite3.Row
        with db:
            yield db


def initialize(root):
    with connect(root) as db:
        db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS investigations (
                case_id TEXT PRIMARY KEY, started REAL NOT NULL, updated REAL NOT NULL,
                source TEXT NOT NULL, diagnosis TEXT NOT NULL, action_id TEXT,
                state TEXT NOT NULL, evidence TEXT NOT NULL, result TEXT
            );
            CREATE INDEX IF NOT EXISTS active_cases ON investigations(state, started);
            CREATE TABLE IF NOT EXISTS timeout_reviews (
                case_id TEXT PRIMARY KEY REFERENCES investigations(case_id), started REAL NOT NULL,
                review_id TEXT NOT NULL UNIQUE, result TEXT
            );
            CREATE INDEX IF NOT EXISTS recent_cases ON investigations(started);
            CREATE TABLE IF NOT EXISTS effect_checks (
                case_id TEXT PRIMARY KEY REFERENCES investigations(case_id), result TEXT
            );
            CREATE TABLE IF NOT EXISTS notifications (
                case_id TEXT NOT NULL REFERENCES investigations(case_id),
                event TEXT NOT NULL, created REAL NOT NULL, payload TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued', attempts INTEGER NOT NULL DEFAULT 0,
                due REAL NOT NULL, lease TEXT, last_error TEXT, sent REAL,
                PRIMARY KEY(case_id,event)
            );
            CREATE INDEX IF NOT EXISTS ready_events ON notifications(status, due);
        """)


def _event(db, case, event, now, payload):
    db.execute(
        """INSERT OR IGNORE INTO notifications(case_id,event,created,payload,due)
           VALUES(?,?,?,?,?)""",
        (case, event, now, json.dumps(payload, ensure_ascii=False), now),
    )


def record_block(root, receipt):
    """记录只拒绝当前请求的入口动作。响应、审计与通知共用请求编号，不新建 IP 封禁。"""
    record_blocks(root, [receipt])


def record_blocks(root, receipts):
    """轮询窗口有重叠，批量入账并且仅对首次出现的请求发出通知。"""
    if not receipts:
        return
    now = time.time()
    with connect(root) as db:
        for receipt in receipts:
            case = receipt["request_id"]
            evidence = [receipt.get("log_id", case)]
            result = {
                "case_id": case, "input": {"asset_id": receipt["asset_id"]},
                "disposition": {"status": "request_blocked"}, "guard": receipt,
            }
            inserted = db.execute(
                """INSERT OR IGNORE INTO investigations
                   (case_id,started,updated,source,diagnosis,state,evidence,result)
                   VALUES(?,?,?,?,?,'request_blocked',?,?)""",
                (case, now, now, receipt["source"], receipt["rule"], json.dumps(evidence), json.dumps(result)),
            )
            if inserted.rowcount:
                _event(db, case, "alert", now, {
                    "case_id": case, "attack_type": receipt["rule"], "target": receipt["source"],
                    "asset_id": receipt["asset_id"], "evidence_log_ids": evidence,
                })


def register(root, report, rows, *, job=None):
    now = time.time()
    case = report["case_id"]
    action = report.get("action", {})
    ids = [row["log_id"] for row in rows]
    with connect(root) as db:
        inserted = db.execute(
            """INSERT OR IGNORE INTO investigations
               (case_id,started,updated,source,diagnosis,action_id,state,evidence,result)
               VALUES(?,?,?,?,?,?,'investigating',?,?)""",
            (case, now, now, report["source"], report["diagnosis"], action.get("action_id"), json.dumps(ids),
             json.dumps(job, ensure_ascii=False) if job is not None else None),
        )
        # 工作线程接手已有任务时不重复发告警。定时抽查本身也不是安全事件。
        if not inserted.rowcount or (job or {}).get("input", {}).get("patrol"):
            return
        payload = {
            "case_id": case, "attack_type": report["diagnosis"], "target": report["source"],
            "asset_id": rows[0]["asset_id"], "evidence_log_ids": ids,
        }
        _event(db, case, "alert", now, payload)
        if action.get("record", {}).get("event") == "executed":
            _event(db, case, "executed", now, {**payload, **action["record"]})


def active(root):
    with connect(root) as db:
        return db.execute(
            "SELECT * FROM investigations WHERE state='investigating' ORDER BY started"
        ).fetchall()


def revoked(root, record):
    with connect(root) as db:
        case = record.get("case_id")
        if db.execute("SELECT 1 FROM investigations WHERE case_id=?", (case,)).fetchone():
            _event(db, case, "revoked", time.time(), record)


def complete(root, case, result):
    if result["case_id"] != case:
        raise ValueError("跨案回执")
    now = time.time()
    with connect(root) as db:
        row = db.execute("SELECT * FROM investigations WHERE case_id=?", (case,)).fetchone()
        if row is None:
            raise ValueError("调查尚未登记")
        if row["state"] != "investigating":
            return
        db.execute(
            """UPDATE investigations SET state=?,updated=?,result=?,diagnosis=coalesce(?,diagnosis),
               action_id=coalesce(?,action_id) WHERE case_id=? AND state='investigating'""",
            (result["status"], now, json.dumps(result, ensure_ascii=False), result.get("diagnosis"),
             (result.get("action") or {}).get("action_id"), case),
        )
        if result["status"] == "patrol_clear":
            return
        _event(db, case, result["status"], now, {
            "case_id": case, "target": row["source"], "attack_type": result.get("diagnosis") or row["diagnosis"],
            "action_id": (result.get("action") or {}).get("action_id") or row["action_id"],
            "asset_id": (result.get("input") or {}).get("asset_id"), "evidence_log_ids": json.loads(row["evidence"]),
            "detail": result["status"],
        })


def deliver_one(root, send, *, now=None):
    return mail_queue.deliver_one(root / "investigations.sqlite3", send, now=now)
