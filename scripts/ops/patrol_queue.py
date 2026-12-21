"""持久化巡检进度、事件和通知。处置进程只写本地队列，通知由独立进程投递。"""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path
from uuid import uuid4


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


def register(root, report, rows):
    now = time.time()
    case = report["case_id"]
    action = report.get("action", {})
    ids = [row["log_id"] for row in rows]
    with connect(root) as db:
        db.execute(
            """INSERT OR IGNORE INTO investigations
               (case_id,started,updated,source,diagnosis,action_id,state,evidence)
               VALUES(?,?,?,?,?,?,'investigating',?)""",
            (case, now, now, report["source"], report["diagnosis"], action.get("action_id"), json.dumps(ids)),
        )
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
            "UPDATE investigations SET state=?,updated=?,result=? WHERE case_id=? AND state='investigating'",
            (result["status"], now, json.dumps(result, ensure_ascii=False), case),
        )
        _event(db, case, result["status"], now, {
            "case_id": case, "target": row["source"], "attack_type": row["diagnosis"],
            "action_id": row["action_id"], "evidence_log_ids": json.loads(row["evidence"]),
            "detail": result["status"],
        })


def deliver_one(root, send, *, now=None):
    """短事务领取任务，投递期间不持有数据库锁。进程退出后租约可自动回收。"""
    now = time.time() if now is None else now
    lease = uuid4().hex
    with connect(root) as db:
        row = db.execute(
            """UPDATE notifications SET status='sending',attempts=attempts+1,lease=?,due=?
               WHERE rowid=(SELECT rowid FROM notifications WHERE status IN ('queued','sending')
                   AND due<=? ORDER BY due,rowid LIMIT 1) RETURNING *""",
            (lease, now + 300, now),
        ).fetchone()
    if not row:
        return None
    error = None
    try:
        response = send(row["event"], json.loads(row["payload"]))
        if response["status"] != "sent":
            error = "not_sent"
    except Exception as exc:  # noqa: BLE001 - 投递失败仅记录类型，避免保存凭据与收件人
        error = type(exc).__name__
    attempts = row["attempts"]
    status = "sent" if not error else ("failed" if attempts >= 5 else "queued")
    with connect(root) as db:
        db.execute(
            """UPDATE notifications SET status=?,sent=?,due=?,last_error=?,lease=NULL
               WHERE lease=?""",
            (status, None if error else now, now + 30 * 2 ** min(attempts - 1, 5), error, lease),
        )
    return status
