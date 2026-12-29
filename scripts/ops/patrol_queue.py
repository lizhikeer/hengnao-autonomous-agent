"""持久化巡检进度、事件和通知。处置进程只写本地队列，通知由独立进程投递。"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path

from src.operations import case_feedback, mail_queue
from src.web_signals import audit_fact


@contextmanager
def connect(root: Path, *, timeout=3):
    with closing(sqlite3.connect(root / "investigations.sqlite3", timeout=timeout)) as db:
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
            CREATE TABLE IF NOT EXISTS late_checks (
                case_id TEXT NOT NULL REFERENCES investigations(case_id), attempt INTEGER NOT NULL,
                kind TEXT NOT NULL, finished REAL NOT NULL, result TEXT NOT NULL,
                PRIMARY KEY(case_id,attempt,kind)
            );
            CREATE INDEX IF NOT EXISTS recent_cases ON investigations(started);
            CREATE INDEX IF NOT EXISTS recent_actions ON investigations(updated) WHERE action_id IS NOT NULL;
            CREATE TABLE IF NOT EXISTS object_visits (
                case_id TEXT NOT NULL REFERENCES investigations(case_id),
                binding TEXT NOT NULL, visit_id TEXT NOT NULL, PRIMARY KEY(case_id,binding)
            );
            CREATE INDEX IF NOT EXISTS visit_binding ON object_visits(binding);
            CREATE TABLE IF NOT EXISTS object_receipts (
                binding TEXT PRIMARY KEY, audit_id TEXT, fact TEXT NOT NULL, received REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS receipt_age ON object_receipts(received);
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


def _merge_pending(db, job, ids, now):
    """新任务和旧任务的接续关系同事务写入。已发给恒脑的调查、重试和先行处置保持原样。"""
    seed = job["input"]
    selected = set(ids)
    series = job.get("pending_series")
    web = job.get("lead") == "response_only" and re.fullmatch("web:[0-9a-f]{64}", series or "") is not None
    dns = job.get("lead") == "periodic_dns" and job.get("dns_peer")
    if (not selected or selected != set(seed["evidence_log_ids"]) or len(selected) != len(ids)
            or seed.get("patrol") or job["phase"] != "ready" or job["attempts"] != 0
            or job.get("early") or job.get("guard_checked")
            or not dns and not web and series not in {"login_failures", "login_result", "object_access"}):
        return
    candidates = db.execute(
        """SELECT case_id,started,evidence,result FROM investigations
           WHERE source=? AND state='investigating' AND action_id IS NULL AND case_id<>?
           AND json_extract(result,'$.phase')='ready' AND json_extract(result,'$.attempts')=0
           AND json_extract(result,'$.input.asset_id')=? AND json_extract(result,'$.early') IS NULL
           AND coalesce(json_extract(result,'$.guard_checked'),0)=0
           AND (json_extract(result,'$.pending_series') IN (?,?) OR
                (json_extract(result,'$.lead')='periodic_dns' AND json_extract(result,'$.dns_peer')=?))""",
        (seed["src_ip"], seed["case_id"], seed["asset_id"], None if dns else series,
         "waiting_login_pair" if not dns and series == "login_failures" else None, job.get("dns_peer") if dns else None),
    ).fetchall()
    earliest = now
    for row in candidates:
        prior = json.loads(row["result"])
        old = prior["input"]
        if web and (prior.get("lead") != job["lead"] or prior.get("pending_series") != series):
            continue
        # 窗口滑动丢失一条旧证据、查询端点变化或收缩时间范围时，都保留原任务分别调查。
        earlier = set(json.loads(row["evidence"]))
        if (not earlier or earlier != set(old["evidence_log_ids"]) or not earlier < selected
                or old["case_id"] != row["case_id"] or old.get("src_ip") != seed["src_ip"]
                or old.get("run_mode") != seed.get("run_mode") or old.get("patrol")
                or old.get("dest_ip") != seed.get("dest_ip") or old.get("subject_only") != seed.get("subject_only")
                or datetime.fromisoformat(old["time_start"]) < datetime.fromisoformat(seed["time_start"])
                or datetime.fromisoformat(old["time_end"]) > datetime.fromisoformat(seed["time_end"])):
            continue
        earliest = min(earliest, prior.get("queued_since", row["started"]))
        db.execute(
            """UPDATE investigations SET state='merged',updated=?,result=json_set(result,
                   '$.phase','merged','$.merged_into',?) WHERE case_id=?""",
            (now, seed["case_id"], row["case_id"]),
        )
        # 新任务已有包含全部旧编号的告警。已投递、正在投递或重试中的通知保留原始记录。
        db.execute(
            """UPDATE notifications SET status='cancelled'
               WHERE case_id=? AND event='alert' AND status='queued' AND attempts=0""", (row["case_id"],),
        )
    if earliest < now:
        db.execute("UPDATE investigations SET result=json_set(result,'$.queued_since',?) WHERE case_id=?",
                   (earliest, seed["case_id"]))


def _object_binding(row, *, audit):
    """只关联采集器验签后写入的标记，再核对时间、账号、端点和资源。"""
    payload = row.get("payload_summary") or ""
    if (row.get("log_source") != "nginx_access" or row.get("status_code") != 200 or not isinstance(payload, str)
            or '"request_link":' not in payload or not re.fullmatch(r"STREAM-[a-f0-9]{24}", row.get("trace_id") or "")
            or not re.fullmatch(r"LOG-[0-9]{8}-[0-9]{4}", row.get("log_id") or "")):
        return None
    try:
        data = json.loads(payload)["object_audit_v1" if audit else "web_v1"]
        tag = data["request_link"]
        actor = data["actor"] if audit else row["user"]
        stamp = datetime.fromisoformat(row["timestamp"])
        method, path = row["action_or_method"], row["uri_or_target"]
        if (not stamp.tzinfo or not row.get("src_ip") or not row.get("dest_ip")
                or not re.fullmatch(r"[a-f0-9]{32}", tag) or not re.fullmatch(r"[a-f0-9]{32}", actor)):
            return None
        if audit:
            if data.get("exercise") is not False or not audit_fact(row):
                return None
        else:
            field = "对象摘要" if method == "GET" else "操作对象摘要"
            if (not re.fullmatch(r"[a-f0-9]{32}", data[field])
                    or not re.fullmatch(r"[a-f0-9]{32}", row["session_id"])
                    or type(row.get("dest_port")) is not int or not 1 <= row["dest_port"] <= 65535):
                return None
            if method != "GET":
                path = path.rpartition("/")[0]
        if not re.fullmatch(r"/api/[a-z][a-z0-9_]{0,31}", path):
            return None
        key = [tag, row["asset_id"], stamp.astimezone(UTC).isoformat(), row["src_ip"], row["dest_ip"], actor, method, path]
        return hashlib.sha256(json.dumps(key, separators=(",", ":")).encode()).hexdigest()
    except (TypeError, ValueError, KeyError, AttributeError):
        return None


def record_object_receipts(root, rows):
    """审计可早到或晚到。冲突回执转待核实，不以最后写入的结论覆盖此前事实。"""
    receipts = [(key, r["log_id"], audit_fact(r)) for r in rows if (key := _object_binding(r, audit=True))]
    if not receipts:
        return
    now = time.time()
    with connect(root) as db:
        db.executemany("""
            INSERT INTO object_receipts(binding,audit_id,fact,received) VALUES(?,?,?,?)
            ON CONFLICT(binding) DO UPDATE SET audit_id=NULL,fact='audit_conflict'
            WHERE object_receipts.audit_id IS NOT NULL AND
                  (object_receipts.audit_id!=excluded.audit_id OR object_receipts.fact!=excluded.fact)
            """, [(*row, now) for row in receipts])
        # 未进入任何调查的回执只用于乱序匹配，保留一个采集窗口。
        db.execute("""DELETE FROM object_receipts WHERE received<? AND NOT EXISTS(
                   SELECT 1 FROM object_visits v WHERE v.binding=object_receipts.binding)""", (now - 1800,))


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
        if not inserted.rowcount:
            return
        seed = (job or {}).get("input", {})
        if seed.get("case_id") == case and case.startswith("INV-STREAM-"):
            # 接续关系仅属于本次触发的访问，不把整个查询窗口追加到原案。
            triggers = set(seed.get("evidence_log_ids", []))
            db.executemany("INSERT OR IGNORE INTO object_visits(case_id,binding,visit_id) VALUES(?,?,?)", [
                (case, link, row["log_id"]) for row in rows if row["log_id"] in triggers
                and row.get("src_ip") == seed.get("src_ip") and row.get("asset_id") == seed.get("asset_id")
                and (link := _object_binding(row, audit=False))
            ])
        if seed.get("patrol"):
            return
        payload = {
            "case_id": case, "attack_type": report["diagnosis"], "target": report["source"],
            "asset_id": rows[0]["asset_id"], "evidence_log_ids": ids,
        }
        if risk := case_feedback.audit_risk(job or {}):
            payload.update(audit_risk=risk, risk_level=risk, audit_exercise=bool(job.get("audit_exercise")))
        _event(db, case, "alert", now, payload)
        if (job and (job.get("pending_series") or job.get("dns_peer"))
                and job["input"]["case_id"] == case and job["input"]["src_ip"] == report["source"] and not action):
            _merge_pending(db, job, ids, now)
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


def complete(root, case, result, *, persist=None, timeout=3):
    """同一调查只结案一次。文件落盘失败时保留调查中状态，供调度器或重启恢复。"""
    if result["case_id"] != case:
        raise ValueError("跨案回执")
    now = time.time()
    with connect(root, timeout=timeout) as db:
        # 读取最新处置状态后到结案前，不允许另一名写入者变更同一条回执。
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM investigations WHERE case_id=?", (case,)).fetchone()
        if row is None:
            raise ValueError("调查尚未登记")
        if row["state"] != "investigating":
            return
        if persist is not None:
            persist(json.loads(row["result"] or "{}"))
        db.execute(
            """UPDATE investigations SET state=?,updated=?,result=?,diagnosis=coalesce(?,diagnosis),
               action_id=coalesce(?,action_id) WHERE case_id=? AND state='investigating'""",
            (result["status"], now, json.dumps(result, ensure_ascii=False), result.get("diagnosis"),
             (result.get("action") or {}).get("action_id"), case),
        )
        if result["status"] == "patrol_clear":
            if result.get("diagnosis_source") == "authorized_scan":
                # 已核实的授权扫描不再发送积压的初次提醒。已投递、投递中和重试记录保留原状。
                db.execute(
                    """UPDATE notifications SET status='cancelled'
                       WHERE case_id=? AND event='alert' AND status='queued' AND attempts=0""", (case,),
                )
            return
        payload = {
            "case_id": case, "target": row["source"], "attack_type": result.get("diagnosis") or row["diagnosis"],
            "action_id": (result.get("action") or {}).get("action_id") or row["action_id"],
            "asset_id": (result.get("input") or {}).get("asset_id"), "evidence_log_ids": json.loads(row["evidence"]),
            "detail": result["status"],
        }
        if risk := case_feedback.audit_risk(result):
            payload.update(audit_risk=risk, risk_level=risk, audit_exercise=bool(result.get("audit_exercise")))
        _event(db, case, result["status"], now, payload)


def deliver_one(root, send, *, now=None):
    return mail_queue.deliver_one(root / "investigations.sqlite3", send, now=now)
