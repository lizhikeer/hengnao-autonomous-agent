"""告警与审批的 SQLite 邮件任务。状态变更同步入队，SMTP 投递在事务外执行。"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from contextlib import closing
from datetime import datetime
from urllib.parse import quote, urlsplit
from uuid import uuid4

from . import email_notifier

EVENTS = {
    "approval_required": ("处置待审批", "pending"),
    "executed": ("处置已执行", "active"),
    "revoked": ("处置已解除", "revoked"),
    "rejected": ("处置未获批准", "history"),
    "expired": ("审批超时关闭", "history"),
    "blocked": ("策略拒绝处置", "history"),
    "alert": ("发现异常访问", "patrol"),
    "needs_review": ("调查待复核", "patrol"),
    "verified": ("处置效果已核验", "patrol"),
}


def enabled():
    return os.getenv("SECLOG_RESPONSE_OUTBOX") == "sqlite"


def configured():
    return all(os.getenv(k, "").strip() for k in ("SMTP_USER", "SMTP_PASS", "ALERT_RECEIVER_EMAIL"))


def initialize(db):
    db.execute("""CREATE TABLE IF NOT EXISTS notifications (
        task_id TEXT PRIMARY KEY, case_id TEXT NOT NULL, event TEXT NOT NULL,
        created REAL NOT NULL, payload TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'queued', attempts INTEGER NOT NULL DEFAULT 0,
        due REAL NOT NULL, lease TEXT, last_error TEXT, sent REAL, deadline REAL
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS mail_due ON notifications(status,due)")


def enqueue(db, event, payload):
    if not enabled():
        return
    now = time.time()
    # 每张审批单、每次处置独立去重，同案多项动作不能互相覆盖。
    approval = payload.get("approval_id")
    identity = payload.get("action_id") or approval or uuid4().hex
    deadline = None
    if event == "approval_required":
        deadline = datetime.fromisoformat(payload["deadline"]).timestamp()
    if approval and event in {"executed", "rejected", "expired"}:
        db.execute("""UPDATE notifications SET status='cancelled',lease=NULL
                      WHERE task_id=? AND status IN ('queued','sending')""", ("approval_required:" + approval,))
    if event == "revoked":
        item = db.execute("SELECT payload FROM action_events WHERE action_id=? AND event='executed'",
                          (identity,)).fetchone()
        if item:
            payload = {**json.loads(item[0]), **payload}
    values = {k: payload[k] for k in (
        "case_id", "approval_id", "action_id", "action", "target", "target_type", "asset_id",
        "evidence_log_ids", "deadline", "expires_at", "risk", "risk_level",
    ) if k in payload}
    db.execute(
        """INSERT OR IGNORE INTO notifications(task_id,case_id,event,created,payload,due,deadline)
           VALUES(?,?,?,?,?,?,?)""",
        (event + ":" + identity, payload.get("case_id") or "UNKNOWN", event, now,
         json.dumps(values, ensure_ascii=False), now, deadline),
    )


def console_url(tab, identifier):
    base = os.getenv("SECLOG_CONSOLE_URL", "").strip()
    if not base or any(c.isspace() for c in base):
        return ""
    url = urlsplit(base)
    if url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment:
        return ""
    return f"{base}#{tab}/{quote(str(identifier), safe='')}"


def message(event, payload, *, patrol=False):
    title, tab = EVENTS[event]
    case = payload.get("case_id") or "UNKNOWN"
    ref = case if patrol else payload.get("action_id") or payload.get("approval_id") or case
    if event == "blocked":
        tab = "notifications"
    if patrol:
        tab = "stream" if case.startswith("INV-STREAM-") else "patrol"
    description = [("隔离靶机" if patrol and tab == "patrol" else "") + title]
    audit = payload.get("audit_risk") if patrol and tab == "stream" else None
    if audit in ("MEDIUM", "HIGH"):
        if payload.get("audit_exercise"):
            description.insert(0, "审计演练")
        description.append("授权拒绝后仍执行" if audit == "HIGH" else "连续越权尝试已被应用拦截")
    for name, key in (("审批单", "approval_id"), ("处置单", "action_id"),
                      ("审批截止", "deadline"), ("到期时间", "expires_at")):
        if payload.get(key):
            description.append(f"{name} {payload[key]}")
    return {
        "case_id": case, "event_title": title,
        "attack_type": "对象越权" if audit in ("MEDIUM", "HIGH") else title,
        "is_malicious": payload.get("attack_type") == "Scan" or audit in ("MEDIUM", "HIGH"),
        "attacker_ip": payload.get("target") or "",
        "victim_asset": payload.get("asset_id") or payload.get("target_type") or "",
        "risk_level": str(payload.get("risk_level") or payload.get("risk") or "UNKNOWN").upper(),
        "evidence_log_ids": payload.get("evidence_log_ids", []),
        "recommended_action": payload.get("action") or "none",
        "attack_chain_summary": "。".join(description) + "。",
        "requires_human_approval": event == "approval_required",
        "console_url": console_url(tab, ref),
    }


def send(event, payload, *, patrol=False):
    options = {"max_retries": 0}
    # 部分收件人被拒时，只重试当前配置中仍存在的失败地址。队列不保存明文地址。
    if "_retry" in payload:
        addresses = os.environ["ALERT_RECEIVER_EMAIL"].replace(";", ",").split(",")
        retry = [a.strip() for a in addresses if _address_key(a.strip()) in payload["_retry"]]
        if not retry:
            return {"status": "unconfigured"}
        options["to_email"] = ",".join(retry)
    return email_notifier.send_security_notification(message(event, payload, patrol=patrol), **options)


def _address_key(address):
    return hashlib.sha256(address.encode()).hexdigest()


def deliver_one(database, sender, *, now=None, approvals=False):
    """单次领取，所有耗时操作在锁外。跨进程失败后，过期租约可由后续进程领取。"""
    instant = time.time() if now is None else now
    lease = uuid4().hex
    with closing(sqlite3.connect(database, timeout=3)) as db, db:
        db.row_factory = sqlite3.Row
        if approvals:
            db.execute("""UPDATE notifications SET status='cancelled',lease=NULL
                          WHERE deadline<=? AND status IN ('queued','sending')""", (instant,))
        row = db.execute(
            """UPDATE notifications SET status='sending',attempts=attempts+1,lease=?,due=?
               WHERE rowid=(SELECT rowid FROM notifications WHERE status IN ('queued','sending')
                   AND due<=? ORDER BY due,rowid LIMIT 1) RETURNING *""",
            (lease, instant + 300, instant),
        ).fetchone()
    if not row:
        return None
    error = None
    payload = json.loads(row["payload"])
    try:
        response = sender(row["event"], payload)
        refused = response.get("refused_recipients")
        if refused:
            payload["_retry"] = [_address_key(a) for a in refused]
            error = "partial_delivery"
        elif response["status"] != "sent":
            error = "not_sent"
    except Exception as exc:  # noqa: BLE001 - 邮件故障不能带出配置或收件人
        error = type(exc).__name__
    attempts = row["attempts"]
    status = "sent" if not error else ("failed" if attempts >= 5 else "queued")
    finished = time.time() if now is None else now
    with closing(sqlite3.connect(database, timeout=3)) as db, db:
        updated = db.execute(
            """UPDATE notifications SET status=?,sent=?,due=?,last_error=?,lease=NULL,payload=?
               WHERE lease=?""",
            (status, None if error else finished, finished + 30 * 2 ** min(attempts - 1, 5),
             error, json.dumps(payload, ensure_ascii=False), lease),
        ).rowcount
    return status if updated else "cancelled"


def dispatch(database):
    if not configured():
        return "unconfigured"
    return deliver_one(database, send, approvals=True)
