"""审批和处置台账。SQLite 串行结算审批单，兼容已有执行器和靶机读取的 JSONL 审计。"""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime
from pathlib import Path

from . import mail_queue


def database(audit: Path) -> Path:
    return audit.with_name(audit.name + ".sqlite3")


def submission(db, request_ref):
    """原始提交只对应一张审批单或一条自动执行记录。审批后仍按原审批单找到执行单。"""
    records = db.execute(
        """SELECT payload FROM approvals WHERE json_extract(payload,'$.request_ref')=?
           UNION ALL
           SELECT payload FROM action_events WHERE event='executed' AND json_extract(payload,'$.request_ref')=?
           LIMIT 2""", (request_ref, request_ref),
    ).fetchall()
    if len(records) > 1:
        raise RuntimeError("处置请求编号对应多张单据，须人工核查")
    return json.loads(records[0][0]) if records else None


def block_conflict(db, order, now, *, approving=False):
    """同一事务内检查同一资产、目标的实时封禁。申请编号不同也不能重复使用同一组触发证据。"""
    if (order.get("action") not in {"block_ip", "block_ip_short_term"} or not order.get("asset_id")
            or not order.get("target_ip") or not order.get("case_id", "").startswith("INV-STREAM-")):
        return None
    scope = (order["asset_id"], order["target_ip"])
    basis = set(order.get("block_basis") or order["evidence_log_ids"])

    def covers(previous):
        if previous.get("action") not in {"block_ip", "block_ip_short_term"}:
            return False
        if not previous.get("case_id", "").startswith("INV-STREAM-"):
            return False
        # 按单张原单比较，不合并多案。新案含独立新证据时仍可申请审批。
        prior = set(previous.get("block_basis") or previous["evidence_log_ids"])
        return order["case_id"] == previous["case_id"] or bool(basis and basis <= prior)

    active = db.execute(
        """SELECT a.payload FROM action_events a WHERE a.event='executed'
           AND json_extract(a.payload,'$.asset_id')=? AND json_extract(a.payload,'$.target')=?
           AND NOT EXISTS (SELECT 1 FROM action_events r WHERE r.action_id=a.action_id AND r.event='revoked')""",
        scope,
    )
    for (payload,) in active:
        item = json.loads(payload)
        if covers(item) and (not item.get("expires_at") or now < datetime.fromisoformat(item["expires_at"])):
            return "duplicate_active_block"
    if not approving:
        pending = db.execute(
            """SELECT payload,deadline FROM approvals WHERE status='PENDING_APPROVAL'
               AND json_extract(payload,'$.asset_id')=? AND json_extract(payload,'$.target')=?""", scope,
        )
        for payload, deadline in pending:
            if now < datetime.fromisoformat(deadline) and covers(json.loads(payload)):
                return "duplicate_pending_block"
    return None


def save(db, order):
    fields = {k: v for k, v in order.items() if k != "deadline_at"}
    values = (
        order["approval_id"], order["status"], order["deadline_at"].isoformat(),
        json.dumps(fields, ensure_ascii=False),
    )
    if order["status"] == "PENDING_APPROVAL":
        db.execute("INSERT INTO approvals VALUES(?,?,?,?)", values)
        mail_queue.enqueue(db, "approval_required", order)
    else:
        changed = db.execute(
            "UPDATE approvals SET status=?,payload=? WHERE id=? AND status='PENDING_APPROVAL'",
            (values[1], values[3], values[0]),
        ).rowcount
        if changed != 1:
            raise RuntimeError("审批单已被结算或不存在")
        if order["status"] == "REJECTED":
            event = "expired" if order["rejected_by"] == "SYSTEM_TIMEOUT" else "rejected"
            mail_queue.enqueue(db, event, order)


def orders(db, approval_id=None, *, history=False):
    sql = "SELECT payload, deadline FROM approvals"
    params = ()
    if approval_id is not None:
        sql += " WHERE id=?"
        params = (approval_id,)
    elif not history:
        sql += " WHERE status='PENDING_APPROVAL'"
    sql += " ORDER BY rowid DESC"
    if history:
        sql += " LIMIT 100"
    return [
        {**json.loads(payload), "deadline_at": datetime.fromisoformat(deadline)}
        for payload, deadline in db.execute(sql, params)
    ]


def track(db, record, *, notify=True):
    added = db.execute(
        "INSERT OR IGNORE INTO action_events VALUES(?,?,?)",
        (record["action_id"], record["event"], json.dumps(record, ensure_ascii=False)),
    ).rowcount
    if added and notify:
        mail_queue.enqueue(db, record["event"], record)


def _reconcile(db, audit):
    """进程可能在 JSONL 追加成功后、SQLite 提交前退出。按字节位置补记，不重复执行。"""
    if not audit.exists():
        return
    pos = db.execute("SELECT pos FROM audit_cursor WHERE id=1").fetchone()
    with audit.open("rb") as stream:
        if pos and pos[0] <= audit.stat().st_size:
            stream.seek(pos[0])
        while line := stream.readline():
            if not line.endswith(b"\n"):
                raise RuntimeError("执行日志存在未完成的记录，暂停审批")
            if not line.strip():
                continue
            record = json.loads(line)
            if not record.get("action_id") or record.get("event") not in {"executed", "revoked"}:
                continue
            # 首次接入已有审计时不向收件人补发历史动作。
            track(db, record, notify=pos is not None)
            if record["event"] != "executed" or not record.get("approval_id"):
                continue
            for order in orders(db, record["approval_id"]):
                if order["status"] != "PENDING_APPROVAL":
                    continue
                if (any(order[k] != record.get(k) for k in ("case_id", "action", "target", "evidence_log_ids"))
                        or (order.get("asset_id") or "") != (record.get("asset_id") or "")
                        or order.get("block_basis") != record.get("block_basis")):
                    raise RuntimeError("执行记录与原审批单不一致")
                if "max_duration_minutes" in record:
                    order["duration_minutes"] = record["max_duration_minutes"]
                order.update(
                    status="APPROVED", approved_by=record["approved_by"], resolved_at=record["ts"],
                    action_id=record["action_id"], expected_effect=record.get("expected_effect", ""),
                    rollback_plan=record.get("rollback_plan", ""), reason=record.get("reason", ""),
                )
                save(db, order)
        if not pos or pos[0] != stream.tell():
            db.execute("INSERT OR REPLACE INTO audit_cursor VALUES(1,?)", (stream.tell(),))


@contextmanager
def transaction(audit: Path):
    audit.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(database(audit), timeout=5)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS approvals(
            id TEXT PRIMARY KEY, status TEXT NOT NULL, deadline TEXT NOT NULL, payload TEXT NOT NULL)""")
        db.execute("CREATE INDEX IF NOT EXISTS approvals_status ON approvals(status)")
        db.execute("""CREATE TABLE IF NOT EXISTS action_events(
            action_id TEXT, event TEXT, payload TEXT NOT NULL, PRIMARY KEY(action_id,event))""")
        db.execute("""CREATE INDEX IF NOT EXISTS approval_reference ON approvals(json_extract(payload,'$.request_ref'))
                      WHERE json_extract(payload,'$.request_ref') IS NOT NULL""")
        db.execute("""CREATE INDEX IF NOT EXISTS execution_reference ON action_events(json_extract(payload,'$.request_ref'))
                      WHERE event='executed' AND json_extract(payload,'$.request_ref') IS NOT NULL""")
        db.execute("""CREATE INDEX IF NOT EXISTS pending_scope ON approvals(
                      json_extract(payload,'$.asset_id'),json_extract(payload,'$.target'))
                      WHERE status='PENDING_APPROVAL'""")
        db.execute("""CREATE INDEX IF NOT EXISTS execution_scope ON action_events(
                      json_extract(payload,'$.asset_id'),json_extract(payload,'$.target')) WHERE event='executed'""")
        db.execute("CREATE TABLE IF NOT EXISTS audit_cursor(id INTEGER PRIMARY KEY, pos INTEGER NOT NULL)")
        if mail_queue.enabled():
            mail_queue.initialize(db)
        _reconcile(db, audit)
        db.execute("INSERT OR IGNORE INTO audit_cursor VALUES(1,0)")
        yield db
