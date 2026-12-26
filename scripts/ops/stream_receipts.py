"""实时处置回读。后台只查单，巡检主线程核对案件版本并提交结果，避免慢单据阻塞新告警。"""

from __future__ import annotations

import json
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor

from scripts.ops import patrol_queue as queue
from scripts.ops import stream_response
from scripts.ops.patrol_hengnao import write

# 只索引可能继续变化的单据。查询和索引共用条件，避免每次入库通知都解析所有历史结论。
_TRACKED = """CASE WHEN json_valid(result) THEN
    CASE WHEN state='investigating' THEN json_extract(result,'$.early.status') IN ('executed','unknown')
    ELSE json_extract(result,'$.disposition.status') IN ('approval_required','executed','unknown')
        OR (json_extract(result,'$.disposition.status')='revoked'
            AND coalesce(json_extract(result,'$.post_check.recovery.state'),'waiting')='waiting')
    END END"""


def _due(directory):
    """只排队编号。每轮最多新增一张回程丢失的单据，继续遵守原有查单退避。"""
    with queue.connect(directory) as db:
        db.execute(f"CREATE INDEX IF NOT EXISTS tracked_receipts ON investigations(updated,case_id) WHERE {_TRACKED}")
        rows = db.execute(f"""
            SELECT case_id, CASE WHEN state='investigating' THEN json_extract(result,'$.early')
                                 ELSE json_extract(result,'$.disposition') END AS receipt
            FROM investigations WHERE {_TRACKED} ORDER BY updated,case_id""")
        cases, missing = [], None
        now = time.time()
        for row in rows:
            receipt = json.loads(row["receipt"])
            if receipt["status"] != "unknown":
                cases.append(row["case_id"])
            elif missing is None and receipt.get("request_ref"):
                due = receipt.get("lookup_after", 0)
                if type(due) in (int, float) and due <= now:
                    missing = row["case_id"]
        if missing:
            cases.append(missing)
    return cases


def _lookup(directory, case):
    """发起请求前再取快照。查单期间不持有 SQLite 锁，也不访问案例索引。"""
    with queue.connect(directory) as db:
        row = db.execute("SELECT state,result FROM investigations WHERE case_id=?", (case,)).fetchone()
    if not row:
        return None
    state = json.loads(row["result"])
    if row["state"] == "investigating":
        receipt = state.get("early") or {}
        if receipt.get("status") not in {"executed", "unknown"}:
            return None
        check = {"case_id": case, "input": state["input"], "disposition": dict(receipt)}
        if stream_response.refresh(check) and (receipt["status"] == "unknown" or check["disposition"]["status"] == "revoked"):
            return row["result"], check, receipt
        return None

    record = json.loads((directory / case / "result.json").read_text(encoding="utf-8"))
    if record.get("case_id") != case or record.get("input") != state.get("input"):
        raise ValueError("调查文件与台账归属不一致")
    # 文件先于台账落盘。进程在两次写入之间退出时，继续同步已经落盘的终态。
    if stream_response.refresh(record) or record != state:
        return row["result"], record, None
    return None


def _commit(directory, case, update):
    if not update:
        return
    previous, record, early = update
    receipt = record["disposition"]
    with queue.connect(directory) as db:
        if early is not None:
            # 恒脑仍在运行时，只替换同一笔先行回执，不覆盖本地告警、重试次数或调查进度。
            # 若案件已结案，本次旧快照失效，下轮从终态文件按单据编号重新读取。
            db.execute(
                """UPDATE investigations SET result=json_set(result,'$.early',json(?)),updated=?,
                   action_id=coalesce(?,action_id) WHERE case_id=? AND state='investigating'
                   AND json_extract(result,'$.early')=json(?) AND json_extract(result,'$.input.src_ip')=?
                   AND json_extract(result,'$.input.asset_id')=?""",
                (json.dumps(receipt), time.time(), receipt.get("action_id"), case, json.dumps(early, ensure_ascii=False),
                 record["input"]["src_ip"], record["input"]["asset_id"]),
            )
            return
        # 仅主线程写回。先匹配旧版本，再在同一事务内写文件，防止迟到结果把已解除的动作改回生效。
        changed = db.execute(
            """UPDATE investigations SET action_id=?,result=?,updated=?
               WHERE case_id=? AND state!='investigating' AND result=?""",
            (receipt.get("action_id"), json.dumps(record, ensure_ascii=False), time.time(), case, previous),
        ).rowcount
        if not changed:
            return
        write(directory / case / "result.json", record)
        write(directory / (case + ".json"), record)


def reconcile(directory):
    """单次运行和离线复核同步完成本轮查单。"""
    for case in _due(directory):
        _commit(directory, case, _lookup(directory, case))


class ReceiptTracker:
    """常驻服务单独保留两个只读名额。重复唤醒不重复提交同案，等待队列按首次排队顺序补位。"""

    def __init__(self):
        self.workers = ThreadPoolExecutor(max_workers=2, thread_name_prefix="receipt")
        self.waiting = deque()
        self.running = {}

    def schedule(self, directory):
        seen = set(self.waiting).union(self.running)
        self.waiting.extend(case for case in _due(directory) if case not in seen)
        self._fill(directory)

    def _fill(self, directory):
        while self.waiting and len(self.running) < 2:
            case = self.waiting.popleft()
            self.running[case] = self.workers.submit(_lookup, directory, case)

    def collect(self, directory):
        for case, task in list(self.running.items()):
            if not task.done():
                continue
            del self.running[case]
            try:
                _commit(directory, case, task.result())
            except Exception as exc:  # noqa: BLE001 - 单张异常回执不应阻止其他案件回读或新告警派发
                print(case, "receipt_error", type(exc).__name__, flush=True)
        self._fill(directory)
