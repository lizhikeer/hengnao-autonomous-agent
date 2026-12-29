"""限制后台只读核查的并发、排队和等待。超时后的补充记录不参与处置、结案或学习。"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from concurrent.futures import CancelledError, ThreadPoolExecutor
from contextlib import closing
from functools import partial


class ReviewPool(ThreadPoolExecutor):
    """外部服务停顿时限制未完成任务总量，避免在线程池里积压整批原始日志。"""

    def __init__(self, name, *, workers=2, queued=0):
        super().__init__(max_workers=workers, thread_name_prefix=name)
        self.capacity = threading.BoundedSemaphore(workers + queued)

    def submit_check(self, fn, *args, **kwargs):
        if not self.capacity.acquire(blocking=False):
            return None
        return self._submit_reserved(fn, *args, **kwargs)

    def _submit_reserved(self, fn, *args, **kwargs):
        try:
            task = self.submit(fn, *args, **kwargs)
        except RuntimeError:
            self.capacity.release()
            return None
        task.add_done_callback(lambda _: self.capacity.release())
        return task

    def defer_check(self, delay, fn, *args, **kwargs):
        """预留一个排队名额，等待模型首答期间让核查线程处理其他告警。"""
        if not self.capacity.acquire(blocking=False):
            return None
        try:
            return _DeferredCheck(delay, self, partial(fn, *args, **kwargs))
        except RuntimeError:
            self.capacity.release()
            return None


class _DeferredCheck:
    """定时到达和模型返回竞争同一个名额，只有一方能移交或释放。"""

    def __init__(self, delay, pool, callback):
        self._pool = pool
        self._lock = threading.Lock()
        self._task = None
        self._timer = threading.Timer(delay, self._launch, args=(callback,))
        self._timer.daemon = True
        self._timer.start()

    def _launch(self, callback):
        with self._lock:
            if self._timer is not None:
                self._timer = None
                self._task = self._pool._submit_reserved(callback)

    def finish(self):
        """模型已返回。取消未启动的核查，已提交的任务仍由原有截止时间控制。"""
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
                self._pool.capacity.release()
            return self._task


def _late_note(kind, task):
    """只展示已核验的本地诊断和引用，跨采集点回读只展示是否匹配。"""
    if task.cancelled() or task.exception() is not None:
        return {"verified": False}
    value = task.result()
    if kind == "network":
        return {"verified": value is True}
    if not value or value.get("verified") is not True or value.get("failures") or value.get("evidence_gap"):
        return {"verified": False}
    return {"verified": True, "diagnosis": value["diagnosis"], "evidence_log_ids": value["evidence_log_ids"]}


def _record_late(directory, case, attempt, kind, task):
    """单独存放，不覆盖其他尝试或初查结果。回调也可能在注册线程内执行，避免等待台账锁。"""
    try:
        note = _late_note(kind, task)
        with closing(sqlite3.connect(directory / "investigations.sqlite3", timeout=0.05)) as db, db:
            db.execute(
                """INSERT OR IGNORE INTO late_checks(case_id,attempt,kind,finished,result)
                   SELECT case_id,?,?,?,? FROM investigations WHERE case_id=?""",
                (attempt, kind, time.time(), json.dumps(note), case),
            )
    except (sqlite3.Error, KeyError, TypeError, OSError) as exc:
        print(case, "late_check_error", kind, type(exc).__name__, flush=True)


def collect(task, kind, deadline, directory, record):
    """两种核查共享单调时钟截止点，异常和线程池饱和只影响该项核查。"""
    if task is None:
        status = "busy"
    else:
        try:
            return task.result(timeout=max(0, deadline - time.monotonic()))
        except CancelledError:
            status = "cancelled"
        except TimeoutError as exc:
            # 区分等待到期和查询自身抛出的超时。迟到的结果仅进入独立审计表。
            if task.done() and not task.cancelled() and task.exception() is exc:
                status = "query_timeout"
            else:
                status = "deadline"
                task.add_done_callback(partial(_record_late, directory, record["case_id"], record["attempts"], kind))
        except Exception as exc:  # noqa: BLE001 - 只记录异常类别，不泄漏查询和响应
            print(record["case_id"], "check_error", kind, type(exc).__name__, flush=True)
            status = "failed"
    record.setdefault("review_status", {})[kind] = status
    return None
