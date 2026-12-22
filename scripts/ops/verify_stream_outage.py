"""在临时台账模拟恒脑故障，使用已归档实时调查，核验真实 API、日志、上下文和检索可用性。"""

from __future__ import annotations

import argparse
import json
import os
import re
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from scripts.ops import stream_watch as stream


def verify(case):
    if not re.fullmatch("INV-STREAM-[0-9a-f]{18}", case):
        raise ValueError("仅允许对已归档实时调查作隔离测试")
    folder = stream.STATE / case
    original = json.loads((folder / "result.json").read_text(encoding="utf-8"))
    records = json.loads((folder / "evidence.json").read_text(encoding="utf-8"))
    if not original.get("registry_verified") or original["case_id"] != case:
        raise ValueError("原案未完成查询证据核验")
    seed = original["input"]
    calls = []

    def unavailable(request, config):
        calls.append(request["case_id"])
        if len(calls) == 1:
            return {"status": "failed", "error": "platform_rejected", "code": -301}
        return {"status": "failed", "error": "platform_rejected", "code": -504}

    def deny(*_args, **_kwargs):
        raise AssertionError("只读核验不得尝试触发处置")

    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.object(stream.watch, "post_to_hengnao", unavailable),
        patch.object(stream.stream_response, "submit", deny),
        ThreadPoolExecutor(max_workers=2) as workers,
    ):
        directory = Path(tmp)
        stream.queue.initialize(directory)
        stream.queue.register(directory, {"case_id": case, "source": seed["src_ip"], "diagnosis": "unknown"},
                              records, job={"phase": "ready", "input": seed, "attempts": 0})
        scheduler = stream.Scheduler(workers)
        scheduler.dispatch(directory, records, {}, None)
        wait(list(scheduler.running.values()))
        scheduler.collect(directory)
        job, = stream.queue.active(directory)
        progress = json.loads(job["result"])
        if progress["phase"] != "cooldown" or progress["platform_code"] != -301:
            raise RuntimeError("并发拒绝未正确延迟")
        stream.recover(directory)
        scheduler = stream.Scheduler(workers)
        scheduler.dispatch(directory, records, {}, None)
        if scheduler.running:
            raise RuntimeError("恢复后提前重试")
        remaining = max(0, progress["retry_at"] - stream.time.time())
        stream.time.sleep(remaining + 0.1)
        scheduler.dispatch(directory, records, {}, None)
        wait(list(scheduler.running.values()))
        scheduler.collect(directory)
        record = json.loads((directory / f"{case}.json").read_text(encoding="utf-8"))
        local = record["local_review"]
        if (
            calls != [case, case] or record["platform_code"] != -504 or record["status"] != "needs_review"
            or local["case_id"] == case or not local["verified"] or not local["cards"]
            or not {"query_logs", "get_context", "search_knowledge"} <= set(local["tools"])
            or local["failures"] or record["registry_verified"] or record.get("candidate")
            or record["disposition"]["status"] != "manual_only"
            or stream.queue.active(directory)
        ):
            raise RuntimeError("只读取证或待审隔离未通过")
        return {
            "time": datetime.now(UTC).isoformat(), "case": case, "faults_injected": [-301, -504],
            "attempts": record["attempts"], "retry_wait_seconds": round(remaining, 2),
            "mode": record["disposition"]["status"], "state": record["status"],
            "local": local, "actions": 0, "candidates": 0,
        }


def verify_slow(case):
    """复现 54 秒后平台返回 -504 的等待过程。原台账只读，不复用模型提交或处置凭据。"""
    if not re.fullmatch("INV-STREAM-[0-9a-f]{18}", case) or os.getenv("SECLOG_RESPONSE_SUBMIT_TOKEN"):
        raise ValueError("仅使用已归档的调查和无处置凭据的隔离进程")
    folder = stream.STATE / case
    original = json.loads((folder / "result.json").read_text(encoding="utf-8"))
    records = json.loads((folder / "evidence.json").read_text(encoding="utf-8"))
    if not original.get("registry_verified") or original["case_id"] != case:
        raise ValueError("原案未通过查询证据核验")
    seed = original["input"]
    entered = threading.Event()
    calls = []

    def delayed(request, config):
        calls.append(request["case_id"])
        entered.set()
        time.sleep(54)
        return {"status": "failed", "error": "platform_rejected", "code": -504}

    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.dict(os.environ, {"SECLOG_EARLY_RATE_LIMIT": "0"}),
        patch.object(stream.watch, "post_to_hengnao", delayed),
        patch.object(stream.stream_response, "submit", side_effect=AssertionError("禁止提交处置")),
        ThreadPoolExecutor(max_workers=2) as workers,
    ):
        directory = Path(tmp)
        stream.queue.initialize(directory)
        stream.queue.register(directory, {"case_id": case, "source": seed["src_ip"], "diagnosis": "unknown"},
                              records, job={"phase": "ready", "input": seed, "attempts": 0})
        scheduler = stream.Scheduler(workers)
        scheduler.dispatch(directory, records, {}, None)
        if not entered.wait(5):
            raise RuntimeError("未进入模拟等待")
        future = scheduler.running[case]
        progress = None
        while not future.done():
            job, = stream.queue.active(directory)
            current = json.loads(job["result"])
            if current.get("local_review") and not future.done():
                progress = current
                break
            time.sleep(0.2)
        future.result(timeout=65)
        scheduler.collect(directory)
        record = json.loads((directory / f"{case}.json").read_text(encoding="utf-8"))
        local = record["local_review"]
        if (
            not progress or progress["phase"] != "running" or progress["local_review"] != local
            or not local["verified"] or local["failures"] or local["case_id"] == case
            or not local["cards"] or local["retrieval"] != "ok" or calls != [case]
            or not stream.LOCAL_REVIEW_DELAY <= local["prepared_seconds"] < record["model_wait_seconds"]
            or record["registry_verified"] or record.get("action") or record.get("candidate")
            or record["disposition"]["status"] != "manual_only" or record["platform_code"] != -504
        ):
            raise RuntimeError("未能提前显示独立取证结果，或出现越界写入")
        return {
            "time": datetime.now(UTC).isoformat(), "case": case, "simulated_wait": 54, "injected_code": -504,
            "waiting_state": progress["phase"], "local_result": local, "attempts": len(calls),
            "model_wait_seconds": record["model_wait_seconds"], "final": record["disposition"]["status"],
            "actions": 0, "candidates": 0,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case")
    parser.add_argument("--slow", action="store_true")
    args = parser.parse_args()
    print(json.dumps((verify_slow if args.slow else verify)(args.case), ensure_ascii=False))
