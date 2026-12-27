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
from uuid import uuid4

from scripts.ops import stream_watch as stream

# 只在本进程的临时队列注入平台故障。保留生产的迟到接收机制，关闭实际处置和公网探测。
_ISOLATED = {"SECLOG_EARLY_LOGIN_LIMIT": "0", "SECLOG_EARLY_RATE_LIMIT": "0", "SECLOG_STREAM_INGRESS_CHECK": "0"}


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

    def unavailable(request, config, **_options):
        calls.append(request["case_id"])
        if len(calls) == 1:
            return {"status": "failed", "error": "platform_rejected", "code": -301}
        return {"status": "failed", "error": "platform_rejected", "code": -504}

    def deny(*_args, **_kwargs):
        raise AssertionError("只读核验不得尝试触发处置")

    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.dict(os.environ, _ISOLATED),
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

    def delayed(request, config, **_options):
        calls.append(request["case_id"])
        entered.set()
        time.sleep(54)
        return {"status": "failed", "error": "platform_rejected", "code": -504}

    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.dict(os.environ, _ISOLATED),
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


def verify_pressure(case):
    """用同一批真实日志模拟三个独立调查，确认前两次调用等待时第三件已能查看证据。"""
    if not re.fullmatch("INV-STREAM-[0-9a-f]{18}", case):
        raise ValueError("仅允许读取已归档调查")
    folder = stream.STATE / case
    original = json.loads((folder / "result.json").read_text(encoding="utf-8"))
    records = json.loads((folder / "evidence.json").read_text(encoding="utf-8"))
    if not original.get("registry_verified") or original["case_id"] != case:
        raise ValueError("原案未通过证据核验")
    waiting = threading.Barrier(3, timeout=15)
    release = threading.Event()
    cases = ["INV-STREAM-" + uuid4().hex[:18] for _ in range(3)]
    calls = []

    def stalled(request, config, **_options):
        key = request["case_id"]
        calls.append(key)
        if key != cases[-1]:
            waiting.wait()
            if not release.wait(45):
                raise TimeoutError("本地取证未能按时完成")
        return {"status": "failed", "error": "platform_rejected", "code": -504}

    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.dict(os.environ, _ISOLATED),
        patch.object(stream.watch, "post_to_hengnao", stalled),
        patch.object(stream.stream_response, "submit", side_effect=AssertionError("禁止处置")),
        ThreadPoolExecutor(max_workers=2) as workers,
    ):
        directory = Path(tmp)
        stream.queue.initialize(directory)
        for key in cases:
            seed = {**original["input"], "case_id": key}
            stream.queue.register(directory, {"case_id": key, "source": seed["src_ip"], "diagnosis": "unknown"},
                                  records, job={"phase": "ready", "input": seed, "attempts": 0})
        scheduler = stream.Scheduler(workers)
        try:
            scheduler.dispatch(directory, records, {}, None)
            waiting.wait()
            queued = scheduler.queued_reviews[cases[-1]].result(timeout=42)
            job, = [job for job in stream.queue.active(directory) if job["case_id"] == cases[-1]]
            if (not queued.get("verified") or not queued["cards"] or queued["failures"]
                    or not queued.get("before_dispatch") or cases[-1] in calls
                    or json.loads(job["result"])["local_review"] != queued):
                raise RuntimeError("排队期间未能独立查证")
        finally:
            release.set()
        wait(list(scheduler.running.values()))
        scheduler.collect(directory)
        scheduler.dispatch(directory, records, {}, None)
        wait(list(scheduler.running.values()))
        scheduler.collect(directory)
        outcomes = [json.loads((directory / (key + ".json")).read_text(encoding="utf-8")) for key in cases]
        if (sorted(calls) != sorted(cases) or stream.queue.active(directory)
                or outcomes[-1].get("local_review") != queued or any(
                    r.get("registry_verified") or r.get("candidate") or r.get("action")
                    or r.get("platform_code") != -504 or r["disposition"]["status"] != "manual_only"
                    for r in outcomes)):
            raise RuntimeError("调查重复、待审记录丢失或发生处置")
        return {
            "time": datetime.now(UTC).isoformat(), "source": case, "simulated_platform_code": -504,
            "in_flight": 2, "queued_review": queued, "requests": len(calls), "actions": 0, "candidates": 0,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--slow", action="store_true")
    mode.add_argument("--pressure", action="store_true")
    args = parser.parse_args()
    run = verify_pressure if args.pressure else verify_slow if args.slow else verify
    print(json.dumps(run(args.case), ensure_ascii=False))
