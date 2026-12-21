"""在临时台账模拟恒脑故障，使用已归档实时调查，核验真实 API、日志、上下文和检索可用性。"""

from __future__ import annotations

import argparse
import json
import re
import tempfile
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case")
    args = parser.parse_args()
    print(json.dumps(verify(args.case), ensure_ascii=False))
