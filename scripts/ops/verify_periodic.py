"""隔离靶机产生普通访问，验证已部署的恒脑定时抽查。只向指定演练资产写入固定的 HTTP 样本。"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import threading
from datetime import UTC, datetime
from pathlib import Path

from scripts.ops import stream_ingest
from scripts.ops import stream_watch as watcher
from scripts.ops import verify_review as lab

ASSET = "web-prod-01"
SOURCE = "127.0.0.12"
PATHS = ("/", "/fictional/missing-bookmark", "/")
EXPECTED = [200, 404, 200]


def visits():
    with tempfile.TemporaryDirectory() as tmp:
        access = Path(tmp) / "access.log"
        os.environ["SECLOG_STATE_DIR"] = tmp
        app = lab.watch.lab_target.TargetApp(access_log=access, missing_prefix="/fictional/")
        with lab.make_server("127.0.0.1", 18084, app=app, proxy_protocol=False) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                if [lab.visit(SOURCE, path)[0] for path in PATHS] != EXPECTED:
                    raise RuntimeError("普通访问响应与预期不符")
            finally:
                server.shutdown()
        return access.read_text(encoding="utf-8").splitlines()


def ingest(lines):
    if os.getenv("SECLOG_STREAM_PATROL_ASSET") != ASSET or len(lines) != len(PATHS):
        raise ValueError("抽查资产未启用或输入不完整")
    events = []
    offset = 0
    for line, path, status in zip(lines, PATHS, EXPECTED, strict=True):
        event = stream_ingest.parse_event({
            "fields": {"asset_id": ASSET, "asset_ip": "10.0.0.15"},
            "message": line, "log": {"file": {"path": "/logs/access.log"}, "offset": offset},
        })
        row = event["row"]
        if (row["asset_id"], row["src_ip"], row["action_or_method"], row["uri_or_target"],
            row["status_code"]) != (ASSET, SOURCE, "GET", path, status):
            raise ValueError("与固定演练访问不符")
        events.append(event)
        offset += len(line.encode()) + 1
    env = watcher.ch.load_env(watcher.ROOT)

    def query(sql):
        return watcher.ch.ch_query(env, sql)

    if watcher.recent(query) or watcher.queue.active(watcher.STATE):
        raise RuntimeError("当前窗口有其他流式日志或任务，暂缓演练")
    ids = [stream_ingest.store_event(event, query) for event in events]
    if len(set(ids)) != len(PATHS):
        raise RuntimeError("访问记录不完整")
    return ids


def report(ids):
    with watcher.queue.connect(watcher.STATE) as db:
        jobs = db.execute("SELECT * FROM investigations WHERE source=?", (SOURCE,)).fetchall()
        matches = [job for job in jobs if set(json.loads(job["evidence"])) & set(ids)]
        if len(matches) != 1 or matches[0]["state"] == "investigating":
            raise RuntimeError("尚无唯一完成的调查")
        job = matches[0]
        record = json.loads(job["result"])
        events = [r[0] for r in db.execute("SELECT event FROM notifications WHERE case_id=?", (job["case_id"],))]
    seed = record["input"]
    result = record.get("result") or {}
    if not seed.get("patrol") or set(seed["evidence_log_ids"]) != set(ids):
        raise RuntimeError("样本未全部进入定时抽查")
    return {
        "time": datetime.now(UTC).isoformat(), "case": job["case_id"], "asset": seed["asset_id"],
        "trigger": "scheduled_patrol", "client_statuses": EXPECTED, "sample": ids,
        "state": job["state"], "attempts": record.get("attempts"), "error": record.get("error"),
        "registry_verified": record.get("registry_verified"), "diagnosis": result.get("attack_type"),
        "cited": result.get("evidence_log_ids", []), "recommended": result.get("recommended_action"),
        "disposition": (record.get("disposition") or {}).get("status"), "notifications": events,
    }


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("mode", choices=["visits", "ingest", "report"])
    mode = cli.parse_args().mode
    if mode == "visits":
        print(json.dumps(visits()))
    else:
        print(json.dumps((ingest if mode == "ingest" else report)(json.load(sys.stdin))))
