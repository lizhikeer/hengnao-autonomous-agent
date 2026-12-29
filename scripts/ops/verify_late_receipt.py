"""用断网容器中的回环 HTTP 服务模拟迟到回执。原请求真实等待，证据通过独立 API 查询和核验。"""

from __future__ import annotations

import json
import os
import secrets
import socket
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from scripts.ops import stream_watch as worker
from scripts.ops import verify_review as lab


def run(root, delay):
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("只允许在断网容器内运行")
    primary = worker.watch.INVESTIGATION_TIMEOUT_SECONDS
    if not primary < delay < primary + worker.watch.LATE_RECEIVE_SECONDS:
        raise ValueError("模拟延时必须落在原请求的接收期内")
    token, reviewer = secrets.token_hex(24), secrets.token_hex(24)
    logs = root / "logs"
    logs.mkdir()
    ledger = root / "stream"
    ledger.mkdir()
    os.environ.update(
        SECLOG_LATE_REVIEW="1", SECLOG_DATA_SOURCE="dataset_replay", SECLOG_REAL_BACKEND="0",
        SECLOG_RESPONSE_MODE="enforced", SECLOG_RESPONSE_AUTH_MODE="token", SECLOG_DATASET_DIR=str(logs),
        SECLOG_RESPONSE_SUBMIT_TOKEN=token, SECLOG_RESPONSE_APPROVAL_TOKENS_JSON=json.dumps({"test": reviewer}),
        SECLOG_STATE_DIR=str(root), SECLOG_RESPONSE_DB="", SECLOG_RESPONSE_ADMIN_TOKEN="", SECLOG_RESPONSE_OUTBOX="sqlite",
        SECLOG_STREAM_DATABASE=str(ledger / "investigations.sqlite3"), SECLOG_FEEDBACK_DATABASE=str(root / "feedback.db"),
        SMTP_USER="", SMTP_PASS="",
    )
    worker.stream_response.SERVICE = "127.0.0.1:18085"
    case = "INV-STREAM-" + secrets.token_hex(9)
    now = datetime.now(UTC).replace(microsecond=0)
    asset, client = "web-prod-01", "127.0.0.42"
    rows = [
        {"log_id": f"LOG-{now:%Y%m%d}-{i:04d}", "trace_id": "STREAM-" + secrets.token_hex(12),
         "timestamp": (now - timedelta(seconds=i)).isoformat(), "log_source": "nginx_access", "src_ip": client,
         "asset_id": asset, "dest_ip": "10.0.0.15", "status_code": 404, "action_or_method": "GET",
         "uri_or_target": f"/fictional/report-{i}", "user": None, "session_id": None, "src_port": None, "dest_port": 80,
         "payload_summary": None, "bytes_out": 100, "user_agent": None, "attack_stage_hint": "unknown"}
        for i in range(1, 6)
    ]
    (logs / "events.json").write_text(json.dumps(rows), encoding="utf-8")
    seed = {"case_id": case, "asset_id": asset, "src_ip": client, "run_mode": "evaluation",
            "time_start": (now - timedelta(minutes=1)).isoformat(), "time_end": now.isoformat(),
            "evidence_log_ids": [r["log_id"] for r in rows]}
    requests = []

    class Reply(BaseHTTPRequestHandler):
        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            current = json.loads(data["inputs"]["input"])
            requests.append(current["case_id"])
            time.sleep(delay)
            evidence = lab.api("/tools/query_logs", reviewer, {
                key: current[key] for key in ("case_id", "src_ip", "time_start", "time_end")
            })
            verdict = {
                "case_id": current["case_id"], "is_malicious": True, "attack_type": "Scan", "risk_level": "MEDIUM",
                "attacker_ip": client, "victim_asset": asset, "recommended_action": "rate_limit",
                "evidence_log_ids": [r["log_id"] for r in evidence["items"]], "requires_human_approval": False,
                "attack_chain_summary": "隔离演练中出现多个失效路径。", "unknown_items": "待复核。",
            }
            payload = json.dumps({"code": 0, "data": {"results": verdict}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    worker.queue.initialize(ledger)
    worker.queue.register(ledger, {"case_id": case, "source": client, "diagnosis": "unknown"}, rows,
                          job={"phase": "running", "input": seed, "attempts": 1})
    with HTTPServer(("127.0.0.1", 0), Reply) as server, lab.service(), ThreadPoolExecutor(1) as pool:
        receiver = threading.Thread(target=server.handle_request, daemon=True)
        receiver.start()
        cfg = {"app_key": "fixture", "app_secret": "fixture", "agent_id": "fixture",
               "base_url": f"http://127.0.0.1:{server.server_port}"}
        with patch.object(worker.stream_response, "submit", side_effect=RuntimeError("禁止提交")) as submit, \
                patch.object(worker, "_candidate", side_effect=RuntimeError("禁止入库")) as learn:
            job = pool.submit(worker._run, seed, rows, cfg, ledger, None, can_defer=True)
            time.sleep(primary + 1)
            active, = lab.api("/review/state", reviewer)["stream"]
            if (active["phase"] != "receiving_late" or active["stream_error"] != "TimeoutError"
                    or (active.get("transport") or {}).get("phase") != "headers"):
                raise RuntimeError("首查超时未显示")
            print("primary_timeout_visible", flush=True)
            result = job.result(timeout=worker.watch.LATE_RECEIVE_SECONDS + 15)
            worker._finish(ledger, case, result)
            worker.recover(ledger)
            visible = lab.api("/review/state", reviewer)
            final, = visible["stream"]
            late = final["late_review"]
            with worker.queue.connect(ledger) as db:
                pending = worker.stream_recheck._pending(db, time.time() + 90)
            if (requests != [case] or pending or final["stream_error"] != "TimeoutError"
                    or (final.get("transport") or {}).get("phase") != "complete"
                    or final["transport"].get("headers", 0) < delay - .1
                    or not late["verified"] or late["diagnosis"] != "Scan" or late["case_id"] != case
                    or set(late["evidence_log_ids"]) != set(seed["evidence_log_ids"])
                    or submit.called or learn.called or visible["active"] or visible["pending"]):
                raise RuntimeError("迟到回执或处置隔离异常")
            return {"model": "isolated_http_fixture", "primary_seconds": primary, "delay_seconds": delay,
                    "actual_seconds": late["seconds"], "evidence": len(late["evidence_log_ids"]), "verified": True,
                    "retained_error": final["stream_error"], "phase": active["phase"], "requests": len(requests),
                    "actions": submit.call_count, "candidates": learn.call_count, "rechecks": len(pending),
                    "at_timeout": active["transport"], "on_receipt": final["transport"]}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(run(Path(tmp), 286)))
