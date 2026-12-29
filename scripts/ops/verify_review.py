"""在独立容器内核验审批。真实回环 HTTP 日志只存临时目录，重启 API 后再批准和撤销。"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from http.client import HTTPConnection
from pathlib import Path

from scripts.ops import realtime_watch_trigger as watch
from scripts.ops.lab_target_server import make_server

CASE = "REVIEW-" + secrets.token_hex(6)
SOURCE = "127.0.0.2"
CONTROL = "127.0.0.3"


def api(path, token, body=None, expected=200):
    conn = HTTPConnection("127.0.0.1", 18085, timeout=5)
    try:
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        conn.request("GET" if body is None else "POST", path, json.dumps(body) if body else None, headers)
        response = conn.getresponse()
        if response.status != expected:
            raise RuntimeError(f"{path} 响应 {response.status}，预期 {expected}")
        return json.loads(response.read())
    finally:
        conn.close()


@contextmanager
def service():
    # 与常驻服务共用生命周期。仅启动 REST 路由时，动作虽到期，后台不会结算解除回执。
    proc = subprocess.Popen([
        sys.executable, "-m", "uvicorn", "src.api.service:app", "--host", "127.0.0.1",
        "--port", "18085", "--log-level", "warning",
    ])
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("测试服务启动失败")
            try:
                api("/health", "probe")
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise TimeoutError("API 未就绪")
        yield proc.pid
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def visit(ip, path="/"):
    conn = HTTPConnection("127.0.0.1", 18084, source_address=(ip, 0), timeout=5)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        response.read()
        return response.status, response.getheader("X-SecLog-Action-Id")
    finally:
        conn.close()


def run(folder):
    submit, review = secrets.token_hex(24), secrets.token_hex(24)
    os.environ.update(
        SECLOG_RESPONSE_MODE="enforced", SECLOG_RESPONSE_AUTH_MODE="token", SECLOG_DATA_SOURCE="dataset_replay",
        SECLOG_RESPONSE_SUBMIT_TOKEN=submit, SECLOG_RESPONSE_APPROVAL_TOKENS_JSON=json.dumps({"lab": review}),
        SECLOG_RESPONSE_ADMIN_TOKEN="", SECLOG_STATE_DIR=str(folder), SECLOG_RESPONSE_DB="",
        SECLOG_DATASET_DIR=str(folder), SMTP_USER="", SMTP_PASS="", SECLOG_REAL_BACKEND="0",
    )
    access = folder / "access.log"
    app = watch.lab_target.TargetApp(access_log=access, missing_prefix="/fictional/")
    with make_server("127.0.0.1", 18084, app=app, proxy_protocol=False) as target:
        threading.Thread(target=target.serve_forever, daemon=True).start()
        try:
            misses = [visit(SOURCE, f"/fictional/page-{i}")[0] for i in range(5)]
            rows, skipped = watch.normalize_lines(access.read_text(encoding="utf-8").splitlines(), state={}, trace_id=CASE)
            if skipped or misses != [404] * 5 or len(rows) != 5:
                raise RuntimeError("现场取证失败")
            (folder / "events.json").write_text(json.dumps(rows), encoding="utf-8")
            with service() as first:
                evidence = api("/tools/query_logs", submit, {"case_id": CASE, "trace_id": CASE, "src_ip": SOURCE})
                ids = [r["log_id"] for r in evidence["items"]]
                if set(ids) != {r["log_id"] for r in rows}:
                    raise ValueError("调查未查回原始证据")
                payload = {
                    "case_id": CASE, "action": "block_ip_short_term", "target_ip": SOURCE,
                    "asset_id": "web-prod-01", "evidence_log_ids": ids, "reason": "隔离靶机审批和撤销验证",
                }
                wrong_target = api("/tools/request_response", submit, {
                    **payload, "target_ip": CONTROL, "action": "rate_limit",
                })
                wrong_asset = api("/tools/request_response", submit, {**payload, "asset_id": "nas-host-01"})
                if not all(item["status"] == "blocked_by_policy" for item in (wrong_asset, wrong_target)):
                    raise RuntimeError("目标与资产核对失败")
                request = api("/tools/request_response", submit, payload)
                if request["status"] != "approval_required":
                    raise RuntimeError("高危动作未进入审批")
                pending = request["approval_id"]
                before = [visit(ip)[0] for ip in (SOURCE, CONTROL)]
            with service() as second:
                state = api("/review/state", review)
                if [r["approval_id"] for r in state["pending"]] != [pending] or first == second:
                    raise RuntimeError("审批单未能跨进程接续")
                decision = {
                    "case_id": CASE, "approval_id": pending, "decision": "approve", "reason": "隔离测试",
                    "expected_effect": "仅限制演练来源", "rollback_plan": "核对控制组后立即解除",
                }
                api("/tools/approve_response", submit, decision, 401)
                api("/tools/approve_response", review, decision)
                api("/tools/approve_response", review, decision, 422)
                action, = api("/review/state", review)["active"]
                during = [visit(ip) for ip in (SOURCE, CONTROL)]
                if during[0][1] != action["action_id"]:
                    raise ValueError("阻断响应未关联审批单")
                revoke = {"case_id": CASE, "action_id": action["action_id"], "reason": "演练完成"}
                api("/tools/revoke_response", review, revoke)
                api("/tools/revoke_response", review, revoke, 409)
                after = [visit(ip)[0] for ip in (SOURCE, CONTROL)]
                final = api("/review/state", review)
                events = watch.response_executor.read_enforcement_records()
                if (before != [200, 200] or [r[0] for r in during] != [403, 200] or after != before
                        or final["pending"] or final["active"] or len(final["revoked"]) != 1
                        or [e["event"] for e in events] != ["executed", "revoked"]):
                    raise ValueError("审批、撤销或业务影响核对失败")
                return {
                    "time": datetime.now(UTC).isoformat(), "case_id": CASE, "evidence": ids,
                    "approval_id": pending, "action_id": action["action_id"], "api_processes": [first, second],
                    "submitter_approval": 401, "duplicate_approval": 422, "duplicate_revoke": 409,
                    "wrong_target": wrong_target["status"], "wrong_asset": wrong_asset["status"],
                    "before": before, "during": [r[0] for r in during], "after": after,
                    "audit": [e["event"] for e in events],
                    "patrol_rows": len(state["patrol"]) if state["patrol"] is not None else None,
                }
        finally:
            target.shutdown()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        print(json.dumps(run(Path(directory))))
