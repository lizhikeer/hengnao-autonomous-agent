"""两个回环站点共用临时执行台账，核对申请、审批、入口回执、解除和正常访客。"""

from __future__ import annotations

import json
import os
import socket
import tempfile
import threading
import time
from contextlib import ExitStack, contextmanager
from datetime import UTC, datetime
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

from operations import lab_target
from operations import response_executor as executor
from scripts.ops import (
    lab_target_post_check,
    lab_target_server,
    stream_ingest,
    stream_watch,
)

SITE = "web-prod-01"
OTHER = "web-observer"
VISITOR = "127.0.0.33"
CONTROL = "127.0.0.34"


@contextmanager
def site(asset, log):
    app = lab_target.TargetApp(
        access_log=log, asset_id=asset, request_guard=True, missing_prefix="/fictional/",
    )
    with lab_target_server.make_server("127.0.0.1", 0, app=app, proxy_protocol=False) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join(timeout=5)


def visit(port, source, path="/"):
    conn = HTTPConnection("127.0.0.1", port, timeout=5, source_address=(source, 0))
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        response.read()
        return response.status, response.getheader("X-SecLog-Action-Id"), response.getheader("X-SecLog-Request-Id")
    finally:
        conn.close()


def observations(log):
    items = []
    with log.open("rb") as source:
        offset = 0
        for i, line in enumerate(source, 1):
            record = stream_ingest.parse_event({
                "log": {"file": {"path": "/lab/access.log"}, "offset": offset},
                "message": line.decode().strip(), "fields": {"asset_id": SITE, "asset_ip": "10.0.0.15"},
            })
            items.append({**record["row"], "log_id": f"LOG-{datetime.now(UTC):%Y%m%d}-{i:04d}"})
            offset += len(line)
    return items


def exercise():
    """仅使用独立状态目录。审批由隔离测试身份模拟，网络响应和执行器实际运行。"""
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.dict(os.environ, {
            "SECLOG_STATE_DIR": str(root), "SECLOG_RESPONSE_DB": "", "LAB_TARGET_REQUIRE_ASSET": "1",
            "SECLOG_RESPONSE_OUTBOX": "sqlite", "SECLOG_SMTP_ENABLED": "0",
        }))
        log = root / "main.log"
        main = stack.enter_context(site(SITE, log))
        sibling = stack.enter_context(site(SITE, log))
        other = stack.enter_context(site(OTHER, root / "other.log"))
        for i in range(5):
            assert visit(main, VISITOR, f"/fictional/page-{i}")[0] == 404
        rows = observations(log)
        (seed, _), = stream_watch.cases(rows)
        assert len(seed["evidence_log_ids"]) == 5
        report = {"at": datetime.now(UTC).isoformat(), "sites": [SITE, OTHER], "actor": "isolated_fixture",
                  "opa": bool(os.getenv("SECLOG_OPA_BINARY")), "trigger_count": len(rows), "actions": []}
        for action, code in (("rate_limit", 429), ("block_ip_short_term", 403)):
            params = {"case_id": seed["case_id"] + "-" + action, "asset_id": SITE, "target_ip": VISITOR,
                      "evidence_log_ids": seed["evidence_log_ids"]}
            submitted = executor.evaluate_action(action, target_type="web", **params, authenticated=True)
            if action == "block_ip_short_term":
                assert submitted["status"] == executor.PENDING_APPROVAL and visit(main, VISITOR)[0] == 200
                order = dict(**params, action=action, expected_effect="仅本站拒绝目标", rollback_plan="结束后解除")
                try:
                    executor.approve(submitted["approval_id"], {**order, "asset_id": OTHER}, "fixture", authenticated=True)
                except executor.ApprovalError:
                    report["wrong_asset_rejected"] = True
                else:
                    raise AssertionError("审批目标被替换")
                submitted = executor.approve(submitted["approval_id"], order, "fixture", authenticated=True)
            assert submitted["status"] == executor.EXECUTED
            key = submitted["action_id"]
            time.sleep(1.1)  # 采集时间为秒级，跳过执行当秒
            status, observed, _ = visit(main, VISITOR)
            # 同资产下其他接口、其他端口的成功访问不能证明本接口未误拦。
            assert visit(main, CONTROL, "/reports")[0] == visit(sibling, CONTROL)[0] == 200
            incomplete = lab_target_post_check.run_target_post_check(key, log_path=log, asset_id=SITE)
            assert not incomplete["passed"] and incomplete["reason"] == "missing_control_receipt"
            control, neighbor = visit(main, CONTROL)[0], visit(other, VISITOR)[0]
            assert (status, observed, control, neighbor) == (code, key, 200, 200)
            check = lab_target_post_check.run_target_post_check(key, log_path=log, asset_id=SITE)
            assert check["passed"] and check["blocked_retries"] == check["business_impact"]["normal_successes"] == 1
            executor.revoke_action(key, case_id=params["case_id"], reviewer="fixture", reason="隔离验证结束")
            restored = [visit(port, VISITOR)[0] for port in (main, other)]
            assert restored == [200, 200]
            report["actions"].append({"action": action, "action_id": key, "status": status, "control": control,
                                      "neighbor": neighbor, "matched": observed == key, "restored": restored})
        # 使用无内容的虚构文件名，检查请求级拒绝不会升级为访客级封禁。
        blocked, action_id, request_id = visit(main, VISITOR, "/uploads/fixture.jsp")
        assert blocked == 403 and request_id and not action_id
        assert visit(main, VISITOR, "/uploads/guide.txt")[0] == 200
        events = observations(log)[5:]
        stream_watch.queue.initialize(root)
        for _ in range(2):
            rest = stream_watch.record_gate_decisions(root, events)
            assert all(row["status_code"] == 200 for row in rest)
        with stream_watch.queue.connect(root) as db:
            assert db.execute("SELECT case_id FROM investigations").fetchone()[0] == request_id
            assert db.execute("SELECT count(*) FROM notifications").fetchone()[0] == 1
        report["request_guard"] = {"status": blocked, "next_visit": 200, "notifications": 1}
        assert all(item["asset_id"] == SITE for item in executor.read_enforcement_records())
        return report


if __name__ == "__main__":
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("仅允许在断网容器内执行")
    print(json.dumps(exercise()))
