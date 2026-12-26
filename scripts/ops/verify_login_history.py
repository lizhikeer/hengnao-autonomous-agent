"""在独立 ClickHouse 内存表中验证已登记认证日志的历史补查，禁止触发登录、处置和通知。"""

from __future__ import annotations

import argparse
import json
import os
from datetime import UTC, datetime, timedelta
from unittest.mock import patch
from uuid import uuid4

from starlette.testclient import TestClient

from api import app, datasource, service
from scripts.ops.verify_capture_link import mcp
from scripts.ops.verify_profiles import fixture


def run():
    if os.getenv("SECLOG_RESPONSE_MODE") != "legacy" or os.getenv("SECLOG_SMTP_ENABLED") != "0":
        raise RuntimeError("请关闭测试进程的执行和通知")
    source = datasource.ClickHouseLogSource()
    db = source._connect()
    table = "log_ai.profile_check_" + uuid4().hex

    class Reader:
        def query(self, sql, **kwargs):
            if sql.count("log_ai.full_chain_logs") != 1:
                raise ValueError("查询范围不符")
            return db.query(sql.replace("log_ai.full_chain_logs", table), **kwargs)

    entries = fixture()
    first = entries[0]
    current = datetime.fromisoformat(first["timestamp"]).replace(tzinfo=UTC)
    # 增加一次此前失败、一次之后失败、一个同批补录的旧日期成功。都不能污染历史成功基线。
    for n, hours in enumerate((-1, 1, -24), 1):
        moment = current + timedelta(hours=hours)
        entries.append({
            **first, "timestamp": moment.strftime("%Y-%m-%d %H:%M:%S"),
            "action_or_method": "login_failure" if n < 3 else "login_success",
            "log_id": f"LOG-{moment:%Y%m%d}-{6800+n}", "trace_id": f"STREAM-{6800+n:024x}",
        })
    db.command(f"CREATE TABLE {table} AS log_ai.full_chain_logs ENGINE=Memory")
    try:
        db.raw_query(f"INSERT INTO {table} ({','.join(first)}) FORMAT JSONEachRow\n" +
                     "\n".join(json.dumps(row) for row in entries))
        with (
            patch.object(source, "_connect", return_value=Reader()),
            patch.object(app, "_log_source", return_value=source),
            TestClient(service.app, base_url="http://127.0.0.1:8000") as client,
        ):
            case = "INV-STREAM-" + uuid4().hex[:18]
            query = {"case_id": case, "login_log_id": first["log_id"]}
            response = client.post("/tools/query_logs", json={
                "case_id": case, "trace_id": first["trace_id"], "time_start": current.isoformat(),
            })
            response.raise_for_status()
            mcp(client, {"method": "initialize", "params": {"protocolVersion": "2024-11-05",
                         "capabilities": {}, "clientInfo": {"name": "login-history", "version": "1"}}})
            answer = mcp(client, {"method": "tools/call",
                                  "params": {"name": "seclog_get_context", "arguments": query}})
            history = answer["login_history"]
            denied = client.post("/tools/get_context", json={**query, "case_id": case + "x"})
            if (history["sample_days"] != 8 or history["successes"] != 8 or history["hours_utc"] != [12]
                    or history["same_source_successes"] or history["same_hour_successes"]
                    or history["failures_24h"] != 1 or answer["user_profile"] is not None
                    or denied.status_code != 422 or app.registry.known_log_ids(case_id=case) != {first["log_id"]}):
                raise RuntimeError("认证历史窗口、授权或证据范围错误")
        return {"time": datetime.now(UTC).isoformat(), "rows": len(entries), "source": "synthetic_login_logs",
                "history": history, "registered_logs": 1, "cross_case_status": denied.status_code}
    finally:
        db.command(f"DROP TABLE {table} SYNC")
        db.close()


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    print(json.dumps(run()))
