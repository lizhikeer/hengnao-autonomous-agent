"""使用已归档的回环抓包，核对 REST 与 MCP 在同一进程中的取证范围。只写本次临时表。"""

from __future__ import annotations

import argparse
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from starlette.testclient import TestClient

from api import app, datasource, service
from scripts.ops import stream_ingest
from scripts.ops.verify_stream import capture_samples


def mcp(client, body):
    response = client.post("/investigation/", json={"jsonrpc": "2.0", "id": 1, **body},
                           headers={"Accept": "application/json, text/event-stream"})
    response.raise_for_status()
    event = next(line[5:].strip() for line in response.text.splitlines() if line.startswith("data:"))
    result = json.loads(event)["result"]
    return result.get("structuredContent", result)


def run(folder):
    if os.getenv("SECLOG_RESPONSE_MODE") != "legacy" or os.getenv("SECLOG_SMTP_ENABLED") != "0":
        raise RuntimeError("请在关闭处置和通知的独立测试进程中运行")
    events = [stream_ingest.parse_event(entry) for entry in capture_samples(folder)]
    digest, = {e["capture_id"] for e in events}
    source = datasource.ClickHouseLogSource()
    db = source._connect()
    table = "log_ai.capture_check_" + uuid4().hex

    def scoped(sql):
        if sql.count("log_ai.full_chain_logs") != 1:
            raise ValueError("查询表不符合隔离范围")
        return sql.replace("log_ai.full_chain_logs", table)

    def write_event(sql):
        return db.raw_query(scoped(sql)).decode()

    class Reader:
        def query(self, sql, **options):
            return db.query(scoped(sql), **options)

    db.command(f"CREATE TABLE {table} AS log_ai.full_chain_logs ENGINE=Memory")
    try:
        ids = {stream_ingest.store_event(event, write_event) for event in events}
        times = [datetime.fromisoformat(e["row"]["timestamp"]) for e in events]
        case = "INV-STREAM-" + uuid4().hex[:18]
        common = {"case_id": case, "time_start": (min(times) - timedelta(seconds=1)).isoformat(),
                  "time_end": (max(times) + timedelta(seconds=1)).isoformat()}
        with (
            patch.object(source, "_connect", return_value=Reader()),
            patch.object(app, "_log_source", return_value=source),
            TestClient(service.app, base_url="http://127.0.0.1:8000") as client,
        ):
            first = client.post("/tools/query_logs", json={**common, "log_source": "zeek_http"})
            first.raise_for_status()
            initial = first.json()["items"]
            follow = {"case_id": case, "capture_log_id": initial[0]["log_id"], "log_source": "zeek_conn"}
            mcp(client, {"method": "initialize", "params": {"protocolVersion": "2024-11-05",
                         "capabilities": {}, "clientInfo": {"name": "capture-check", "version": "1"}}})
            linked = mcp(client, {"method": "tools/call",
                                  "params": {"name": "seclog_query_logs", "arguments": follow}})["items"]
            other = "INV-STREAM-" + uuid4().hex[:18]
            denied = client.post("/tools/query_logs", json={**follow, "case_id": other})
            all_rows = [*initial, *linked]
            if (
                not linked or len(ids) != len(events) or {r["log_id"] for r in all_rows} != ids
                or not all(r["capture_id"] == digest and not r.get("attack_stage_hint") for r in all_rows)
                or any("source_file" in r or "raw_log" in r for r in all_rows)
                or denied.status_code != 422 or app.registry.known_log_ids(case_id=other)
                or app.registry.known_log_ids(case_id=case) != ids
            ):
                raise RuntimeError("抓包证据关联或调查隔离失败")
        return {
            "time": datetime.now(UTC).isoformat(), "capture_id": digest, "anchor": follow["capture_log_id"],
            "source": "clickhouse_memory_table", "rest_http": [r["log_id"] for r in initial],
            "mcp_connections": [r["log_id"] for r in linked], "registered": len(ids),
            "cross_case_status": denied.status_code, "cross_case_registered": 0,
        }
    finally:
        db.command(f"DROP TABLE {table} SYNC")
        db.close()


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    print(json.dumps(run(cli.parse_args().folder)))
