"""用 ClickHouse numbers 生成拥挤窗口，核对真实查询的筛选、截断和时间顺序。仅读取合成行。"""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta

from api.datasource import ClickHouseLogSource, LogQuery

# 最后五条为同来源的触发记录，另外三条故意跨资产、跨来源或超过时间上界。
FIXTURE = """(
    SELECT concat('LOG-20261226-',leftPad(toString(number),4,'0')) AS log_id,
           concat('STREAM-',leftPad(toString(number),24,'0')) AS trace_id,
           toDateTime64('2026-12-26 00:00:00',3,'UTC') + toIntervalSecond(number) AS timestamp,
           'nginx_access' AS log_source, 'stream/fixture' AS source_file,
           if(number=126,'192.0.2.77','192.0.2.42') AS src_ip, '10.0.0.15' AS dest_ip,
           if(number=125,'other','web-prod-01') AS asset_id,
           443 AS dest_port, 42001 AS src_port, '' AS user_name, '' AS session_id,
           'GET' AS action_or_method, concat('/fixture/',toString(number)) AS uri_or_target,
           '' AS payload_summary, if(number>=120,404,200) AS status_code,
           100 AS bytes_out, '' AS user_agent, '' AS attack_stage_hint
    FROM numbers(128)
)"""


def investigate(backend, base, expected):
    """调用真实只读路由和本地调查器。合成来源只在当前进程内生效，不发送处置请求。"""
    import tempfile
    from pathlib import Path
    from unittest.mock import patch
    from uuid import uuid4

    from api import app
    from scripts.ops import stream_investigation, stream_response

    rows = backend.query(replace(base, limit=200)).items
    calls = []

    def invoke(name, args):
        if name not in {"query_logs", "get_context", "search_knowledge", "verify_results"}:
            raise ValueError("仅限只读工具")
        request = {"query_logs": app.QueryLogsRequest, "get_context": app.GetContextRequest,
                   "search_knowledge": app.SearchKnowledgeRequest, "verify_results": app.VerifyResultsRequest}[name]
        result = getattr(app, name)(request(**args))
        if hasattr(result, "model_dump"):
            result = result.model_dump()
        if not isinstance(result, dict):
            raise TypeError("只读接口未返回有效记录")
        if name == "query_logs":
            calls.append({"total": result["meta"]["total"], "returned": len(result["items"]),
                          "triggers": len({r["log_id"] for r in result["items"]} & expected)})
        return result

    seed = {"case_id": "INV-STREAM-" + uuid4().hex[:18], "asset_id": base.scope_asset, "src_ip": base.scope_source,
            "time_start": base.start_time.isoformat(), "time_end": base.end_time.isoformat(), "run_mode": "evaluation",
            "evidence_log_ids": sorted(expected)}
    with tempfile.TemporaryDirectory() as tmp, patch.dict("os.environ", {"SECLOG_SCOPE_DATABASE": str(Path(tmp) / "db")}), \
            patch.object(app, "_log_source", return_value=backend), patch.object(stream_response, "call_api", invoke):
        review = stream_investigation.examine(seed, rows)
        if (review["diagnosis"] != "Scan" or not review["verified"] or review["failures"]
                or review["retrieval"] != "ok" or not expected <= set(review["evidence_log_ids"])
                or calls[0] != {"total": 125, "returned": 100, "triggers": 5}):
            raise ValueError((review["diagnosis"], review["failures"], review["retrieval"], calls))
        # 附加检查：同样的截断窗口不得用于先行限速。
        early = stream_investigation.examine(seed, rows, for_response=True)
        if "incomplete" not in early["failures"] or "proposal" in early:
            raise ValueError("证据不完整时错误放行")
    return {"diagnosis": review["diagnosis"], "verified": True, "first_page": calls[0],
            "early_action": False, "retrieval": review["retrieval"]}


def check(*, review=False):
    backend = ClickHouseLogSource()
    client = backend._connect()

    class Synthetic:
        def query(self, statement, **kwargs):
            source = "FROM log_ai.full_chain_logs"
            if statement.count(source) != 1 or not statement.startswith("SELECT "):
                raise ValueError("仅支持只读合成数据")
            return client.query(statement.replace(source, "FROM " + FIXTURE), **kwargs)

    backend._client = Synthetic()
    start = datetime(2026, 12, 26, tzinfo=UTC)
    end = start + timedelta(seconds=127)
    base = LogQuery(case_id="INV-STREAM-" + "1" * 18, scope_asset="web-prod-01", scope_source="192.0.2.42",
                    subject_only=True, scope_host="10.0.0.15", start_time=start, end_time=end, scope_end=end, limit=100)
    focus = tuple(f"LOG-20261226-{n:04d}" for n in range(120, 128))
    expected = set(focus[:5])
    report = []
    for limit in (1, 5, 50, 100, 200):
        query = replace(base, limit=limit)
        for priority in (False, True):
            if priority:
                query = replace(query, trigger_ids=focus)
            result = backend.query(query)
            keys = [r["log_id"] for r in result.items]
            found = len(set(keys) & expected)
            if (result.total != 125 or len(keys) != min(limit, 125) or keys != sorted(set(keys))
                    or set(keys).intersection(focus[5:]) or (priority and found != min(5, limit))):
                raise ValueError("触发编号、时间或范围核验失败")
            report.append({"limit": limit, "priority": priority, "returned": len(keys), "triggers": found})
    return {"pages": report, "review": investigate(backend, base, expected) if review else None}


if __name__ == "__main__":
    import argparse

    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--review", action="store_true")
    print(json.dumps(check(review=cli.parse_args().review)))
