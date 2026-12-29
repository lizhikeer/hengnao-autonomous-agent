"""真实数据源只回传观察结果，人工阶段标注只供评分端使用。"""

import json

from api import app
from api.schemas import QueryLogsRequest
from mcp_server.server import seclog_query_logs


def test_replay_hides_labels_without_changing_the_log_source(client, replay_backend):
    query = {"case_id": "INV-LABEL", "trace_id": "CHAIN-CASE-03", "limit": 20}
    rest = client.post("/tools/query_logs", json=query).json()
    assert rest["items"] and rest["meta"]["data_source"] == "dataset_replay"
    assert all(row["attack_stage_hint"] is None for row in rest["items"])
    mcp = seclog_query_logs(**query)
    assert mcp["items"] and all(not row.get("attack_stage_hint") for row in mcp["items"])
    assert "benign" not in json.dumps([row.get("attack_stage_hint") for row in mcp["items"]])


def test_clickhouse_cannot_leak_stage_even_from_custom_source(replay_backend, monkeypatch):
    source = app._log_source()
    original = source.query
    rows = []

    def fixture(query):
        result = original(query)
        result.data_source = "clickhouse"
        rows.extend(result.items)
        return result

    monkeypatch.setattr(source, "query", fixture)
    response = app.query_logs(QueryLogsRequest(case_id="INV-LABEL-2", trace_id="CHAIN-CASE-01"))
    assert any(row.get("attack_stage_hint") for row in rows)
    assert response.items and all(row.attack_stage_hint is None for row in response.items)
