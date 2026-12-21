"""抓包关联只能沿用本案已查到的网络证据。验证 REST 与 MCP 共用的登记和校验。"""

from datetime import UTC, datetime

import pytest

from api import app, datasource
from mcp_server.server import seclog_query_logs

CASE = "INV-STREAM-" + "1" * 18
LOG = "LOG-20261221-5140"
DIGEST = "b" * 64
BASE = {
    "log_id": LOG, "timestamp": "2026-12-21T10:11:12Z", "trace_id": "STREAM-" + "a" * 24,
    "src_ip": "192.0.2.20", "dest_ip": "192.0.2.30", "log_source": "zeek_http",
    "asset_id": "web-prod-01", "capture_id": DIGEST,
}


@pytest.fixture
def source(monkeypatch):
    backend = datasource.ClickHouseLogSource()
    rows = [BASE]
    calls = []

    def query(q):
        calls.append(q)
        return datasource.LogQueryResult(items=rows, total=len(rows), data_source="clickhouse")

    monkeypatch.setattr(backend, "query", query)
    monkeypatch.setattr(app, "_log_source", lambda: backend)
    app.registry.clear()
    yield rows, calls
    app.registry.clear()


def test_mcp_followup_uses_only_registered_capture_and_inherits_time(client, source):
    rows, calls = source
    response = client.post("/tools/query_logs", json={
        "case_id": CASE, "log_source": "zeek_http", "time_start": "2026-12-21T10:00:00Z",
    })
    assert response.json()["items"][0]["capture_id"] == DIGEST
    rows[:] = [{**BASE, "log_id": "LOG-20261221-5141", "log_source": "zeek_conn"}]
    result = seclog_query_logs(case_id=CASE, log_source="zeek_conn", capture_log_id=LOG)
    assert result["items"][0]["log_source"] == "zeek_conn"
    linked = calls[-1]
    assert linked.capture_id == DIGEST and linked.capture_asset == BASE["asset_id"]
    assert linked.src_ip == BASE["src_ip"] and linked.dest_ip == BASE["dest_ip"]
    assert linked.start_time == datetime(2026, 12, 21, 10, tzinfo=UTC)
    assert linked.end_time == calls[0].end_time
    assert app.registry.known_log_ids(case_id=CASE) == {LOG, "LOG-20261221-5141"}
    for args in ({"case_id": "INV-STREAM-other"}, {"case_id": None}, {"src_ip": "192.0.2.44"},
                 {"dest_ip": "192.0.2.44"}, {"capture_log_id": "../file"}):
        denied = client.post("/tools/query_logs", json={"case_id": CASE, "capture_log_id": LOG, **args})
        assert denied.status_code == 422
    assert len(calls) == 2


@pytest.mark.parametrize("change", [
    {"capture_id": "d" * 64}, {"src_ip": "192.0.2.33"}, {"dest_ip": "192.0.2.55"},
    {"asset_id": "other"}, {"log_source": "nginx_access"},
])
def test_foreign_capture_results_are_rejected_before_registration(client, source, change):
    rows, _ = source
    client.post("/tools/query_logs", json={"case_id": CASE, "log_source": "zeek_http"}).raise_for_status()
    rows.append({**BASE, "log_id": "LOG-20261221-5141", **change})
    denied = client.post("/tools/query_logs", json={"case_id": CASE, "capture_log_id": LOG})
    assert denied.status_code == 503
    assert app.registry.known_log_ids(case_id=CASE) == {LOG}


def test_access_log_cannot_be_used_as_network_evidence(client, source):
    rows, calls = source
    rows[:] = [{**BASE, "log_source": "nginx_access"}]
    client.post("/tools/query_logs", json={"case_id": CASE, "log_source": "nginx_access"}).raise_for_status()
    assert client.post("/tools/query_logs", json={"case_id": CASE, "capture_log_id": LOG}).status_code == 422
    assert len(calls) == 1
