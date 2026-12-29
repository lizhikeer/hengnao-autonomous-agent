"""认证历史与账号授权分别返回，不能跨调查、账号或资产获取其他人的历史。"""

from unittest.mock import Mock

import pytest

from api import app, datasource
from mcp_server.server import seclog_get_context

CASE = "INV-STREAM-" + "d" * 18
LOGIN = "LOG-20261222-4911"
ASSET = "web-prod-01"
IP = "192.0.2.88"


@pytest.fixture
def history(monkeypatch):
    app.registry.clear()
    app.registry.register([LOGIN], case_id=CASE, query_params={"data_source": "clickhouse"},
                          facts={LOGIN: (ASSET, (IP,), "lab_reader")})
    source = datasource.ClickHouseLogSource()
    query = Mock(return_value={"source": "clickhouse", "log_id": LOGIN, "event_time": "2026-12-22T03:00:00+00:00",
                               "sample_days": 2, "successes": 7, "same_source_successes": 0, "hours_utc": [12]})
    monkeypatch.setattr(source, "login_history", query)
    monkeypatch.setattr(app, "_log_source", lambda: source)
    yield query
    app.registry.clear()


def test_context_uses_event_time_and_never_grants_access(client, history):
    query = {"case_id": CASE, "login_log_id": LOGIN}
    result = seclog_get_context(**query)
    rest = client.post("/tools/get_context", json={**query, "at_time": "2025-02-28T19:00:00Z"}).json()
    assert rest["login_history"] == result["login_history"] == history.return_value
    assert rest["asset_context"]["evaluated_at"] == result["login_history"]["event_time"]
    assert result["user_profile"] is None
    assert any("不足" in line for line in result["meta"]["notes"])
    assert app.registry.known_log_ids(case_id=CASE) == {LOGIN}
    assert seclog_get_context(user="lab_reader")["login_history"] is None
    assert history.call_count == 2


def test_other_cases_and_unbound_queries_do_not_reach_history(client, history):
    for changes in ({"case_id": "INV-STREAM-another"}, {"case_id": None}, {"login_log_id": "bad"},
                    {"user": "unknown"}, {"asset_id": "db-core-01"}):
        response = client.post("/tools/get_context", json={"case_id": CASE, "login_log_id": LOGIN, **changes})
        assert response.status_code == 422
    assert not history.called


def test_lookup_rejects_missing_fact_and_distinguishes_service_outage(client, history):
    query = {"case_id": CASE, "login_log_id": LOGIN}
    history.return_value = None
    assert client.post("/tools/get_context", json=query).status_code == 422
    history.side_effect = datasource.BackendUnavailable("clickhouse", "offline")
    assert client.post("/tools/get_context", json=query).status_code == 503


def test_no_rollup_if_current_record_has_changed(monkeypatch):
    source = datasource.ClickHouseLogSource()
    db = Mock()
    db.query.return_value.named_results.return_value = [{"src_ip": "192.0.2.10"}]
    monkeypatch.setattr(source, "_connect", lambda: db)
    anchor = Mock(log_id=LOGIN, asset_id=ASSET, addresses=(IP,), user="lab_reader")
    assert source.login_history(anchor) is None
    statement = db.query.call_args.args[0]
    assert "auth_log" in statement and "login_success" in statement
    assert LOGIN not in statement and "lab_reader" not in statement
    assert db.query.call_count == 1
