"""错误日志只提供服务侧事实。验证时间转换、脱敏和处置边界。"""

import json
from datetime import UTC, datetime

import pytest

from scripts import ingest_clickhouse as ch
from scripts.log_cleaners import normalize_logs as logs
from scripts.ops import stream_ingest, stream_response
from src.detection.from_full_chain import to_normalized


def event(line):
    return {
        "fields": {"asset_id": "web-prod-01", "asset_ip": "10.0.0.15", "error_offset": "+08:00"},
        "log": {"file": {"path": "/logs/error.log"}, "offset": 42},
        "message": line,
    }


@pytest.mark.parametrize(("message", "reason"), [
    ("upstream timed out", "upstream_timeout"), ("connect() failed", "connect_failed"),
    ("open() failed (2: No such file or directory)", "file_missing"),
    ("upstream prematurely closed connection", "upstream_closed"), ("Permission denied", "permission_denied"),
    ("unrecognized diagnostic details", "other"),
])
def test_normalization_is_redacted_and_consistent(message, reason):
    raw = (f'2026/12/22 15:30:21 [error] 126#126: *53 {message}, client: 192.0.2.88, '
           'server: secret-host, request: "GET /private-example?marker=private-sample HTTP/1.1"')
    filtered = f"2026/12/22 15:30:21|error|{reason}|192.0.2.88|GET"
    row = stream_ingest.parse_event(event(filtered))["row"]
    offline = logs.parse_nginx_error(raw, row["trace_id"], "web-prod-01", dest_ip="10.0.0.15", offset="+08:00")
    assert row == offline and row["timestamp"] == "2026-12-22T07:30:21Z"
    assert row["status_code"] is None and row["uri_or_target"] is None
    assert row["src_ip"] == "192.0.2.88" and row["action_or_method"] == "GET"
    assert row["payload_summary"] == "severity=error;reason=" + reason
    assert not any(word in json.dumps(offline) for word in ("private-", "secret-host", "marker="))
    row["log_id"] = "LOG-20261222-1987"
    item, issue = ch.validate_row(row, 1, "stream/test")
    assert issue is None and item["raw_log"] == ""
    assert to_normalized(row).result == "error"


def test_service_error_without_client_is_not_a_login_or_response():
    row = stream_ingest.parse_event(event("2026/12/22 15:30:21|crit|other|-|-"))["row"]
    assert row["src_ip"] is None and row["action_or_method"] == "service_error"
    assert row["attack_stage_hint"] == "unknown"


def test_error_alone_cannot_trigger_an_action(monkeypatch):
    row = stream_ingest.parse_event(event("2026/12/22 15:30:21|error|connect_failed|127.0.0.11|GET"))["row"]
    row["log_id"] = "LOG-20261222-9701"
    seed = {"case_id": "INV-STREAM-test", "src_ip": row["src_ip"], "asset_id": row["asset_id"],
            "evidence_log_ids": [row["log_id"]]}
    verdict = {**seed, "attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"],
               "recommended_action": "block_ip", "attack_type": "Scan", "is_malicious": True,
               "requires_human_approval": True}
    monkeypatch.setenv("SECLOG_STREAM_RESPONSE_ASSET", seed["asset_id"])
    assert stream_response.proposal(seed, verdict, [row], now=datetime.now(UTC)) == (None, "no_direct_evidence")


def test_error_is_queryable_but_cannot_bind_a_target(client, monkeypatch):
    from api import app, datasource, response_http
    from api.schemas import RequestResponseRequest

    row = stream_ingest.parse_event(event("2026/12/22 15:30:21|error|connect_failed|127.0.0.11|GET"))["row"]
    row["log_id"] = "LOG-20261222-9702"
    case = "INV-STREAM-" + "2" * 18
    backend = datasource.ClickHouseLogSource()
    monkeypatch.setattr(backend, "query", lambda _: datasource.LogQueryResult(items=[row], total=1, data_source="clickhouse"))
    monkeypatch.setattr(app, "_log_source", lambda: backend)
    result = client.post("/tools/query_logs", json={"case_id": case, "log_source": "nginx_error"})
    result.raise_for_status()
    assert result.json()["items"][0]["src_ip"] == row["src_ip"]
    order = RequestResponseRequest(case_id=case, action="rate_limit", asset_id=row["asset_id"],
                                   target_ip=row["src_ip"], evidence_log_ids=[row["log_id"]], reason="测试单条错误记录")
    assert response_http.bound_target(order) is None


@pytest.mark.parametrize("line", [
    "2026/12/22 15:30:21|error|file_missing|192.0.2.1|GET|private",
    "2026/12/22 15:30:21|error|private|192.0.2.1|GET",
    "2026/12/22 15:30:21|error|file_missing|private|GET",
    "2026/12/22 15:30:21|error|file_missing|192.0.2.1|private",
])
def test_rejects_unexpected_fields(line):
    rejected = json.loads(stream_ingest.parse_message(json.dumps(event(line))))
    assert rejected.get("error") == "invalid_record" and "private" not in str(rejected)
