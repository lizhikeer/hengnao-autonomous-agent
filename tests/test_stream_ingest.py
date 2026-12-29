"""检查三类原始日志适配、错误隔离和 ClickHouse 幂等回读。"""

import json
import re
from collections import Counter

import pytest

from scripts.ops import stream_ingest as stream
from scripts.ops import stream_watch
from scripts.ops.verify_stream import recorded, samples
from src.operations.web_evidence import login_posts


def test_samples():
    rows = [stream.parse_event(event)["row"] for event in samples()]
    counts = Counter(row["log_source"] for row in rows)
    assert {"nginx_access", "auth_log", "zeek_conn", "zeek_http"} <= counts.keys()
    assert all(set(row) == set(stream.logs.FIELD_ORDER) for row in rows)
    assert len({r["trace_id"] for r in rows}) == len(rows)


def login_events():
    stamp = "2026-12-26T05:00:00Z"
    base = {"@timestamp": stamp, "fields": {"asset_id": "web-prod-01", "asset_ip": "10.0.0.15"}}
    post = {
        **base, "log": {"file": {"path": "/logs/access.log"}, "offset": 20},
        "message": json.dumps({"time_iso8601": stamp, "remote_addr": "192.0.2.22", "remote_port": "41111",
                               "server_port": "443", "status": 200, "request": "POST /signin HTTP/1.1"}),
    }
    receipt = {
        **base, "log": {"file": {"path": "/logs/auth.log"}, "offset": 40},
        "message": (stamp + " web-prod-01 app[415]: auth_event=login_failure user=member src_ip=192.0.2.22 "
                    "src_port=41111 dest_port=443 uri=/signin result=fail"),
    }
    return post, receipt


def test_login_ports_match_server_records_without_guessing_account(monkeypatch):
    events = login_events()
    monkeypatch.delenv("SECLOG_WEB_PORT_SINCE", raising=False)
    previous = [stream.parse_event(r) for r in events]
    monkeypatch.setenv("SECLOG_WEB_PORT_SINCE", "2026-12-26T05:00:01Z")
    assert previous == [stream.parse_event(r) for r in events]
    monkeypatch.setenv("SECLOG_WEB_PORT_SINCE", "2026-12-26T05:00:00Z")
    post, receipt = [{**stream.parse_event(r)["row"], "log_id": f"L{i}"} for i, r in enumerate(events)]
    assert post["dest_port"] == receipt["dest_port"] == 443
    assert post["user"] is None and login_posts([post, receipt]) == {"L1": post}
    for change in ({"src_port": None}, {"src_port": 41112}, {"user": "other"}, {"dest_port": 8443},
                   {"dest_port": None}, {"src_ip": "192.0.2.44"}, {"src_port": True}):
        assert not login_posts([{**post, **change}, receipt])
    assert not login_posts([post, receipt, dict(post, log_id="another")])
    assert not login_posts([dict(r, src_ip="8.8.8.0") for r in (post, receipt)])


@pytest.mark.parametrize("port", [None, True, 0, 65536, -1, 443.0, "22:443", "443x", "00001"])
def test_service_port_cannot_come_from_request_or_invalid_field(monkeypatch, port):
    monkeypatch.setenv("SECLOG_WEB_PORT_SINCE", "2026-12-25T00:00:00Z")
    web, auth = login_events()
    data = json.loads(web["message"])
    data.update(request="POST /signin?server_port=443 HTTP/1.1", request_body="dest_port=443",
                server_port=port, http_host="example.test:443")
    web["message"] = json.dumps(data)
    auth["message"] = auth["message"].replace("dest_port=443", f"dest_port={port}")
    assert stream.parse_event(web)["row"]["dest_port"] is None
    assert stream.parse_event(auth)["row"]["dest_port"] is None


def test_duplicate_port_or_unzoned_activation_is_rejected(monkeypatch):
    monkeypatch.setenv("SECLOG_WEB_PORT_SINCE", "2026-12-25T00:00:00Z")
    web, auth = login_events()
    web["message"] = web["message"][:-1] + ', "server_port":"8443"}'
    auth["message"] += " dest_port=8443"
    assert stream.parse_event(web)["row"]["dest_port"] is None
    assert stream.parse_event(auth)["row"]["dest_port"] is None
    with pytest.raises(ValueError, match="时区"):
        stream._visit_start("2026-12-26T00:00:00")


def test_recorded_auth_audit():
    parsed = [json.loads(stream.parse_message(json.dumps(event))) for event in recorded()]
    assert not any("error" in item for item in parsed)
    useful = [r["row"] for r in parsed if "row" in r]
    auth = [r for r in useful if r["log_source"] == "auth_log"]
    assert sum(r["action_or_method"] == "login_success" for r in auth) == 41
    assert not any(r["action_or_method"] == "login_failure" for r in auth)
    assert len(auth) + sum(r.get("ignored") == "auth_session_auxiliary" for r in parsed) == 400
    assert {r["asset_id"] for r in useful if r["log_source"].startswith("zeek")} == {"unknown"}
    assert all(r["asset_id"] == "nas-host-01" for r in auth)
    assert not list(stream_watch.cases([r for r in useful if r["asset_id"] == "unknown"]))


def test_asset_id_must_match_registry():
    sample = next(samples())
    sample["fields"]["asset_id"] = "unregistered"
    assert stream.parse_event(sample)["row"]["asset_id"] == "unknown"
    sample["fields"]["asset_id"] = "nas-host-01"
    assert stream.parse_event(sample)["row"]["asset_id"] == "unknown"


def test_reject_unrelated_asset_and_mask_credentials():
    event = next(samples())
    data = {
        "time_iso8601": "2026-12-01T09:00:00Z", "remote_addr": "8.8.8.8",
        "request": "POST /login?token=private HTTP/1.1", "request_body": "password=private",
        "http_user_agent": "private", "status": 200,
    }
    event["message"] = json.dumps(data)
    parsed = stream.parse_message(json.dumps(event))
    assert "private" not in parsed and "8.8.8.8" not in parsed
    event["log"]["file"]["path"] = "/logs/dns.log"
    event["message"] = json.dumps({
        "ts": 1793181930, "id.orig_h": "10.0.0.25", "id.resp_h": "10.0.0.30",
        "query": "example.invalid", "qtype_name": "A",
    })
    assert "error" in json.loads(stream.parse_message(json.dumps(event)))
    event["fields"]["asset_ip"] = "10.0.0.25"
    assert stream.parse_event(event)["row"]["log_source"] == "zeek_dns"
    assert "private" not in stream.parse_message("private")


def test_consumer_retry_after_write_timeout():
    rows = []

    def query(sql):
        if sql.startswith("INSERT"):
            rows.append(json.loads(sql.split("\n", 1)[1]))
            raise TimeoutError
        name, value = re.search(r"WHERE (\w+)='([^']+)'", sql).groups()
        return "\n".join(json.dumps(r) for r in rows if r[name] == value)

    event = stream.parse_event(next(samples()))
    with pytest.raises(TimeoutError):
        stream.store_event(event, query)
    assert stream.store_event(event, query) == rows[0]["log_id"]
    assert len(rows) == 1
    rows[0]["status_code"] = 502
    with pytest.raises(ValueError, match="冲突"):
        stream.store_event(event, query)


def test_repeated_poll_binds_evidence_and_avoids_duplicate_runs(monkeypatch, tmp_path):
    monkeypatch.setattr(stream_watch, "ROOT", tmp_path)
    records = [
        {**stream.parse_event(event)["row"], "log_id": f"LOG-20261027-{i:04}"}
        for i, event in enumerate(samples(), 1)
    ]
    calls = []

    def submit(seed, config):
        assert seed["run_mode"] == "evaluation" and "trace_id" not in seed
        calls.append(seed["case_id"])
        return {"status": "sent", "result": {
            "case_id": seed["case_id"], "is_malicious": False, "attack_type": "insufficient_evidence",
            "risk_level": "LOW", "attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"],
            "evidence_log_ids": seed["evidence_log_ids"] if len(calls) > 1 else ["LOG-20261231-9999"],
            "attack_chain_summary": "待查", "recommended_action": "none",
            "requires_human_approval": True, "unknown_items": "缺少审计记录",
        }}

    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", submit)
    monkeypatch.setattr(stream_watch.stream_response, "call_api", lambda *_: {"verified": True})
    for _ in range(2):
        stream_watch.poll(lambda sql: "\n".join(map(json.dumps, records)), {}, tmp_path)
    assert len(calls) == len(set(calls)) > 1
    assert json.loads((tmp_path / (calls[0] + ".json")).read_text(encoding="utf-8"))["status"] == "needs_review"
    saved = json.loads((tmp_path / (calls[1] + ".json")).read_text(encoding="utf-8"))
    assert saved["status"] == "needs_review" and saved["result"]["attack_type"] == "insufficient_evidence"
    assert saved["error"] is None


def test_scanning_trigger_includes_full_window():
    event = next(samples())
    rows = []
    for n in range(5):
        event["message"] = (
            f'127.0.0.6 - - [21/Dec/2026:16:44:16 +0000] "GET /fictional/page-{n} HTTP/1.1" 404 9 "-" "-"'
        )
        rows.append({**stream.parse_event(event)["row"], "log_id": f"LOG-20261221-300{n}"})
    (seed, _), = stream_watch.cases(rows)
    assert len(seed["evidence_log_ids"]) == 5
    assert "5个不同路径" in seed["alert_summary"]


def test_legacy_import_cannot_replace_stream_evidence():
    from scripts import ingest_clickhouse as ingest

    calls = []

    def conflict(env, sql):
        calls.append(sql)
        return "LOG-20261222-0049\n"

    rows = [{"log_id": "LOG-20261222-0049"}, {"log_id": "LOG-20261222-0050"}]
    with pytest.raises(RuntimeError, match="流式证据冲突"):
        ingest.replace_batch({}, "log_ai.full_chain_logs", rows, query=conflict)
    assert len(calls) == 1 and calls[0].startswith("SELECT log_id")
    assert "startsWith(trace_id,'STREAM-')" in calls[0] and "startsWith(source_file,'stream/')" in calls[0]
    calls.clear()
    ingest.replace_batch({}, "log_ai.full_chain_logs", rows, query=lambda env, sql: calls.append(sql) or "")
    assert [sql.split()[0] for sql in calls] == ["SELECT", "ALTER", "INSERT"]
    assert "AND NOT (startsWith(trace_id,'STREAM-')" in calls[1]
