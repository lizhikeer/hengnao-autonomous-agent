"""只用离线日志校验脱敏前后的检测覆盖，不发送攻击请求。"""

import json

import pytest

from scripts.ops.stream_ingest import parse_event
from scripts.ops.verify_stream import samples
from src.detection.from_full_chain import to_normalized
from src.detection.full_chain_rules import detect_supplementary


def row(uri, body="", *, number=1):
    event = next(samples())
    event["message"] = json.dumps({
        "remote_addr": "192.0.2.24", "time_iso8601": "2026-12-21T10:00:00Z",
        "request": f"POST {uri} HTTP/1.1", "request_body": body, "status": 200,
    })
    return {**parse_event(event)["row"], "log_id": f"LOG-20261221-{number:04d}"}


@pytest.mark.parametrize(("uri", "body", "kind", "location"), [
    ("/search?q=information_schema&token=private", "", "SQL_Injection", "参数"),
    ("/comment", "text=document.cookie&secret=private", "XSS", "正文"),
    ("/file?name=..%2Fprivate", "", "Path_Traversal", "参数"),
    ("/upload", "file=%3C%3Fphp&tag=private", "Malicious_Upload", "正文"),
])
def test_masked_signal_still_triggers(uri, body, kind, location):
    parsed = row(uri, body)
    assert "private" not in json.dumps(parsed)
    assert parsed["uri_or_target"] == uri.split("?")[0]
    assert location in json.loads(parsed["payload_summary"])["web_v1"]
    alerts = detect_supplementary([to_normalized(parsed)])
    assert kind in {alert.attack_type for alert in alerts}


def test_object_enumeration_keeps_evidence_without_values():
    rows = [row(f"/api/orders?id={991000+i}&token=private", number=i) for i in range(5)]
    assert all("99100" not in r["payload_summary"] and "private" not in r["payload_summary"] for r in rows)
    alerts = detect_supplementary([to_normalized(r) for r in rows])
    hit, = [a for a in alerts if "idor_enumeration" in a.reason_codes]
    assert set(hit.related_event_ids) == {r["log_id"] for r in rows}
    repeats = detect_supplementary([to_normalized(rows[0])] * 5)
    assert not any("idor_enumeration" in a.reason_codes for a in repeats)


def test_combined_text_zeek_and_injected_metadata():
    event = next(samples())
    event["message"] = (
        '192.0.2.24 - - [21/Dec/2026:10:00:00 +0000] "GET /search?q=information_schema&token=private HTTP/1.1" 200 9 "-" "-"'
    )
    parsed = parse_event(event)["row"]
    event["log"]["file"]["path"] = "/logs/http.log"
    event["message"] = json.dumps({
        "ts": 1793181930, "id.orig_h": "192.0.2.24", "id.resp_h": "10.0.0.15",
        "method": "GET", "uri": "/search?q=information_schema&token=private",
    })
    other = parse_event(event)["row"]
    assert other["payload_summary"] == parsed["payload_summary"] and "private" not in json.dumps(other)
    assert row("/post", parsed["payload_summary"])["payload_summary"] is None
    forged = {**row("/post"), "trace_id": "CHAIN-FAKE", "payload_summary": parsed["payload_summary"]}
    assert not detect_supplementary([to_normalized(forged)])
