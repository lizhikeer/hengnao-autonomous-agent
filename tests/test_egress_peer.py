"""用合成连接记录验证外连聚合、同网段脱敏和连接层去重。"""

import json
import secrets
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import stream_ingest
from src.ai_engine.behavior_rules import (
    assess_outbound,
    originator_bytes,
    outbound_peer,
)
from src.detection.from_full_chain import to_normalized
from src.detection.full_chain_rules import detect_supplementary

BASE = datetime(2026, 12, 26, 15, tzinfo=UTC)
SITE = "web-prod-01"
HOST = "10.0.0.15"


@pytest.fixture(autouse=True)
def enable(tmp_path, monkeypatch):
    key = tmp_path / "key"
    key.write_bytes(secrets.token_bytes(32))
    monkeypatch.setenv("SECLOG_OBJECT_KEY", str(key))
    monkeypatch.setenv("SECLOG_EGRESS_LINK_SINCE", BASE.isoformat())


def sample(n, *, seconds=None, peer="8.8.8.11", session=None, port=8447, state="SF", http=False):
    stamp = BASE + timedelta(seconds=n * 60 if seconds is None else seconds)
    fields = {"ts": stamp.timestamp(), "id.orig_h": HOST, "id.resp_h": peer, "id.orig_p": 21000 + n,
              "id.resp_p": port, "uid": session or f"session{n}", "proto": "tcp"}
    if http:
        fields.update(method="GET", uri="/service", request_body_len=26, response_body_len=112, status_code=200)
    else:
        fields.update(conn_state=state, orig_bytes=200, resp_bytes=120, duration=260)
    event = {"fields": {"asset_id": SITE, "asset_ip": HOST}, "message": json.dumps(fields),
             "log": {"file": {"path": "/logs/http.log" if http else "/logs/conn.log"}, "offset": n}}
    row = stream_ingest.parse_event(event)["row"]
    return {**row, "log_id": f"LOG-20261226-{n:04d}"}


def identity(row):
    return outbound_peer(row["trace_id"], row["dest_ip"], row["log_source"], row["payload_summary"])


def beacons(rows):
    return [a for a in detect_supplementary([to_normalized(r) for r in rows]) if "beacon_pattern" in a.reason_codes]


@pytest.mark.parametrize("http", [False, True])
def test_aggregation_requires_a_single_peer_and_port(http):
    rows = [sample(i, http=http) for i in range(3)]
    assert all("8.8.8.11" not in json.dumps(r) and r["dest_ip"] == "8.8.8.0" for r in rows)
    assert len({identity(r) for r in rows}) == 1 and identity(rows[0])
    assert len(beacons(rows)) == 3
    group, = assess_outbound(rows)
    assert group.corroborated
    assert originator_bytes(rows[0]["log_source"], rows[0]["payload_summary"]) == (26 if http else 200)
    for other in (sample(2, peer="8.8.8.12", http=http), sample(2, port=8081, http=http),
                  sample(2, seconds=86400, http=http)):
        mixed = [*rows[:2], other]
        assert not beacons(mixed)
        assert not any(g.corroborated for g in assess_outbound(mixed))


def test_peer_tag_binds_asset_day_and_original_address_without_changing_replay():
    original = sample(1)
    assert identity(original) == identity(sample(1, http=True)) == identity(sample(1, port=8081))
    assert identity(original) != identity(sample(1, peer="8.8.8.12"))
    assert sample(1) == original
    other = {**original, "asset_id": "other", "payload_summary": ""}
    stream_ingest._bind_outbound_peer(other, "8.8.8.11", HOST)
    assert identity(other) != identity(original)
    assert not identity(sample(1, seconds=-1))
    assert not identity(sample(1, port=53))
    assert identity(sample(1, peer="2606:4700:4700::1111")) != identity(sample(1, peer="2606:4700:4700::2222"))


@pytest.mark.parametrize("mode", ["reused", "missing", "failed", "malformed", "duplicate_tag", "legacy"])
def test_bad_or_repeated_observations_cannot_confirm_a_channel(mode):
    rows = [sample(n, session="one" if mode == "reused" else None,
                   state="REJ" if mode == "failed" and n == 2 else "SF") for n in range(3)]
    for row in rows:
        payload = row["payload_summary"]
        if mode == "missing":
            row["payload_summary"] = payload.split(";peer_v1=")[0]
        if mode == "malformed":
            row["payload_summary"] += "oops"
        if mode == "duplicate_tag":
            row["payload_summary"] += ";peer_v1=" + identity(row)
        if mode == "legacy":
            row["trace_id"] = "STREAM-unknown"
    assert not any(g.corroborated for g in assess_outbound(rows))
    assert not beacons(rows)


def test_one_connection_and_two_http_records_are_not_three_connections():
    rows = [sample(1), sample(2, session="session1", http=True), sample(3, session="session1", http=True)]
    group, = assess_outbound(rows)
    assert not group.corroborated and group.signals["connections"] < 3
    assert not beacons(rows)


def test_a_single_request_on_another_service_cannot_inherit_corroboration():
    rows = [sample(n) for n in range(3)] + [sample(4, port=8080, http=True)]
    assert [(g.dest_port, g.corroborated) for g in assess_outbound(rows)] == [(8447, True), (8080, False)]
