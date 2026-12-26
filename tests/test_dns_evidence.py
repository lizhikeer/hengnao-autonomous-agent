"""验证 DNS 抓包过滤、应答脱敏和调查摘要。仅使用本地模拟帧与日志。"""

import json
import socket
import struct

import pytest

from scripts.log_cleaners.normalize_logs import parse_zeek_dns_line
from scripts.ops import import_capture, stream_ingest, verify_dns, verify_stream
from scripts.sample_env.pcap_capture import _ports

DNS = {
    "ts": 1797925686, "uid": "test-session", "id.orig_h": "10.0.0.15",
    "id.resp_h": "8.8.8.8", "id.orig_p": 54081, "id.resp_p": 53,
    "query": "site.test", "qtype_name": "A",
}


@pytest.mark.parametrize(("fields", "expected"), [
    ({"rcode_name": "NXDOMAIN"}, "rcode=NXDOMAIN;answer_count=0"),
    ({"rcode_name": "NOERROR", "answers": []}, "rcode=NOERROR;answer_count=0"),
    ({"rcode": 0, "answers": ["private", "another"]}, "rcode=0;answer_count=2"),
    ({"answer_count": 1}, "rcode=unknown;answer_count=1"),
])
def test_dns_summary(fields, expected):
    row = parse_zeek_dns_line(json.dumps({**DNS, **fields}), "trace", "web-prod-01")
    assert row["payload_summary"] == "qtype=A;query=site.test;" + expected
    assert row["attack_stage_hint"] is None


def test_malformed_dns_cannot_insert_extra_fields():
    def parse(**changes):
        return parse_zeek_dns_line(json.dumps({**DNS, **changes}), "trace", "web-prod-01")

    assert parse(answer_count=-1) is None
    assert parse(rcode_name="NOERROR;other") is None
    assert parse(qtype_name="A;other") is None
    assert "query=[redacted];" in parse(query="site.test;other")["payload_summary"]


def test_archive_and_direct_log_keep_only_answer_count(tmp_path):
    sample = tmp_path / "sample.pcap"
    sample.write_bytes(b"fixture")
    raw = json.dumps({**DNS, "qtype_name": "TXT", "answers": ["private"], "extra": "private"})

    def parser(source, output):
        (output / "dns.log").write_text(raw, encoding="utf-8")

    report = import_capture.publish(sample, tmp_path / "archive", tmp_path / "logs", parser=parser)
    with pytest.raises(ValueError, match="未登记"):
        list(verify_stream.capture_samples(tmp_path, asset="undefined"))
    event, = verify_stream.capture_samples(tmp_path, asset="web-prod-01")
    assert "private" not in event["message"]
    assert json.loads(event["message"])["answer_count"] == 1
    assert event["fields"] == {"asset_id": "web-prod-01", "asset_ip": DNS["id.orig_h"]}
    parsed = stream_ingest.parse_event(event)
    assert parsed["capture_id"] == report["pcap_sha256"]
    direct = stream_ingest.parse_event({**event, "message": raw})
    for result in (parsed, direct):
        assert result["row"]["uri_or_target"] == "8.8.8.0:53"
        assert result["row"]["payload_summary"] == "qtype=TXT;query=site.test;rcode=unknown;answer_count=1"
        assert "private" not in json.dumps(result)


def test_capture_mode_rejects_other_protocols_and_fragments():
    frame = bytearray(54)
    frame[12:14] = bytes.fromhex("0800")
    frame[14] = 0x45
    frame[23] = socket.IPPROTO_TCP
    struct.pack_into("!HH", frame, 34, 54081, 53)
    assert _ports(frame) == (54081, 53)
    assert _ports(frame, dns=True) is None
    frame[23] = socket.IPPROTO_UDP
    assert _ports(frame) is None
    assert _ports(frame[:42], dns=True) == (54081, 53)
    assert _ports(frame[:41], dns=True) is None
    frame[21] = 1
    assert _ports(frame, dns=True) is None


def test_exercise_requires_loopback_only(monkeypatch, tmp_path):
    monkeypatch.setattr(socket, "if_nameindex", lambda: [(1, "lo"), (2, "eth0")])
    with pytest.raises(RuntimeError, match="独立断网"):
        verify_dns.exercise(tmp_path / "test.pcap")
