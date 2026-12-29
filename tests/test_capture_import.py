"""抓包引用、幂等登记和未完成网络日志隔离。测试不访问实际网络。"""

import hashlib
import json
from pathlib import Path

import pytest

from scripts.ops import import_capture as intake
from scripts.ops import stream_ingest


def write_fixture(source, output):
    row = {
        "ts": 1793181930, "uid": "unique-id", "id.orig_h": "192.0.2.75", "id.resp_h": "10.0.0.15",
        "method": "GET", "uri": "/help", "status_code": 200, "password": "private",
        "referrer": "not-for-collector", "user_agent": "sensitive",
    }
    (output / "http.log").write_text(json.dumps(row), encoding="utf-8")
    (output / "unrelated.log").write_text("private", encoding="utf-8")


def test_link_and_duplicate(tmp_path):
    sample = tmp_path / "sample.pcap"
    sample.write_bytes(b"synthetic")
    archive, logs = tmp_path / "archive", tmp_path / "logs"
    report = intake.publish(sample, archive, logs, parser=write_fixture)
    digest = hashlib.sha256(sample.read_bytes()).hexdigest()
    assert report["pcap_sha256"] == digest and set(report["logs"]) == {"http.log"}
    stored = logs / "pcap" / digest / "http.log"
    message = stored.read_text(encoding="utf-8")
    assert all(s not in message for s in ("private", "sensitive", "not-for-collector"))
    assert intake.publish(sample, archive, logs, parser=lambda *_: pytest.fail("duplicate")) == report
    parsed = stream_ingest.parse_event({
        "message": message, "log": {"file": {"path": str(stored)}, "offset": 0},
        "fields": {"asset_ip": "10.0.0.15", "asset_id": "web-prod-01"},
    })
    assert parsed["capture_id"] == digest
    with pytest.raises(ValueError, match="抓包引用"):
        stream_ingest.store_event({**parsed, "capture_id": "../capture"}, lambda _: pytest.fail("bad ref"))
    stored.write_text("changed", encoding="utf-8")
    with pytest.raises(ValueError, match="发生变化"):
        intake.publish(sample, archive, logs, parser=write_fixture)


def test_partial_output_never_reaches_collector(tmp_path):
    capture = tmp_path / "test.pcap"
    capture.write_bytes(b"input")
    logs = tmp_path / "logs"

    def broken(source: Path, out: Path):
        write_fixture(source, out)
        (out / "dns.log").write_text("{}", encoding="utf-8")

    with pytest.raises(ValueError, match="缺少"):
        intake.publish(capture, tmp_path / "archive", logs, parser=broken)
    assert not list(logs.rglob("*.log"))
    with pytest.raises(ValueError, match="目录之外"):
        intake.publish(capture, logs / "archive", logs, parser=broken)
