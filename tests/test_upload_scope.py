"""用合成访问记录核对上传归属、同名覆盖、脱敏和待复核边界。"""

import json
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import stream_evidence, stream_ingest, stream_watch
from scripts.ops.verify_upload_scope import check
from src.web_signals import upload_links, upload_pairs

START = datetime(2026, 12, 26, tzinfo=UTC)


def event(i, method, path, *, address="8.8.8.27", name="sample.jsp", **fields):
    record = {"time_iso8601": (START + timedelta(seconds=i)).isoformat(), "remote_addr": address,
              "request": f"{method} {path} HTTP/1.1", "status": 200, **fields}
    if method == "POST":
        record["request_body"] = f'filename="{name}"'
    raw = {"message": json.dumps(record), "fields": {"asset_id": "web-prod-01", "asset_ip": "10.0.0.15"},
           "log": {"file": {"path": "/logs/access.log"}, "offset": i}}
    parsed = stream_ingest.parse_event(raw)
    assert address not in json.dumps(parsed)
    return {**parsed["row"], "log_id": f"LOG-20261226-{i:04}"}


@pytest.fixture
def configured(monkeypatch, tmp_path):
    path = tmp_path / "origin"
    path.write_bytes(bytes(range(32)))
    monkeypatch.setenv("SECLOG_UPLOAD_KEY", str(path))
    monkeypatch.setenv("SECLOG_UPLOAD_SINCE", START.isoformat())
    return path


def test_parser_probe_includes_zeek_and_ipv6(configured):
    checks = check()
    assert checks["zeek_origin_and_bytes"] and checks["ipv6"] and checks["ipv6_other"]


def test_masked_source_requires_independent_matching_tags(configured):
    upload = event(1, "POST", "/submit")
    read = event(2, "GET", "/uploads/sample.jsp")
    foreign = event(3, "GET", "/uploads/sample.jsp", address="8.8.8.28")
    assert upload["src_ip"] == read["src_ip"] == foreign["src_ip"] == "8.8.8.0"
    assert "sample.jsp" not in upload["payload_summary"]
    assert upload == event(1, "POST", "/submit")
    assert list(upload_pairs([read, upload])) == [(upload, read)]
    assert not list(upload_pairs([upload, foreign]))
    assert next(upload_links([upload, foreign]))[2] == "upload_identity_conflict"
    other = event(4, "GET", "/uploads/other.jsp")
    assert other["payload_summary"] != read["payload_summary"] and not list(upload_links([upload, other]))
    assert not list(upload_pairs([upload, {**read, "dest_ip": "10.0.0.99"}]))
    assert not list(upload_pairs([{**upload, "user": "staff"}, {**read, "user": "other"}]))
    # 两次提交同一秒，不得靠读取顺序选择来源。
    other_upload = {**upload, "log_id": "LOG-20261226-0081"}
    assert not list(upload_pairs([upload, other_upload, read]))
    assert not list(upload_pairs([other_upload, upload, read]))


def test_cutover_preserves_historical_messages(configured, monkeypatch):
    monkeypatch.setenv("SECLOG_UPLOAD_SINCE", (START + timedelta(seconds=2)).isoformat())
    before = event(1, "POST", "/submit")
    after = event(2, "GET", "/uploads/sample.jsp")
    assert "上传来源摘要" not in before["payload_summary"]
    assert next(upload_links([before, after]))[2] == "upload_identity_unknown"
    monkeypatch.delenv("SECLOG_UPLOAD_KEY")
    assert event(1, "POST", "/submit") == before
    assert not list(upload_pairs([before, event(2, "GET", "/uploads/sample.jsp")]))


def test_configuration_rejected_before_consumption(tmp_path):
    path = tmp_path / "key"
    path.write_bytes(b"short")
    with pytest.raises(ValueError):
        stream_ingest._upload_config(path, START.isoformat())
    path.write_bytes(bytes(range(32)))
    with pytest.raises(ValueError):
        stream_ingest._upload_config(path, "2026-12-26")


@pytest.mark.parametrize("claim", ["Malicious_Upload", "none"])
def test_conflicting_triggers_preserved_even_when_model_cites_one_side(configured, monkeypatch, tmp_path, claim):
    upload = event(1, "POST", "/submit")
    read = event(2, "GET", "/uploads/sample.jsp", address="8.8.8.28")
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *args, **kwargs: [])
    (seed, rows), = stream_watch.cases([read], uploads=[upload])
    assert "来源归属未核实" in seed["alert_summary"]
    result = {"case_id": seed["case_id"], "victim_asset": seed["asset_id"], "attacker_ip": seed["src_ip"],
              "is_malicious": claim != "none", "attack_type": claim, "evidence_log_ids": [read["log_id"]],
              "risk_level": "LOW" if claim == "none" else "HIGH", "attack_chain_summary": "核对同名记录。",
              "recommended_action": "none" if claim == "none" else "block_ip", "requires_human_approval": claim != "none",
              "unknown_items": "需补查。"}
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": result})
    monkeypatch.setattr(stream_watch.stream_response, "call_api", lambda name, *_: {"verified": name == "verify_results"})
    monkeypatch.setattr(stream_watch.stream_response, "submit", lambda *_: pytest.fail("禁止提交处置"))
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: pytest.fail("禁止保存案例"))
    stream_watch.queue.initialize(tmp_path)
    record = stream_watch._run(seed, rows, {}, tmp_path, None)
    assert record["error"] == "upload_identity_conflict"
    assert not record["stage_review"]["upload_steps"] and record["disposition"]["status"] == "manual_only"


def test_upload_page_visit_does_not_establish_a_scan():
    def web(i, method, path):
        return {**event(i, method, path), "src_ip": "192.0.2.25"}

    entry, upload, read = web(1, "GET", "/submit"), web(2, "POST", "/submit"), web(3, "GET", "/uploads/sample.jsp")
    rows = [entry, upload, read]
    verdict = {"victim_asset": entry["asset_id"], "attacker_ip": entry["src_ip"], "is_malicious": True,
               "attack_type": "Malicious_Upload_After_Scan", "evidence_log_ids": [r["log_id"] for r in rows]}
    reason, review = stream_evidence.review(verdict, rows)
    assert reason == "unverified_chain" and review["unsupported"] == ["Scan"]
    assert review["upload_steps"] == [{"entry": entry["log_id"], "upload": upload["log_id"],
                                       "access": read["log_id"], "gap": None}]
    verdict["evidence_log_ids"] = verdict["evidence_log_ids"][1:]
    assert stream_evidence.stage_review(verdict, rows)["upload_steps"][0]["entry"] is None


def test_upload_links_order_by_instant_not_local_clock(configured):
    upload = event(1, "POST", "/submit")
    accessed = event(2, "GET", "/uploads/sample.jsp")
    upload["timestamp"] = "2026-12-26T08:00:01+08:00"
    assert list(upload_pairs([accessed, upload])) == [(upload, accessed)]
    assert not list(upload_pairs([upload, {**accessed, "timestamp": "2026-12-26T00:00:00Z"}]))
    assert not list(upload_pairs([upload, {**accessed, "timestamp": "2026-12-26T00:00:02"}]))
