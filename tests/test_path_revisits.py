"""用离线访问记录核对敏感路径探测、后续回访、脱敏来源与可用于审核的证据。"""

import json
import secrets
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import (
    stream_evidence,
    stream_ingest,
    stream_investigation,
    stream_watch,
)
from src.ai_engine.investigation import InvestigationSession
from src.operations.web_evidence import revisit_supplement
from src.web_signals import path_revisits

BASE = datetime(2026, 12, 27, 1, tzinfo=UTC)
FIRST = "/demo/../../fixture/report-a"
SECOND = "/demo/../../fixture/report-b"
ENCODED = FIRST.replace(".", "%2e")


def access(i, path, status, *, seconds=None, source="192.0.2.4", port=443):
    text = {
        "remote_addr": source, "time_iso8601": (BASE + timedelta(seconds=i * 10 if seconds is None else seconds)).isoformat(),
        "server_port": str(port), "request": f"GET {path} HTTP/1.1", "status": status,
    }
    event = {"fields": {"asset_id": "web-prod-01", "asset_ip": "10.0.0.15"}, "message": json.dumps(text),
             "log": {"file": {"path": "/logs/access.log"}, "offset": i}}
    return {**stream_ingest.parse_event(event)["row"], "log_id": f"LOG-20261227-{7500 + i}"}


@pytest.fixture(autouse=True)
def configure(tmp_path, monkeypatch):
    key = tmp_path / "audit.key"
    key.write_bytes(secrets.token_bytes(32))
    monkeypatch.setenv("SECLOG_OBJECT_KEY", str(key))
    monkeypatch.setenv("SECLOG_PATH_LINK_SINCE", BASE.isoformat())
    monkeypatch.setenv("SECLOG_WEB_PORT_SINCE", (BASE - timedelta(days=1)).isoformat())


def sequence(**kwargs):
    return [access(0, "/.git/config", 404, **kwargs), access(1, ENCODED, 403, **kwargs),
            access(2, SECOND, 403, **kwargs), access(3, FIRST, 200, **kwargs)]


def review(rows, *, claim="Path_Traversal_Privilege_After_Scan", refs=None):
    ids = [r["log_id"] for r in rows]
    actor = rows[-1]["src_ip"]
    seed = {"asset_id": "web-prod-01", "src_ip": actor, "evidence_log_ids": ids}
    verdict = {"attack_type": claim, "is_malicious": True, "attacker_ip": actor, "victim_asset": seed["asset_id"],
               "evidence_log_ids": ids if refs is None else refs, "recommended_action": "none"}
    reason, stages = stream_evidence.review(verdict, rows)
    return seed, verdict, reason, stages


def test_revisit_is_ordered_and_does_not_count_denials_twice():
    rows = sequence()
    ids = [r["log_id"] for r in rows]
    group, = path_revisits(rows[::-1])
    assert group["probe_ids"] == ids[:3] and group["denied_id"] == ids[1] and group["followup_id"] == ids[-1]
    seed, _, gap, detail = review(rows)
    assert not gap and not detail["order_conflict"]
    before, after = detail["stages"]
    assert before["log_ids"] == ids[:3] and before["observation"] == "denied_path_revisited"
    assert after["log_ids"] == ids[3:] and after["observation"] == "response_only"
    assert not stream_investigation.scan_window(rows, seed)
    assert not stream_evidence._scan_refs(rows)
    job, = stream_watch.cases(rows)
    assert set(job[0]["evidence_log_ids"]) == set(ids)
    assert "回访" in job[0]["alert_summary"] and "report-a" not in job[0]["alert_summary"]
    session = InvestigationSession(case_id="review", tools={})
    session.logs, session.evidence_ids = rows[::-1], ids
    verdict = session.build_results()
    assert verdict.attack_type == "Path_Traversal_Privilege_After_Scan"
    assert "文件读取结果待核实" in verdict.attack_chain_summary and "文件访问审计" in verdict.unknown_items


@pytest.mark.parametrize("index,fields", [
    (0, {"uri_or_target": "/ordinary"}), (0, {"status_code": 200}), (0, {"action_or_method": "POST"}),
    (1, {"status_code": 400}), (1, {"user": "other"}), (1, {"session_id": "different"}),
    (1, {"dest_port": 80}), (2, {"dest_ip": "10.0.0.91"}), (2, {"asset_id": "other"}),
    (2, {"src_ip": "192.0.2.7"}), (2, {"user_agent": "different"}), (2, {"log_source": "zeek_http"}),
    (2, {"timestamp": (BASE + timedelta(seconds=10)).isoformat()}),
    (3, {"timestamp": (BASE + timedelta(seconds=301)).isoformat()}),
    (3, {"timestamp": (BASE + timedelta(seconds=20)).isoformat()}),
    (3, {"uri_or_target": "/another/../../fixture/report-a"}), (3, {"uri_or_target": "/ordinary"}),
    (3, {"action_or_method": "HEAD"}), (3, {"status_code": 403}), (3, {"status_code": 500}),
    (2, {"uri_or_target": FIRST}), (2, {"uri_or_target": "/another/../../fixture/report-a"}),
    (2, {"uri_or_target": "/app/section/../../style.css"}), (2, {"uri_or_target": "/view?next=" + SECOND}),
])
def test_normal_navigation_duplicates_and_mismatches_do_not_form_scan(index, fields):
    rows = sequence()
    rows[index].update(fields)
    assert not path_revisits(rows)
    assert "Scan" in review(rows)[3]["unsupported"]


def test_shared_and_masked_traffic_cannot_be_joined_without_matching_origin(monkeypatch):
    monkeypatch.setenv("SECLOG_SHARED_SOURCES", "192.0.2.4")
    assert not path_revisits(sequence())
    masked = sequence(source="8.8.8.8")
    assert path_revisits(masked) and "8.8.8.8" not in json.dumps(masked)
    other = sequence(source="8.8.8.9")
    assert masked[0]["src_ip"] == other[0]["src_ip"]
    for i in range(4):
        assert not path_revisits([r if i != j else other[j] for j, r in enumerate(masked)])
    assert not path_revisits([{**r, "trace_id": "untrusted"} for r in masked])
    monkeypatch.delenv("SECLOG_PATH_LINK_SINCE")
    assert not path_revisits(sequence(source="8.8.8.8"))


def test_replay_before_activation_and_next_utc_day(monkeypatch):
    a = access(4, FIRST, 403, source="8.8.8.8")
    assert a == access(4, FIRST, 403, source="8.8.8.8")
    b = access(4, FIRST, 403, source="8.8.8.8", seconds=86440)
    assert a["payload_summary"] != b["payload_summary"]
    old = access(4, FIRST, 403, source="8.8.8.8", seconds=-1)
    monkeypatch.delenv("SECLOG_PATH_LINK_SINCE")
    assert old == access(4, FIRST, 403, source="8.8.8.8", seconds=-1)


@pytest.mark.parametrize("change", [
    "intact", "different_path", "no_trigger", "missing_local", "missing_model", "authorized", "wrong_order", "masked",
])
def test_reversed_path_sequence_is_only_corrected_on_shared_evidence(change):
    rows = sequence(source="8.8.8.8" if change == "masked" else "192.0.2.4")
    seed, verdict, gap, timeline = review(rows, claim="Scan_After_Path_Traversal_Privilege")
    ids = [row["log_id"] for row in rows]
    signal = {"diagnosis": "Path_Traversal_Privilege_After_Scan", "log_ids": ids}
    if change == "different_path":
        rows[-1] = access(3, SECOND + "-other", 200)
    elif change == "no_trigger":
        seed["evidence_log_ids"] = ids[1:]
    elif change == "missing_local":
        signal["log_ids"] = ids[:-1]
    elif change == "missing_model":
        verdict["evidence_log_ids"] = ids[1:]
    elif change == "authorized":
        timeline["authorized_scan_ids"] = ids[:1]
    elif change == "wrong_order":
        signal["diagnosis"] = verdict["attack_type"]
    proof = stream_evidence.shared_web_chain(seed, verdict, timeline, signal, rows)
    assert proof == (ids if change == "intact" else [])
    if change == "intact":
        assert gap == "unconfirmed_scan" and timeline["order_conflict"]


@pytest.mark.parametrize("change", [
    "complete", "partial", "another_source", "not_triggered", "different_path", "block", "no_approval",
    "extra_citation", "unrelated_type", "account_conflict",
])
def test_unknown_source_keeps_only_fully_verified_local_revisit(change):
    rows = sequence()
    seed, verdict, _, _ = review(rows, claim="Path_Traversal_Privilege")
    ids = [r["log_id"] for r in rows]
    signal = {"diagnosis": "Path_Traversal_Privilege_After_Scan", "log_ids": ids}
    verdict.update(attacker_ip="unknown", requires_human_approval=True)
    if change == "partial":
        verdict["evidence_log_ids"] = ids[1:]
    if change == "another_source":
        verdict["attacker_ip"] = "192.0.2.55"
    if change == "not_triggered":
        seed["evidence_log_ids"] = ids[1:]
    if change == "different_path":
        rows[-1]["uri_or_target"] = SECOND + "-other"
    if change == "block":
        verdict["recommended_action"] = "block_ip"
    if change == "no_approval":
        verdict["requires_human_approval"] = False
    if change == "extra_citation":
        verdict["evidence_log_ids"] = ids + ["another"]
    if change == "unrelated_type":
        verdict["attack_type"] = "SQL_Injection"
    if change == "account_conflict":
        rows[1]["user"] = "other"
    original = verdict["attacker_ip"]
    proof = stream_evidence.local_web_source(seed, verdict, signal, rows, {seed["asset_id"]: rows[0]["dest_ip"]})
    assert proof == (sorted(ids) if change == "complete" else [])
    assert verdict["attacker_ip"] == original


def test_supplement_requires_entire_chain_and_original_references():
    rows = sequence()
    ids = [r["log_id"] for r in rows]
    seed, verdict, gap, detail = review(rows, claim="Path_Traversal_Privilege")
    assert not gap and detail["omitted"] == ["Scan"]
    supplement = stream_evidence.web_chain_supplement(seed, verdict, detail, rows)
    assert supplement["log_ids"] == ids and supplement["path_revisit"]["denied_id"] == ids[1]
    assert supplement["diagnosis"] == "Path_Traversal_Privilege_After_Scan"
    assert not revisit_supplement(seed, verdict, detail, rows + rows[:1])
    assert not revisit_supplement(seed, verdict, detail, [*rows[:3], {**rows[3], "status_code": 403}])
    for key in ids:
        refs = [k for k in ids if k != key]
        limited = {**verdict, "evidence_log_ids": refs}
        assert not revisit_supplement(seed, limited, detail, rows)
        assert review(rows, refs=refs)[2] == "unverified_chain"
    masked = sequence(source="8.8.8.8")
    seed, verdict, _, detail = review(masked, claim="Path_Traversal_Privilege")
    assert not stream_evidence.web_chain_supplement(seed, verdict, detail, masked)
