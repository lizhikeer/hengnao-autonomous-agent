"""验证应用审计的来源、跨资产隔离、独立研判和处置边界。"""

import json
import secrets
from datetime import UTC, datetime

import pytest

from scripts.ops import (
    investigation_order,
    object_audit,
    stream_evidence,
    stream_ingest,
    stream_recheck,
    stream_response,
    stream_watch,
)
from src.ai_engine.investigation import InvestigationSession
from src.web_signals import audit_fact


@pytest.fixture
def access(tmp_path, monkeypatch):
    key = secrets.token_bytes(32)
    path = tmp_path / "key"
    path.write_bytes(key)
    monkeypatch.setenv("SECLOG_OBJECT_KEY", str(path))
    monkeypatch.setenv("SECLOG_STREAM_RESPONSE_ASSET", "web-prod-01")

    def make(i=1, **changes):
        args = {
            "asset": "web-prod-01", "at": datetime.now(UTC), "resource": "order", "method": "POST",
            "status": 200, "source": "192.0.2.51", "actor": "test_customer", "owner": "other_owner",
            "object_id": "private-object", "request_id": f"private-request-{i}",
            "permission": "deny", "outcome": "completed", **changes,
        }
        event = {
            "log": {"file": {"path": "/logs/object-audit.log"}, "offset": i},
            "fields": {"asset_id": args["asset"], "asset_ip": "10.0.0.15", "object_audit": True},
            "message": object_audit.encode_access(key, **args),
        }
        parsed = stream_ingest.parse_event(event)
        row = {**parsed["row"], "log_id": f"LOG-20261222-{i:04d}"}
        return event, parsed, row

    return make


def investigate(rows):
    session = InvestigationSession(case_id="demo", tools={}, seed_asset_id="web-prod-01",
                                   seed_src_ip=rows[0]["src_ip"])
    session.logs = rows
    session.evidence_ids = [r["log_id"] for r in rows]
    return session.build_results().model_dump()


def test_signed_records_and_rotation(access, monkeypatch):
    event, parsed, row = access()
    assert not any(word in json.dumps(event) for word in ("private", "test_customer", "other_owner"))
    event["log"]["offset"] += 23
    assert stream_ingest.parse_event(event) == parsed
    assert audit_fact(row) == "denied_completed"
    assert not audit_fact({**row, "trace_id": "STREAM-" + "a" * 24})
    assert not audit_fact({**row, "asset_id": "other"})
    event["message"] = event["message"].replace("deny", "allow")
    assert "invalid_record" in stream_ingest.parse_message(json.dumps(event))
    event = access()[0]
    event["fields"]["asset_id"] = "unregistered"
    assert "invalid_record" in stream_ingest.parse_message(json.dumps(event))
    event = access()[0]
    event["fields"]["object_audit"] = False
    assert "invalid_record" in stream_ingest.parse_message(json.dumps(event))
    event = access()[0]
    event["log"]["file"]["path"] = "/logs/access.log"
    assert "invalid_record" in stream_ingest.parse_message(json.dumps(event))
    event = access()[0]
    monkeypatch.delenv("SECLOG_OBJECT_KEY")
    assert "invalid_record" in stream_ingest.parse_message(json.dumps(event))


def test_audit_is_queryable_but_cannot_authorize_network_actions(access, client, monkeypatch):
    from api import app, datasource, response_http
    from api.schemas import RequestResponseRequest

    row = access()[2]
    backend = datasource.ClickHouseLogSource()
    monkeypatch.setattr(backend, "query", lambda _: datasource.LogQueryResult(items=[row], total=1, data_source="clickhouse"))
    monkeypatch.setattr(app, "_log_source", lambda: backend)
    case = "INV-STREAM-" + "b" * 18
    result = client.post("/tools/query_logs", json={"case_id": case, "log_source": "nginx_access"})
    result.raise_for_status()
    assert audit_fact(result.json()["items"][0]) == "denied_completed"
    for action in ("block_ip_short_term", "block_ip", "rate_limit"):
        order = RequestResponseRequest(case_id=case, action=action, asset_id=row["asset_id"],
                                       target_ip=row["src_ip"], evidence_log_ids=[row["log_id"]], reason="测试审计记录的授权边界")
        assert response_http.bound_target(order) is None


def test_compact_audit_preserves_all_context_for_mixed_investigations(access):
    row = access()[2]
    original = stream_watch.watch.investigation_input({
        "case_id": "INV-STREAM-" + "3" * 18, "attacker_ip": row["src_ip"],
        "victim_asset": row["asset_id"], "evidence_log_ids": [row["log_id"]],
    }, [row])
    original["patrol"] = True
    seed = original.copy()
    stream_recheck.focus_audit(seed, [row])
    assert seed["dest_ip"] == row["dest_ip"] and seed["case_id"] == original["case_id"] and seed["patrol"]
    assert seed["evidence_log_ids"] == original["evidence_log_ids"]
    start, end = (datetime.fromisoformat(seed[k]) for k in ("time_start", "time_end"))
    assert (end - start).total_seconds() == 2
    for extra in ({"payload_summary": None}, {"dest_ip": "192.0.2.42"}):
        mixed = original.copy()
        stream_recheck.focus_audit(mixed, [row, {**access(2)[2], **extra}])
        assert mixed == original


@pytest.mark.parametrize(("changes", "fact", "diagnosis"), [
    ({}, "denied_completed", "Path_Traversal_Privilege"),
    ({"permission": "allow"}, "allowed_completed", "none"),
    ({"permission": "unknown"}, "audit_uncertain", "insufficient_evidence"),
    ({"outcome": "blocked", "status": 403}, "denied_blocked", "insufficient_evidence"),
    ({"outcome": "failed", "status": 500}, "audit_uncertain", "insufficient_evidence"),
    ({"outcome": "completed", "status": 403}, "audit_uncertain", "insufficient_evidence"),
])
def test_independent_authorization_verdict(access, changes, fact, diagnosis):
    _, _, row = access(**changes)
    result = investigate([row])
    assert result["attack_type"] == diagnosis and result["recommended_action"] == "none"
    reason, details = stream_evidence.review(result, [row])
    assert reason is None and details["object_audits"] == {row["log_id"]: fact}
    if fact == "denied_completed":
        assert details["stages"][0]["observation"] == fact
    forged = {**result, "attack_type": "Path_Traversal_Privilege", "is_malicious": True,
              "recommended_action": "block_ip", "requires_human_approval": True}
    assert stream_evidence.conflict(forged, [row]) in {"audit_mismatch", "audit_ip_action"}
    seed = stream_watch.watch.investigation_input(forged, [row])
    assert stream_response.proposal(seed, forged, [row], now=datetime.now(UTC))[0] is None


@pytest.mark.parametrize("mode", ["ok", "miss", "timeout", "omit", "block"])
def test_violation_survives_missing_or_conflicting_model(access, tmp_path, monkeypatch, mode):
    root = tmp_path / "cases"
    root.mkdir()
    stream_watch.queue.initialize(root)
    rows = [access(i, exercise=True)[2] for i in (1, 2)]
    (seed, _, lead), = investigation_order.rank(stream_watch.cases(rows), {})
    assert lead == "denied_completed" and "object_audit_v1" in seed["alert_summary"]
    result = {**investigate(rows), "case_id": seed["case_id"]}
    if mode == "miss":
        result.update(is_malicious=False, attack_type="none", requires_human_approval=False)
    if mode == "omit":
        result["evidence_log_ids"] = [rows[0]["log_id"]]
    if mode == "block":
        result.update(recommended_action="block_ip", requires_human_approval=True)
    receipt = {"status": "failed", "error": "TimeoutError"} if mode == "timeout" else {"status": "sent", "result": result}
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: receipt)
    monkeypatch.setattr(stream_watch, "_read_only_review", lambda *_: {})
    monkeypatch.setattr(stream_response, "call_api", lambda tool, *_: {"verified": tool == "verify_results"})
    monkeypatch.setattr(stream_response, "submit", lambda *_: pytest.fail("演练记录禁止处置"))
    record = stream_watch._run(seed, rows, {}, root, None)
    assert record["diagnosis"] == "Path_Traversal_Privilege"
    assert record["audit_violation_ids"] == sorted(r["log_id"] for r in rows)
    assert record.get("error") == {"timeout": "TimeoutError", "miss": "audit_missed", "omit": "audit_missed",
                                  "block": "audit_ip_action"}.get(mode)
    assert not record.get("candidate") and not record.get("action")
    assert record["status"] == "needs_review"
