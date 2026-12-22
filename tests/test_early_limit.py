"""验证先行限速的独立证据、授权时长、重复提交和故障恢复。"""

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from operations import opa_policy
from operations import response_executor as rx
from scripts.ops import patrol_queue as queue
from scripts.ops import stream_investigation as local
from scripts.ops import stream_response as response
from scripts.ops import stream_watch as stream


@pytest.fixture
def sample(tmp_path, monkeypatch):
    queue.initialize(tmp_path)
    monkeypatch.setenv("SECLOG_EARLY_RATE_LIMIT", "1")
    monkeypatch.setenv("SECLOG_STREAM_RESPONSE_ASSET", "web-prod-01")
    monkeypatch.setenv("SECLOG_STREAM_CONTROL_IP", "127.0.0.15")
    monkeypatch.setenv("SECLOG_RESPONSE_SUBMIT_TOKEN", "local-test")
    monkeypatch.setenv("SECLOG_STATE_DIR", str(tmp_path / "audit"))
    monkeypatch.delenv("SECLOG_RESPONSE_DB", raising=False)
    now = datetime.now(UTC)
    rows = [{
        "log_id": f"LOG-20261222-{n:04}", "src_ip": "127.0.0.18", "dest_ip": "10.0.0.15",
        "asset_id": "web-prod-01", "uri_or_target": f"/fictional/page-{n}", "status_code": 404,
        "action_or_method": "GET", "timestamp": now.isoformat(), "log_source": "nginx_access",
        "trace_id": f"STREAM-{n:024x}",
    } for n in range(5)]
    seed = {"case_id": "INV-STREAM-" + "a" * 18, "src_ip": rows[0]["src_ip"], "asset_id": "web-prod-01",
            "time_start": (now - timedelta(seconds=60)).isoformat(),
            "time_end": (now + timedelta(seconds=60)).isoformat(),
            "evidence_log_ids": [r["log_id"] for r in rows]}
    return seed, rows


def test_fresh_distinct_paths_required_and_controls_are_excluded(sample, monkeypatch):
    seed, rows = sample
    assert local.early_candidate(seed, rows)
    assert not local.early_candidate(seed, rows, now=datetime.now(UTC) + timedelta(seconds=31))
    assert not local.early_candidate(seed, [{**r, "uri_or_target": "/lost"} for r in rows])
    assert not local.early_candidate(seed, [*rows, {**rows[0], "status_code": 200}])
    for change in [{"asset_id": "other"}, {"patrol": True}, {"profile_deviations": ["new_source_ip"]}]:
        assert not local.early_candidate({**seed, **change}, rows)
    for ip in ("127.0.0.1", "127.0.0.15", "172.17.0.1", "192.0.2.4"):
        assert not local.early_candidate({**seed, "src_ip": ip}, [{**r, "src_ip": ip} for r in rows])
    monkeypatch.delenv("SECLOG_EARLY_RATE_LIMIT")
    assert not local.early_candidate(seed, rows)


def test_zeek_corroboration_does_not_inflate_or_disqualify_accesses(sample):
    seed, rows = sample
    twin = {**rows[2], "log_id": "LOG-20261222-0066", "log_source": "zeek_http"}
    seed["evidence_log_ids"].append(twin["log_id"])
    assert local.early_candidate(seed, [*rows, twin])
    assert not local.early_candidate(seed, [*rows[:4], twin])
    for change in [{"status_code": 200}, {"uri_or_target": "/other"}, {"src_ip": "127.0.0.19"},
                   {"timestamp": (datetime.now(UTC) - timedelta(seconds=8)).isoformat()}]:
        assert not local.early_candidate(seed, [*rows, {**twin, **change}])


def wire(monkeypatch, rows, maintenance=False):
    requests = []

    def call(tool, body, *, token=None):
        if tool == "query_logs":
            items = [r for r in rows if body["log_source"] in ("all", r["log_source"])]
            return {"meta": {"data_source": "clickhouse", "total": len(items)}, "items": items}
        if tool == "search_knowledge":
            return {"items": [{"card_id": "KB-TEST", "version": 1}],
                    "meta": {"retrieval_mode": "hybrid", "degraded": False, "total": 1}}
        if tool == "get_context":
            return {"meta": {"total": 1}, "asset_context": {
                "role": "web", "asset_id": "web-prod-01", "ip": "10.0.0.15", "whitelisted": False,
                "in_maintenance_window": maintenance,
            }}
        if tool == "verify_results":
            assert token is None
            return {"verified": True}
        if tool == "response_receipt":
            assert body["case_id"] == requests[0]["case_id"]
            return {"action": "rate_limit", "action_id": "ACT-1", "status": "revoked",
                    "target": rows[0]["src_ip"], "post_check": {"passed": True}}
        assert tool == "request_response" and body["provisional"] and token
        requests.append(body)
        return {"status": "executed", "executed": True, "action_id": "ACT-1"}

    monkeypatch.setattr(response, "call_api", call)
    return requests


def test_maintenance_keeps_local_review_read_only(sample, monkeypatch):
    seed, rows = sample
    requests = wire(monkeypatch, rows, maintenance=True)
    assert "proposal" not in local.examine(seed, rows, for_response=True)
    assert not requests


def test_late_network_rows_must_match_case_and_be_registered(sample, tmp_path, monkeypatch):
    seed, rows = sample
    monkeypatch.delenv("SECLOG_EARLY_RATE_LIMIT")
    extra = {**rows[0], "log_source": "zeek_http", "log_id": "LOG-20261222-0099"}
    answer = {"case_id": seed["case_id"], "is_malicious": True, "attack_type": "Scan", "risk_level": "LOW",
              "attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"],
              "evidence_log_ids": [*seed["evidence_log_ids"], extra["log_id"]],
              "attack_chain_summary": "网站与抓包记录一致。", "recommended_action": "none",
              "requires_human_approval": False, "unknown_items": "无。"}
    for change in ({"asset_id": "other"}, {"src_ip": "127.0.0.30"}, {"timestamp": "2021-01-01T00:00:00Z"}):
        assert not stream._supplement(seed, rows, answer, lambda _, change=change: json.dumps({**extra, **change}))
    def check_lookup(sql):
        assert "ingest_time >=" not in sql and "log_id IN ('LOG-20261222-0099')" in sql
        return json.dumps(extra)

    assert stream._supplement(seed, rows, answer, check_lookup) == [extra]
    assert stream.recent(lambda _: pytest.fail("格式错误的编号不能进入查询"), references=["bad"]) == []
    monkeypatch.setattr(stream.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": answer})
    monkeypatch.setattr(response, "call_api", lambda *_: {"verified": False})
    record = stream._run(seed, rows, {}, tmp_path, None, query=lambda _: json.dumps(extra))
    assert not record["registry_verified"] and not record["supplemental_ids"] and "candidate" not in record


@pytest.mark.parametrize("outcome", ["agree", "reject", "failed"])
def test_response_precedes_model_and_cannot_be_extended(sample, tmp_path, monkeypatch, outcome):
    seed, rows = sample
    requests = wire(monkeypatch, rows)

    def model(current, config):
        assert len(requests) == 1 and requests[0]["case_id"] != current["case_id"]
        if outcome == "failed":
            return {"status": "failed", "error": "TimeoutError"}
        return {"status": "sent", "result": {
            "case_id": current["case_id"], "is_malicious": True, "attack_type": "Scan",
            "risk_level": "MEDIUM", "attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"],
            "evidence_log_ids": seed["evidence_log_ids"], "attack_chain_summary": "已核对不同路径。",
            "recommended_action": "rate_limit" if outcome == "agree" else "block_ip",
            "requires_human_approval": outcome != "agree", "unknown_items": "无。",
        }}

    monkeypatch.setattr(stream.watch, "post_to_hengnao", model)
    monkeypatch.setattr(stream, "_candidate", lambda *_: "MEM-TEST")
    result = stream._run(seed, rows, {}, tmp_path, None)
    assert result["early_agreement"] == {"agree": True, "reject": False, "failed": None}[outcome]
    assert result["action"]["local_case_id"] == result["local_review"]["case_id"]
    assert result["registry_verified"] == (outcome != "failed")
    assert response.refresh(result) and result["disposition"]["status"] == "revoked"
    assert len(requests) == 1


def test_interrupted_model_does_not_lose_local_receipt(sample, tmp_path, monkeypatch):
    seed, rows = sample
    requests = wire(monkeypatch, rows)

    def interrupted(*_args):
        raise OSError("interrupted")

    monkeypatch.setattr(stream.watch, "post_to_hengnao", interrupted)
    with pytest.raises(OSError):
        stream._run(seed, rows, {}, tmp_path, None)
    stream.recover(tmp_path)
    stream.reconcile(tmp_path)
    result = json.loads((tmp_path / seed["case_id"] / "result.json").read_text(encoding="utf-8"))
    assert result["error"] == "interrupted"
    assert result["disposition"]["local_case_id"] == requests[0]["case_id"]
    assert result["disposition"]["status"] == "revoked"
    assert len(requests) == 1


def test_retry_reuses_existing_action(sample, tmp_path, monkeypatch):
    seed, rows = sample
    requests = wire(monkeypatch, rows)
    monkeypatch.setattr(stream.watch, "post_to_hengnao", lambda *_: {
        "status": "failed", "error": "platform_rejected", "code": -301,
    })
    first = stream._run(seed, rows, {}, tmp_path, None, can_defer=True)
    assert first["phase"] == "cooldown" and first["early"]["status"] == "executed"
    second = stream._run(seed, rows, {}, tmp_path, None, attempt=2)
    assert second["action"] == first["early"] and len(requests) == 1


def test_opa_bound_duration_and_overlap(sample, monkeypatch, tmp_path):
    seed, _ = sample
    decisions = []

    def permit(*args, **kwargs):
        decisions.append(json.loads(kwargs["input"]))
        return SimpleNamespace(stdout=b"true\n")

    monkeypatch.setattr(opa_policy.subprocess, "run", permit)
    monkeypatch.setenv("SECLOG_OPA_BINARY", str(tmp_path / "opa"))
    kwargs = {"target_type": "web", "target_ip": seed["src_ip"], "case_id": seed["case_id"],
              "evidence_log_ids": seed["evidence_log_ids"], "authenticated": True, "provisional": True}
    assert rx.evaluate_action("block_ip", **kwargs)["status"] == rx.BLOCKED
    assert rx.evaluate_action("rate_limit", **{**kwargs, "evidence_log_ids": ["a"]*5})["status"] == rx.BLOCKED
    first = rx.evaluate_action("rate_limit", **kwargs)
    assert first["status"] == rx.EXECUTED and decisions[-1]["duration_minutes"] == 2
    assert datetime.fromisoformat(first["expires_at"]) - datetime.fromisoformat(first["record"]["ts"]) == timedelta(minutes=2)
    assert rx.evaluate_action("rate_limit", **kwargs)["status"] == rx.BLOCKED
    assert len(rx.list_actions()) == 1
    monkeypatch.delenv("SECLOG_OPA_BINARY")
    assert rx.evaluate_action("rate_limit", **kwargs)["status"] == rx.BLOCKED


@pytest.mark.parametrize("scenario", ["valid", "duplicate", "maintenance", "mismatch", "stale", "unconfigured"])
def test_backend_rechecks_evidence_instead_of_trusting_client(sample, monkeypatch, scenario):
    from api import response_http
    from api.evidence_check import EvidenceRegistry
    from api.schemas import RequestResponseRequest

    seed, rows = sample
    registry = EvidenceRegistry()
    monkeypatch.setattr(response_http, "registry", registry)
    monkeypatch.setattr(response_http.asset_context, "get_asset_context", lambda *a, **kw: {
        "asset_id": seed["asset_id"], "ip": "10.0.0.15", "role": "web", "whitelisted": False,
        "in_maintenance_window": scenario == "maintenance",
    })
    if scenario == "duplicate":
        rows[0]["uri_or_target"] = rows[1]["uri_or_target"]
    if scenario == "mismatch":
        rows[0]["src_ip"] = "127.0.0.20"
    if scenario == "stale":
        rows[0]["timestamp"] = (datetime.now(UTC) - timedelta(minutes=2)).isoformat()
    if scenario == "unconfigured":
        monkeypatch.delenv("SECLOG_EARLY_RATE_LIMIT")
    registry.register(seed["evidence_log_ids"], case_id=seed["case_id"], query_params={"data_source": "clickhouse"},
                      facts={r["log_id"]: (r["asset_id"], (r["src_ip"], r["dest_ip"]), None) for r in rows},
                      web_misses={r["log_id"]: (r["timestamp"], r["uri_or_target"]) for r in rows})
    request = RequestResponseRequest(
        case_id=seed["case_id"], asset_id=seed["asset_id"], action="rate_limit", target_ip=seed["src_ip"],
        evidence_log_ids=seed["evidence_log_ids"], reason="核对演练访问记录", provisional=True,
    )
    assert bool(response_http.bound_target(request)) == (scenario == "valid")
