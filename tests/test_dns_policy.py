"""用独立合成记录核对恒脑校验、审批入口、现场回读和记忆隔离。"""

from types import SimpleNamespace

import pytest

from scripts.ops import stream_watch as watch

CASE = "INV-STREAM-123456789012345678"
PEER = "192.0.2.93"
CLIENT = "192.0.2.92"
ASSET = "web-prod-01"


def row(n, source="zeek_dns", **changes):
    return {
        "log_id": f"LOG-20261226-{n:04d}", "timestamp": f"2026-12-26T04:00:{n:02}Z",
        "trace_id": f"STREAM-{n:024x}", "asset_id": ASSET, "src_ip": CLIENT, "dest_ip": PEER,
        "dest_port": 53, "action_or_method": "DNS", "log_source": source, "uri_or_target": "example.invalid",
        "payload_summary": "qtype=A;query=example.invalid;rcode=NOERROR", **changes,
    }


def register(client, monkeypatch, rows, case=CASE):
    from api import app, datasource

    backend = datasource.ClickHouseLogSource()
    monkeypatch.setattr(backend, "query", lambda _: datasource.LogQueryResult(
        items=rows, total=len(rows), data_source="clickhouse",
    ))
    monkeypatch.setattr(app, "_log_source", lambda: backend)
    result = client.post("/tools/query_logs", json={"case_id": case, "src_ip": CLIENT, "time_window": "30m"})
    assert result.status_code == 200, result.text
    return [item["log_id"] for item in result.json()["items"]]


def verdict(ids, **changes):
    return {
        "case_id": CASE, "is_malicious": True, "attack_type": "C2_Exfiltration", "risk_level": "HIGH",
        "victim_asset": ASSET, "attacker_ip": PEER, "recommended_action": "block_ip_short_term",
        "evidence_log_ids": ids, "requires_human_approval": True, "attack_chain_summary": "可疑通信。",
        "unknown_items": "核对终端进程。", **changes,
    }


def verify(client, answer):
    res = client.post("/tools/verify_results", json={"case_id": answer["case_id"], "results": answer})
    assert res.status_code == 200
    return res.json()


@pytest.mark.parametrize("target,kind,code", [
    (PEER, "zeek_dns", "dns_peer_only"), (PEER, "zeek_conn", "dns_peer_only"),
    (CLIENT, "zeek_dns", "dns_source_only"), ("::ffff:192.0.2.93", "zeek_conn", "dns_peer_only"),
])
def test_dns_policy_preserves_original_and_binds_correction_to_exact_evidence(client, monkeypatch, target, kind, code):
    ids = register(client, monkeypatch, [row(1, kind)])
    original = verdict(ids, attacker_ip=target, recommended_action="rate_limit", requires_human_approval=False)
    checked = verify(client, original)
    assert checked["verified"] and checked["triage"] == {**original, "recommended_action": "none",
                                                        "requires_human_approval": True}
    assert checked["dns_policy"] == {"reason": code, "original_action": "rate_limit",
                                     "original_requires_approval": False, "effective_action": "none"}
    assert verify(client, checked["triage"]) == checked
    changed = {**checked["triage"], "unknown_items": "新的结论"}
    assert "dns_policy" not in verify(client, changed)
    other = verify(client, {**original, "case_id": "INV-STREAM-" + "8" * 18})
    assert not other["verified"] and "dns_policy" not in other


@pytest.mark.parametrize("mode", ["legacy", "enforced", "simulation"])
def test_dns_never_creates_a_response_order(client, monkeypatch, mode):
    from api import app, response_http

    ids = register(client, monkeypatch, [row(1)])
    monkeypatch.setenv("SECLOG_RESPONSE_MODE", mode)
    monkeypatch.setenv("SECLOG_RESPONSE_AUTH_MODE", "off")
    monkeypatch.setattr(response_http, "_configured_tokens", lambda: ("isolated", {}))
    monkeypatch.setattr(app.response_executor, "evaluate_action", lambda *_a, **_kw: pytest.fail("不得交给执行器"))
    for action in ("rate_limit", "block_ip", "block_ip_short_term"):
        result = client.post("/tools/request_response", json={
            "case_id": CASE, "asset_id": ASSET, "target_ip": PEER, "action": action,
            "reason": "核对解析器保护", "evidence_log_ids": ids,
        }, headers={"Authorization": "Bearer isolated"})
        assert result.status_code == 200, result.text
        assert result.json()["status"] == ("BLOCKED_BY_POLICY" if mode == "simulation" else "blocked_by_policy")
        assert not result.json().get("approval_id") and not result.json()["executed"]


def test_legacy_without_asset_still_checks_the_evidence_owner(client, monkeypatch):
    ids = register(client, monkeypatch, [row(1)])
    monkeypatch.setenv("SECLOG_RESPONSE_MODE", "legacy")
    reply = client.post("/tools/request_response", json={
        "case_id": CASE, "target_ip": PEER, "action": "block_ip", "evidence_log_ids": ids,
        "reason": "未指定资产，核对日志归属",
    }).json()
    assert reply["status"] == "blocked_by_policy" and not reply["approval_id"]


def test_unrelated_dns_does_not_hide_direct_web_or_non_dns_outbound_evidence(client, monkeypatch):
    from api import response_http

    rows = [row(1), row(2, "nginx_access", dest_ip="10.0.0.15", dest_port=443),
            row(3, "zeek_conn", dest_port=443, dest_ip="192.0.2.99"),
            row(4, "zeek_conn", dest_port=443)]
    ids = register(client, monkeypatch, rows)
    for target in (CLIENT, "192.0.2.99"):
        original = verdict(ids, attacker_ip=target)
        assert verify(client, original)["triage"] == original
    # 同案已识别解析器角色时，额外连接不能自动解除保护。
    assert verify(client, verdict([ids[-1]]))["dns_policy"]["reason"] == "dns_peer_only"
    assert response_http.dns_restriction(response_http.registry.snapshot(case_id=CASE), "different", PEER, ids) is None


def test_public_workflow_and_worker_roundtrip(client, monkeypatch, tmp_path):
    import runpy
    import sys
    from pathlib import Path

    from api import review_console

    rows = [row(1), row(2, "zeek_conn")]
    original = verdict(register(client, monkeypatch, rows))
    monkeypatch.setitem(sys.modules, "runtime", SimpleNamespace(Args=object))
    platform = Path(__file__).resolve().parents[1] / "design/hengnao_workflows/platform_nodes"
    handler = runpy.run_path(str(platform / "v3_code_normalize_verify.py"))["handler"]
    monkeypatch.setitem(handler.__globals__, "_post_json", lambda route, body: client.post(route, json=body).json())
    seed = {"case_id": CASE, "asset_id": ASSET, "src_ip": CLIENT, "run_mode": "evaluation",
            "evidence_log_ids": original["evidence_log_ids"],
            "time_start": "2026-12-26T04:00:00Z", "time_end": "2026-12-26T04:02:00Z"}
    result = handler(SimpleNamespace(input=SimpleNamespace(seed=seed, input=original)))["result_key"]
    assert result["recommended_action"] == "none"
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(tmp_path / "investigations.sqlite3"))
    monkeypatch.setattr(watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": result})
    monkeypatch.setattr(watch.stream_response, "call_api", lambda name, body: client.post("/tools/" + name, json=body).json())
    monkeypatch.setattr(watch.stream_response, "submit", lambda *_: pytest.fail("禁止封禁"))
    monkeypatch.setattr(watch, "_candidate", lambda *_: pytest.fail("禁止写入候选案例"))
    watch.queue.initialize(tmp_path)
    record = watch._run(seed, rows, {}, tmp_path, None)
    watch._finish(tmp_path, CASE, record)
    assert record["error"] == "dns_peer_only" and record["disposition"] == {"status": "manual_only"}
    visible, = review_console.investigations(stream=True)
    assert visible["dns_policy"]["original_action"] == "block_ip_short_term"
    assert visible["recommendation"] == "none" and not visible["candidate"]
