"""验证恒脑登录节点仅使用本案已登记的认证记录与独立回读结果。"""

import json
from types import SimpleNamespace

import pytest
from test_auth_trails import ASSET, cross_asset_batch

from design.hengnao_workflows.platform_nodes import v3_code_login_review as node
from scripts.ops import stream_watch
from src import investigation_scope


@pytest.fixture
def setup(tmp_path, monkeypatch, client):
    from api import app, datasource

    app.registry.clear()
    monkeypatch.setenv("SECLOG_SCOPE_DATABASE", str(tmp_path / "scopes.db"))
    monkeypatch.setattr(stream_watch.watch, "run_detection", lambda *a, **kw: [])
    rows = cross_asset_batch()
    (seed, records), = stream_watch.cases(rows)
    source = datasource.ClickHouseLogSource()
    monkeypatch.setattr(app, "_log_source", lambda: source)
    monkeypatch.setattr(source, "query", lambda _: datasource.LogQueryResult(
        items=records, total=len(records), data_source="clickhouse",
    ))
    request = {"case_id": seed["case_id"], "src_ip": seed["src_ip"], "log_source": "auth_log"}
    verdict = {
        "case_id": seed["case_id"], "attacker_ip": seed["src_ip"], "victim_asset": ASSET,
        "attack_type": "insufficient_evidence", "risk_level": "LOW", "is_malicious": False,
        "evidence_log_ids": seed["evidence_log_ids"], "recommended_action": "none",
        "requires_human_approval": True, "attack_chain_summary": "多个账号认证失败。", "unknown_items": "需核查。",
    }

    def verify(value):
        res = client.post("/tools/verify_results", json={"case_id": value["case_id"], "results": value})
        res.raise_for_status()
        return res.json()

    def read(case=seed["case_id"]):
        result = client.post("/tools/query_logs", json={**request, "case_id": case})
        result.raise_for_status()
        return result.json()["items"]

    def check():
        return stream_watch._recheck_network(seed, lambda _: "\n".join(map(json.dumps, rows)))

    monkeypatch.setattr(node, "_verify", verify)
    yield SimpleNamespace(seed=seed, verdict=verdict, read=read, check=check, verify=verify, rows=rows, records=records)
    app.registry.clear()


def test_only_registered_matched_failures_can_use_login_check(setup):
    investigation_scope.bind(setup.seed)
    assert not setup.verify(setup.verdict)["verified"]
    assert len(setup.read()) == 6
    assert "login_review" not in setup.verify(setup.verdict)
    assert setup.check()
    reply = setup.verify(setup.verdict)
    assert reply["triage"] == setup.verdict and reply["login_review"]["paired"] == 6
    serialized = json.dumps(reply["login_review"])
    assert not any(value in serialized for value in ("member-", "LOG-", "digest", "tags", "web-prod-01"))
    output = node.handler(SimpleNamespace(input=SimpleNamespace(triage=json.dumps(setup.verdict))))["result_key"]
    assert reply["login_triage"] == output
    assert set(output) == set(setup.verdict)
    assert output["requires_human_approval"] and all(output[k] == setup.verdict[k] for k in (
        "case_id", "victim_asset", "attacker_ip", "evidence_log_ids",
    ))
    assert setup.verify(output)["login_triage"] == output
    assert output["attack_type"] == "Brute_Force" and output["recommended_action"] == "none"
    assert output["requires_human_approval"] is True and output["evidence_log_ids"] == setup.verdict["evidence_log_ids"]
    assert setup.verdict["attack_type"] == "insufficient_evidence"


@pytest.mark.parametrize("mode", ["other_case", "partial", "other_source", "other_user", "other_port", "shift"])
def test_incomplete_or_mismatched_authentication_is_not_promoted(setup, mode):
    assert setup.check()
    verdict = setup.verdict.copy()
    if mode == "other_case":
        verdict["case_id"] = "INV-STREAM-" + "e" * 18
        investigation_scope.bind({**setup.seed, "case_id": verdict["case_id"]})
    if mode == "partial":
        verdict["evidence_log_ids"] = verdict["evidence_log_ids"][:5]
    if mode == "other_source":
        verdict["attacker_ip"] = "192.0.2.160"
    if mode == "other_user":
        setup.records[0]["user"] = "unrelated"
    if mode == "other_port":
        setup.records[0]["src_port"] += 3
    if mode == "shift":
        setup.records[0]["timestamp"] = setup.records[1]["timestamp"]
    setup.read(verdict["case_id"])
    reply = setup.verify(verdict)
    assert "login_review" not in reply and "login_triage" not in reply
    assert node.review(verdict) == verdict


def test_mismatched_second_receipt_is_rejected(setup, monkeypatch):
    assert setup.check()
    setup.read()
    first = setup.verify(setup.verdict)
    monkeypatch.setattr(node, "_verify", lambda value: first if value == setup.verdict else {"verified": False})
    with pytest.raises(ValueError, match="变化"):
        node.review(setup.verdict)


def test_unrelated_verdict_does_not_call_backend(setup, monkeypatch):
    monkeypatch.setattr(node, "_verify", lambda *_: pytest.fail("非登录调查不额外请求"))
    value = {**setup.verdict, "attack_type": "none", "requires_human_approval": False}
    assert node.review(value) == value


def test_stream_keeps_original_and_validated_review_separate(setup, tmp_path, monkeypatch):
    stream_watch.queue.initialize(tmp_path)
    investigation_scope.bind(setup.seed)
    setup.read()
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *a: {"status": "sent", "result": setup.verdict})

    def verify(tool, body):
        assert tool == "verify_results"
        return setup.verify(body["results"])

    monkeypatch.setattr(stream_watch.stream_response, "call_api", verify)
    monkeypatch.setattr(stream_watch.stream_response, "submit", lambda *_: pytest.fail("不允许处置"))
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: pytest.fail("不能将修订自动写入记忆"))
    item = stream_watch._run(setup.seed, setup.records, {}, tmp_path, None,
                             query=lambda _: "\n".join(map(json.dumps, setup.rows)))
    assert item["result"] == setup.verdict and item["result"]["attack_type"] == "insufficient_evidence"
    assert item["login_review"]["attack_type"] == "Brute_Force"
    assert item["network_review"]["receipt_verified"] is True and not item["network_review"]["aligned"]
    assert item["error"] == "network_review_only" and item["diagnosis_source"] == "network_review"
    assert item["status"] == "needs_review" and item["disposition"]["status"] == "manual_only"
    assert item["login_review"]["recommended_action"] == "none"


def test_read_failure_never_converts_weak_claim_to_positive(setup, monkeypatch):
    monkeypatch.setattr(stream_watch.stream_response, "call_api", lambda *_: {})
    assert stream_watch._review_login(setup.verdict, {"finding": "Brute_Force"}) is None


@pytest.mark.parametrize("change", [{"accounts": 2}, {"paired": 7}, {"case_id": "other"},
                                     {"checked": False}, {"read_only": False}, {"elapsed_seconds": 86401}])
def test_invalid_summary_cannot_replace_verified_triage(setup, monkeypatch, change):
    assert setup.check()
    setup.read()
    original = investigation_scope.login_receipt
    monkeypatch.setattr(investigation_scope, "login_receipt", lambda *a: {**original(*a), **change})
    result = setup.verify(setup.verdict)
    assert result["triage"] == setup.verdict and "login_triage" not in result


def test_verified_platform_conclusion_stays_read_only(setup, tmp_path, monkeypatch):
    assert setup.check()
    setup.read()
    original = setup.verify(setup.verdict)
    platform = original.get("login_triage", original["triage"])
    stream_watch.queue.initialize(tmp_path)
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": platform})
    monkeypatch.setattr(stream_watch.stream_response, "call_api", lambda name, body: setup.verify(body["results"]))
    monkeypatch.setattr(stream_watch.stream_response, "submit", lambda *_: pytest.fail("不得申请处置"))
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: pytest.fail("不得生成案例"))
    record = stream_watch._run(setup.seed, setup.records, {}, tmp_path, None,
                               query=lambda _: "\n".join(map(json.dumps, setup.rows)))
    assert record["diagnosis_source"] == "platform_login_review"
    assert record["registry_verified"] and record["network_review"]["receipt_verified"]
    assert record["diagnosis"] == "Brute_Force" and record["disposition"] == {"status": "manual_only"}


@pytest.mark.parametrize("mode", ["ready", "still_loading", "changed", "other", "incomplete"])
def test_login_review_reuses_only_the_original_verification(setup, monkeypatch, mode):
    assert setup.check()
    setup.read()
    initial = setup.verify(setup.verdict)
    calls = []

    def request(tool, body):
        assert tool == "verify_results"
        calls.append(body["results"]["attack_type"])
        reply = setup.verify(body["results"])
        if mode == "changed":
            reply["login_review"]["elapsed_seconds"] += 1
        return reply

    monkeypatch.setattr(stream_watch.stream_response, "call_api", request)
    if mode == "still_loading":
        initial.pop("login_review")
    elif mode == "other":
        initial["login_review"]["case_id"] = "other"
    elif mode == "incomplete":
        initial["triage"]["evidence_log_ids"].pop()
    result = stream_watch._review_login(setup.verdict, {"finding": "Brute_Force"}, verification=initial)
    if mode in {"other", "incomplete"}:
        assert not calls and result is None
    else:
        assert calls == (["insufficient_evidence", "Brute_Force"] if mode == "still_loading" else ["Brute_Force"])
        if mode == "changed":
            assert result is None
        else:
            assert result["attack_type"] == "Brute_Force" and result["recommended_action"] == "none"
    assert setup.verdict["attack_type"] == "insufficient_evidence"
