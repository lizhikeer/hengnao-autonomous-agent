"""验证只读调查的等待时限与计时脱敏，分别记录客户端、HTTP 和恒脑错误。"""

import hashlib
import io
import json
import logging
import urllib.error

import pytest

from api import app
from scripts.ops import realtime_watch_trigger as watch

CONFIG = {"base_url": "https://service.invalid", "agent_id": "test", "app_key": "demo", "app_secret": "test"}


def test_timing_fields_do_not_log_input_or_output(client, caplog, monkeypatch):
    monkeypatch.setenv("SECLOG_TOOL_TIMINGS", "1")
    case = "INV-" + "1" * 16
    with caplog.at_level(logging.INFO, logger="uvicorn.error"):
        reply = client.post("/tools/get_context", json={
            "case_id": case, "user": "sensitive-user", "login_log_id": "LOG-20261119-1555",
        })
    assert reply.status_code == 422
    timing, = [r.getMessage() for r in caplog.records if r.getMessage().startswith("INVESTIGATION_TOOL ")]
    assert not any(k in timing for k in (case, "sensitive-user", "LOG-20261119-1555"))
    data = json.loads(timing.partition(" ")[2])
    assert data["case"] == hashlib.sha256(case.encode()).hexdigest()[:16]
    assert data["ms"] >= 0 and data["status"] == 422 and data["fields"] == ["user", "login_log_id"]
    assert data["live"] is False
    assert data["parameter_issue"] == "login_evidence"
    assert data["login_detail"] == "login_unregistered"


@pytest.mark.parametrize(("args", "issue"), [
    ({"log_source": "all"}, "missing_filter"),
    ({"time_start": "2026-12-26T10:10:00Z", "time_window": "1h", "log_source": "auth_log"}, "mixed_windows"),
    ({"time_end": "2026-12-26T10:10:00Z", "log_source": "auth_log"}, "missing_start"),
    ({"time_start": "bad_time", "log_source": "auth_log"}, "invalid_timestamp"),
    ({"time_start": "2026-12-26T10:10:00Z", "time_end": "2026-12-26T09:15:00Z", "src_ip": "192.0.2.6"}, "window_order"),
    ({"capture_log_id": "LOG-20261226-8844"}, "capture_missing"),
])
def test_parameter_diagnostics_never_log_input(client, caplog, monkeypatch, args, issue):
    monkeypatch.setenv("SECLOG_TOOL_TIMINGS", "1")
    case = "INV-" + "e" * 16
    with caplog.at_level(logging.INFO, logger="uvicorn.error"):
        response = client.post("/tools/query_logs", json={"case_id": case, **args})
    assert response.status_code == 422 and response.json()["code"] == "invalid_params"
    timing, = [r.getMessage() for r in caplog.records if r.getMessage().startswith("INVESTIGATION_TOOL ")]
    assert json.loads(timing.partition(" ")[2])["parameter_issue"] == issue
    assert all(value not in timing for value in (case, "bad_time", "2026-12-", "192.0.2.6", "LOG-20261226-8844"))


def test_failed_verify_is_distinct_from_an_http_failure(client, caplog, monkeypatch):
    monkeypatch.setenv("SECLOG_TOOL_TIMINGS", "1")
    with caplog.at_level(logging.INFO, logger="uvicorn.error"):
        reply = client.post("/tools/verify_results", json={"case_id": "fixture", "results": {"case_id": "other"}})
    assert reply.status_code == 200
    event, = [json.loads(r.getMessage().partition(" ")[2]) for r in caplog.records
              if r.getMessage().startswith("INVESTIGATION_TOOL ")]
    assert not event["verified"] and event["status"] == 200
    monkeypatch.delenv("SECLOG_TOOL_TIMINGS")
    caplog.clear()
    assert app.verify_results(app.VerifyResultsRequest(case_id="fixture", results={}))["verified"] is False
    assert all("INVESTIGATION_TOOL" not in item.getMessage() for item in caplog.records)


@pytest.mark.parametrize(("ids", "reason"), [
    (["LOG-20261220-0234"], "unregistered_citations"),
    (["LOG-20261220-0234"] * 2, "duplicate_citations"),
    ([], "no_citations"), ("invalid", "invalid_citations"),
])
def test_rejection_logs_reason_without_raw_case_or_evidence(client, caplog, monkeypatch, ids, reason):
    monkeypatch.setenv("SECLOG_TOOL_TIMINGS", "1")
    case = "INV-" + "4" * 16
    data = {"case_id": case, "evidence_log_ids": ids, "attack_chain_summary": "private-content"}
    with caplog.at_level(logging.INFO, logger="uvicorn.error"):
        response = client.post("/tools/verify_results", json={"case_id": case, "results": data})
    assert response.status_code == 200 and response.json()["verified"] is False
    event, = [json.loads(r.message.partition(" ")[2]) for r in caplog.records
              if r.message.startswith("INVESTIGATION_TOOL ")]
    assert event["verification_issue"] == reason
    assert all(s not in caplog.text for s in (case, "LOG-20261220-0234", "private-content"))


@pytest.mark.parametrize(("change", "issue"), [
    (None, "missing_is_malicious"),
    ({"is_malicious": "false"}, "type_is_malicious"),
    ({"requires_human_approval": "private-value"}, "type_requires_human_approval"),
    ({"risk_level": "private-value"}, "enum_risk_level"),
    ({"attack_type": "private-value"}, "invalid_attack_type"),
    ({"requires_human_approval": False}, "approval_required"),
    ({"private-key": "private-value"}, "extra_field"),
])
def test_rejected_result_explains_contract_without_logging_unknown_fields(client, caplog, monkeypatch, change, issue):
    monkeypatch.setenv("SECLOG_TOOL_TIMINGS", "1")
    case = "INV-" + "2" * 16
    ids = ["LOG-20261220-0250"]
    app.registry.register(ids, case_id=case)
    data = {"case_id": case, "is_malicious": False, "attack_type": "insufficient_evidence", "risk_level": "LOW",
            "attacker_ip": "192.0.2.78", "victim_asset": "web-prod-01", "evidence_log_ids": ids,
            "attack_chain_summary": "private-summary", "recommended_action": "none", "requires_human_approval": True,
            "unknown_items": "private-items"}
    if change is None:
        del data["is_malicious"]
    else:
        data.update(change)
    with caplog.at_level(logging.INFO, logger="uvicorn.error"):
        reply = client.post("/tools/verify_results", json={"case_id": case, "results": data})
    assert reply.status_code == 200 and not reply.json()["verified"]
    event, = [r.message for r in caplog.records if r.message.startswith("INVESTIGATION_TOOL ")]
    assert json.loads(event.partition(" ")[2])["verification_issue"] == issue
    assert all(value not in event for value in ("private-", case, ids[0], data["attacker_ip"]))


def test_workflow_rejection_is_not_a_network_timeout():
    body = json.dumps({"code": -504, "message": "代码执行失败，原始引用不属于本次查询 private"}).encode()
    result = watch.post_to_hengnao({"run_mode": "evaluation"}, CONFIG, opener=lambda *a, **kw: io.BytesIO(body))
    assert result == {"status": "failed", "error": "platform_rejected", "code": -504, "category": "evidence_scope"}
    assert watch._stream_results([b"data:" + body]) == {"code": -504, "category": "evidence_scope"}


def test_internal_service_failure_does_not_record_private_platform_text():
    body = json.dumps({"code": -504, "message": "内部服务调用失败，错误信息 private"}).encode()
    result = watch.post_to_hengnao({"run_mode": "evaluation"}, CONFIG, opener=lambda *a, **kw: io.BytesIO(body))
    assert result == {"status": "failed", "error": "platform_rejected", "code": -504, "category": "platform_internal"}
    assert watch._stream_results([b"data:" + body]) == {"code": -504, "category": "platform_internal"}


def test_balance_reason_requires_explicit_upstream_message_and_never_leaks_its_text():
    failure = {"code": -504, "message": "内部服务调用失败 upstream DeepSeek HTTP 402 Insufficient Balance private"}
    body = json.dumps(failure).encode()
    result = watch.post_to_hengnao({"run_mode": "evaluation"}, CONFIG, opener=lambda *a, **kw: io.BytesIO(body))
    assert result == {"status": "failed", "error": "platform_rejected", "code": -504, "category": "provider_balance"}
    assert watch._stream_results([b"data:" + body]) == {"code": -504, "category": "provider_balance"}
    for message in ("upstream DeepSeek insufficient", "HTTP 402", "Insufficient Balance", "upstream DeepSeek 502"):
        assert watch._platform_error({"message": message}) != "provider_balance"


@pytest.mark.parametrize(("exception", "label"), [
    (urllib.error.URLError(TimeoutError()), "TimeoutError"),
    (urllib.error.URLError("private text"), "URLError"),
    (urllib.error.HTTPError("https://service.invalid", 504, "gateway", {}, None), "http_error"),
    (None, "platform_rejected"),
])
def test_timeout_does_not_retry_or_disclose_upstream_response(exception, label):
    calls = []

    def opener(request, timeout):
        calls.append(timeout)
        if exception:
            raise exception
        return io.BytesIO(b'{"code":-504,"message":"private text"}')

    for mode in ("evaluation", "live"):
        result = watch.post_to_hengnao({"run_mode": mode}, CONFIG, opener=opener)
        assert result["error"] == label and "private text" not in str(result)
    assert calls == [240, 180]
