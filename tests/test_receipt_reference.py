"""核对处置请求防重、执行落盘中断、回执身份与查单退避。仅使用临时台账。"""

import threading
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest

from operations import approval_ledger
from operations import response_executor as executor
from scripts.ops import stream_response


@pytest.fixture
def request_args(tmp_path, monkeypatch):
    monkeypatch.setenv("SECLOG_STATE_DIR", str(tmp_path / "ledger"))
    monkeypatch.delenv("SECLOG_RESPONSE_DB", raising=False)
    monkeypatch.delenv("SECLOG_OPA_BINARY", raising=False)
    return {
        "case_id": "INV-STREAM-" + uuid4().hex[:18], "asset_id": "web-prod-01",
        "target_ip": "127.0.0.4", "target_type": "web", "authenticated": True,
        "evidence_log_ids": ["LOG-20261221-9001"], "request_ref": uuid4().hex,
    }


@pytest.mark.parametrize("actions", [
    ("rate_limit", "rate_limit"), ("block_ip_short_term", "block_ip_short_term"),
    ("rate_limit", "block_ip_short_term"),
])
def test_concurrent_request_ref_creates_one_record_across_both_ledgers(request_args, actions):
    barrier = threading.Barrier(2)

    def submit(action):
        barrier.wait(timeout=3)
        return executor.evaluate_action(action, **request_args)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(submit, actions))
    assert [r["policy_reason"] for r in results].count("BLOCKED_BY_POLICY:duplicate_request") == 1
    assert len(executor.list_actions()) + len(executor.approval_history()) == 1
    with approval_ledger.transaction(executor.enforcement_log_path()) as db:
        item = approval_ledger.submission(db, request_args["request_ref"])
    assert item["case_id"] == request_args["case_id"]


def test_recover_execution_written_before_sqlite_commit(request_args, monkeypatch):
    def interrupted(*args, **kwargs):
        raise RuntimeError("simulated interruption")

    with monkeypatch.context() as scope:
        scope.setattr(approval_ledger, "track", interrupted)
        with pytest.raises(RuntimeError, match="simulated interruption"):
            executor.evaluate_action("rate_limit", **request_args)
    with approval_ledger.transaction(executor.enforcement_log_path()) as db:
        recovered = approval_ledger.submission(db, request_args["request_ref"])
    assert executor.evaluate_action("rate_limit", **request_args)["status"] == executor.BLOCKED
    single, = executor.list_actions()
    assert single["action_id"] == recovered["action_id"]
    assert len(executor.read_enforcement_records()) == 1


@pytest.mark.parametrize("changed", [
    {"asset_id": "another"}, {"target": "127.0.0.5"}, {"action": "block_ip"},
    {"case_id": "INV-STREAM-" + "a" * 18}, {"request_ref": "a" * 32},
    {"action_id": None}, {"status": "approval_required"},
])
def test_receipt_mismatch_cannot_confirm_or_resend(request_args, monkeypatch, changed):
    monkeypatch.setenv("SECLOG_RESPONSE_SUBMIT_TOKEN", "temporary-test")
    marker = {"status": "unknown", "request_ref": request_args["request_ref"], "action": "rate_limit"}
    record = {"case_id": request_args["case_id"], "disposition": marker,
              "input": {"src_ip": request_args["target_ip"], "asset_id": request_args["asset_id"]}}
    calls = []
    clock = [100.0]
    monkeypatch.setattr(stream_response.time, "time", lambda: clock[0])

    def lookup(tool, body, **kwargs):
        calls.append(tool)
        assert tool == "response_receipt" and body["request_ref"] == request_args["request_ref"]
        if len(calls) == 2:
            return {}
        valid = {**body, "action": "rate_limit", "action_id": "ACT-test", "status": "executed",
                 "asset_id": request_args["asset_id"], "target": request_args["target_ip"]}
        return {**valid, **changed} if len(calls) == 1 else valid

    monkeypatch.setattr(stream_response, "call_api", lookup)
    assert stream_response.refresh(record)
    assert marker["status"] == "unknown" and marker["lookup_conflict"] and not record.get("action")
    assert not stream_response.refresh(record) and len(calls) == 1
    clock[0] += 10
    assert stream_response.refresh(record) and marker["lookup_after"] == 130
    assert not stream_response.refresh(record) and len(calls) == 2
    clock[0] += 20
    assert stream_response.refresh(record) and record["action"]["recovered"]
    assert record["action"]["action_id"] == "ACT-test" and "lookup_conflict" not in record["disposition"]
