"""验证恒脑迟到回执只来自原请求。覆盖超时可见性、证据边界、重启恢复和先行处置。"""

import io
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest

from api import review_console
from scripts.ops import stream_recheck
from scripts.ops import stream_watch as watch


@pytest.fixture
def incident(tmp_path, monkeypatch):
    watch.queue.initialize(tmp_path)
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(tmp_path / "investigations.sqlite3"))
    monkeypatch.setenv("SECLOG_LATE_REVIEW", "1")
    monkeypatch.setenv("SECLOG_TIMEOUT_REVIEW", "1")
    monkeypatch.setattr(watch.watch, "INVESTIGATION_TIMEOUT_SECONDS", 0.15)
    monkeypatch.setattr(watch.watch, "LATE_RECEIVE_SECONDS", 5)
    monkeypatch.setattr(watch.stream_response, "submit", lambda *_a, **_kw: pytest.fail("迟到回执不得提交动作"))
    monkeypatch.setattr(watch, "_candidate", lambda *_: pytest.fail("迟到回执不得写入记忆"))
    monkeypatch.setattr(watch, "_read_only_review", lambda *_: {"verified": True, "diagnosis": "none"})
    monkeypatch.setattr(watch.stream_response, "call_api", lambda name, _: {"verified": name == "verify_results"})
    now = datetime.now(UTC)
    rows = [{"log_id": f"LOG-20261226-{i:04d}", "trace_id": f"STREAM-{i:024x}", "src_ip": "192.0.2.42",
             "dest_ip": "10.0.0.15", "timestamp": (now - timedelta(seconds=i)).isoformat(),
             "asset_id": "web-prod-01", "log_source": "nginx_access", "uri_or_target": f"/demo/{i}",
             "action_or_method": "GET", "status_code": 404} for i in range(1, 6)]
    case = "INV-STREAM-" + "c"*18
    seed = {"case_id": case, "asset_id": "web-prod-01", "src_ip": rows[0]["src_ip"], "run_mode": "evaluation",
            "time_start": (now - timedelta(minutes=1)).isoformat(), "time_end": now.isoformat(),
            "evidence_log_ids": [r["log_id"] for r in rows]}
    watch.queue.register(tmp_path, {"case_id": case, "source": seed["src_ip"], "diagnosis": "unknown"}, rows,
                         job={"phase": "running", "input": seed, "attempts": 1})
    verdict = {"case_id": case, "attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"],
               "evidence_log_ids": seed["evidence_log_ids"], "attack_type": "Scan", "is_malicious": True,
               "risk_level": "MEDIUM", "attack_chain_summary": "多路径访问失败。", "unknown_items": "待核实授权。",
               "recommended_action": "rate_limit", "requires_human_approval": False}
    return seed, rows, verdict


def _pending(root):
    with watch.queue.connect(root) as db:
        return stream_recheck._pending(db, time.time() + 90)


def test_live_progress_and_verified_original_never_trigger_second_request(incident, tmp_path, monkeypatch):
    seed, rows, verdict = incident
    calls = []
    release = threading.Event()

    def invoke(req, cfg, *, receive_late, send_by):
        assert receive_late and req["case_id"] == seed["case_id"] and send_by > time.monotonic()
        calls.append(req["case_id"])
        release.wait(5)
        return {"status": "sent", "result": verdict}

    monkeypatch.setattr(watch.watch, "post_to_hengnao", invoke)
    with ThreadPoolExecutor(1) as pool:
        pending = pool.submit(watch._run, seed, rows, {}, tmp_path, None, can_defer=True,
                              previous_review={"verified": True, "diagnosis": "Scan"})
        try:
            until = time.monotonic() + 3
            while time.monotonic() < until:
                active, = review_console.investigations(stream=True)
                if active["phase"] == "receiving_late":
                    break
                time.sleep(0.01)
            assert active["phase"] == "receiving_late" and active["stream_error"] == "TimeoutError"
            assert not _pending(tmp_path)
        finally:
            release.set()
        record = pending.result(timeout=4)
    watch._finish(tmp_path, seed["case_id"], record)
    assert calls == [seed["case_id"]] and not _pending(tmp_path)
    assert record["registry_verified"] is False and record["result"] is None
    assert record["error"] == "TimeoutError" and record["model_wait_seconds"] == 0.15
    assert record["disposition"] == {"status": "manual_only"}
    assert "candidate" not in record and "action" not in record
    visible, = review_console.investigations(stream=True)
    late = visible["late_review"]
    assert late["diagnosis"] == "Scan" and late["verified"] and late["status"] == "verified"
    assert late["case_id"] == seed["case_id"] and late["evidence_log_ids"] == seed["evidence_log_ids"]
    assert late["seconds"] >= 0.15
    assert not (tmp_path / seed["case_id"] / "hengnao.json").exists()


@pytest.mark.parametrize("mode", ["asset", "source", "actor", "case", "outside", "missing", "unregistered", "wrong_end"])
def test_late_receipt_must_match_current_evidence(incident, tmp_path, monkeypatch, mode):
    seed, rows, verdict = incident
    if mode == "asset":
        rows[0]["asset_id"] = "other"
    if mode == "source":
        rows[0]["src_ip"] = "192.0.2.81"
    if mode == "actor":
        verdict["attacker_ip"] = "192.0.2.81"
    if mode == "case":
        verdict["case_id"] = "other"
    if mode == "outside":
        rows[0]["timestamp"] = seed["time_end"]
    if mode == "wrong_end":
        seed["dest_ip"] = "192.0.2.61"
    if mode == "missing":
        verdict["evidence_log_ids"] = ["LOG-20261226-0099"]
    if mode == "unregistered":
        monkeypatch.setattr(watch.stream_response, "call_api", lambda *_: {"verified": False})
    monkeypatch.setattr(stream_recheck, "receive", lambda *_: ({"status": "sent", "result": verdict}, 1, True))
    record = watch._run(seed, rows, {}, tmp_path, None, can_defer=True)
    watch._finish(tmp_path, seed["case_id"], record)
    assert record["error"] == "TimeoutError" and len(_pending(tmp_path)) == 1
    assert not record["late_review"]["verified"] and record["late_review"]["diagnosis"] is None
    assert not record["late_review"]["evidence_log_ids"]
    assert not (tmp_path / seed["case_id"] / "late_hengnao.json").exists()


@pytest.mark.parametrize("mode", ["context", "other_endpoint", "subject_only", "audit", "wrong_peer", "unregistered"])
def test_late_control_is_never_an_attack_stage(incident, tmp_path, monkeypatch, mode):
    seed, rows, verdict = incident
    extra = {**rows[0], "log_id": "LOG-20261226-0012", "src_ip": "192.0.2.55"}
    if mode == "other_endpoint":
        extra["dest_ip"] = "10.0.0.83"
    if mode == "subject_only":
        seed["subject_only"] = True
    if mode == "audit":
        extra["payload_summary"] = '{"object_audit_v1":{}}'
    if mode == "wrong_peer":
        extra.update(log_source="zeek_conn", src_ip=rows[0]["dest_ip"], dest_ip="192.0.2.77")
        verdict.update(attack_type="C2_Exfiltration", attacker_ip=extra["dest_ip"])
    if mode == "unregistered":
        monkeypatch.setattr(watch.stream_response, "call_api", lambda *_: {"verified": False})
    verdict["evidence_log_ids"] = [*seed["evidence_log_ids"], extra["log_id"]]
    monkeypatch.setattr(stream_recheck, "receive", lambda *_: ({"status": "sent", "result": verdict}, 1, True))
    record = watch._run(seed, [*rows, extra], {}, tmp_path, None, can_defer=True)
    late = record["late_review"]
    assert late["verified"] == (mode == "context")
    if mode == "context":
        assert late["diagnosis"] == "Scan" and late["context_ids"] == [extra["log_id"]]
        assert late["evidence_log_ids"] == seed["evidence_log_ids"]
        assert extra["log_id"] not in record["stage_review"]["stages"][0]["log_ids"]
    else:
        assert not late["context_ids"] and not late["evidence_log_ids"]


def test_hard_deadline_abandons_slow_connection_without_late_side_effects(incident, tmp_path, monkeypatch):
    seed, rows, verdict = incident
    released, finished = threading.Event(), threading.Event()

    def delayed(*args, **kwargs):
        released.wait(4)
        finished.set()
        return {"status": "sent", "result": verdict}

    monkeypatch.setattr(watch.watch, "LATE_RECEIVE_SECONDS", 0.05)
    monkeypatch.setattr(watch.watch, "post_to_hengnao", delayed)
    try:
        record = watch._run(seed, rows, {}, tmp_path, None, can_defer=True)
        watch._finish(tmp_path, seed["case_id"], record)
        assert record["late_review"]["error"] == "late_expired" and not finished.is_set()
    finally:
        released.set()
    assert finished.wait(2)
    assert not (tmp_path / seed["case_id"] / "late_hengnao.json").exists()
    assert len(_pending(tmp_path)) == 1


def test_late_rejection_does_not_reenter_cooldown(incident, tmp_path, monkeypatch):
    seed, rows, _ = incident
    failure = {"status": "failed", "error": "platform_rejected", "code": -301}
    monkeypatch.setattr(stream_recheck, "receive", lambda *_: (failure, 1.3, True))
    result = watch._run(seed, rows, {}, tmp_path, None, can_defer=True)
    assert "retry_at" not in result and result["late_review"]["error"] == "platform_rejected"


def test_fast_response_keeps_original_flow_and_timeout_setting(incident, tmp_path, monkeypatch):
    seed, rows, verdict = incident
    captured = []
    monkeypatch.setattr(watch.watch, "INVESTIGATION_TIMEOUT_SECONDS", 240)

    def immediate(request, cfg, *, receive_late, send_by):
        captured.append((receive_late, send_by, time.monotonic()))
        return {"status": "sent", "result": verdict}

    monkeypatch.setattr(watch.watch, "post_to_hengnao", immediate)
    monkeypatch.setattr(watch.stream_response, "submit", lambda *_: {"status": "fixture"})
    monkeypatch.setattr(watch, "_candidate", lambda *_: "pending")
    before = time.monotonic()
    result = watch._run(seed, rows, {}, tmp_path, None, can_defer=True)
    # 接收线程会捕获异常。回到主线程比较绝对截止时间，避免同一时钟刻度相减的浮点误差。
    (receive_late, send_by, observed), = captured
    assert receive_late is True and "late_review" not in result
    assert observed < send_by and before + 240 <= send_by <= observed + 240
    assert result["registry_verified"] and result["candidate"] == "pending"
    assert result["diagnosis"] == "Scan" and result["disposition"]["status"] == "fixture"


def test_late_verdict_cannot_restore_a_revoked_early_action(incident, tmp_path, monkeypatch):
    seed, rows, verdict = incident
    early = {"status": "executed", "action_id": "ACT-early", "local_case_id": "local", "action": "rate_limit"}
    monkeypatch.setattr(watch, "_early_check", lambda *_: ({"verified": True}, early))
    monkeypatch.setattr(stream_recheck, "receive", lambda *_: ({"status": "sent", "result": verdict}, 1, True))
    result = watch._run(seed, rows, {}, tmp_path, None, can_defer=True)
    revoked = {**early, "status": "revoked"}
    with watch.queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET result=json_set(result,'$.early',json(?))", (json.dumps(revoked),))
    watch._finish(tmp_path, seed["case_id"], result)
    assert result["disposition"] == result["action"] == revoked and not _pending(tmp_path)
    assert result["late_review"]["verified"] and not result["registry_verified"]


def test_conflicting_late_result_is_only_audited(incident, tmp_path, monkeypatch):
    seed, rows, verdict = incident
    verdict["attack_type"] = "SQL_Injection"
    monkeypatch.setattr(stream_recheck, "receive", lambda *_: ({"status": "sent", "result": verdict}, 1, True))
    result = watch._run(seed, rows, {}, tmp_path, None, can_defer=True)
    watch._finish(tmp_path, seed["case_id"], result)
    late = result["late_review"]
    assert late["verified"] and late["status"] == "manual_only" and not late["diagnosis"]
    assert late["error"] == "unconfirmed_web_signal" and not _pending(tmp_path)
    assert "correction_digest" not in result and not (tmp_path / seed["case_id"] / "pending").exists()


def test_restart_preserves_original_timeout_and_no_duplicate_transition(incident, tmp_path):
    with watch.queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET result=json_set(result,'$.phase','receiving_late','$.model_wait_seconds',240)")
    watch.recover(tmp_path)
    watch.recover(tmp_path)
    visible, = review_console.investigations(stream=True)
    assert visible["late_review"]["error"] == "interrupted" and visible["stream_error"] == "TimeoutError"
    assert visible["model_wait_seconds"] == 240 and len(_pending(tmp_path)) == 1
    assert not watch.queue.active(tmp_path)


def test_late_transport_can_only_extend_one_read_only_call(incident):
    seed, _, verdict = incident
    cfg = {"base_url": "https://service.invalid", "app_key": "demo", "app_secret": "test", "agent_id": "id"}
    calls = []

    def opener(req, timeout):
        calls.append(timeout)
        body = json.loads(req.data)
        assert "receive_late" not in body["inputs"]["input"]
        return io.BytesIO(json.dumps({"code": 0, "data": {"results": verdict}}).encode())

    reply = watch.watch.post_to_hengnao(seed, cfg, receive_late=True, opener=opener)
    assert reply["result"] == verdict and calls == [5.15]
    for change in ({"run_mode": "live"}, {"case_id": "random"}):
        with pytest.raises(ValueError):
            watch.watch.post_to_hengnao({**seed, **change}, cfg, receive_late=True, opener=opener)
    assert calls == [5.15]
