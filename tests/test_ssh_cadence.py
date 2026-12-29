"""用合成认证与连接验证周期登录抽查，覆盖去重、证据归属和处置隔离。"""

import json
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import patrol_queue as queue
from scripts.ops import stream_patrol as patrol
from scripts.ops import stream_watch as watch

ASSET, HOST, SOURCE = "nas-host-01", "10.0.0.20", "2606:4700:4700::"
NOW = datetime(2026, 12, 29, 3, tzinfo=UTC)
REGISTRY = {ASSET: HOST}


def visits(count=10, step=6, *, start=0, origin="a"):
    rows = []
    for i in range(start, start + count):
        ts = NOW - timedelta(seconds=90) + timedelta(seconds=step * i)
        tag = "ssh_origin_v1=" + origin * 32
        base = {"asset_id": ASSET, "src_ip": SOURCE, "dest_ip": HOST, "src_port": 43300 + i}
        for n in (0, 1):
            idx = 2 * i + n
            row = {**base, "timestamp": (ts + timedelta(seconds=n)).isoformat(),
                   "trace_id": f"STREAM-{idx:024x}", "log_id": f"LOG-20261229-{idx:04d}"}
            if n:
                row.update(log_source="auth_log", uri_or_target="sshd", action_or_method="login_success",
                           user="acct-" + "b" * 24, payload_summary=tag, dest_port=None)
            else:
                row.update(log_source="zeek_conn", session_id=f"session-{i}", action_or_method="tcp",
                           payload_summary="conn_state=S1;duration=-;" + tag, dest_port=22)
            rows.append(row)
    return rows


@pytest.fixture(autouse=True)
def isolate(tmp_path, monkeypatch):
    queue.initialize(tmp_path)
    monkeypatch.setenv("SECLOG_SSH_PATROL_ASSET", ASSET)
    monkeypatch.setattr(watch.stream_ingest, "asset_registry", lambda: REGISTRY)
    for obj, name in [(watch, "_early_check"), (watch, "_candidate"), (watch.stream_response, "submit")]:
        monkeypatch.setattr(obj, name, lambda *_a, **_k: pytest.fail("周期抽查不得触发处置或入库"))


@pytest.mark.parametrize("change", [
    "too_few", "simultaneous", "irregular", "different_user", "different_asset", "different_host",
    "mixed_origins", "bad_port", "late", "unverified", "auth_failure", "duplicate_connection",
    "duplicate_login", "missing_flow", "same_session", "capture", "expired",
])
def test_mixed_records_cannot_fill_cadence(change):
    rows = visits()
    if change == "too_few":
        rows = rows[2:]
    if change == "simultaneous":
        rows = visits(step=0)
    if change == "irregular":
        for index in (4, 12):
            for r in rows[index:index + 2]:
                r["timestamp"] = (datetime.fromisoformat(r["timestamp"]) + timedelta(seconds=4)).isoformat()
    if change == "different_user":
        rows[1]["user"] = "acct-" + "c" * 24
    if change == "different_asset":
        rows[0]["asset_id"] = "unknown"
    if change == "different_host":
        rows[0]["dest_ip"] = "10.0.0.13"
    if change == "mixed_origins":
        rows = rows[:10] + visits(origin="d")[10:]
    if change == "bad_port":
        rows[0]["src_port"] = 123
    if change == "late":
        rows[0]["timestamp"] = (NOW - timedelta(seconds=102)).isoformat()
    if change == "unverified":
        rows[1]["payload_summary"] = None
    if change == "auth_failure":
        rows[1]["action_or_method"] = "login_failure"
    if change in {"duplicate_connection", "duplicate_login"}:
        rows.append({**rows[int(change == "duplicate_login")], "log_id": "LOG-20261229-0999"})
    if change == "missing_flow":
        rows.pop(0)
    if change == "same_session":
        rows[0]["session_id"] = rows[2]["session_id"]
    if change == "capture":
        rows[0]["capture_id"] = "a" * 64
    when = NOW + timedelta(hours=1) if change == "expired" else NOW
    assert not list(patrol.ssh_samples(rows, ASSET, HOST, when))


def test_one_review_per_daily_origin_without_blocking_new_alerts(tmp_path, monkeypatch):
    rows = visits()
    monkeypatch.delenv("SECLOG_SSH_PATROL_ASSET")
    patrol.schedule_ssh(tmp_path, rows, set(), REGISTRY, now=NOW)
    assert not queue.active(tmp_path)
    monkeypatch.setenv("SECLOG_SSH_PATROL_ASSET", ASSET)
    patrol.schedule_ssh(tmp_path, rows, {(ASSET, SOURCE)}, REGISTRY, now=NOW)
    assert not queue.active(tmp_path)
    patrol.schedule_ssh(tmp_path, rows[::-1], set(), REGISTRY, now=NOW)
    job, = queue.active(tmp_path)
    seed = json.loads(job["result"])["input"]
    assert seed["ssh_cadence"] == {"pairs": 10, "seconds": 54, "interval": 6}
    assert seed["subject_only"] and seed["patrol"] and len(seed["evidence_log_ids"]) == 20
    assert "acct-" not in json.dumps(seed) and "a" * 32 not in json.dumps(seed)
    queue.complete(tmp_path, job["case_id"], {"case_id": job["case_id"], "status": "needs_review", "input": seed})
    with queue.connect(tmp_path) as db:
        db.execute("UPDATE investigations SET started=?", (NOW.timestamp(),))
    queue.initialize(tmp_path)
    patrol.schedule_ssh(tmp_path, visits(start=1), set(), REGISTRY, now=NOW + timedelta(minutes=11))
    assert not queue.active(tmp_path)
    patrol.schedule_ssh(tmp_path, visits(origin="f"), set(), REGISTRY, now=NOW + timedelta(minutes=11))
    other, = queue.active(tmp_path)
    assert other["case_id"] != job["case_id"]


@pytest.mark.parametrize("claim", ["none", "Brute_Force", "timeout", "changed", "partial", "unpaired"])
def test_success_pattern_keeps_original_claim_but_never_proposes_actions(tmp_path, monkeypatch, claim):
    rows = visits()
    (seed, _), = patrol.ssh_samples(rows, ASSET, HOST, NOW)
    if claim == "changed":
        rows[-1]["user"] = "acct-" + "c" * 24
    calls = []
    def send(req, _):
        assert "ssh_cadence" not in req
        calls.append(req["case_id"])
        if claim == "timeout":
            return {"status": "failed", "error": "TimeoutError"}
        attack = claim == "Brute_Force"
        ids = seed["evidence_log_ids"]
        if claim == "unpaired":
            ids = ids[::2]
        if claim == "partial":
            ids = ids[:5]
        return {"status": "sent", "result": {"case_id": seed["case_id"], "attacker_ip": SOURCE,
            "victim_asset": ASSET, "attack_type": "Brute_Force" if attack else "none", "is_malicious": attack,
            "risk_level": "HIGH" if attack else "LOW", "requires_human_approval": attack,
            "recommended_action": "block_ip" if attack else "none", "attack_chain_summary": "测试",
            "unknown_items": "未知", "evidence_log_ids": ids}}

    monkeypatch.setattr(watch.watch, "post_to_hengnao", send)
    monkeypatch.setattr(watch.stream_response, "call_api", lambda *_: {"verified": True})
    result = watch._run(seed, rows, {}, tmp_path, None, lead="ssh_cadence")
    assert result["status"] == "needs_review" and result["diagnosis"] == "insufficient_evidence"
    assert result["disposition"] == {"status": "manual_only"}
    assert len(calls) == (0 if claim == "changed" else 1)
    assert not any(result.get(k) for k in ("approval_id", "action", "candidate"))
    if claim in {"none", "Brute_Force"}:
        assert result["registry_verified"] and result["result"]["attack_type"] == claim
        assert result["ssh_cited_pairs"] == 10
    elif claim == "partial":
        assert result["registry_verified"] and result["ssh_cited_pairs"] == 2
    else:
        assert not result["registry_verified"]
        if claim == "unpaired":
            assert result["evidence_gap"] == "incomplete_ssh_pair"
