"""验证调查结论与独立证据存在冲突时的审批、记忆和超时复核边界。"""

import json
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import stream_evidence, stream_recheck, stream_response, stream_watch

NOW = datetime(2026, 12, 26, 8, tzinfo=UTC)
SOURCE = "192.0.2.76"
ASSET = "web-prod-01"


def row(i, age=10, **changes):
    return {
        "asset_id": ASSET, "src_ip": SOURCE, "dest_ip": "10.0.0.15", "dest_port": 443,
        "log_id": f"LOG-20261226-{5100+i:04d}", "trace_id": f"STREAM-{i:024x}",
        "timestamp": (NOW - timedelta(seconds=age)).isoformat(), "log_source": "nginx_access",
        "action_or_method": "GET", "uri_or_target": "/", "status_code": 200, **changes,
    }


def sql(i, age=10, **changes):
    tag = "SQL 语句结构"
    summary = json.dumps({"web_v1": {"参数": [tag], "结构": [tag]}}, separators=(",", ":"))
    return row(i, age, payload_summary=summary, **changes)


def misses(age=10):
    return [row(n, age + n, uri_or_target=f"/missing/{n}", status_code=404) for n in range(1, 6)]


def failures(age=10):
    return [row(n, age + 2*n, log_source="auth_log", action_or_method="login_failure", user="customer",
                status_code=None, uri_or_target="sshd", dest_port=22) for n in range(1, 7)]


def investigation(rows, kind="none"):
    ids = [r["log_id"] for r in rows]
    seed = {
        "case_id": "INV-STREAM-" + "6" * 18, "run_mode": "evaluation", "asset_id": ASSET, "src_ip": SOURCE,
        "time_start": (NOW - timedelta(minutes=20)).isoformat(), "time_end": (NOW + timedelta(seconds=1)).isoformat(),
        "evidence_log_ids": ids, "patrol": True,
    }
    attack = kind != "none"
    return seed, {
        "case_id": seed["case_id"], "attacker_ip": SOURCE, "victim_asset": ASSET, "attack_type": kind,
        "is_malicious": attack, "risk_level": "HIGH" if attack else "LOW", "requires_human_approval": attack,
        "recommended_action": "block_ip_short_term" if attack else "none", "evidence_log_ids": ids if attack else ids[:1],
        "attack_chain_summary": "核对已查回的访问记录。", "unknown_items": "核实操作人和授权。",
    }


@pytest.mark.parametrize(("kind", "extra"), [
    ("SQL_Injection", [sql(1)]), ("Scan", misses()), ("Brute_Force", failures()),
])
@pytest.mark.parametrize("patrol", [True, False])
def test_omissions_cannot_clear_or_enter_memory(tmp_path, monkeypatch, kind, extra, patrol):
    rows = [row(0), *extra]
    seed, verdict = investigation(rows)
    seed["patrol"] = patrol
    stream_watch.queue.initialize(tmp_path)
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    monkeypatch.setattr(stream_response, "call_api", lambda *a, **k: {"verified": True})
    monkeypatch.setattr(stream_response, "submit", lambda *_: pytest.fail("正常结论有冲突，不提交处置"))
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: pytest.fail("不能生成候选案例"))
    record = stream_watch._run(seed, rows, {}, tmp_path, None)
    assert record["status"] == "needs_review" and record["error"] == "unexplained_activity"
    assert record["disposition"] == {"status": "manual_only"} and not record.get("correction_digest")
    timeline = record["stage_review"]
    assert not timeline["stages"] and not timeline["omitted"]
    issue, = timeline["unresolved_signals"]
    assert issue["kind"] == kind and issue["channel"] == "trigger"
    assert set(issue["log_ids"]) == {r["log_id"] for r in extra}
    assert verdict["evidence_log_ids"] == [rows[0]["log_id"]]
    saved = json.loads((tmp_path / seed["case_id"] / "evidence.json").read_text(encoding="utf-8"))
    assert [r["log_id"] for r in saved] == verdict["evidence_log_ids"]


def test_recheck_must_not_close_on_partial_citation(monkeypatch):
    rows = [row(0), sql(1)]
    seed, verdict = investigation(rows)
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    monkeypatch.setattr(stream_response, "call_api", lambda *a, **k: {"verified": True})
    report = stream_recheck.review(seed, rows, {})
    assert report["status"] == "manual_only" and report["diagnosis"] is None
    assert report["error"] == "unexplained_activity" and report["evidence_log_ids"] == verdict["evidence_log_ids"]


def test_separate_local_review_must_have_verified_overlapping_evidence():
    rows = [row(0), sql(1)]
    seed, verdict = investigation(rows[:1])
    local = {"verified": True, "diagnosis": "SQL_Injection", "evidence_log_ids": [r["log_id"] for r in rows]}
    reason, info = stream_evidence.review(verdict, rows, seed=seed, local=local)
    assert reason == "unexplained_activity"
    assert info["unresolved_signals"] == [{"kind": "SQL_Injection", "log_ids": [rows[1]["log_id"]], "channel": "local"}]
    for fields in ({"verified": False}, {"diagnosis": "insufficient_evidence"}, {"evidence_gap": "unconfirmed"},
                   {"evidence_log_ids": [rows[1]["log_id"]]}):
        assert not stream_evidence.review(verdict, rows, seed=seed, local={**local, **fields})[0]


@pytest.mark.parametrize("changes", [{"src_ip": "192.0.2.92"}, {"asset_id": "other"}, {"dest_ip": "10.0.0.22"},
                                      {"timestamp": NOW.replace(hour=6).isoformat()}])
def test_different_scope_cannot_reopen_a_case(changes):
    rows = [row(0), sql(1, **changes)]
    seed, verdict = investigation(rows)
    seed["dest_ip"] = rows[0]["dest_ip"]
    assert not stream_evidence.review(verdict, rows, seed=seed)[0]


def test_scan_authorization_must_cover_the_actual_stage():
    rows = misses()
    seed, verdict = investigation(rows, "Scan")
    ids = seed["evidence_log_ids"]
    local = {"verified": True, "diagnosis": "none", "evidence_log_ids": ids, "authorized_scan_ids": ids}
    reason, info = stream_evidence.review(verdict, rows, seed=seed, local=local)
    assert reason == "authorized_scan_conflict" and info["authorized_scan_ids"] == sorted(ids)
    normal = {**verdict, "attack_type": "none", "is_malicious": False, "recommended_action": "none"}
    assert not stream_evidence.review(normal, rows, seed=seed, local=local, patrol=True)[0]
    for change in ({"verified": False}, {"failures": ["get_context"]}, {"authorized_scan_ids": ids[:-1]}):
        assert stream_evidence.review(normal, rows, seed=seed, local={**local, **change})[0] == "unexplained_activity"
    more = [*rows, sql(7)]
    seed["evidence_log_ids"] = [r["log_id"] for r in more]
    assert stream_evidence.review(normal, more, seed=seed, local=local)[0] == "unexplained_activity"


@pytest.mark.parametrize(("kind", "proof"), [
    ("SQL_Injection", [sql(1, 700)]), ("Scan", misses(700)), ("Brute_Force", failures(700)),
])
def test_normal_traffic_does_not_extend_blocking_window(monkeypatch, kind, proof):
    monkeypatch.setenv("SECLOG_STREAM_RESPONSE_ASSET", ASSET)
    rows = [*proof, row(0)]
    seed, verdict = investigation(rows, kind)
    assert stream_response.proposal(seed, verdict, rows, now=NOW) == (None, "stale")
    seed["evidence_log_ids"] = [rows[-1]["log_id"]]
    assert stream_response.proposal(seed, verdict, rows, now=NOW) == (None, "no_block_trigger")


def test_recent_login_success_cannot_renew_prior_failures(monkeypatch):
    monkeypatch.setenv("SECLOG_STREAM_RESPONSE_ASSET", ASSET)
    rows = failures(360)
    rows.append({**rows[0], "timestamp": NOW.isoformat(), "log_id": row(9)["log_id"], "action_or_method": "login_success"})
    seed, verdict = investigation(rows, "Brute_Force")
    assert stream_response.proposal(seed, verdict, rows, now=NOW) == (None, "stale")


def test_fresh_terminal_attack_still_allows_approval(monkeypatch):
    monkeypatch.setenv("SECLOG_STREAM_RESPONSE_ASSET", ASSET)
    rows = [*misses(700), sql(9, 300)]
    seed, verdict = investigation(rows, "SQL_Injection_After_Scan")
    proposal, gap = stream_response.proposal(seed, verdict, rows, now=NOW)
    assert not gap and proposal["action"] == "block_ip_short_term" and proposal["evidence_log_ids"] == seed["evidence_log_ids"]
    assert stream_response.proposal(seed, verdict, rows, now=NOW + timedelta(seconds=1))[1] == "stale"
