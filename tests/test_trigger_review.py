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


@pytest.mark.parametrize(("path", "method", "status", "pending"), [
    ("/admin/config_save.php", "POST", 200, True), ("/api/console/settings", "PATCH", 204, True),
    ("/manage/site/configuration/apply", "PUT", 201, True), ("/admin/config%5Fsave", "POST", 200, True),
    ("/admin/config", "GET", 200, False), ("/admin/config", "PUT", 403, False),
    ("/admin/configuration/list", "POST", 200, False), ("/search?path=/admin/config", "PUT", 200, False),
])
def test_management_writes_require_authorization_for_normal_patrol(path, method, status, pending):
    rows = [row(1), row(2, action_or_method=method, uri_or_target=path, status_code=status)]
    seed, verdict = investigation(rows)
    reason, timeline = stream_evidence.review(verdict, rows, seed=seed, triggers=rows)
    assert reason == ("config_permission_unknown" if pending else None)
    assert timeline.get("pending_config_ids", []) == ([rows[1]["log_id"]] if pending else [])


def _retry_rows():
    login = {"log_source": "auth_log", "user": "staff", "status_code": None, "dest_port": 22, "uri_or_target": "sshd"}
    web = {"user": "staff", "session_id": "new"}
    return [
        row(1, 125, action_or_method="login_failure", **login),
        row(2, 65, action_or_method="login_success", **login),
        row(3, 65, action_or_method="POST", uri_or_target="/admin/login.php", **web),
        row(4, 60, uri_or_target="/dashboard", **web),
        row(5, 20, uri_or_target="/orders/%65xport.csv", **web),
    ]


@pytest.mark.parametrize("fields", [
    {"user": "other"}, {"session_id": "prior"}, {"src_ip": "192.0.2.55"}, {"asset_id": "other"},
    {"dest_port": 8080}, {"status_code": 403}, {"timestamp": NOW.isoformat()},
    {"uri_or_target": "/list?next=/export"}, {"timestamp": (NOW + timedelta(seconds=1)).isoformat()},
])
def test_only_successful_exports_in_scoped_retry_session_need_review(fields):
    rows = _retry_rows()
    rows[-1].update(fields)
    seed, verdict = investigation(rows)
    reason, detail = stream_evidence.review(verdict, rows, patrol=True, seed=seed)
    pending = fields == {"timestamp": NOW.isoformat()}
    assert reason == ("export_permission_unknown" if pending else None)
    assert detail.get("pending_export_ids", []) == ([rows[-1]["log_id"]] if pending else [])


@pytest.mark.parametrize("session", ["new", None, "unknown"])
def test_retry_with_uncited_export_cannot_clear_or_create_memory(tmp_path, monkeypatch, session):
    rows = _retry_rows()
    for r in rows[2:]:
        r["session_id"] = session
    seed, verdict = investigation(rows)
    stream_watch.queue.initialize(tmp_path)
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    monkeypatch.setattr(stream_response, "call_api", lambda *a, **k: {"verified": True})
    monkeypatch.setattr(stream_response, "submit", lambda *_: pytest.fail("不处置"))
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: pytest.fail("不写记忆"))
    result = stream_watch._run(seed, rows, {}, tmp_path, None, queued_guard={})
    assert result["status"] == "needs_review" and result["diagnosis"] == "insufficient_evidence"
    issue = "export_permission_unknown" if session == "new" else "export_session_unknown"
    field = "pending_export_ids" if session == "new" else "unbound_export_ids"
    assert result["error"] == issue and result["disposition"]["status"] == "manual_only"
    assert result["stage_review"][field] == [rows[-1]["log_id"]]
    assert result["result"]["evidence_log_ids"] == [rows[0]["log_id"]]


def test_normal_verdict_for_config_write_stays_manual(tmp_path, monkeypatch):
    rows = [row(1), row(2, action_or_method="POST", uri_or_target="/admin/config_save.php")]
    seed, verdict = investigation(rows)
    stream_watch.queue.initialize(tmp_path)
    monkeypatch.setattr(stream_watch.watch, "post_to_hengnao", lambda *_: {"status": "sent", "result": verdict})
    monkeypatch.setattr(stream_response, "call_api", lambda *a, **k: {"verified": True})
    monkeypatch.setattr(stream_response, "submit", lambda *_: pytest.fail("不处置"))
    monkeypatch.setattr(stream_watch, "_candidate", lambda *_: pytest.fail("不写记忆"))
    result = stream_watch._run(seed, rows, {}, tmp_path, None, queued_guard={})
    assert result["status"] == "needs_review" and result["diagnosis"] == "insufficient_evidence"
    assert result["error"] == "config_permission_unknown" and result["disposition"]["status"] == "manual_only"


@pytest.mark.parametrize("change", [
    "both", "unregistered", "different_time", "other_login", "mixed_port", "shared_address",
    "wrong_path", "unknown_user", "duplicate", "uncited", "not_triggered",
])
def test_independent_login_warning_requires_two_failure_sequences(change):
    rows = []
    for i in range(5):
        user = f"staff-{i}"
        rows.extend([
            row(i, age=i*10, action_or_method="POST", uri_or_target="/signin", user=user, status_code=401),
            row(i+10, age=i*10, log_source="auth_log", action_or_method="login_failure", uri_or_target="sshd",
                user=user, status_code=None, dest_port=22),
        ])
    seed, verdict = investigation(rows, "Brute_Force")
    verdict["evidence_log_ids"] = [r["log_id"] for r in rows[1::2]]
    local = {"diagnosis": "Brute_Force", "log_ids": seed["evidence_log_ids"]}
    if change == "unregistered":
        local["log_ids"] = local["log_ids"][1:]
    elif change == "different_time":
        rows[3]["timestamp"] = row(1, age=500)["timestamp"]
    elif change == "other_login":
        rows[1]["user"] = "other"
    elif change == "mixed_port":
        rows[0]["dest_port"] = 8443
    elif change == "shared_address":
        seed["src_ip"] = verdict["attacker_ip"] = "172.17.0.1"
        for r in rows:
            r["src_ip"] = seed["src_ip"]
    elif change == "wrong_path":
        rows[0]["uri_or_target"] = "/profile"
    elif change == "unknown_user":
        rows[0]["user"] = rows[1]["user"] = None
    elif change == "duplicate":
        rows.append(rows[0])
    elif change == "uncited":
        verdict["evidence_log_ids"].pop()
    elif change == "not_triggered":
        seed["evidence_log_ids"] = seed["evidence_log_ids"][1:]
    proof = stream_evidence.independent_login_failures(seed, verdict, local, rows)
    assert proof == (sorted(r["log_id"] for r in rows[::2]) if change == "both" else [])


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
