"""验证实时限速的证据范围。巡检和 API 各自计数，使用合成记录与本地策略。"""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from api import app, datasource, response_http
from api.schemas import RequestResponseRequest
from operations import response_executor as executor
from scripts.ops import stream_response
from src.config import settings

ASSET = "web-prod-01"
CLIENT = "127.0.0.4"
CONTROL = "127.0.0.8"
SHARED = "127.0.0.17"
HOST = "10.0.0.15"


@pytest.fixture
def now(monkeypatch):
    monkeypatch.setenv("SECLOG_STREAM_RESPONSE_ASSET", ASSET)
    monkeypatch.setenv("SECLOG_STREAM_CONTROL_IP", CONTROL)
    monkeypatch.setenv("SECLOG_SHARED_SOURCES", SHARED)
    return datetime.now(UTC)


def event(now, i, age=5, **changes):
    return {
        "log_id": f"LOG-20261226-{6000 + i}", "trace_id": f"STREAM-{i:024x}", "asset_id": ASSET,
        "timestamp": (now - timedelta(seconds=age)).isoformat(), "src_ip": CLIENT, "dest_ip": HOST, "dest_port": 443,
        "action_or_method": "GET", "status_code": 404, "log_source": "nginx_access", "uri_or_target": f"/fixture/{i}",
        **changes,
    }


def failures(now):
    return [event(now, i, age=i + 2, log_source="auth_log", action_or_method="login_failure", status_code=None,
                  user="fixture", uri_or_target="sshd", dest_port=22) for i in range(settings.threshold_ip_fail_5m)]


def proposal(rows, now, kind="Scan"):
    seed = {"asset_id": ASSET, "src_ip": rows[0]["src_ip"], "case_id": "INV-STREAM-" + uuid4().hex[:18],
            "evidence_log_ids": [r["log_id"] for r in rows]}
    verdict = {**seed, "victim_asset": ASSET, "attacker_ip": seed["src_ip"], "recommended_action": "rate_limit",
               "is_malicious": True, "requires_human_approval": False, "attack_type": kind}
    return stream_response.proposal(seed, verdict, rows, now=now)


def binding(client, monkeypatch, rows, *, selected=None, case=None, action="rate_limit"):
    backend = datasource.ClickHouseLogSource()
    monkeypatch.setattr(backend, "query", lambda _: datasource.LogQueryResult(
        items=rows, total=len(rows), data_source="clickhouse",
    ))
    monkeypatch.setattr(app, "_log_source", lambda: backend)
    case = case or "INV-STREAM-" + uuid4().hex[:18]
    found = client.post("/tools/query_logs", json={"case_id": case, "src_ip": rows[0]["src_ip"], "time_window": "30m"})
    assert found.status_code == 200, found.text
    ids = [r["log_id"] for r in found.json()["items"]]
    request = RequestResponseRequest(case_id=case, asset_id=ASSET, action=action, target_ip=rows[0]["src_ip"],
                                     evidence_log_ids=selected or ids, reason="核对实时限速证据")
    return response_http.bound_target(request)


@pytest.mark.parametrize("style", ["after", "before", "service"])
def test_only_the_confirmed_path_cluster_is_sent_to_executor(client, monkeypatch, now, style):
    batch = [event(now, i, age=45 + i) for i in range(5)]
    extra = event(now, 7, age=2 if style != "before" else 120, status_code=200)
    if style == "service":
        extra.update(status_code=404, dest_port=8080)
    rows = [extra, *batch[::-1]]
    req, reason = proposal(rows, now)
    assert not reason and set(req["evidence_log_ids"]) == {r["log_id"] for r in batch}
    assert binding(client, monkeypatch, rows, selected=req["evidence_log_ids"])
    assert not binding(client, monkeypatch, rows)


@pytest.mark.parametrize("kind", ["old_404", "recent_normal", "other_port", "other_host", "fragment", "query",
                                  "future", "too_wide", "missing_path", "not_web"])
def test_weak_path_evidence_cannot_authorize_a_limit(client, monkeypatch, now, kind):
    rows = [event(now, i) for i in range(5)]
    if kind in {"old_404", "recent_normal"}:
        rows = [event(now, i, age=305 + i) for i in range(4)]
        rows.append(event(now, 5, age=291))
        if kind == "recent_normal":
            rows.append(event(now, 6, age=292, status_code=200))
    elif kind in {"fragment", "query"}:
        marker = "#" if kind == "fragment" else "?"
        for i, row in enumerate(rows):
            row["uri_or_target"] = f"/help{marker}{i}"
    elif kind == "other_host":
        rows[-1]["dest_ip"] = "10.0.0.29"
    elif kind == "other_port":
        rows[-1]["dest_port"] = 8080
    elif kind == "future":
        rows[-1] = event(now, 5, age=-45)
    elif kind == "too_wide":
        rows[-1] = event(now, 5, age=36)
    elif kind == "missing_path":
        rows[-1]["uri_or_target"] = None
    else:
        rows[-1]["log_source"] = "zeek_http"
    assert proposal(rows, now)[0] is None
    assert not binding(client, monkeypatch, rows)


@pytest.mark.parametrize("source", [CONTROL, SHARED, "::ffff:127.0.0.8", "::ffff:127.0.0.17", "8.8.8.0"])
def test_protected_visitors_are_not_response_targets(client, monkeypatch, now, source):
    rows = [event(now, i, src_ip=source) for i in range(5)]
    assert not proposal(rows, now)[0]
    for action in ("rate_limit", "block_ip_short_term"):
        assert not binding(client, monkeypatch, rows, action=action)


@pytest.mark.parametrize("port", [None, 0, -1, 65536, True, "443"])
def test_unknown_listener_never_authorizes_a_scan_limit(client, monkeypatch, now, port):
    rows = [event(now, i, dest_port=port) for i in range(5)]
    assert not proposal(rows, now)[0]
    if port is None:
        assert not binding(client, monkeypatch, rows)
    # 旧记录不计入，也不会挤掉另一批端口明确的请求。
    valid = [event(now, i) for i in range(5, 10)]
    body, reason = proposal(rows + valid, now)
    assert not reason and body["evidence_log_ids"] == [r["log_id"] for r in valid]


def test_authentication_same_listener_and_no_double_count(client, monkeypatch, now):
    rows = failures(now)
    assert proposal(rows, now, "Brute_Force")[0] and binding(client, monkeypatch, rows)
    assert not proposal(rows[:-1] + [rows[0]], now, "Brute_Force")[0]
    assert not binding(client, monkeypatch, rows, selected=[r["log_id"] for r in rows] + [rows[0]["log_id"]])
    rows[-1]["dest_port"] = 2222
    assert not proposal(rows, now, "Brute_Force")[0] and not binding(client, monkeypatch, rows)


@pytest.mark.parametrize("kind", ["Scan", "Brute_Force"])
def test_rate_limit_uses_the_registered_destination_even_if_foreign_group_sorts_first(
    client, monkeypatch, now, kind,
):
    local = failures(now) if kind == "Brute_Force" else [event(now, i) for i in range(5)]
    other = [{**row, "dest_ip": "10.0.0.10", "log_id": f"LOG-20261226-{7000+i:04d}",
              "trace_id": f"STREAM-{100+i:024x}"} for i, row in enumerate(local)]
    assert proposal(other, now, kind) == (None, "scope_mismatch")
    assert not binding(client, monkeypatch, other)
    request, reason = proposal(other + local, now, kind)
    assert not reason and set(request["evidence_log_ids"]) == {r["log_id"] for r in local}
    assert binding(client, monkeypatch, other + local, selected=request["evidence_log_ids"])
    assert not proposal(other + local[:1], now, kind)[0]


@pytest.mark.parametrize("kind", ["SQL_Injection", "XSS", "Path_Traversal_Privilege", "Malicious_Upload",
                                  "C2_Exfiltration", "Brute_Force_After_Scan"])
def test_scan_logs_cannot_authorize_rate_limit_for_another_diagnosis(now, kind):
    assert proposal([event(now, i) for i in range(5)], now, kind) == (None, "unsupported_rate_category")


def test_unavailable_asset_register_cannot_authorize_rate_limits(monkeypatch, now):
    rows = [event(now, i) for i in range(5)]
    monkeypatch.setattr(stream_response.asset_context, "get_asset_context", lambda *a: None)
    assert proposal(rows, now) == (None, "scope_mismatch")


def test_api_uses_registered_source_even_for_a_different_case_prefix(client, monkeypatch, now):
    rows = [event(now, i) for i in range(4)]
    assert not binding(client, monkeypatch, rows, case="INV-" + uuid4().hex[:16])


def test_protection_is_rechecked_when_approving(now, tmp_path, monkeypatch):
    monkeypatch.setenv("SECLOG_STATE_DIR", str(tmp_path))
    monkeypatch.delenv("SECLOG_RESPONSE_DB", raising=False)
    monkeypatch.delenv("SECLOG_OPA_BINARY", raising=False)
    context = {"case_id": "INV-STREAM-" + uuid4().hex[:18], "target_type": "web", "asset_id": ASSET,
               "target_ip": CLIENT, "evidence_log_ids": [event(now, 1)["log_id"]]}
    order = executor.evaluate_action("block_ip_short_term", **context)
    monkeypatch.setenv("SECLOG_SHARED_SOURCES", CLIENT)
    form = {**context, "action": "block_ip_short_term", "expected_effect": "限制目标访问",
            "rollback_plan": "核实后解除", "reason": "审批前检查共享入口"}
    with pytest.raises(executor.ApprovalError, match="保护范围"):
        executor.approve(order["approval_id"], form, "test-reviewer")
    assert not executor.list_actions()
