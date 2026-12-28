"""核验靶机解除后的对照访问、台账追踪与案例审核。"""

import json
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import lab_target_post_check as check
from scripts.ops import stream_response, stream_watch
from src.operations import case_feedback

END = datetime(2026, 12, 21, 18, 51, 48, tzinfo=UTC)
TARGET, CONTROL = "127.0.0.11", "127.0.0.10"


def row(ip, seconds, status=200, uri="/", method="GET"):
    return {"src_ip": ip, "uri_or_target": uri, "status_code": status, "action_or_method": method,
            "timestamp": (END + timedelta(seconds=seconds)).isoformat()}


def recovery(rows, seconds=60, controlled=lambda *_: False):
    return check._recovery(rows, [row(TARGET, -5, 429)], [row(CONTROL, -5)], TARGET,
                           END, END + timedelta(seconds=seconds), controlled)


def test_recovery_requires_matching_visitor_route_method_and_time():
    rows = [
        row(TARGET, 0), row(CONTROL, 3), row(TARGET, 4, uri="/unrelated"),
        row(TARGET, 5, method="POST"), row("127.0.0.8", 6), row(TARGET, 301),
    ]
    assert recovery(rows, -1)["state"] == "active"
    assert recovery(rows)["state"] == "waiting"
    assert recovery(rows, 302)["state"] == "insufficient"
    rows.append(row(TARGET, 7))
    assert recovery(rows, 6)["state"] == "waiting"
    assert recovery(rows, controlled=lambda ip, _: ip == CONTROL)["state"] == "waiting"
    assert recovery(rows[::-1])["state"] == "restored"


@pytest.mark.parametrize(("ip", "status", "state"), [
    (TARGET, 403, "denied"), (TARGET, 429, "denied"), (TARGET, 500, "impact"),
    (CONTROL, 403, "impact"), (CONTROL, 503, "impact"),
])
def test_first_abnormal_revisit_is_not_hidden_by_later_success(ip, status, state):
    rows = [row(TARGET, 5), row(CONTROL, 6), row(ip, 3, status)]
    assert recovery(rows)["state"] == state


@pytest.mark.parametrize("change", [{"uri_or_target": "/other"}, {"action_or_method": "POST"},
                                     {"guard_id": "other"}, {"action_id": "another"}])
def test_success_on_a_different_route_or_guard_does_not_prove_recovery(change):
    other = {**row(CONTROL, -3), **change}
    later = {**other, "timestamp": row(CONTROL, 2)["timestamp"]}
    records = [row(TARGET, 2), later]
    result = check._recovery(records, [row(TARGET, -2, 429)], [other], TARGET,
                             END, END + timedelta(minutes=6), lambda *_: False)
    assert result["state"] == "insufficient" and not result.get("paired")


def test_recovery_does_not_mix_ports_or_count_independent_request_guard():
    before = [{**row(TARGET, -3, 429), "server_port": 8080}]
    control = [{**row(CONTROL, -3), "server_port": 8080}]
    visits = [{**row(CONTROL, 1, 403), "guard_id": "GUARD-" + "b" * 18, "server_port": 8080},
              {**row(TARGET, 2), "server_port": 8080}, {**row(CONTROL, 3), "server_port": 9090}]

    def observe():
        return check._recovery(visits, before, control, TARGET, END, END + timedelta(seconds=30), lambda *_: False)

    assert observe()["state"] == "waiting"
    visits.append({**row(CONTROL, 4), "server_port": 8080})
    assert observe()["state"] == "restored"


def test_pair_cannot_mix_interfaces_and_same_second_failure_has_priority():
    initial = [row(TARGET, -1, 429), row(TARGET, -1, 429, "/other")]
    controls = [row(CONTROL, -1), row(CONTROL, -1, uri="/other")]
    visits = [row(TARGET, 2), row(CONTROL, 2, uri="/other")]

    def observe():
        return check._recovery(visits, initial, controls, TARGET, END, END + timedelta(seconds=30), lambda *_: False)

    assert observe()["state"] == "waiting"
    visits.append(row(CONTROL, 3))
    assert observe()["paired"] is True
    visits.append(row(TARGET, 3, 429))
    assert observe()["state"] == "denied"
    visits.reverse()
    assert observe()["state"] == "denied"


def test_reconciliation_tracks_revoked_case_until_pair_then_stops(tmp_path, monkeypatch):
    case = "INV-STREAM-" + "1" * 18
    folder = tmp_path / case
    folder.mkdir()
    queue = stream_watch.queue
    queue.initialize(tmp_path)
    queue.register(tmp_path, {"case_id": case, "diagnosis": "Scan", "source": TARGET},
                   [{"log_id": "LOG-20261221-3706", "asset_id": "web-prod-01"}])
    action = {"case_id": case, "asset_id": "web-prod-01", "action_id": "ACT-1",
              "action": "rate_limit", "target": TARGET, "status": "revoked"}
    result = {"case_id": case, "status": "needs_review", "disposition": action,
              "input": {"src_ip": TARGET, "asset_id": "web-prod-01"}}
    queue.complete(tmp_path, case, result)
    stream_watch.write(folder / "result.json", result)
    calls = []

    def fetch(tool, body, **kwargs):
        assert tool == "response_receipt" and body["action_id"] == "ACT-1"
        calls.append(tool)
        if len(calls) == 1:
            return {**action, "status": "executed"}
        state = "waiting" if len(calls) == 2 else "restored"
        return {**action, "post_check": {"passed": True, "recovery": {"state": state}}}

    monkeypatch.setenv("SECLOG_RESPONSE_SUBMIT_TOKEN", "test")
    monkeypatch.setattr(stream_response, "call_api", fetch)
    stream_watch.reconcile(tmp_path)
    assert json.loads((folder / "result.json").read_text()) == result
    for state in ("waiting", "restored", "restored"):
        stream_watch.reconcile(tmp_path)
        with queue.connect(tmp_path) as db:
            saved = json.loads(db.execute("SELECT result FROM investigations").fetchone()[0])
        assert saved == json.loads((folder / "result.json").read_text())
        assert saved["post_check"]["recovery"]["state"] == state
    assert len(calls) == 3


def test_review_needs_both_effect_and_recovery_to_confirm_action():
    snapshot = {
        "snapshot": "0" * 64, "stream": True, "disposition": "revoked", "executed": True,
        "effect": True, "diagnosis": "Scan", "malicious": True, "recovery": "restored",
    }
    form = case_feedback.Feedback(
        snapshot=snapshot["snapshot"], decision="confirm", diagnosis="correct", evidence="correct",
        response="correct", category="Scan", outcome="confirmed_attack", title="核对访问结果",
        condition="短时同源探测", conclusion="恢复证据完整", next_step="核对处置前后访问日志",
    )
    case_feedback.validate(snapshot, form)
    for changes in [{"recovery": state} for state in (None, "active", "waiting", "insufficient", "impact", "denied")] + [
        {"effect": False}, {"effect": None}, {"disposition": "executed"},
    ]:
        with pytest.raises(ValueError):
            case_feedback.validate({**snapshot, **changes}, form)
    correction = form.model_copy(update={"decision": "correct", "response": "incorrect", "error_reason": "误拦对照访客"})
    case_feedback.validate({**snapshot, "recovery": "impact"}, correction)
