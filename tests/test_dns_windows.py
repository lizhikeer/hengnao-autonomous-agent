"""跨时间窗和排队中的 DNS 调查。验证独立采样时刻、双路引用、合并边界及通知。"""

import json
from unittest.mock import Mock

import pytest

from api import review_console
from scripts.ops import investigation_order, stream_evidence
from scripts.ops import patrol_queue as queue
from scripts.ops import stream_watch as watch
from scripts.ops.verify_dns_windows import observations, scenarios
from src.ai_engine.behavior_rules import dns_channels


@pytest.mark.parametrize("name,rows,expected", list(scenarios()))
def test_periodic_risk_requires_both_sources_and_real_intervals(name, rows, expected):
    findings = dns_channels(rows)
    assert bool(findings) == expected
    assert dns_channels(rows[::-1]) == findings
    leads = [c for c in stream_evidence.dns_leads(rows) if c["dns_statistics"]]
    assert bool(leads) == expected
    if expected:
        lead, = leads
        assert "sampledata" not in str(lead)
        selected = [row for row in rows if row["log_id"] in lead["related_event_ids"]]
        assert dns_channels(selected) == findings
        assert len(lead["related_event_ids"]) <= 100
        assert investigation_order._reason(rows, set(lead["related_event_ids"])) == "periodic_dns"
    if name == "batch":
        # 六个不同名称仍是查询突增线索，不能算成六个采样时刻。
        burst, = stream_evidence.dns_leads(rows)
        assert burst["dns_statistics"] is None


def test_complete_window_is_not_lost_at_page_boundary():
    rows = observations([0, 2400, 2490, 2580, 2670, 2760, 2850, 4300, 8000])
    # 仅中间六次查询具有相近间隔，不借用其他时段的连接。
    assert len(dns_channels(rows)) == 1
    finding, = dns_channels(rows)
    assert len(finding["query_ids"]) == 6 and finding["connections"] == 3


def test_large_window_bounds_ids_and_keeps_joint_evidence():
    rows = observations(range(0, 1801, 30))
    alert, = stream_evidence.dns_leads(rows)
    assert len(alert["related_event_ids"]) <= 100
    assert dns_channels([r for r in rows if r["log_id"] in alert["related_event_ids"]])


def enqueue(root, rows, monkeypatch):
    monkeypatch.setattr(watch.watch, "run_detection", lambda *a, **kw: [])
    monkeypatch.setenv("SECLOG_STREAM_DATABASE", str(root / "investigations.sqlite3"))
    pause = Mock()
    pause.running = {"busy": True}
    facts = [dict(row, trace_id=f"STREAM-{n:024x}", status_code=None) for n, row in enumerate(rows)]
    watch.poll(lambda _: "\n".join(json.dumps(row) for row in facts), {}, root, scheduler=pause)


def test_pending_update_keeps_only_latest_job_and_first_queue_time(monkeypatch, tmp_path):
    enqueue(tmp_path, observations(range(0, 540, 90)), monkeypatch)
    first, = queue.active(tmp_path)
    assert json.loads(first["result"])["lead"] == "periodic_dns"
    enqueue(tmp_path, observations(range(0, 630, 90)), monkeypatch)
    enqueue(tmp_path, observations(range(0, 720, 90)), monkeypatch)
    current, = queue.active(tmp_path)
    # SQLite 的 json_set 在不同版本间可能损失几微秒精度。
    assert json.loads(current["result"])["queued_since"] == pytest.approx(first["started"], rel=0, abs=0.0001)
    assert investigation_order.queue_order(first) == pytest.approx(
        investigation_order.queue_order(current), rel=0, abs=0.0001,
    )
    assert set(json.loads(first["evidence"])) < set(json.loads(current["evidence"]))
    with queue.connect(tmp_path) as db:
        alerts = db.execute("SELECT case_id FROM notifications WHERE status='queued'").fetchall()
    assert [a["case_id"] for a in alerts] == [current["case_id"]]
    rows = {r["case_id"]: r for r in review_console.investigations(stream=True)}
    assert rows[rows[first["case_id"]]["merged_into"]]["merged_into"] == current["case_id"]
    assert rows[first["case_id"]]["state"] == "merged"
    watch.recover(tmp_path)
    assert [r["case_id"] for r in queue.active(tmp_path)] == [current["case_id"]]


@pytest.mark.parametrize("state", ["running", "cooldown", "receiving_late", "submitted", "with_action", "changed"])
def test_issued_or_incomplete_cases_never_merge(monkeypatch, tmp_path, state):
    enqueue(tmp_path, observations(range(0, 540, 90)), monkeypatch)
    with queue.connect(tmp_path) as db:
        if state == "submitted":
            db.execute("UPDATE investigations SET result=json_set(result,'$.attempts',1)")
        elif state == "with_action":
            db.execute("UPDATE investigations SET action_id='previous'")
        elif state != "changed":
            db.execute("UPDATE investigations SET result=json_set(result,'$.phase',?)", (state,))
        db.execute("UPDATE notifications SET status='sent'")
    rows = observations(range(0, 720, 90))
    if state == "changed":
        rows[0]["log_id"] = "LOG-20261226-9090"
    enqueue(tmp_path, rows, monkeypatch)
    assert len(queue.active(tmp_path)) == 2
    with queue.connect(tmp_path) as db:
        assert db.execute("SELECT count(*) FROM notifications WHERE status='sent'").fetchone()[0] == 1
