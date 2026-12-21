"""Issue #82 · W6 亮点：实时日志监听、脱敏入库、自动告警触发。"""

from __future__ import annotations

import json
import uuid
import urllib.error
from datetime import datetime, timezone
from pathlib import Path

import pytest

from scripts.log_cleaners import normalize_logs
from scripts.ops import realtime_watch_trigger as watch

EXTERNAL = "45.77.128.203"
INTERNAL = "10.0.0.15"
NOW = datetime(2026, 12, 17, 10, 0, 40, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def _isolated_watch(tmp_path, monkeypatch):
    monkeypatch.setenv("SECLOG_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("SMTP_USER", raising=False)
    monkeypatch.delenv("SMTP_PASS", raising=False)
    for key in (
        "HENGNAO_OPENAPI_BASE_URL",
        "HENGNAO_OPENAPI_URL",
        "HENGNAO_APP_KEY",
        "HENGNAO_APP_SECRET",
        "HENGNAO_AGENT_ID",
    ):
        monkeypatch.delenv(key, raising=False)


def _line(ip: str, path: str, *, status: int = 200, user: str = "-") -> str:
    return (
        f'{ip} - {user} [17/Dec/2026:10:00:05 +0000] '
        f'"GET {path} HTTP/1.1" {status} 120 "-" "curl/8.0"'
    )


def test_normalize_lines_builds_valid_18_field_record_and_masks_for_ingest():
    lines = [
        _line(EXTERNAL, "/search?id=1%27%20UNION%20SELECT%201,2,3--"),
        _line(INTERNAL, "/"),
    ]
    state: dict = {}
    records, skipped = watch.normalize_lines(
        lines, state=state, asset_id="web-prod-01", dest_ip=INTERNAL, dest_port=80
    )
    assert skipped == 0 and len(records) == 2
    first, second = records
    assert len(first) == 18
    assert normalize_logs.validate_record(first) == []
    assert first["log_id"] == "LOG-20261217-0001"
    assert first["src_ip"] == EXTERNAL  # 告警/处置仍需完整来源 IP
    assert "UNION SELECT" in first["payload_summary"]
    assert "id=1' UNION SELECT" in first["payload_summary"]
    assert first["attack_stage_hint"] == "exploitation"
    assert second["log_id"] == "LOG-20261217-0002"
    assert second["src_ip"] == INTERNAL
    assert second["attack_stage_hint"] == "benign"

    masked = watch.mask_records_for_ingest(records)
    assert masked[0]["src_ip"] == "45.77.128.0"
    assert masked[1]["src_ip"] == INTERNAL
    assert records[0]["src_ip"] == EXTERNAL  # 原始记录未被改写
    assert normalize_logs.validate_record(masked[0]) == []

    assert watch.mask_external_ip("2001:4860:4860::8888") == "2001:4860:4860::"
    assert watch.mask_external_ip("not-an-ip") == "not-an-ip"
    assert watch.mask_external_ip("") == ""


def test_read_new_lines_handles_partial_and_truncated_file(tmp_path):
    path = tmp_path / "access.log"
    path.write_bytes(b"line1\nline2\npart")
    lines, offset = watch.read_new_lines(path, 0)
    assert lines == ["line1", "line2"]
    assert offset == len(b"line1\nline2\n")

    with path.open("ab") as handle:
        handle.write(b"ial\n")
    lines, offset = watch.read_new_lines(path, offset)
    assert lines == ["partial"]
    assert offset == path.stat().st_size

    path.write_bytes(b"fresh\n")  # 文件被截断/轮转
    lines, offset = watch.read_new_lines(path, 10_000)
    assert lines == ["fresh"]
    assert offset == len(b"fresh\n")
    assert watch.read_new_lines(tmp_path / "missing.log", 0) == ([], 0)


def test_build_alert_uses_full_attacker_ip_and_standard_fields():
    record = {
        "log_id": "LOG-20261217-0001",
        "src_ip": EXTERNAL,
        "status_code": 200,
        "payload_summary": "id=1' UNION SELECT 1,2,3--",
    }
    anomaly = {
        "event_id": "ANOM-1",
        "event_time": "2026-12-17T10:00:05Z",
        "src_ip": EXTERNAL,
        "attack_type": "SQL_Injection",
        "risk_level": "medium",
        "risk_score": 45,
        "rule_hits": ["URI/载荷包含SQL注入特征"],
        "related_event_ids": ["LOG-20261217-0001"],
    }
    alert = watch.build_alert([anomaly], [record], asset_id="web-prod-01", now=NOW)
    assert set(alert) == {
        "case_id",
        "is_malicious",
        "attack_type",
        "risk_level",
        "attacker_ip",
        "victim_asset",
        "evidence_log_ids",
        "attack_chain_summary",
        "recommended_action",
        "requires_human_approval",
        "unknown_items",
    }
    assert alert["attacker_ip"] == EXTERNAL
    assert alert["victim_asset"] == "web-prod-01"
    assert alert["evidence_log_ids"] == ["LOG-20261217-0001"]
    assert alert["attack_type"] == "SQL_Injection"
    assert alert["recommended_action"] == "block_ip"
    assert alert["requires_human_approval"] is True
    assert alert["is_malicious"] is True


def test_process_once_fallback_writes_ticket_outbox_and_advances_cursor(
    tmp_path, capsys
):
    log_file = tmp_path / "lab_target_access.log"
    log_file.write_text(
        "\n".join(
            [
                _line("198.51.100.77", "/"),
                _line(EXTERNAL, "/search?id=1%27%20UNION%20SELECT%201,2,3--"),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    state_file = tmp_path / "state" / "realtime_watch_cursor.json"

    def detector(records):
        return [
            {
                "event_id": "ANOM-WATCH-1",
                "event_time": "2026-12-17T10:00:05Z",
                "src_ip": EXTERNAL,
                "attack_type": "SQL_Injection",
                "risk_level": "high",
                "risk_score": 90,
                "rule_hits": ["SQL 注入规则"],
                "related_event_ids": [records[-1]["log_id"]],
            }
        ]

    summary = watch.process_once(
        log_file=log_file,
        state_file=state_file,
        project_root=Path(__file__).resolve().parents[1],
        skip_clickhouse=True,
        env={},
        now=NOW,
        detector=detector,
    )
    assert summary["new_lines"] == 2
    assert summary["normalized"] == 2
    assert summary["anomalies"] == 1 and summary["high_suspicion"] == 1
    assert summary["alert"]["attacker_ip"] == EXTERNAL
    assert summary["dispatch"]["route"] == "fallback"
    assert summary["dispatch"]["notification_status"] == "queued"
    printed = capsys.readouterr().out
    assert "[ALERT]" in printed and EXTERNAL in printed

    state = json.loads(state_file.read_text(encoding="utf-8"))
    assert state["offset"] == log_file.stat().st_size
    tickets = [
        json.loads(line)
        for line in (state_file.parent / "pending_tickets.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    assert len(tickets) == 1
    assert tickets[0]["status"] == "pending"
    assert tickets[0]["alert"]["case_id"] == summary["alert"]["case_id"]
    outbox = (state_file.parent / "notification_outbox.jsonl").read_text(encoding="utf-8")
    assert "approval_required" in outbox

    # 游标推进后同一批日志不会重复告警
    again = watch.process_once(
        log_file=log_file,
        state_file=state_file,
        project_root=Path(__file__).resolve().parents[1],
        skip_clickhouse=True,
        env={},
        now=NOW,
        detector=detector,
    )
    assert again["new_lines"] == 0 and again["alert"] is None
    assert len((state_file.parent / "pending_tickets.jsonl").read_text("utf-8").splitlines()) == 1


def test_process_once_with_real_detect_clues_triggers_alert(tmp_path):
    log_file = tmp_path / "lab_target_access.log"
    log_file.write_text(
        "\n".join(
            [
                _line("198.51.100.77", "/"),
                _line(EXTERNAL, "/search?id=1%27%20UNION%20SELECT%201,2,3--"),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    summary = watch.process_once(
        log_file=log_file,
        state_file=tmp_path / "state" / "cursor.json",
        project_root=Path(__file__).resolve().parents[1],
        skip_clickhouse=True,
        env={},
        now=NOW,
    )
    assert summary["anomalies"] >= 1
    assert summary["high_suspicion"] >= 1
    assert summary["alert"] is not None
    assert summary["alert"]["attack_type"].lower() == "sql_injection"
    assert summary["alert"]["attacker_ip"] == EXTERNAL
    assert summary["alert"]["evidence_log_ids"]
    assert summary["dispatch"]["route"] == "fallback"


def test_watch_separates_sources_and_supplies_read_only_workflow_inputs(tmp_path, monkeypatch):
    log = tmp_path / "visits.log"
    log.write_text("\n".join(_line(ip, "/") for ip in (EXTERNAL, INTERNAL, "127.0.0.1")) + "\n",
                   encoding="utf-8")
    sent = []

    def capture(payload, config, **kwargs):
        sent.append(payload)
        return {"status": "sent"}

    def detect(records):
        return [
            {"src_ip": r["src_ip"], "attack_type": "Scan", "risk_level": "high",
             "related_event_ids": [item["log_id"] for item in records]}
            for r in records[:2]
        ]

    monkeypatch.setattr(watch, "openapi_config", lambda env: {"agent_id": "test"})
    monkeypatch.setattr(watch, "post_to_hengnao", capture)
    watch.process_once(
        log_file=log, state_file=tmp_path / "cursor.json", skip_clickhouse=True,
        env={}, now=NOW, detector=detect,
    )
    assert len(sent) == 2 and sent[0]["case_id"] != sent[1]["case_id"]
    assert [item["src_ip"] for item in sent] == [watch.mask_external_ip(EXTERNAL), INTERNAL]
    for i, item in enumerate(sent, start=1):
        assert item["evidence_log_ids"] == [f"LOG-20261217-{i:04d}"]
        assert item["time_start"].startswith("2026-12-17T09:45:05")
        assert item["time_end"].startswith("2026-12-17T10:15:05")
        assert item["asset_id"] == "web-prod-01" and item["run_mode"] == "evaluation"
        assert not {"trace_id", "is_malicious", "recommended_action"} & item.keys()


class _FakeResponse:
    def __init__(self, payload: dict):
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeOpener:
    def __init__(self, payload: dict | None = None, error: Exception | None = None):
        self.calls: list = []
        self.payload = payload or {"code": 0, "data": {"results": "triggered"}}
        self.error = error

    def __call__(self, request, timeout=None):
        self.calls.append(request)
        if self.error is not None:
            raise self.error
        return _FakeResponse(self.payload)

    @property
    def last_body(self) -> dict:
        return json.loads(self.calls[-1].data.decode("utf-8"))


def _sample_alert() -> dict:
    return {
        "case_id": "LAB-TARGET-20261217100040",
        "is_malicious": True,
        "attack_type": "SQL_Injection",
        "risk_level": "HIGH",
        "attacker_ip": EXTERNAL,
        "victim_asset": "web-prod-01",
        "evidence_log_ids": ["LOG-20261217-0001"],
        "attack_chain_summary": "靶机监听发现 SQL 注入",
        "recommended_action": "block_ip",
        "requires_human_approval": True,
        "unknown_items": "仅初筛",
    }


def test_openapi_dispatch_sends_signed_workflow_request(tmp_path, capsys):
    opener = _FakeOpener()
    env = {
        "HENGNAO_OPENAPI_BASE_URL": "https://open.example.test",
        "HENGNAO_APP_KEY": "demo-key",
        "HENGNAO_APP_SECRET": "demo-secret",
        "HENGNAO_AGENT_ID": "agent-42",
    }
    result = watch.dispatch_alert(
        _sample_alert(), env=env, state_dir=tmp_path / "state", now=NOW, opener=opener
    )
    assert result["route"] == "openapi"
    assert result["openapi"]["status"] == "sent"
    request = opener.calls[0]
    assert request.full_url == "https://open.example.test/open/api/v2/agent/execute"
    headers = {key.lower(): value for key, value in request.header_items()}
    assert headers["appkey"] == "demo-key"
    assert headers["content-type"] == "application/json"
    sign = headers["sign"]
    assert sign[:13].isdigit()
    assert sign != headers["appkey"]
    body = opener.last_body
    assert body["id"] == "agent-42"
    assert uuid.UUID(body["sid"]).version == 4
    assert body["stream"] is False
    assert json.loads(body["inputs"]["input"])["case_id"] == "LAB-TARGET-20261217100040"
    assert not (tmp_path / "state" / "pending_tickets.jsonl").exists()


def test_openapi_failure_falls_back_to_ticket_and_outbox(tmp_path, capsys):
    opener = _FakeOpener(error=urllib.error.URLError("boom"))
    env = {
        "HENGNAO_OPENAPI_BASE_URL": "https://open.example.test",
        "HENGNAO_APP_KEY": "demo-key",
        "HENGNAO_APP_SECRET": "demo-secret",
        "HENGNAO_AGENT_ID": "agent-42",
    }
    state_dir = tmp_path / "state"
    result = watch.dispatch_alert(
        _sample_alert(), env=env, state_dir=state_dir, now=NOW, opener=opener
    )
    assert result["route"] == "fallback"
    assert "openapi_error" in result
    assert (state_dir / "pending_tickets.jsonl").exists()
    assert (state_dir / "notification_outbox.jsonl").exists()
    assert "[ALERT]" in capsys.readouterr().out


@pytest.mark.parametrize("returned_case", ["INV-TEST", "INV-OTHER"])
def test_openapi_checks_and_archives_readonly_result(tmp_path, returned_case):
    alert = _sample_alert()
    investigation = {"case_id": "INV-TEST", "run_mode": "evaluation"}
    result = {**alert, "case_id": returned_case}
    opener = _FakeOpener(
        payload={"code": "0", "data": {"results": {"result_key": json.dumps(result)}}}
    )
    env = {
        "HENGNAO_OPENAPI_BASE_URL": "https://open.example.test",
        "HENGNAO_APP_KEY": "test-id",
        "HENGNAO_APP_SECRET": "test-secret",
        "HENGNAO_AGENT_ID": "agent-42",
    }
    output = watch.dispatch_alert(
        alert, investigation=investigation, env=env, state_dir=tmp_path, now=NOW, opener=opener
    )
    archive = tmp_path / "hengnao_investigations.jsonl"
    if returned_case == "INV-TEST":
        assert output["route"] == "openapi"
        record = json.loads(archive.read_text(encoding="utf-8"))
        assert record["input"] == investigation and record["result"] == result
    else:
        assert output["route"] == "fallback"
        assert "invalid_investigation_result" in output["openapi_error"]
        assert not archive.exists()


def test_hengnao_sign_is_bound_to_timestamp_and_secret():
    a = watch._hengnao_sign("key", "secret", "1700000000000")
    b = watch._hengnao_sign("key", "secret", "1700000000001")
    c = watch._hengnao_sign("key", "other", "1700000000000")
    assert a.startswith("1700000000000") and len(a) > 13
    assert a != b and a != c
