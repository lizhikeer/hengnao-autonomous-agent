"""核对来源地址的处置豁免、行为授权和巡检输入。用独立配置覆盖部分豁免与等价地址。"""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from scripts.ops import patrol_queue, stream_patrol, stream_response, stream_watch
from scripts.ops.holdout_regression import proposed_result
from src.operations import response_executor as executor

HOST = "web-prod-01"
PROTECTED = "10.0.0.77"
ACTIONS = ("rate_limit", "block_ip_short_term", "block_ip")


def sample(source=PROTECTED):
    now = datetime.now(UTC).replace(microsecond=0)
    rows = [{
        "log_id": f"LOG-20261222-{i:04d}", "timestamp": (now - timedelta(seconds=10 - i)).isoformat(),
        "trace_id": f"STREAM-{i:024x}", "asset_id": HOST, "src_ip": source, "dest_ip": "10.0.0.15",
        "log_source": "nginx_access", "action_or_method": "GET", "uri_or_target": f"/sample/{i}",
        "status_code": 404, "dest_port": 443,
    } for i in range(5)]
    return {"src_ip": source, "asset_id": HOST, "evidence_log_ids": [r["log_id"] for r in rows]}, rows


@pytest.fixture
def config(tmp_path, monkeypatch):
    origin = Path(__file__).parents[1] / "config"
    for name in (executor.POLICY_FILENAME, executor.ASSETS_FILENAME):
        (tmp_path / name).write_bytes((origin / name).read_bytes())
    monkeypatch.setenv("SECLOG_CONFIG_DIR", str(tmp_path))
    executor.reset_cache()
    yield tmp_path
    executor.reset_cache()


def change_coverage(config, ip, scope):
    path = config / executor.POLICY_FILENAME
    policy = yaml.safe_load(path.read_text(encoding="utf-8"))
    policy["allowlist"]["ips"] = [{"ip": ip, "scope": scope, "reason": "PRIVATE-POLICY-TEXT"}]
    path.write_text(yaml.safe_dump(policy), encoding="utf-8")
    executor.reset_cache()


@pytest.mark.parametrize("source", [PROTECTED, "::ffff:10.0.0.77", "::FFFF:0a00:004d"])
def test_address_protection_applies_only_to_the_declared_actions(source):
    seed, rows = sample(source)
    assert executor.protected_address_actions(source) == ACTIONS
    note = stream_response.source_policy_note(seed, rows)
    assert all(a in note for a in ACTIONS) and "recommended_action 填 none" in note
    assert all(v not in note for v in [source, PROTECTED, "CHAIN-", "LOG-", "授权扫描器"])
    assert "时段外的异常仍须报告" in note
    for action in ACTIONS:
        assert executor.recommendation_restriction(action, HOST, source, seed["evidence_log_ids"],
                                                   requires_approval=True) == "allowlist_ip"
    assert executor.check_action("isolate_account", "web", source, "scanner", seed["evidence_log_ids"])[0]


@pytest.mark.parametrize("scope", ["rate_limit", ["block_ip_short_term"], ["rate_limit", "block_ip"]])
def test_partial_exemption_and_equivalent_ipv6_address(config, scope):
    change_coverage(config, "2001:db8::a", scope)
    seed, rows = sample("2001:0db8:0000:0000:0000:0000:0000:000a")
    note = stream_response.source_policy_note(seed, rows)
    assert "PRIVATE-POLICY-TEXT" not in note and "填 none" not in note
    actions = (scope,) if isinstance(scope, str) else tuple(scope)
    assert executor.protected_address_actions(seed["src_ip"]) == actions
    for action in ACTIONS:
        reason = executor.recommendation_restriction(action, HOST, seed["src_ip"], seed["evidence_log_ids"],
                                                      requires_approval=True)
        assert (reason == "allowlist_ip") == (action in actions)


def test_policy_change_after_alert_rechecked_before_submission(config):
    seed, rows = sample()
    change_coverage(config, "192.0.2.19", None)
    assert not stream_response.source_policy_note(seed, rows)
    change_coverage(config, PROTECTED, "rate_limit")
    assert stream_response.restriction({"victim_asset": HOST, "attacker_ip": PROTECTED,
                                        "recommended_action": "rate_limit", "requires_human_approval": False,
                                        "evidence_log_ids": seed["evidence_log_ids"]}) == "allowlist_ip"


@pytest.mark.parametrize("change", ["foreign", "asset", "duplicate", "missing", "repeat_key", "unknown", "unavailable"])
def test_ambiguous_source_does_not_introduce_privileges(change, monkeypatch):
    seed, rows = sample()
    if change == "foreign":
        rows[1]["src_ip"] = "10.0.0.78"
    if change == "asset":
        rows[1]["asset_id"] = "other"
    if change == "duplicate":
        rows.append(rows[0])
    if change == "missing":
        rows.pop()
    if change == "repeat_key":
        seed["evidence_log_ids"].append(rows[0]["log_id"])
    if change == "unknown":
        seed["asset_id"] = "unknown"
    if change == "unavailable":
        def unavailable(*_):
            raise executor.PolicyLoadError("read error")
        monkeypatch.setattr(executor, "protected_address_actions", unavailable)
    assert not stream_response.source_policy_note(seed, rows)


def test_mapped_asset_and_duplicate_addresses(config):
    assert executor.protected_address_actions("::ffff:10.0.0.30") == ("block_ip_short_term", "block_ip")
    assert executor.recommendation_restriction("rate_limit", HOST, "::ffff:10.0.0.15", ["id"],
                                               requires_approval=False) == "protected_asset"
    file = config / executor.ASSETS_FILENAME
    data = yaml.safe_load(file.read_text(encoding="utf-8"))
    data["assets"].append({"ip": "::ffff:10.0.0.30", "asset_id": "another", "type": "host"})
    file.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(executor.PolicyLoadError, match="重复地址"):
        executor.load_policy(config)
    executor.reset_cache()
    assert not executor.check_action("rate_limit", "web", "192.0.2.4", "", ["id"])[0]


def test_scanner_and_regular_patrol_get_the_same_limit_without_changing_evidence(tmp_path, monkeypatch):
    seed, rows = sample()
    triggered, = stream_watch.cases(rows)
    assert "受处置策略保护" in triggered[0]["alert_summary"]
    assert set(triggered[0]["evidence_log_ids"]) == set(seed["evidence_log_ids"])
    assert not stream_response.source_policy_note(*sample("10.0.0.78"))
    patrol_queue.initialize(tmp_path)
    monkeypatch.setenv("SECLOG_STREAM_PATROL_ASSET", HOST)
    stream_patrol.schedule(tmp_path, [dict(rows[0], status_code=200, uri_or_target="/")], set())
    job, = patrol_queue.active(tmp_path)
    queued = json.loads(job["result"])["input"]
    assert queued["alert_summary"].count("受处置策略保护") == 1
    assert queued["patrol"] and queued["subject_only"] and queued["evidence_log_ids"] == [rows[0]["log_id"]]


@pytest.mark.parametrize(("when", "coverage"), [
    ("2026-11-05T06:00:00Z", "5/5"), ("2026-11-05T14:00:00+08:00", "5/5"),
    ("2026-11-05T05:59:58Z", "3/5"), ("2026-11-05T06:29:59Z", "2/5"),
    ("2026-11-08T06:00:00Z", "0/5"), ("2026-11-05T14:00:00Z", "0/5"),
])
def test_scan_notice_counts_actual_requests_in_configured_time(when, coverage):
    seed, rows = sample()
    start = datetime.fromisoformat(when)
    for i, row in enumerate(rows):
        row["timestamp"] = (start + timedelta(seconds=i)).isoformat()
    note = stream_response.source_policy_note(seed, rows[::-1])
    assert f"覆盖{coverage}条" in note
    assert f"at_time={start.astimezone(UTC):%Y-%m-%dT%H:%M:%SZ}" in note
    assert ("窗口外的探测" in note) == (coverage != "5/5")
    assert all(key not in note for key in [PROTECTED, "LOG-", "CHAIN-", "授权扫描器"])


@pytest.mark.parametrize("change", ["missing", "syntax", "timezone", "asset", "action", "source", "bad_time"])
def test_invalid_or_unrelated_window_does_not_supply_coverage(config, change):
    seed, rows = sample()
    path = config / "maintenance-windows.yaml"
    rule = {"asset_id": HOST, "authorized_src_ips": [PROTECTED], "allowed_actions": ["vuln_scan"],
            "start": "10:00", "end": "11:00", "activity": "PRIVATE-POLICY-TEXT"}
    settings = {"timezone": "Asia/Shanghai", "windows": [rule]}
    if change == "asset":
        rule["asset_id"] = "other"
    if change == "source":
        rule["authorized_src_ips"] = ["10.0.0.78"]
    if change == "action":
        rule["allowed_actions"] = ["backup"]
    if change == "timezone":
        settings["timezone"] = "UTC"
    if change == "bad_time":
        rows[2]["timestamp"] = "invalid"
    if change != "missing":
        path.write_text("bad: [" if change == "syntax" else yaml.safe_dump(settings), encoding="utf-8")
    note = stream_response.source_policy_note(seed, rows)
    assert "受处置策略保护" in note and "扫描时段覆盖" not in note and "PRIVATE-POLICY-TEXT" not in note


def test_window_counts_include_late_same_source_activity_but_exclude_foreign_logs():
    seed, rows = sample()
    start = datetime(2026, 11, 5, 6, tzinfo=UTC)
    for i, row in enumerate(rows):
        row["timestamp"] = (start + timedelta(seconds=i)).isoformat()
    seed.update(time_start=start.isoformat(), time_end=(start + timedelta(minutes=40)).isoformat())
    late = {**rows[0], "timestamp": (start + timedelta(minutes=31)).isoformat(), "log_id": "late"}
    records = [late, *rows, {**late, "src_ip": "192.0.2.1"}, {**late, "asset_id": "different"},
               {**late, "timestamp": seed["time_end"]}]
    note = stream_response.source_policy_note(seed, records)
    assert "覆盖5/5条触发" in note and "同源快照共6条" in note and "1条在扫描时段外" in note
    assert "06:00:00Z和06:31:00Z" in note and "late" not in note
    assert "同源快照" not in stream_response.source_policy_note(seed, [*records, late])
    assert "同源快照" not in stream_response.source_policy_note({**seed, "patrol": True}, records)


@pytest.mark.parametrize(("source", "action", "expected"), [
    (PROTECTED, "rate_limit", "allowlist_ip"),
    ("::ffff:10.0.0.77", "block_ip", "allowlist_ip"),
    ("10.0.0.30", "block_ip_short_term", "allowlist_asset"),
    ("10.0.0.15", "rate_limit", "protected_asset"),
    ("10.0.0.78", "rate_limit", None),
    ("10.0.0.30", "rate_limit", None),
    (PROTECTED, "none", None),
])
def test_protected_action_roundtrip_and_scoring(client, source, action, expected):
    from api.evidence_check import registry

    case = "INV-" + "a" * 16
    seed, rows = sample(source)
    registry.register(seed["evidence_log_ids"], case_id=case, query_params={"data_source": "clickhouse"},
                      facts={r["log_id"]: (HOST, (r["src_ip"], r["dest_ip"]), None) for r in rows})
    verdict = {"case_id": case, "is_malicious": True, "risk_level": "MEDIUM", "attack_type": "Scan",
               "victim_asset": HOST, "attacker_ip": source, "recommended_action": action,
               "requires_human_approval": action.startswith("block"), "evidence_log_ids": seed["evidence_log_ids"],
               "attack_chain_summary": "多路径探测。", "unknown_items": "核对维护授权。"}

    def verify(answer):
        return client.post("/tools/verify_results", json={"case_id": case, "results": answer}).json()

    first = verify(verdict)
    assert first["verified"] and first["triage"]["attack_type"] == "Scan"
    if not expected:
        assert first["triage"] == verdict and "address_policy" not in first
        return
    assert first["triage"] == verdict and len(verdict) == 11
    policy = first["address_policy"]
    assert policy == {"reason": expected, "original_action": action, "effective_action": "none",
                      "original_requires_approval": verdict["requires_human_approval"]}
    assert verify(first["triage"])["address_policy"] == policy
    assert "address_policy" not in verify({**verdict, "recommended_action": "none", "requires_human_approval": True})
    assert "address_policy" not in verify({**verdict, "evidence_log_ids": ["LOG-20261222-9900"]})
    item = {"receipt": {"result": first["triage"]}, "address_policy": policy}
    assert proposed_result(item) == verdict and item["receipt"]["result"] == verdict
    with pytest.raises(ValueError):
        proposed_result({**item, "dns_policy": policy})
    with pytest.raises(ValueError):
        proposed_result({**item, "address_policy": {**policy, "reason": "dns_peer_only"}})
    with pytest.raises(ValueError):
        proposed_result({**item, "receipt": {"result": {**verdict, "recommended_action": "none"}}})
