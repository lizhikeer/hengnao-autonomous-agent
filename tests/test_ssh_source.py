"""只用合成日志验证 SSH 过滤、账号代号和脱敏边界。"""

import json
import os
from datetime import UTC, datetime, timedelta

import pytest

from scripts.log_cleaners.normalize_logs import parse_auth_line
from scripts.ops import (
    ssh_source,
    stream_evidence,
    stream_ingest,
    stream_recheck,
    stream_watch,
)
from src.ai_engine.behavior_rules import authentication_trails, ssh_origin
from src.ai_engine.investigation import InvestigationSession


def login(*, decision="Failed password", user="test-account", host="192.0.2.51", port="51000"):
    return (
        f"2026-12-28T18:31:20.428+08:00 internal.example sshd[1543]: {decision} for {user} "
        f"from {host} port {port} ssh2: private-key-details"
    )


@pytest.mark.parametrize(("kind", "outcome"), [
    ("Accepted password", "login_success"), ("Accepted publickey", "login_success"),
    ("Failed password", "login_failure"), ("Failed publickey", "login_failure"),
])
def test_auth_log_only_contains_normalized_fields(kind, outcome):
    filtered = ssh_source.redact(login(decision=kind), os.urandom(32))
    assert filtered.startswith("2026-12-28T10:31:20.428000+00:00")
    assert not any(raw in filtered for raw in ("test-account", "internal.example", "1543]", "private-key-details"))
    row = parse_auth_line(filtered, "", "sample", dest_ip="10.0.0.20")
    assert row["user"].startswith("ssh-") and row["uri_or_target"] == "sshd"
    assert row["action_or_method"] == outcome and row["src_port"] == 51000


def test_account_reference_is_local_and_consistent_between_attempts():
    key = os.urandom(32)
    def subject(line, secret=key):
        return parse_auth_line(ssh_source.redact(line, secret), "", "demo")["user"]

    first = subject(login())
    assert first == subject(login(user="invalid user test-account"))
    assert first == subject(login(user="Test-Account", decision="Accepted publickey"))
    assert first != subject(login(user="another"))
    assert first != subject(login(), os.urandom(32))


@pytest.mark.parametrize(("peer", "masked"), [
    ("8.8.8.8", "8.8.8.0"), ("::ffff:8.8.8.8", "8.8.8.0"),
    ("2606:4700:4700::1111", "2606:4700:4700::"), ("10.8.0.51", "10.8.0.51"),
])
def test_address_scope(peer, masked):
    result = ssh_source.redact(login(host=peer), os.urandom(32))
    assert f"from {masked} port" in result


@pytest.mark.parametrize("raw", [
    login().replace("sshd[", "sudo["), login().replace("+08:00", ""), login().replace("sshd[", "other-sshd["),
    login(user="unknown"), login(user="-"), login(host="malformed"), login(port="0"), login(port="65536"),
    login(decision="Invalid user"), login().replace("2026-12-28", "2026-02-31"), "unrelated",
])
def test_no_unrelated_line_or_invalid_endpoint(raw):
    assert ssh_source.redact(raw, os.urandom(32)) is None


def test_tail_excludes_backlog_and_waits_for_complete_lines(tmp_path, monkeypatch):
    source = tmp_path / "incoming"
    target = tmp_path / "auth.log"
    source.write_text(login(user="old", port="10000") + "\n", encoding="utf-8")
    parts = iter([login(port="10101")[:-6], "etails\n", "done"])

    def tick(_):
        part = next(parts)
        if part == "done":
            raise StopIteration
        assert not target.exists()
        with source.open("a", encoding="utf-8") as f:
            f.write(part)

    monkeypatch.setattr(ssh_source.time, "sleep", tick)
    with pytest.raises(StopIteration):
        ssh_source.follow(source, target, os.urandom(32))
    lines = target.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1 and "port 10101" in lines[0] and "port 10000" not in lines[0]


def test_auth_feed_restart_and_rotation(tmp_path, monkeypatch):
    source, target, cursor = (tmp_path / name for name in ("auth.log", "filtered.log", "auth.cursor"))
    key = os.urandom(32)
    def read_until_idle(_):
        raise StopIteration

    def poll():
        with pytest.raises(StopIteration):
            ssh_source.follow(source, target, key, cursor)

    monkeypatch.setattr(ssh_source.time, "sleep", read_until_idle)
    source.write_text(login(port="40000") + "\n", encoding="utf-8")
    poll()
    assert not target.exists()
    with source.open("a", encoding="utf-8") as stream:
        stream.write("unrelated\n" + login(port="40001") + "\n" + login(port="40002"))
    poll()
    poll()
    assert len(target.read_text().splitlines()) == 1
    with source.open("a", encoding="utf-8") as stream:
        stream.write("\n")
    poll()
    source.rename(tmp_path / "previous")
    source.write_text(login(port="40003") + "\n", encoding="utf-8")
    poll()
    lines = target.read_text().splitlines()
    assert len(lines) == 3 and all(f"port {40001+i}" in line for i, line in enumerate(lines))
    assert set(json.loads(cursor.read_text())) == {"file", "offset"}


def public_rows(*, mixed=False, single=False, v6=False):
    """认证与连接走各自过滤函数，模拟专用 Filebeat 输出，再调用正式入库解析器。"""
    asset = "nas-host-01"
    scope = asset, os.urandom(32)
    key = os.urandom(32)
    rows = []
    for i in range(5):
        stamp = datetime(2026, 12, 28, 10, 30, tzinfo=UTC) + timedelta(seconds=i * 40)
        peer = ("2606:4700:4700::" if v6 else "8.8.8.") + str(i + 1 if mixed else 1)
        port = 50000 + i
        user = "member" if single else f"member-{i}"
        raw = (f"{(stamp + timedelta(seconds=1)).isoformat()} site sshd[1]: "
               f"Failed password for {user} from {peer} port {port} ssh2")
        conn = {"ts": stamp.timestamp(), "id.orig_h": peer, "id.orig_p": port, "id.resp_h": "10.0.0.20",
                "id.resp_p": 22, "uid": f"sample-{i}", "conn_state": "S1", "proto": "tcp", "private": user}
        for name, data in (("conn", ssh_source.connection(json.dumps(conn), scope)),
                           ("auth", ssh_source.redact(raw, key, scope=scope))):
            assert peer not in data and user not in data and "private" not in data
            event = {"fields": {"asset_id": asset, "asset_ip": "10.0.0.20", "ssh_local": True},
                     "@timestamp": stamp.isoformat(), "message": data.strip(),
                     "log": {"file": {"path": f"/ssh/{name}.log"}, "offset": i}}
            row = stream_ingest.parse_event(event)["row"]
            rows.append({**row, "log_id": f"LOG-20261228-{len(rows)+1:04d}"})
    return rows


@pytest.mark.parametrize("mixed", [True, False])
@pytest.mark.parametrize("single", [True, False])
@pytest.mark.parametrize("v6", [True, False])
def test_masked_ssh_keeps_only_one_origin_per_failure_group(mixed, single, v6):
    rows = public_rows(mixed=mixed, single=single, v6=v6)
    assert len({row["src_ip"] for row in rows}) == 1
    assert len({ssh_origin(r) for r in rows}) == (5 if mixed else 1)
    assert all(ssh_origin(r) for r in rows)
    session = InvestigationSession(case_id="demo", tools={}, seed_asset_id="nas-host-01")
    session.logs = rows
    session.seed_src_ip = rows[0]["src_ip"]
    session.evidence_ids = [r["log_id"] for r in rows]
    session.findings["context"] = {"asset_context": {"asset_id": "nas-host-01", "ip": "10.0.0.20", "role": "host"}}
    verdict = session.build_results().model_dump()
    assert verdict["recommended_action"] == "none"
    jobs = list(stream_watch.cases(rows))
    if mixed:
        assert not jobs and not verdict["is_malicious"]
        claim = {**verdict, "is_malicious": True, "attack_type": "Brute_Force",
                 "attacker_ip": rows[0]["src_ip"], "victim_asset": "nas-host-01",
                 "evidence_log_ids": session.evidence_ids}
        assert stream_evidence.review(claim, rows)[0] == "unconfirmed_auth_pattern"
    else:
        (seed, _), = jobs
        assert "ssh_origin_v1" in seed["alert_summary"]
        assert verdict["attack_type"] == "Brute_Force" and verdict["is_malicious"]
        assert set(verdict["evidence_log_ids"]) == set(session.evidence_ids)
        assert stream_evidence.review(verdict, rows)[0] is None
        verdict["evidence_log_ids"].remove(rows[0]["log_id"])
        assert stream_evidence.review(verdict, rows)[0] == "unconfirmed_auth_pattern"


@pytest.mark.parametrize("change", ["duplicate", "missing", "foreign", "damaged", "other_day", "old", "mixed"])
def test_masked_ssh_requires_valid_provenance_and_matching_connections(change):
    rows = public_rows()
    if change == "duplicate":
        rows[0]["payload_summary"] += ";" + rows[1]["payload_summary"]
    if change == "missing":
        rows[1]["payload_summary"] = None
    if change == "foreign":
        rows[1]["payload_summary"] = public_rows()[1]["payload_summary"]
    if change == "damaged":
        rows[1]["payload_summary"] += "x"
    if change == "other_day":
        for row in rows[:2]:
            row["timestamp"] = row["timestamp"].replace("2026-12-28", "2026-12-27")
    if change == "old":
        for row in rows:
            row["payload_summary"] = (row.get("payload_summary") or "").split("ssh_origin_v1=")[0]
    if change == "mixed":
        rows[0]["trace_id"] = "REPLAY"
    assert not authentication_trails(rows, stream_ingest.asset_registry())


def test_source_token_rotates_by_utc_day_and_asset():
    address = "2606:4700:4700::1"
    key = os.urandom(32)
    def token(stamp, asset="a"):
        return ssh_source._origin(address, datetime.fromisoformat(stamp), (asset, key))[1]

    assert token("2026-12-28T23:59:59Z") == token("2026-12-29T07:59:59+08:00")
    assert token("2026-12-28T23:59:59Z") != token("2026-12-29T00:00:00Z")
    assert token("2026-12-28T23:59:59Z", "b") != token("2026-12-28T23:59:59Z")


@pytest.mark.parametrize("change", [
    "failure", "success", "port", "host", "wrong_tag", "missing", "other_day", "later", "ambiguous",
])
def test_ssh_recheck_requires_both_citations_and_an_unambiguous_connection(change):
    flow, login = public_rows()[:2]
    scope = [login, flow]
    request = {"asset_id": flow["asset_id"], "src_ip": flow["src_ip"], "case_id": "INV-STREAM-" + "b" * 18,
               "time_start": flow["timestamp"], "time_end": "2026-12-29T12:00:00Z",
               "evidence_log_ids": [login["log_id"], flow["log_id"]]}
    if change == "success":
        login["action_or_method"] = "login_success"
    if change == "port":
        login["src_port"] += 1
    if change == "host":
        login["dest_ip"] = "10.0.0.100"
    if change == "wrong_tag":
        login["payload_summary"] = public_rows()[1]["payload_summary"]
    if change == "missing":
        login["payload_summary"] = None
    if change == "other_day":
        login["timestamp"] = "2026-12-29T10:30:02Z"
    if change == "later":
        login["timestamp"] = "2026-12-28T10:30:11Z"
    if change == "ambiguous":
        scope.append({**flow, "log_id": "LOG-20261228-1001"})
    facts = stream_recheck._observations(request, scope, request["evidence_log_ids"])
    note = stream_recheck._review_note(request, scope)
    if change not in {"success", "failure"}:
        assert not facts and not note
        return
    assert facts == {"kind": "ssh_pair", "result": "login_" + change, "log_ids": [flow["log_id"], login["log_id"]]}
    assert stream_recheck._readback_facts(request, scope, lambda _: scope[::-1]) == facts
    assert "逐字复制两个 log_id" in note and "LOG-" not in note
    assert "两条记录已同批返回" in note and "缺项再补查" in note
    assert not stream_recheck._observations(request, scope, [flow["log_id"]])
    partial = {"case_id": request["case_id"], "victim_asset": request["asset_id"],
               "evidence_log_ids": [flow["log_id"]]}
    assert stream_recheck._verify_review(request, scope, partial) == "incomplete_ssh_pair"


def test_local_ssh_readback_does_not_mix_sources_or_infer_compromise():
    rows = public_rows()
    request = {"asset_id": rows[0]["asset_id"], "src_ip": rows[0]["src_ip"], "case_id": "INV-STREAM-" + "d" * 18,
               "time_start": rows[0]["timestamp"], "time_end": "2026-12-28T10:35:00Z",
               "evidence_log_ids": [r["log_id"] for r in rows]}
    facts = stream_recheck._readback_facts(request, rows, lambda _: rows[::-1])
    assert facts == {"kind": "login_failures", "accounts": 5, "pairs": 5,
                     "log_ids": [r["log_id"] for r in rows[1::2] + rows[::2]]}
    mixed = public_rows(mixed=True)
    assert not stream_recheck._readback_facts(request, mixed, lambda _: mixed)
    assert not stream_recheck._readback_facts(request, rows, lambda _: mixed)


@pytest.mark.parametrize("change", ["site", "untrusted", "false", "tag_twice"])
def test_generic_log_cannot_claim_an_ssh_origin(change):
    line = ssh_source.redact(login(host="8.8.8.8"), os.urandom(32), scope=("nas-host-01", os.urandom(32)))
    assert "ssh_origin_v1=" in line
    fields = {"asset_id": "nas-host-01", "asset_ip": "10.0.0.20", "ssh_local": True}
    if change == "untrusted":
        fields.pop("ssh_local")
    if change == "false":
        fields["ssh_local"] = "false"
    if change == "tag_twice":
        line = line.rstrip() + " ssh_origin_v1=" + "b" * 32
    path = "/logs/auth.log" if change == "site" else "/ssh/auth.log"
    event = {"fields": fields, "@timestamp": "2026-12-28T10:31:23Z", "message": line.strip(),
             "log": {"file": {"path": path}, "offset": 0}}
    row = stream_ingest.parse_event(event)["row"]
    assert not row["payload_summary"] and ssh_origin(row) is None
