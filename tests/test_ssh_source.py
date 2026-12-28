"""只用合成日志验证 SSH 过滤、账号代号和脱敏边界。"""

import json
import os

import pytest

from scripts.log_cleaners.normalize_logs import parse_auth_line
from scripts.ops import ssh_source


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
