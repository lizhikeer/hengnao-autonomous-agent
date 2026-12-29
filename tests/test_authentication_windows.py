"""认证窗口只统计同一服务内相互关联的失败。后续登录结果须与命中的账号和来源一致。"""

from datetime import UTC, datetime, timedelta
from random import Random

import pytest

from src.ai_engine.behavior_rules import assess_authentication


def attempt(i, minute, **values):
    row = {
        "log_id": f"L-{i}", "src_ip": "192.0.2.3", "asset_id": "host",
        "timestamp": (datetime(2026, 12, 22, tzinfo=UTC) + timedelta(minutes=minute)).isoformat(),
        "log_source": "auth_log", "user": f"user-{i}", "action_or_method": "login_failure",
    }
    return {**row, **values}


def test_old_noise_does_not_hide_multi_user_failure_cluster():
    cluster = [attempt(i, i) for i in range(7)]
    records = [attempt(11, -100), *cluster, attempt(12, 90)]
    result = assess_authentication(records[::-1])
    assert result.attempts == 9
    assert result.brute_force
    assert set(result.evidence_ids) == {r["log_id"] for r in cluster}
    reason, = result.brute_reasons
    assert reason["attempts"] == 7 and reason["window_seconds"] == 360
    success = attempt(13, 91, user="user-12", action_or_method="login_success")
    assert not assess_authentication([*records, success]).compromise


def test_same_source_cannot_merge_failures_across_assets():
    records = [attempt(i, i, asset_id="a" if i < 3 else "b") for i in range(5)]
    result = assess_authentication(records)
    assert result.attempts == 5 and not result.brute_force
    records += [attempt(i, i, asset_id="a") for i in (6, 7)]
    result = assess_authentication(records)
    assert result.brute_force and set(result.evidence_ids) == {"L-0", "L-1", "L-2", "L-6", "L-7"}


@pytest.mark.parametrize("other", [
    {"dest_port": 22}, {"dest_ip": "192.0.2.11"}, {"dest_port": None}, {"dest_ip": None},
])
@pytest.mark.parametrize("single_account", [True, False])
def test_failures_and_success_are_scoped_to_the_service(other, single_account):
    service = {"dest_ip": "192.0.2.10", "dest_port": 443}
    first = [attempt(i, i / 10, **service, user="a" if single_account else f"u{i}") for i in range(5)]
    second = [dict(r, **other) for r in first[3:]]
    mixed = assess_authentication(first[:3] + second)
    assert mixed.attempts == 5 and not mixed.brute_force and not mixed.evidence_ids
    login = dict(first[0], **other, log_id="success", action_or_method="login_success",
                 timestamp=attempt(8, 1)["timestamp"])
    other_rows = [dict(row, log_id="other-" + row["log_id"]) for row in second]
    result = assess_authentication([*other_rows, *first, login])
    assert result.brute_force and not result.compromise
    assert set(result.evidence_ids) == {r["log_id"] for r in first}


@pytest.mark.parametrize("web_first", [True, False])
def test_verified_accounts_do_not_depend_on_query_order(web_first):
    auth = [attempt(i, i / 10, uri_or_target="/login", dest_ip="192.0.2.10", dest_port=443,
                    src_port=10001 + i) for i in range(5)]
    web = [dict(row, log_id=f"W-{i}", user=None, log_source="nginx_access",
                action_or_method="POST", status_code=401) for i, row in enumerate(auth)]
    result = assess_authentication(web + auth if web_first else auth + web)
    assert result.attempts == result.distinct_users == 5 and result.brute_force
    assert {r["log_id"] for r in web + auth} == set(result.evidence_ids)
    assert result.brute_reasons[0]["users"] == [r["user"] for r in auth]
    assert all(r["user"] is None for r in web)


def test_interleaved_services_preserve_the_matched_evidence():
    rng = Random(27)
    auth = [attempt(i, i * 7 / 60, dest_ip="192.0.2.10", dest_port=443, uri_or_target="/login",
                    src_port=42000 + i) for i in range(5)]
    posts = [dict(r, log_id=f"W-{i}", log_source="nginx_access", user=None, action_or_method="POST", status_code=401)
             for i, r in enumerate(auth)]
    single = [dict(r, user="one") for r in auth]
    success = dict(attempt(9, 1, user="one"), dest_ip="192.0.2.10", dest_port=22, action_or_method="login_success")
    for records, confirmed in [
        ([r for pair in zip(auth, posts, strict=True) for r in pair], auth + posts),
        (auth[:3] + [dict(r, dest_port=8443) for r in auth[3:]], []),
        (auth[:3] + [dict(r, dest_ip="192.0.2.11") for r in auth[3:]], []),
        (single.copy(), single), (single + [success], single),
    ]:
        for _ in range(100):
            rng.shuffle(records)
            result = assess_authentication(records)
            assert result.attempts == 5 and result.brute_force == bool(confirmed)
            assert set(result.evidence_ids) == {r["log_id"] for r in confirmed}
            assert not result.compromise


@pytest.mark.parametrize("change", [
    {}, {"timestamp": attempt(3, 3)["timestamp"]}, {"dest_ip": "192.0.2.11"}, {"action_or_method": "GET"},
    {"user": "other"}, {"uri_or_target": "/private"}, {"session_id": "other"}, {"dest_port": None},
])
def test_parallel_web_and_auth_retry_requires_matching_timeline(change):
    auth = [attempt(i, i, dest_ip="192.0.2.10", dest_port=22, user="one") for i in range(2)]
    web = [dict(r, log_id=f"W-{i}", log_source="nginx_access", dest_port=443, status_code=401,
                action_or_method="POST", uri_or_target="/login") for i, r in enumerate(auth)]
    web[0].update(change)
    success = attempt(3, 2, dest_ip="192.0.2.10", dest_port=22, user="one", action_or_method="login_success")
    result = assess_authentication(web + auth + [success])
    assert result.benign_retry == (not change)
    assert not result.brute_force and not result.compromise
    if not change:
        assert result.attempts == 2 and result.median_interval == 60 and result.success_logs == [success]
        assert len(result.failure_logs) == 4


def test_same_account_multiple_clusters_keep_only_matched_evidence():
    first = [attempt(i, i, user="one") for i in range(6)]
    later = [attempt(i, i + 60, user="one") for i in range(6, 11)]
    success = attempt(30, 6, user="one", action_or_method="login_success")
    result = assess_authentication([*first, success, attempt(99, 30, user="one"), *later])
    assert result.success_logs == [success]
    assert set(result.evidence_ids) == {r["log_id"] for r in first + later}


def test_raw_http_and_authentication_rows_are_not_counted_twice():
    failures = [attempt(i, i, user="one") for i in range(4)]
    copies = [{**r, "log_source": "nginx_access", "status_code": 401} for r in failures]
    result = assess_authentication(failures + copies)
    assert result.attempts == 4 and not result.brute_force


def test_shared_source_without_account_or_session_cannot_establish_compromise():
    failures = [attempt(i, i, user=None) for i in range(5)]
    success = attempt(6, 6, user="another", action_or_method="login_success")
    result = assess_authentication([*failures, success])
    assert result.brute_force and not result.compromise
    failures[-1]["session_id"] = success["session_id"] = "known"
    assert assess_authentication([*failures, success]).compromise
