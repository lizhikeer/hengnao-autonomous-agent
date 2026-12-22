"""认证窗口只统计同一服务内相互关联的失败。后续登录结果须与命中的账号和来源一致。"""

from datetime import UTC, datetime, timedelta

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
