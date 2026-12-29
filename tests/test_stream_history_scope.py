"""核对跨窗口补查的范围、分组上限与登录画像截止日期。"""

import hashlib
import json
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import stream_watch as stream
from src.web_signals import summarize

NOW = datetime(2026, 12, 26, 12, tzinfo=UTC)
ASSET = "web-prod-01"
IP = "192.0.2.117"


def auth(n, **fields):
    return {
        "log_id": f"LOG-20261226-{n:04d}", "trace_id": f"STREAM-{n:024x}", "src_ip": IP,
        "asset_id": ASSET, "dest_ip": "10.0.0.15", "log_source": "auth_log",
        "timestamp": (NOW - timedelta(days=1)).isoformat(), "action_or_method": "login_success",
        "user": "case-user", **fields,
    }


def reply(rows):
    return "\n".join(json.dumps(item) for item in rows)


def test_subject_values_are_not_interpolated_and_asset_is_part_of_the_key():
    user = "测试用户'\\x"
    current = auth(1, user=user, timestamp=NOW.isoformat())
    scoped = auth(2, user=user)
    seen = []

    def query(sql):
        seen.append(sql)
        return reply([scoped, auth(3, user=user, asset_id="other"), auth(4), auth(5, user=user, trace_id="REPLAY")])

    assert stream.login_history(query, [current]) == [scoped]
    sql, = seen
    assert user not in sql and IP not in sql and ASSET not in sql
    assert hashlib.sha256(f"{ASSET}\0{user}".encode()).hexdigest().upper() in sql
    assert "QUALIFY" in sql and "LIMIT 50001" in sql


def test_delayed_unrelated_asset_does_not_shift_the_current_login_baseline():
    current = auth(1, timestamp=NOW.isoformat())
    stale = auth(3, timestamp=(NOW - timedelta(days=45)).isoformat(), asset_id="another")
    ok = auth(2)
    earlier = auth(4, timestamp=(NOW - timedelta(days=47)).isoformat(), asset_id="another")
    assert stream.login_history(lambda _: reply([earlier, ok, auth(5, timestamp=NOW.isoformat())]),
                                [current, stale]) == [ok, earlier]
    # 同一资产按本批最早事件截断，不能把后来的登录当成历史。
    assert not stream.login_history(lambda _: reply([ok]), [current, {**stale, "asset_id": ASSET}])


@pytest.mark.parametrize(("limit", "expected"), [(1, []), (2, ["a", "a"]), (3, ["a", "a"]),
                                                   (4, ["a", "a"]), (5, ["a", "a", "b", "b", "b"])])
def test_discard_only_the_incomplete_group(limit, expected):
    groups = [auth(i, user=name) for i, name in enumerate("aabbb")]
    rows = stream._complete_history(lambda _: reply(groups[:limit + 1]), {"a", "b"}, lambda _: "SELECT 1",
                                    "user_name", lambda r: r["user"], limit)
    assert [r["user"] for r in rows] == expected


def test_batches_share_a_single_history_budget(monkeypatch):
    monkeypatch.setattr(stream, "_HISTORY_BATCH", 2)
    observed = []

    def query(sql):
        observed.append(sql)
        return reply([auth(2 * len(observed), user="one"), auth(2 * len(observed) + 1, user="two")])

    rows = stream._complete_history(query, set("abcdef"), lambda _: "SELECT 1", "user_name",
                                    lambda r: r["user"], 3)
    assert len(rows) == 3 and len(observed) == 2
    assert "LIMIT 4 " in observed[0] and "LIMIT 2 " in observed[1]


def test_repeated_users_deduplicate_and_bound_the_query_length():
    queries = []
    current = [auth(n, user=f"acct-{n:04d}") for n in range(2101)]
    assert not stream.login_history(lambda sql: queries.append(sql) or "", current * 2)
    assert len(queries) == 3 and max(len(sql.encode("utf-8")) for sql in queries) < 140_000
    assert all("acct-" not in sql for sql in queries)


def test_historical_upload_and_access_require_same_source_file_and_asset():
    marker = summarize(ASSET, "/submit", "", 'filename="demo.jsp"')
    upload = auth(1, log_source="nginx_access", action_or_method="POST", payload_summary=marker,
                  uri_or_target="/submit", status_code=201)
    access = auth(5, log_source="nginx_access", action_or_method="GET", uri_or_target="/uploads/demo.jsp",
                  status_code=200)
    rows = [upload, {**upload, "log_id": "other", "asset_id": "another"},
            {**upload, "log_id": "source", "src_ip": "192.0.2.120"},
            {**upload, "log_id": "file", "payload_summary": summarize(ASSET, "/submit", "", 'filename="b.jsp"')}]
    queries = []
    assert stream.prior_uploads(lambda sql: queries.append(sql) or reply(rows), [access]) == [upload]
    sql, = queries
    assert "JSONExtractString" in sql and "demo.jsp" not in sql and IP not in sql


def test_no_history_reads_without_an_applicable_trigger():
    def reject(_):
        pytest.fail("无关访问不应读取历史")

    rows = [auth(1, log_source="nginx_access", action_or_method="GET", uri_or_target="/", status_code=200)]
    assert not stream.prior_failures(reject, rows)
    assert not stream.prior_uploads(reject, rows)
    assert not stream.login_history(reject, rows)
