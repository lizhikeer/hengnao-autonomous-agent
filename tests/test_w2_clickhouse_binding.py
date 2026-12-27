"""ClickHouse 参数绑定：毫秒边界必须用 DT64Param，不能被序列化到秒。

项目锁定 ``clickhouse-connect==0.8.9``，普通 ``datetime`` 参数会按秒序列化，
``.123`` 会变成 ``.000``——历史场景边界上的记录因此被误包含或误排除。
这里用假驱动捕获实际绑定值，不连接网络。
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from threading import Barrier
from unittest.mock import Mock

import pytest

from api import datasource

pytest.importorskip("clickhouse_connect", reason="未安装 clickhouse-connect")


def test_parallel_readers_share_pool_without_server_session(monkeypatch):
    client = Mock()
    build = Mock(return_value=client)
    monkeypatch.setattr("clickhouse_connect.get_client", build)
    source = datasource.ClickHouseLogSource()
    gate = Barrier(6)

    def reader(_):
        gate.wait(timeout=3)
        return source._connect()

    with ThreadPoolExecutor(max_workers=6) as pool:
        assert all(c is client for c in pool.map(reader, range(6)))
    build.assert_called_once_with(dsn=source.dsn, autogenerate_session_id=False)
    client.query.assert_called_once_with("SELECT 1")


def test_failed_probe_is_not_cached(monkeypatch):
    faulty, fresh = Mock(), Mock()
    faulty.query.side_effect = OSError("test")
    build = Mock(side_effect=[faulty, fresh])
    monkeypatch.setattr("clickhouse_connect.get_client", build)
    source = datasource.ClickHouseLogSource()
    with pytest.raises(datasource.BackendUnavailable):
        source._connect()
    faulty.close.assert_called_once()
    assert source._connect() is fresh and build.call_count == 2


class _Result:
    def __init__(self, rows: list[dict]) -> None:
        self._rows = rows

    def named_results(self) -> list[dict]:
        return self._rows

    @property
    def first_row(self) -> tuple[int]:
        return (len(self._rows),)


class _FakeClient:
    """记录明细和计数查询使用的 SQL 与参数。"""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []
        self.rows: list[dict] = []

    def query(self, sql: str, parameters=None):
        self.calls.append((sql, dict(parameters or {})))
        return _Result(self.rows)


def _source() -> tuple[datasource.ClickHouseLogSource, _FakeClient]:
    src = datasource.ClickHouseLogSource(dsn="http://fake:8123")
    fake = _FakeClient()
    src._client = fake  # 跳过真实连接
    return src, fake


@pytest.mark.parametrize(("size", "hits"), [(0, 0), (1, 1), (2, 2), (2, 93)])
def test_only_full_pages_need_a_second_query(size, hits):
    source = datasource.ClickHouseLogSource()
    client = Mock()
    source._client = client
    page, count = Mock(), Mock()
    page.named_results.return_value = ({"log_id": f"log-{i}"} for i in range(size))
    count.first_row = (hits,)
    client.query.side_effect = [page, count]
    result = source.query(datasource.LogQuery(src_ip="192.0.2.3", limit=2))
    assert result.total == hits
    assert [row["log_id"] for row in result.items] == [f"log-{i}" for i in range(size)]
    assert client.query.call_count == (2 if size == 2 else 1)
    if size == 2:
        read, tally = client.query.call_args_list
        assert tally.args[0].partition(" WHERE ")[2] == read.args[0].partition(" WHERE ")[2].partition(" ORDER BY ")[0]


def test_incomplete_page_read_does_not_claim_a_total():
    def interrupted():
        yield {"log_id": "partial"}
        raise OSError("connection dropped")

    source = datasource.ClickHouseLogSource()
    client = Mock()
    source._client = client
    client.query.return_value.named_results.return_value = interrupted()
    with pytest.raises(datasource.BackendUnavailable):
        source.query(datasource.LogQuery(src_ip="192.0.2.3"))
    assert client.query.call_count == 1


def test_stream_rows_and_count_exclude_legacy_channels():
    src, fake = _source()
    fake.rows = [{"log_id": "first"}]
    src.query(datasource.LogQuery(case_id="INV-STREAM-111111111111111111", src_ip="127.0.0.9", limit=1))
    assert len(fake.calls) == 2
    for sql, _ in fake.calls:
        assert "startsWith(trace_id,'STREAM-')" in sql and "startsWith(source_file,'stream/')" in sql
    fake.calls.clear()
    src.query(datasource.LogQuery(case_id="INV-BENCH", src_ip="127.0.0.9", limit=1))
    assert len(fake.calls) == 2
    assert all("startsWith(trace_id" not in sql for sql, _ in fake.calls)


def test_millisecond_bounds_use_dt64param():
    src, fake = _source()
    start = datetime(2026, 10, 27, 14, 0, 0, 123000, tzinfo=timezone.utc)
    end = datetime(2026, 10, 27, 14, 0, 0, 124000, tzinfo=timezone.utc)

    src.query(datasource.LogQuery(trace_id="CHAIN-CASE-01", start_time=start, end_time=end))

    from clickhouse_connect.driver.binding import DT64Param

    assert fake.calls, "应当发起查询"
    params = fake.calls[0][1]
    assert isinstance(params["start_time"], DT64Param), "边界必须用 DT64Param 绑定"
    assert isinstance(params["end_time"], DT64Param)
    # 驱动实际格式化出来的值必须保留毫秒
    formatted_start = params["start_time"].format(timezone.utc, True)
    formatted_end = params["end_time"].format(timezone.utc, True)
    assert formatted_start.endswith(".123000"), formatted_start
    assert formatted_end.endswith(".124000"), formatted_end
    assert formatted_start != formatted_end, ".123 与 .124 不能被抹成同一个值"


def test_count_query_shares_the_same_bounds():
    """列表查询与计数查询必须用同一组边界，否则 total 与 items 会对不上。"""
    src, fake = _source()
    fake.rows = [{"log_id": "first"}]
    start = datetime(2026, 10, 27, 14, 0, 0, 123000, tzinfo=timezone.utc)
    end = datetime(2026, 10, 27, 14, 0, 0, 124000, tzinfo=timezone.utc)

    src.query(datasource.LogQuery(trace_id="CHAIN-CASE-01", start_time=start, end_time=end, limit=1))

    assert len(fake.calls) == 2, "应分别查询明细与总数"
    for sql, params in fake.calls:
        assert "timestamp >=" in sql and "timestamp <=" in sql
        assert params["start_time"].format(timezone.utc, True).endswith(".123000")
        assert params["end_time"].format(timezone.utc, True).endswith(".124000")


def test_relative_window_still_uses_interval():
    """普通实时查询保持原来的 now() - INTERVAL 行为，不被绝对窗口替换。"""
    src, fake = _source()
    from datetime import timedelta

    src.query(datasource.LogQuery(trace_id="CHAIN-CASE-01", window=timedelta(hours=1)))
    sql, params = fake.calls[0]
    assert "INTERVAL" in sql
    assert params.get("window_seconds") == 3600
    assert "start_time" not in params
