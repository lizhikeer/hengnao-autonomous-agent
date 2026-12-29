"""并行调用只共享已完整加载的 BGE，失败的构造不能留在缓存中。"""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from time import sleep

import pytest

from src.knowledge import search
from src.knowledge.tests.conftest import FakeEncoder, source_files


@pytest.fixture(autouse=True)
def reset():
    search._query_encoder.cache_clear()
    yield
    search._query_encoder.cache_clear()


def test_parallel_first_search_loads_once_and_keeps_request_stores_separate(tmp_path, monkeypatch):
    monkeypatch.setenv("BGE_MODEL_PATH", str(tmp_path))
    start = Barrier(6)
    loads, stores, closed = [], [], []

    def build(path):
        loads.append(path)
        sleep(0.03)
        return object()

    class Service:
        def __init__(self, config, *, encoder):
            self.encoder = encoder
            stores.append(self)

        def search(self, query, **kwargs):
            return self.encoder

        def close(self):
            closed.append(self)

    def query(_):
        start.wait(timeout=3)
        return search.hybrid_search("单次访问失败")

    monkeypatch.setattr(search, "_QueryEncoder", build)
    monkeypatch.setattr(search, "KnowledgeService", Service)
    with ThreadPoolExecutor(max_workers=6) as workers:
        results = list(workers.map(query, range(6)))
    assert len(set(results)) == 1 and loads == [str(tmp_path)]
    assert len(set(stores)) == 6 and set(closed) == set(stores)


def test_retries_failed_load_and_invalidates_replaced_files(tmp_path, monkeypatch):
    model = tmp_path / "model.safetensors"
    model.write_bytes(b"first")
    loads = []

    def build(path):
        loads.append(path)
        if len(loads) == 1:
            raise RuntimeError("加载失败")
        return object()

    monkeypatch.setattr(search, "_QueryEncoder", build)
    with pytest.raises(RuntimeError, match="加载失败"):
        search._shared_encoder(str(tmp_path))
    first = search._shared_encoder(str(tmp_path))
    assert first is search._shared_encoder(str(tmp_path))
    model.write_bytes(b"replacement")
    assert first is not search._shared_encoder(str(tmp_path))
    assert len(loads) == 3


def test_concurrent_local_reads_release_the_index_even_after_error(tmp_path, card, monkeypatch):
    monkeypatch.setenv("KNOWLEDGE_SQLITE_PATH", str(tmp_path / "cards.sqlite3"))
    monkeypatch.setenv("QDRANT_LOCAL_PATH", str(tmp_path / "vectors"))
    monkeypatch.setattr(search, "_shared_encoder", lambda _: FakeEncoder())
    paths, manifest = source_files(tmp_path, [card])
    service = search.KnowledgeService(search.KnowledgeConfig.from_env(), encoder=FakeEncoder())
    try:
        service.ingest_files(paths, manifest=manifest, reviewed_by="fixture")
    finally:
        service.close()
    original = search.KnowledgeService.search
    start = Barrier(6)

    def hold(self, query, **kwargs):
        # 用真实客户端持有目录，其他线程同时打开相同路径将触发 Qdrant 文件锁冲突。
        self.vectors.initialize()
        sleep(0.025)
        if query == "failed":
            raise ValueError("测试中断")
        return original(self, query, **kwargs)

    monkeypatch.setattr(search.KnowledgeService, "search", hold)

    def query(i):
        start.wait(timeout=4)
        if i == 0:
            with pytest.raises(ValueError, match="测试中断"):
                search.hybrid_search("failed")
            return None
        return search.hybrid_search("登录失败", filters={"knowledge_only": True})[0]["card_id"]

    with ThreadPoolExecutor(max_workers=6) as workers:
        assert list(workers.map(query, range(6))) == [None, *([card["card_id"]] * 5)]
    assert search.hybrid_search("登录失败")[0]["card_id"] == card["card_id"]


def test_only_equivalent_local_paths_share_one_lock(tmp_path):
    with search._local_access(tmp_path / "vectors") as acquired:
        assert acquired
        lock = search._local_access(tmp_path / "data" / ".." / "vectors")
        assert not lock.acquire(blocking=False)
        with search._local_access(tmp_path / "separate"):
            with search._local_access(None):
                assert lock.locked()
