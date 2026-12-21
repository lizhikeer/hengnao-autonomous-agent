"""并行调用只共享已完整加载的 BGE，失败的构造不能留在缓存中。"""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from time import sleep

import pytest

from src.knowledge import search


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
