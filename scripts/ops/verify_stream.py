"""用仓库样本核对三类日志。只在本次创建的 ClickHouse 内存表中测试重投与回读。"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from uuid import uuid4

from scripts.ops import stream_ingest as stream

ROOT = Path(__file__).resolve().parents[2]


def samples():
    for file, source in stream.SOURCES.items():
        name = "auth" if source == "auth_log" else source
        path = ROOT / "data/full_chain_logs/raw_samples" / f"{name}_sample.log"
        if file == "dns.log" and not path.exists():
            continue
        lines = path.read_text(encoding="utf-8").splitlines()
        fields = stream.logs._zeek_fields(lines)
        for offset, line in enumerate(lines):
            if not line or line.startswith("#"):
                continue
            if fields:
                line = json.dumps(dict(zip(fields, line.split("\t"), strict=True)))
            yield {
                "@timestamp": "2026-10-27T14:00:00Z", "message": line,
                "fields": {"asset_id": "web-prod-01", "asset_ip": "10.0.0.15"},
                "log": {"file": {"path": "/logs/" + file}, "offset": offset},
            }


def check():
    table = "log_ai.stream_check_" + uuid4().hex
    env = stream.ch.load_env(ROOT)

    def query(sql):
        return stream.ch.ch_query(env, sql.replace("log_ai.full_chain_logs", table, 1))

    stream.ch.ch_query(env, f"CREATE TABLE {table} AS log_ai.full_chain_logs ENGINE=Memory")
    try:
        counts = Counter()
        ids = set()
        for sample in samples():
            parsed = json.loads(stream.parse_message(json.dumps(sample)))
            if "error" in parsed:
                raise ValueError("项目样本解析失败")
            current = stream.store_event(parsed, query)
            if current in ids or stream.store_event(parsed, query) != current:
                raise ValueError("证据编号重复或漂移")
            ids.add(current)
            counts[parsed["row"]["log_source"]] += 1
        total = int(query(f"SELECT count() FROM {table}"))
        if total != len(ids) or not {"nginx_access", "auth_log", "zeek_conn", "zeek_http"} <= counts.keys():
            raise ValueError("多源覆盖或重放去重失败")
        from scripts.ops import stream_watch

        readback = stream_watch.recent(query)
        seeds = [seed for seed, _ in stream_watch.cases(readback)]
        if {row["log_id"] for row in readback} != ids or not seeds:
            raise ValueError("巡检取证不完整或未发现线索")
        return {"counts": counts, "stored": total, "replayed": len(ids), "investigations": len(seeds)}
    finally:
        stream.ch.ch_query(env, f"DROP TABLE {table} SYNC")


if __name__ == "__main__":
    print(json.dumps(check()))
