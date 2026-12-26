"""用仓库样本核对三类日志。只在本次创建的 ClickHouse 内存表中测试重投与回读。"""

from __future__ import annotations

import argparse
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


def capture_samples(folder, *, asset="unknown"):
    from scripts.ops.import_capture import fingerprint

    # 仓库历史回环样本沿用原设置。其他抓包使用指定台账资产，由解析器逐条核对端点。
    address = "127.0.0.1" if asset == "unknown" else stream.asset_registry().get(asset)
    if not address:
        raise ValueError("抓包所属资产未登记")
    for manifest in (folder / "logs/pcap").glob("*/manifest.json"):
        report = json.loads(manifest.read_text(encoding="utf-8"))
        digest = manifest.parent.name
        if digest != report["pcap_sha256"] or fingerprint(folder / "archive" / (digest + ".pcap")) != digest:
            raise ValueError("原始抓包摘要错误")
        for name in ("http.log", "conn.log", "dns.log"):
            if name not in report["logs"]:
                continue
            path = manifest.parent / name
            if fingerprint(path) != report["logs"][name]["sha256"]:
                raise ValueError("网络日志摘要错误")
            offset = 0
            with path.open("rb") as handle:
                for line in handle:
                    yield {
                        "message": line.decode().strip(),
                        "fields": {"asset_id": asset, "asset_ip": address},
                        "log": {"file": {"path": "/logs/pcap/" + digest + "/" + name}, "offset": offset},
                    }
                    offset += len(line)


def recorded():
    """项目实采样本中，回环抓包没有绑定台账资产，按 unknown 保存。"""
    for relative, name, asset, address in (
        ("nginx_access/access.log", "access.log", "web-prod-01", "10.0.0.15"),
        ("auth/auth_sample.log", "auth.log", "nas-host-01", "10.0.0.20"),
        ("zeek/conn.log", "conn.log", "unknown", "127.0.0.1"),
        ("zeek/http.log", "http.log", "unknown", "127.0.0.1"),
    ):
        columns = None
        offset = 0
        with (ROOT / "data/full_chain_logs/raw" / relative).open("rb") as handle:
            for raw in handle:
                position = offset
                offset += len(raw)
                line = raw.decode("utf-8").rstrip("\r\n")
                if line.startswith("#fields"):
                    columns = line.split("\t")[1:]
                if not line or line.startswith("#"):
                    continue
                if columns:
                    line = json.dumps(dict(zip(columns, line.split("\t"), strict=True)))
                yield {
                    "@timestamp": "2026-11-02T00:00:00Z", "message": line,
                    "fields": {"asset_id": asset, "asset_ip": address},
                    "log": {"file": {"path": "/logs/" + name}, "offset": position},
                }


def check(capture=None, *, use_recorded=False, capture_asset="unknown"):
    table = "log_ai.stream_check_" + uuid4().hex
    env = stream.ch.load_env(ROOT)

    def query(sql):
        return stream.ch.ch_query(env, sql.replace("log_ai.full_chain_logs", table, 1))

    stream.ch.ch_query(env, f"CREATE TABLE {table} AS log_ai.full_chain_logs ENGINE=Memory")
    try:
        counts = Counter()
        ids = set()
        inputs = list(recorded() if use_recorded else samples())
        if capture:
            inputs.extend(capture_samples(capture, asset=capture_asset))
        refs = {}
        auxiliary = 0
        for sample in inputs:
            parsed = json.loads(stream.parse_message(json.dumps(sample)))
            if parsed.get("ignored") == "auth_session_auxiliary":
                auxiliary += 1
                continue
            if "error" in parsed:
                raise ValueError("项目样本解析失败")
            current = stream.store_event(parsed, query)
            if current in ids or stream.store_event(parsed, query) != current:
                raise ValueError("证据编号重复或漂移")
            ids.add(current)
            if parsed.get("capture_id"):
                refs[current] = parsed["capture_id"]
            counts[parsed["row"]["log_source"]] += 1
        total = int(query(f"SELECT count() FROM {table}"))
        if total != len(ids) or auxiliary + total != len(inputs) or not {"nginx_access", "auth_log", "zeek_conn", "zeek_http"} <= counts.keys():
            raise ValueError("多源覆盖或重放去重失败")
        from scripts.ops import stream_watch

        readback = stream_watch.recent(query)
        seeds = [seed for seed, _ in stream_watch.cases(readback)]
        if {row["log_id"] for row in readback} != ids or not seeds:
            raise ValueError("巡检取证不完整或未发现线索")
        observed = {r["log_id"]: r["capture_id"] for r in readback if r.get("capture_id")}
        if observed != refs or (capture and not refs):
            raise ValueError("抓包引用回读失败")
        return {"counts": counts, "stored": total, "replayed": len(ids), "investigations": len(seeds),
                "capture_references": len(refs), "input_records": len(inputs), "auxiliary_records": auxiliary}
    finally:
        stream.ch.ch_query(env, f"DROP TABLE {table} SYNC")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path)
    parser.add_argument("--capture-asset", default="unknown", help="抓包对应的台账资产编号，默认使用回环样本")
    parser.add_argument("--recorded", action="store_true")
    args = parser.parse_args()
    print(json.dumps(check(args.capture, use_recorded=args.recorded, capture_asset=args.capture_asset)))
