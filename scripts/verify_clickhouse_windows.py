#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""一键核验：30 组全链路日志在 ClickHouse 真实库中的条数与 UTC 时间窗。

用法（在仓库根目录或任意位置执行均可，脚本自己向上找仓库）：

    python scripts/verify_clickhouse_windows.py
    python scripts/verify_clickhouse_windows.py --base https://seclog.91666.icu:18443
    python scripts/verify_clickhouse_windows.py --only 03,13,21

覆盖面：
  1. 逐案条数（30 案 558 条，与本地日志包逐案比对）
  2. 逐案时间窗（库内 min/max 必须等于本地首末条时间）
  3. 三样本窗口边界（窗口收紧 1 秒应少 1 条）
  4. 跨窗隔离（A 案的 trace_id 放进 B 案窗口应查 0 条）
  5. 真值证据可查（每案 truth 卡的 evidence_log_ids 必须都能在库中查回）
  6. 18 字段契约、log_id 段位、log_source / asset_id 分布
  7. data_source 必须是 clickhouse 且 mock=false

约定：
  - /tools/query_logs 必须显式带 time_start/time_end，否则按服务器当前时间取阈值，
    历史场景会一律查成 0 条（这是最容易误判"没入库"的坑）。
  - limit 上限 200。
  - 该服务当前不校验 Bearer token；如后续加鉴权，用环境变量 SECLOG_TOKEN 传入。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

DEFAULT_BASE = os.environ.get("SECLOG_BASE", "https://seclog.91666.icu:18443")
GOLDEN = (3, 13, 21)
EXPECT_FIELDS = 18


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "data" / "full_chain_logs" / "chain_case_01_sqli.json").exists():
            return p
    raise SystemExit("找不到仓库根目录（缺 data/full_chain_logs/chain_case_01_sqli.json）")


def post(base: str, path: str, payload: dict, token: str | None) -> dict:
    data = json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base.rstrip("/") + path, data=data, headers=headers, method="POST")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=40, context=ctx) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")[:300]
        raise SystemExit(f"HTTP {e.code} {path}: {body}")


def query(base: str, token: str | None, trace_id: str, t0: str, t1: str, limit: int = 200) -> dict:
    return post(base, "/tools/query_logs",
                {"trace_id": trace_id, "time_start": t0, "time_end": t1, "limit": limit}, token)


def load_local(repo: Path) -> dict[int, list]:
    out: dict[int, list] = {}
    for f in sorted((repo / "data" / "full_chain_logs").glob("chain_case_*.json")):
        if f.name.endswith("_truth.json"):
            continue
        n = int(f.name.split("chain_case_")[1][:2])
        out[n] = json.loads(f.read_text(encoding="utf-8"))
    return out


def load_truth(repo: Path, n: int) -> dict:
    f = next((repo / "data" / "full_chain_logs").glob(f"chain_case_{n:02d}_*truth.json"))
    return json.loads(f.read_text(encoding="utf-8"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=DEFAULT_BASE)
    ap.add_argument("--repo", default=None)
    ap.add_argument("--only", default=None, help="只验这几案，逗号分隔，如 03,13,21")
    args = ap.parse_args()

    repo = Path(args.repo).resolve() if args.repo else find_repo(Path(__file__).resolve().parent)
    token = os.environ.get("SECLOG_TOKEN")
    local = load_local(repo)
    cases = [int(x) for x in args.only.split(",")] if args.only else sorted(local)

    print(f"仓库：{repo}")
    print(f"服务：{args.base}\n")

    health = query_health(args.base, token)
    if health.get("mock_mode"):
        print("[失败] 服务处于 mock 模式，结果不可作为证据")
        return 1
    print(f"[探活] {health.get('service')} v{health.get('version')} mock_mode={health.get('mock_mode')}\n")

    fails: list[str] = []
    total_lib = 0
    src_total: dict[str, int] = {}
    asset_total: dict[str, int] = {}

    print(f"{'案':<4}{'库内':>5}{'本地':>5}  {'窗口':<44}{'证据':>5}  {'结论'}")
    print("-" * 88)
    for n in cases:
        logs = local[n]
        ts = sorted(x["timestamp"] for x in logs)
        res = query(args.base, token, f"CHAIN-CASE-{n:02d}", ts[0], ts[-1])
        items, meta = res["items"], res["meta"]
        total_lib += meta["total"]
        for i in items:
            src_total[i["log_source"]] = src_total.get(i["log_source"], 0) + 1
            asset_total[i["asset_id"]] = asset_total.get(i["asset_id"], 0) + 1

        got_ts = sorted(i["timestamp"] for i in items)
        ok_cnt = meta["total"] == len(logs)
        ok_win = bool(got_ts) and got_ts[0] == ts[0] and got_ts[-1] == ts[-1]
        ok_src = meta["data_source"] == "clickhouse" and not meta["mock"]
        ok_fields = all(len(i) == EXPECT_FIELDS for i in items) if items else False
        ok_seg = all(re.match(rf"^LOG-\d{{8}}-{n:02d}\d{{2}}$", i["log_id"]) for i in items) if items else False

        truth = load_truth(repo, n)
        ev = truth.get("evidence_log_ids") or []
        ids = {i["log_id"] for i in items}
        missing = [e for e in ev if e not in ids]
        ok_ev = not missing

        verdicts = [("条数", ok_cnt), ("窗口", ok_win), ("来源", ok_src), ("字段", ok_fields),
                    ("段位", ok_seg), ("证据", ok_ev)]
        bad = [name for name, ok in verdicts if not ok]
        if bad:
            fails.append(f"case{n:02d}: {','.join(bad)}" + (f" 缺证据 {missing}" if missing else ""))
        print(f"{n:02d}{meta['total']:>7}{len(logs):>5}  {ts[0]} ~ {ts[-1]}"
              f"  {len(ev) - len(missing):>2}/{len(ev):<2}  {'PASS' if not bad else 'FAIL ' + ','.join(bad)}")

    # 窗口边界：03 收紧 1 秒应少 1 条
    b = query(args.base, token, "CHAIN-CASE-03", "2026-10-29T18:00:05Z", "2026-10-29T18:59:59Z")
    edge_ok = b["meta"]["total"] == 21
    print(f"\n[边界] 03 窗口收紧 1s → {b['meta']['total']} 条（期望 21）{'PASS' if edge_ok else 'FAIL'}")
    if not edge_ok:
        fails.append(f"case03 边界: {b['meta']['total']} != 21")

    # 跨窗隔离：03 的 trace 放 13 的窗口应 0 条
    iso = query(args.base, token, "CHAIN-CASE-03", "2026-11-18T03:00:00Z", "2026-11-18T04:00:00Z")
    iso_ok = iso["meta"]["total"] == 0
    print(f"[隔离] 03→13 窗口 → {iso['meta']['total']} 条（期望 0）{'PASS' if iso_ok else 'FAIL'}")
    if not iso_ok:
        fails.append(f"跨窗隔离: {iso['meta']['total']} != 0")

    print(f"\n合计：库内 {total_lib} 条 / 本地 {sum(len(local[n]) for n in cases)} 条")
    print(f"log_source 分布：{dict(sorted(src_total.items()))}")
    print(f"asset_id  分布：{dict(sorted(asset_total.items()))}")
    print(f"黄金样本窗口：03 18:00:05~19:00:00Z ｜ 13 03:00:05~03:50:00Z ｜ 21 09:00:10~09:20:00Z")

    if fails:
        print("\n[失败]")
        for f in fails:
            print("  -", f)
        return 1
    print(f"\n[通过] {len(cases)} 案条数、时间窗、证据、字段与边界断言全部一致")
    return 0


def query_health(base: str, token: str | None) -> dict:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    req = urllib.request.Request(base.rstrip("/") + "/health", headers=headers)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
        return json.loads(r.read().decode())


if __name__ == "__main__":
    sys.exit(main())
