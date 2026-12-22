"""为恒脑挑选未触发告警的近期活动。按授权资产、来源和时间限制抽查范围。"""

from __future__ import annotations

import hashlib
import json
import os
from collections import defaultdict
from datetime import UTC, datetime

from scripts.ops import patrol_queue as queue
from scripts.ops import realtime_watch_trigger as watch

# 轮询每十秒运行。抽查使用独立的时间预算，规则和画像触发的调查不受该预算影响。
INTERVAL = 600
WINDOW = 1800
SAMPLE_SIZE = 12


def _select(rows):
    """先保留各日志来源最近一条，再补齐近期时间线，避免 Web 流量淹没认证或网络证据。"""
    ordered = sorted(rows, key=lambda r: (r["timestamp"], r["log_id"]), reverse=True)
    by_kind = {}
    for row in ordered:
        by_kind.setdefault(row["log_source"], row)
    picked = {r["log_id"]: r for r in by_kind.values()}
    for row in ordered:
        if len(picked) >= SAMPLE_SIZE:
            break
        picked.setdefault(row["log_id"], row)
    return sorted(picked.values(), key=lambda r: (r["timestamp"], r["log_id"]))


def schedule(directory, rows, excluded, *, now=None):
    """每轮最多抽查一个来源。重启后从调查台账读取上次时间，不重置调用预算。"""
    asset = os.getenv("SECLOG_STREAM_PATROL_ASSET", "").strip()
    if not rows or not asset or asset == "unknown":
        return
    instant = (now or datetime.now(UTC)).timestamp()
    skip = set(excluded)
    with queue.connect(directory) as db:
        # 保留空闲能力给新告警。已入队、重试中或执行中的调查优先。
        if db.execute("SELECT 1 FROM investigations WHERE state='investigating' LIMIT 1").fetchone():
            return
        previous = db.execute(
            """SELECT source,started,json_extract(result,'$.input.patrol') AS patrol
               FROM investigations WHERE started>=? AND json_extract(result,'$.input.asset_id')=?""",
            (instant - WINDOW, asset),
        )
        for item in previous:
            if item["patrol"] and instant - item["started"] < INTERVAL:
                return
            skip.add((asset, item["source"]))

    groups = defaultdict(list)
    for row in rows:
        source = row.get("src_ip")
        if row.get("asset_id") != asset or not source or (asset, source) in skip:
            continue
        if not 0 <= instant - datetime.fromisoformat(row["timestamp"]).timestamp() < WINDOW:
            continue
        groups[source].append(row)
    if not groups:
        return

    # 按可关联的信息量挑选，不指定攻击类型，也允许仅有正常访问的来源进入抽查。
    def rank(source):
        records = groups[source]
        return (len({r["log_source"] for r in records}),
                len({(r.get("action_or_method"), r.get("status_code")) for r in records}),
                max(r["timestamp"] for r in records), source)

    source = max(groups, key=rank)
    sample = _select(groups[source])
    ids = [r["log_id"] for r in sample]
    fingerprint = json.dumps(["patrol", asset, source, ids]).encode()
    case = "INV-STREAM-" + hashlib.sha256(fingerprint).hexdigest()[:18]
    seed = watch.investigation_input({
        "case_id": case, "attacker_ip": source, "victim_asset": asset, "evidence_log_ids": ids,
    }, sample)
    seed.update(patrol=True, alert_summary=(
        "定时抽查。请查询样本日志，按时间关联访问、认证和网络活动，核对资产用途与授权。"
        "先判断是否存在异常，再决定是否需要补查。普通访问可判正常，证据不足时说明缺口。"
        "公网地址按网段脱敏，不能仅凭同网段认定同一访客。只引用本次查询返回的日志编号。"
    ))
    if any(row["log_source"] == "auth_log" for row in sample):
        seed["alert_summary"] += "查询认证日志后，使用本案 case_id 和 login_log_id 补查登录历史。"
    queue.register(directory, {"case_id": case, "source": source, "diagnosis": "unknown"}, sample,
                   job={"phase": "ready", "input": seed, "attempts": 0})
