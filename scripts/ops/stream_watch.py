"""从 ClickHouse 的新增流式日志发现线索，按资产与来源分组，提交恒脑只读调查。"""

from __future__ import annotations

import hashlib
import json
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from scripts import ingest_clickhouse as ch
from scripts.ops import realtime_watch_trigger as watch
from scripts.ops.patrol_hengnao import write
from src.ai_engine.verify import verify_triage

ROOT = Path(__file__).resolve().parents[2]
STATE = ROOT / "work/stream"


def recent(query):
    # 按入库时刻筛选，保留离线采集时间用于模型调查。排除回放和独立靶机数据。
    rows = query(
        "SELECT * EXCEPT(ingest_time,source_file,raw_log,user_name,timestamp),user_name AS user,"
        "formatDateTime(timestamp,'%Y-%m-%dT%H:%i:%SZ','UTC') AS timestamp "
        "FROM log_ai.full_chain_logs WHERE startsWith(trace_id,'STREAM-') AND startsWith(source_file,'stream/') "
        "AND ingest_time >= now() - INTERVAL 30 MINUTE ORDER BY timestamp,log_id "
        "SETTINGS output_format_json_quote_64bit_integers=0 FORMAT JSONEachRow"
    )
    return [json.loads(line) for line in rows.splitlines()]


def cases(rows):
    assets = defaultdict(list)
    for row in rows:
        assets[row["asset_id"]].append(row)
    for asset, records in assets.items():
        groups = defaultdict(list)
        for clue in watch.run_detection(records, ROOT):
            source = clue.get("src_ip") or (clue.get("evidence") or {}).get("src_ip")
            if source and watch.is_high_suspicion(clue):
                groups[source].append(clue)
        for source, clues in groups.items():
            related = [r for r in records if r["src_ip"] == source]
            if not related:
                continue
            alert = watch.build_alert(clues, related, asset_id=asset)
            referenced = {k for clue in clues for k in (clue.get("related_event_ids") or [])}
            referenced.update(clue.get("event_id") for clue in clues)
            ids = sorted({r["log_id"] for r in related} & referenced)
            if not ids:
                continue
            # 聚合规则有时只给触发阈值的最后一条日志。补齐该时刻前 30 秒的同源失败请求，
            # 让模型自行核对路径数量、授权与影响，不把历史结论或预设答案放进调查。
            context = ""
            if any(clue["attack_type"] == "Scanning_Probe" for clue in clues):
                end = max(datetime.fromisoformat(r["timestamp"]) for r in related if r["log_id"] in ids)
                misses = [
                    r for r in related
                    if r["log_source"] == "nginx_access" and r["status_code"] == 404
                    and 0 <= (end - datetime.fromisoformat(r["timestamp"])).total_seconds() <= 30
                ]
                if misses:
                    ids = sorted(set(ids) | {r["log_id"] for r in misses})
                    paths = {r["uri_or_target"] for r in misses}
                    context = (
                        f"本地规则在30秒内统计到{len(misses)}次404，涉及{len(paths)}个不同路径。"
                        "请复核路径去重、是否授权、是否为单一失效链接重试，区分探测行为和后续利用。"
                    )
            fingerprint = json.dumps([asset, source, ids]).encode()
            alert.update(case_id="INV-" + hashlib.sha256(fingerprint).hexdigest()[:18], evidence_log_ids=ids)
            seed = watch.investigation_input(alert, related)
            seed["alert_summary"] = (
                "该资产出现异常活动。请按证据编号核对访问、认证、网络日志与授权。"
                "公网地址已按网段脱敏，同网段记录未必来自同一主体。" + context
            )
            yield seed, records


def poll(query, config, directory):
    rows = recent(query)
    for seed, records in cases(rows):
        path = directory / (seed["case_id"] + ".json")
        if path.exists():
            continue
        response = watch.post_to_hengnao(seed, config)
        result = response.get("result", {})
        known = [r["log_id"] for r in records if seed["time_start"] <= r["timestamp"] <= seed["time_end"]]
        check = verify_triage(result, evidence_log_ids=known, case_id=seed["case_id"])
        valid = (
            response.get("status") == "sent" and check.ok and result["victim_asset"] == seed["asset_id"]
            and bool(set(result["evidence_log_ids"]) & set(seed["evidence_log_ids"]))
        )
        status = "needs_review"
        if valid and not result["requires_human_approval"] and result["attack_type"] != "insufficient_evidence":
            status = "investigated"
        # 脱敏网段不能作为单一执行目标。保留可追溯的诊断与对应证据，交授权后台复核。
        write(path, {
            "input": seed, "status": status,
            "result": result if valid else None, "checked_at": time.time(),
            "error": None if valid else response.get("error", "invalid_evidence"),
        })
        print(seed["case_id"], status, flush=True)


if __name__ == "__main__":
    STATE.mkdir(exist_ok=True, parents=True)
    config = watch.openapi_config()
    if not config or config["base_url"] != "https://www.das-ai.com":
        raise RuntimeError("检查恒脑开放服务配置")
    env = ch.load_env(ROOT)
    print("READY", flush=True)
    while True:
        try:
            poll(lambda sql: ch.ch_query(env, sql), config, STATE)
        except (OSError, RuntimeError, ValueError) as exc:
            print("watch_error", type(exc).__name__, flush=True)
        time.sleep(10)
