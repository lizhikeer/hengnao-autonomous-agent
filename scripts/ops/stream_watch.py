"""从 ClickHouse 的新增流式日志发现线索，按资产与来源分组，提交恒脑只读调查。"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from scripts import ingest_clickhouse as ch
from scripts.ops import patrol_queue as queue
from scripts.ops import realtime_watch_trigger as watch
from scripts.ops import stream_response
from scripts.ops.patrol_hengnao import write
from scripts.ops.propose_case_memory import propose_case_memory
from src.ai_engine.verify import verify_triage
from src.operations import case_feedback

ROOT = Path(__file__).resolve().parents[2]
STATE = ROOT / "work/stream"


def recent(query):
    # 按入库时刻筛选，保留离线采集时间用于模型调查。排除回放和独立靶机数据。
    rows = query(
        "SELECT * EXCEPT(ingest_time,source_file,raw_log,user_name,timestamp),user_name AS user,"
        "extract(source_file,'/pcap/([a-f0-9]{64})$') AS capture_id,"
        "formatDateTime(timestamp,'%Y-%m-%dT%H:%i:%SZ','UTC') AS timestamp "
        "FROM log_ai.full_chain_logs WHERE startsWith(trace_id,'STREAM-') AND startsWith(source_file,'stream/') "
        "AND ingest_time >= now() - INTERVAL 30 MINUTE ORDER BY timestamp,log_id "
        "SETTINGS output_format_json_quote_64bit_integers=0 FORMAT JSONEachRow"
    )
    return [json.loads(line) for line in rows.splitlines()]


def cases(rows):
    assets = defaultdict(list)
    for row in rows:
        if not row.get("asset_id") or row["asset_id"] == "unknown":
            continue
        assets[row["asset_id"]].append(row)
    for asset, records in assets.items():
        groups = defaultdict(list)
        for clue in watch.run_detection(records, watch.ROOT):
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
            if any(str(clue.get("attack_type", "")).lower() in {"brute_force", "credential_stuffing"} for clue in clues):
                end = max(datetime.fromisoformat(r["timestamp"]) for r in related if r["log_id"] in ids)
                attempts = [
                    r for r in related if r["log_source"] == "auth_log"
                    and r["action_or_method"] in {"login_failure", "login_success"}
                    and 0 <= (end - datetime.fromisoformat(r["timestamp"])).total_seconds() <= 300
                ]
                if attempts:
                    ids = sorted(set(ids) | {r["log_id"] for r in attempts})
                    context = "请按账号、来源和事件时间核对认证失败、后续成功及会话活动，排除正常重试。"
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
                    context += (
                        f"本地规则在30秒内统计到{len(misses)}次404，涉及{len(paths)}个不同路径。"
                        "请复核路径去重、是否授权、是否为单一失效链接重试，区分探测行为和后续利用。"
                    )
            fingerprint = json.dumps([asset, source, ids]).encode()
            alert.update(case_id="INV-STREAM-" + hashlib.sha256(fingerprint).hexdigest()[:18], evidence_log_ids=ids)
            seed = watch.investigation_input(alert, related)
            seed["alert_summary"] = (
                "该资产出现异常活动。请按证据编号核对访问、认证、网络日志与授权。"
                "公网地址已按网段脱敏，同网段记录未必来自同一主体。" + context
            )
            yield seed, records


def _candidate(folder, verdict, evidence):
    card_id = "MEM-REVIEW-" + verdict["case_id"]
    write(folder / "evidence.json", evidence)
    write(folder / "hengnao.json", verdict)
    receipt = propose_case_memory(
        folder / "hengnao.json", root=ROOT, raw_logs=folder / "evidence.json",
        card_id=card_id, output_dir=folder / "pending", dataset_split="production",
        stream_bindings={r["log_id"]: r["trace_id"] for r in evidence},
    )
    return receipt["card_id"]


def _context(kb, seed, rows):
    """仅附加经人工批准的查证方法，去除同调查、同日志链、证据原文和既往结论。"""
    refs = {r["trace_id"] for r in rows if r["log_id"] in seed["evidence_log_ids"]}
    cards = kb.search(seed["alert_summary"], top_k=3, filters={
        "exclude_investigation_id": seed["case_id"], "exclude_scenario_ids": sorted(refs),
    })
    notes = []
    for card in cards:
        if card["review_status"] != "approved" or card["dataset_split"] != "production":
            continue
        if card["case_details"]["verification"]["method"] != "human_evidence_review":
            continue
        notes.append({
            "card_id": card["card_id"], "version": card["version"],
            "reference": card["case_details"]["verification"]["reference"],
            "condition": card["trigger_conditions"][0], "steps": card["investigation_steps"][:1],
            "revision": card.get("error_revision_note", ""),
        })
    if notes:
        seed["memory"] = notes
        seed["alert_summary"] += " memory 中的历史案例已经审核，仅供选择查证步骤。请核对适用条件，结论须引用本次查询日志。"


def _run(seed, records, config, directory, kb):
    case = seed["case_id"]
    folder = directory / case
    folder.mkdir(exist_ok=True)
    triggers = [r for r in records if r["log_id"] in seed["evidence_log_ids"]]
    queue.register(directory, {"case_id": case, "source": seed["src_ip"], "diagnosis": "unknown"}, triggers)
    if (folder / "result.json").exists():
        return json.loads((folder / "result.json").read_text(encoding="utf-8"))
    if kb is not None:
        _context(kb, seed, records)
    write(folder / "seed.json", seed)
    response = watch.post_to_hengnao(seed, config)
    result = response.get("result", {})
    start, end = (datetime.fromisoformat(seed[key]) for key in ("time_start", "time_end"))
    relevant = [r for r in records if start <= datetime.fromisoformat(r["timestamp"]) <= end]
    known = [r["log_id"] for r in relevant]
    check = verify_triage(result, evidence_log_ids=known, case_id=case)
    in_scope = (
        response.get("status") == "sent" and check.ok and result["victim_asset"] == seed["asset_id"]
        and len(set(known)) == len(known)
        and bool(set(result["evidence_log_ids"]) & set(seed["evidence_log_ids"]))
    )
    verified = in_scope and stream_response.call_api(
        "verify_results", {"case_id": case, "results": result}
    ).get("verified") is True
    record = {
        "input": seed, "case_id": case, "status": "needs_review", "checked_at": time.time(),
        "result": result if verified else None, "registry_verified": verified,
        "error": None if verified else response.get("error", "unregistered" if in_scope else "invalid_evidence"),
        "out_of_scope_count": len(set(result.get("evidence_log_ids", [])) - set(known)),
    }
    if verified:
        evidence = [
            {k: v for k, v in r.items() if k not in {"attack_stage_hint", "raw_log", "source_file"}}
            for r in relevant if r["log_id"] in result["evidence_log_ids"]
        ]
        disposition = stream_response.submit(folder, seed, result, evidence)
        record.update(diagnosis=result["attack_type"], disposition=disposition)
        if disposition["status"] == "executed":
            record["action"] = disposition
        if disposition["status"] == "approval_required":
            record["approval_id"] = disposition["approval_id"]
        try:
            record["candidate"] = _candidate(folder, result, evidence)
        except (ValueError, OSError) as exc:
            record["error"] = type(exc).__name__
    write(folder / "result.json", record)
    return record


def recover(directory):
    """进程重启时恢复已完成的回执。没有回执的旧任务只标记待核对，避免重复申请。"""
    queue.initialize(directory)
    for job in queue.active(directory):
        case = job["case_id"]
        folder = directory / case
        result_file = folder / "result.json"
        if result_file.is_file():
            record = json.loads(result_file.read_text(encoding="utf-8"))
        else:
            record = {"case_id": case, "status": "needs_review", "error": "interrupted"}
            receipt = folder / "disposition.json"
            if receipt.is_file():
                record["disposition"] = json.loads(receipt.read_text(encoding="utf-8"))
                record["input"] = json.loads((folder / "seed.json").read_text(encoding="utf-8"))
            write(result_file, record)
        queue.complete(directory, case, record)
        write(directory / (case + ".json"), record)


def poll(query, config, directory, kb=None):
    queue.initialize(directory)
    reconcile(directory)
    rows = recent(query)
    for seed, records in cases(rows):
        path = directory / (seed["case_id"] + ".json")
        if path.exists() or (directory / path.name.replace("INV-STREAM-", "INV-", 1)).exists():
            continue
        record = _run(seed, records, config, directory, kb)
        queue.complete(directory, seed["case_id"], record)
        write(path, record)
        print(seed["case_id"], record["status"], record["error"], flush=True)


def reconcile(directory):
    """即使没有新日志，也继续追踪已有处置结果，凭据不写入调查记录。"""
    with queue.connect(directory) as db:
        cases = db.execute(
            """SELECT case_id FROM investigations WHERE json_extract(result,'$.disposition.status')
               IN ('approval_required','executed')"""
        ).fetchall()
    for item in cases:
        case = item["case_id"]
        folder = directory / case
        record = json.loads((folder / "result.json").read_text(encoding="utf-8"))
        if not stream_response.refresh(record):
            continue
        write(folder / "result.json", record)
        with queue.connect(directory) as db:
            db.execute("UPDATE investigations SET action_id=?,result=?,updated=? WHERE case_id=?",
                       (record["disposition"].get("action_id"), json.dumps(record, ensure_ascii=False), time.time(), case))
        write(directory / (case + ".json"), record)


def memory():
    from src.knowledge.config import KnowledgeConfig
    from src.knowledge.search import KnowledgeService

    return KnowledgeService(KnowledgeConfig(
        model_path=os.environ["BGE_MODEL_PATH"],
        sqlite_path=str(STATE / "cards.sqlite3"), qdrant_path=str(STATE / "qdrant"),
    ))


if __name__ == "__main__":
    STATE.mkdir(exist_ok=True, parents=True)
    config = watch.openapi_config()
    if not config or config["base_url"] != "https://www.das-ai.com":
        raise RuntimeError("检查恒脑开放服务配置")
    env = ch.load_env(ROOT)
    kb = None
    recover(STATE)
    print("READY", flush=True)
    while True:
        try:
            reviews = case_feedback.statuses()
            if kb is None and any(
                name.startswith("INV-") and item["state"] in {"queued", "published"}
                for name, item in reviews.items()
            ):
                kb = memory()
            if kb is not None:
                case_feedback.process_one(STATE, ROOT, kb, stream=True)
            poll(lambda sql: ch.ch_query(env, sql), config, STATE, kb)
        except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
            print("watch_error", type(exc).__name__, flush=True)
        time.sleep(10)
