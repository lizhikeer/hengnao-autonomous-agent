"""从 ClickHouse 的新增流式日志发现线索，按资产与来源分组，提交恒脑只读调查。"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

from scripts import ingest_clickhouse as ch
from scripts.ops import patrol_queue as queue
from scripts.ops import realtime_watch_trigger as watch
from scripts.ops import (
    stream_effect,
    stream_investigation,
    stream_patrol,
    stream_response,
)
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


def login_history(query, current):
    """只读前 30 个完整 UTC 日的成功认证。当前和回放数据不能污染用户历史。"""
    if not any(row.get("log_source") == "auth_log" and row.get("user") for row in current):
        return []
    end = min(datetime.fromisoformat(row["timestamp"]) for row in current).astimezone(UTC).date()
    start = end - timedelta(days=30)
    sql = (
        "SELECT log_id,trace_id,asset_id,src_ip,user_name AS user,action_or_method,log_source,"
        "formatDateTime(timestamp,'%Y-%m-%dT%H:%i:%SZ','UTC') AS timestamp "
        "FROM log_ai.full_chain_logs AS facts WHERE startsWith(trace_id,'STREAM-') AND startsWith(source_file,'stream/') "
        "AND log_source='auth_log' AND action_or_method='login_success' AND user_name!='' AND src_ip!='' "
        # 限定表名，防止 ClickHouse 把条件中的时间列替换成输出的 ISO 字符串别名。
        f"AND facts.timestamp >= toDateTime('{start}', 'UTC') AND facts.timestamp < toDateTime('{end}', 'UTC') "
        "AND ingest_time < now() - INTERVAL 30 MINUTE ORDER BY facts.timestamp DESC LIMIT 50001 FORMAT JSONEachRow"
    )
    rows = [json.loads(line) for line in query(sql).splitlines()]
    if len(rows) > 50000:
        # 截断会把见过的来源误认为新来源，保留常规检测但不生成偏离结论。
        return []
    users = {(r["asset_id"], r.get("user")) for r in current}
    return [
        r for r in rows if (r.get("asset_id"), r.get("user")) in users and r.get("src_ip")
        and r.get("action_or_method") == "login_success" and r.get("log_source") == "auth_log"
        and r.get("trace_id", "").startswith("STREAM-")
        and start <= datetime.fromisoformat(r["timestamp"]).astimezone(UTC).date() < end
    ]


def _profile_signal(clue):
    deviations = {
        d["deviation_type"] for d in clue.get("baseline_deviations", [])
        if d.get("sample_days", 0) >= 3 and d.get("confidence", 0) >= 0.6
    }
    return {"new_source_ip", "outside_active_hours"} <= deviations


def cases(rows, *, history=()):
    assets = defaultdict(list)
    for row in rows:
        if not row.get("asset_id") or row["asset_id"] == "unknown":
            continue
        assets[row["asset_id"]].append(row)
    for asset, records in assets.items():
        groups = defaultdict(list)
        prior = [r for r in history if r["asset_id"] == asset]
        for clue in watch.run_detection(records, watch.ROOT, history=prior):
            source = clue.get("src_ip") or (clue.get("evidence") or {}).get("src_ip")
            if source and (watch.is_high_suspicion(clue) or _profile_signal(clue)):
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
            profile = any(_profile_signal(clue) for clue in clues)
            context = ""
            if profile:
                context = (
                    "相对于本资产此前30个完整自然日的成功认证记录，账号从新来源在非常用时段活动。"
                    "请核查账号授权、维护安排和关联操作，不能仅据画像偏离认定恶意。"
                )
            if any(str(clue.get("attack_type", "")).lower() in {"brute_force", "credential_stuffing"} for clue in clues):
                end = max(datetime.fromisoformat(r["timestamp"]) for r in related if r["log_id"] in ids)
                attempts = [
                    r for r in related if r["log_source"] == "auth_log"
                    and r["action_or_method"] in {"login_failure", "login_success"}
                    and 0 <= (end - datetime.fromisoformat(r["timestamp"])).total_seconds() <= 300
                ]
                if attempts:
                    ids = sorted(set(ids) | {r["log_id"] for r in attempts})
                    context += "请按账号、来源和事件时间核对认证失败、后续成功及会话活动，排除正常重试。"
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
            if profile:
                seed["profile_deviations"] = ["new_source_ip", "outside_active_hours"]
                seed["profile_only"] = not any(watch.is_high_suspicion(clue) and not _profile_signal(clue) for clue in clues)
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


def _run(seed, records, config, directory, kb, *, attempt=1, can_defer=False):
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
    # 平台明确未受理才重试。服务超时、结论不确定和证据冲突不重复请求或自动处置。
    code = response.get("code")
    if (
        can_defer and attempt < 3 and response.get("status") == "failed" and "result" not in response
        and response.get("error") == "platform_rejected" and code in {-301, -303}
    ):
        return {
            "phase": "cooldown", "input": seed, "attempts": attempt, "platform_code": code,
            "retry_at": time.time() + 30 * 2 ** (attempt - 1),
        }
    result = response.get("result", {})
    start, end = (datetime.fromisoformat(seed[key]) for key in ("time_start", "time_end"))
    relevant = [
        r for r in records if start <= datetime.fromisoformat(r["timestamp"]) <= end
        and (not seed.get("patrol") or r["src_ip"] == seed["src_ip"])
    ]
    known = [r["log_id"] for r in relevant]
    check = verify_triage(result, evidence_log_ids=known, case_id=case)
    in_scope = (
        response.get("status") == "sent" and check.ok and result["victim_asset"] == seed["asset_id"]
        and len(set(known)) == len(known)
        and bool(set(result["evidence_log_ids"]) & set(seed["evidence_log_ids"]))
        and (not seed.get("patrol") or result["attacker_ip"] == seed["src_ip"])
    )
    verified = in_scope and stream_response.call_api(
        "verify_results", {"case_id": case, "results": result}
    ).get("verified") is True
    record = {
        "input": seed, "case_id": case, "status": "needs_review", "checked_at": time.time(),
        "attempts": attempt, "platform_code": code,
        "result": result if verified else None, "registry_verified": verified,
        "error": None if verified else response.get("error", "unregistered" if in_scope else "invalid_evidence"),
        "out_of_scope_count": len(set(result.get("evidence_log_ids", [])) - set(known)),
    }
    if response.get("status") == "failed":
        record["disposition"] = {"status": "manual_only"}
        try:
            record["local_review"] = stream_investigation.examine(seed, relevant)
        except (OSError, RuntimeError, TypeError, KeyError, ValueError):
            record["local_review"] = {"verified": False, "failures": ["local_investigation"]}
    if verified:
        evidence = [
            {k: v for k, v in r.items() if k not in {"attack_stage_hint", "raw_log", "source_file"}}
            for r in relevant if r["log_id"] in result["evidence_log_ids"]
        ]
        clear = (
            seed.get("patrol") and result["is_malicious"] is False and result["attack_type"] == "none"
            and result["recommended_action"] == "none" and not result["requires_human_approval"]
        )
        if clear:
            record["status"] = "patrol_clear"
            disposition = {"status": "no_action"}
        else:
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
    with queue.connect(directory) as db:
        db.execute("UPDATE effect_checks SET result=? WHERE result IS NULL",
                   (json.dumps({"status": "manual_only", "error": "interrupted", "verified": False}),))
    for job in queue.active(directory):
        case = job["case_id"]
        progress = json.loads(job["result"] or "{}")
        if progress.get("phase") in {"ready", "cooldown"}:
            continue
        folder = directory / case
        result_file = folder / "result.json"
        if result_file.is_file():
            record = json.loads(result_file.read_text(encoding="utf-8"))
        else:
            record = {**progress, "case_id": case, "status": "needs_review", "error": "interrupted"}
            record.pop("phase", None)
            folder.mkdir(exist_ok=True)
            receipt = folder / "disposition.json"
            if receipt.is_file():
                try:
                    record["disposition"] = json.loads(receipt.read_text(encoding="utf-8"))
                    record["input"] = json.loads((folder / "seed.json").read_text(encoding="utf-8"))
                except (ValueError, OSError):
                    record["disposition"] = {"status": "unknown"}
            write(result_file, record)
        queue.complete(directory, case, record)
        write(directory / (case + ".json"), record)


def _finish(directory, case, record):
    if record.get("phase") == "cooldown":
        with queue.connect(directory) as db:
            db.execute(
                "UPDATE investigations SET result=?,updated=? WHERE case_id=? AND state='investigating'",
                (json.dumps(record, ensure_ascii=False), time.time(), case),
            )
        return
    queue.complete(directory, case, record)
    write(directory / (case + ".json"), record)
    print(case, record["status"], record.get("error"), flush=True)


class Scheduler:
    """并行度固定为两个工作线程。主循环负责轮询、索引与回执，不在模型请求上等待。"""

    def __init__(self, workers):
        self.workers = workers
        self.running = {}
        self.effect = None

    def collect(self, directory):
        for case, future in list(self.running.items()):
            if not future.done():
                continue
            try:
                result = future.result()
            except Exception as exc:  # noqa: BLE001 - 单件任务失败不能使其他调查丢失
                result = {"case_id": case, "status": "needs_review", "error": type(exc).__name__}
                folder = directory / case
                receipt = folder / "disposition.json"
                if receipt.exists():
                    result["disposition"] = {"status": "unknown"}
                print(case, "worker_error", type(exc).__name__, flush=True)
            _finish(directory, case, result)
            del self.running[case]

    def dispatch(self, directory, rows, config, kb):
        for job in queue.active(directory):
            if len(self.running) + int(self.effect is not None and not self.effect.done()) >= 2:
                break
            case = job["case_id"]
            state = json.loads(job["result"] or "{}")
            if case in self.running or state.get("phase") not in {"ready", "cooldown"}:
                continue
            if state.get("retry_at", 0) > time.time():
                continue
            seed = state["input"]
            records = [row for row in rows if row["asset_id"] == seed["asset_id"]]
            if not set(seed["evidence_log_ids"]) <= {row["log_id"] for row in records}:
                _finish(directory, case, {
                    "case_id": case, "input": seed, "status": "needs_review", "error": "window_elapsed",
                })
                continue
            # Qdrant Local 和 SQLite 检索连接只在主线程访问。补交沿用首次输入。
            if kb is not None and state["phase"] == "ready":
                _context(kb, seed, records)
            attempt = state["attempts"] + 1
            progress = {"phase": "running", "input": seed, "attempts": attempt}
            with queue.connect(directory) as db:
                claimed = db.execute(
                    """UPDATE investigations SET result=?,updated=?
                       WHERE case_id=? AND state='investigating' AND result=?""",
                    (json.dumps(progress, ensure_ascii=False), time.time(), case, job["result"]),
                ).rowcount
            if claimed:
                self.running[case] = self.workers.submit(
                    _run, seed, records, config, directory, None, attempt=attempt, can_defer=True,
                )


def covered_by_previous(directory, seed):
    """窗口向前移动时，原调查中尚未移出窗口的部分证据不能单独再触发一次。"""
    ids = set(seed["evidence_log_ids"])
    with queue.connect(directory) as db:
        jobs = db.execute(
            """SELECT evidence FROM investigations
               WHERE started>=? AND source=? AND json_extract(result,'$.input.asset_id')=?
               AND coalesce(json_extract(result,'$.input.patrol'),0)=0
               AND (state='investigating' OR json_extract(result,'$.registry_verified')=1)
               AND coalesce(json_extract(result,'$.input.profile_only'),0)<=?""",
            (time.time() - stream_patrol.WINDOW - 60, seed["src_ip"], seed["asset_id"],
             int(bool(seed.get("profile_only")))),
        )
        # 一条新证据也允许重新调查。不能把多起历史调查的证据合并后做排除。
        return any(ids < set(json.loads(job["evidence"])) for job in jobs)


def poll(query, config, directory, kb=None, *, scheduler=None):
    queue.initialize(directory)
    if scheduler:
        scheduler.collect(directory)
    reconcile(directory)
    rows = recent(query)
    try:
        history = login_history(query, rows)
    except (OSError, RuntimeError, ValueError, KeyError) as exc:
        print("history_unavailable", type(exc).__name__, flush=True)
        history = []
    alerted = set()
    for seed, records in cases(rows, history=history):
        alerted.add((seed["asset_id"], seed["src_ip"]))
        path = directory / (seed["case_id"] + ".json")
        if path.exists() or (directory / path.name.replace("INV-STREAM-", "INV-", 1)).exists():
            continue
        if covered_by_previous(directory, seed):
            continue
        if scheduler:
            triggers = [r for r in records if r["log_id"] in seed["evidence_log_ids"]]
            queue.register(directory, {"case_id": seed["case_id"], "source": seed["src_ip"],
                                       "diagnosis": "unknown"}, triggers,
                           job={"phase": "ready", "input": seed, "attempts": 0})
        else:
            _finish(directory, seed["case_id"], _run(seed, records, config, directory, kb))
    if scheduler:
        stream_patrol.schedule(directory, rows, alerted)
        scheduler.dispatch(directory, rows, config, kb)
        if not scheduler.running and (scheduler.effect is None or scheduler.effect.done()) and not queue.active(directory):
            scheduler.effect = stream_effect.schedule(directory, scheduler.workers, config)


def reconcile(directory):
    """即使没有新日志，也继续追踪已有处置结果，凭据不写入调查记录。"""
    with queue.connect(directory) as db:
        cases = db.execute(
            """SELECT case_id,result FROM investigations WHERE json_extract(result,'$.disposition.status')
               IN ('approval_required','executed') OR (json_extract(result,'$.disposition.status')='revoked'
               AND coalesce(json_extract(result,'$.post_check.recovery.state'),'waiting')='waiting')"""
        ).fetchall()
    for item in cases:
        case = item["case_id"]
        folder = directory / case
        record = json.loads((folder / "result.json").read_text(encoding="utf-8"))
        # 文件先于台账落盘。进程在两次写入之间退出时，继续同步已经落盘的终态。
        if not stream_response.refresh(record) and record == json.loads(item["result"]):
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
    scheduler = Scheduler(ThreadPoolExecutor(max_workers=2))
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
            poll(lambda sql: ch.ch_query(env, sql), config, STATE, kb, scheduler=scheduler)
        except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
            print("watch_error", type(exc).__name__, flush=True)
        time.sleep(10)
