"""从 ClickHouse 的新增流式日志发现线索，按资产与来源分组，提交恒脑只读调查。"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from collections import defaultdict
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import UTC, datetime, timedelta
from pathlib import Path

from scripts import ingest_clickhouse as ch
from scripts.ops import (
    investigation_order,
    prompt_release,
    review_wait,
    stream_effect,
    stream_evidence,
    stream_ingest,
    stream_investigation,
    stream_patrol,
    stream_recheck,
    stream_response,
    stream_wakeup,
)
from scripts.ops import patrol_queue as queue
from scripts.ops import realtime_watch_trigger as watch
from scripts.ops.patrol_hengnao import write
from scripts.ops.propose_case_memory import propose_case_memory
from src.ai_engine.verify import verify_triage
from src.operations import case_feedback
from src.web_signals import (
    access_key,
    object_evidence,
    path_revisits,
    probe_subject,
    upload_key,
    upload_links,
)

ROOT = Path(__file__).resolve().parents[2]
STATE = ROOT / "work/stream"
MEMORY_UNAVAILABLE = object()
LOCAL_REVIEW_DELAY = 3
# 已经有明确触发行为的调查立即只读取证。普通抽查仍为恒脑快速返回预留时间。
PRIORITY_REVIEW = {"distinct_probes", "failed_logins", "login_after_failures", "followup_login",
                   "response_only", "same_file_accessed", "outbound_pattern", "periodic_dns", "object_followup"}
REVIEW_WAIT_SECONDS = 2
DNS_REVIEW_WAIT = REVIEW_WAIT_SECONDS
# 补派只读核查前需要重新读取采集窗口。积压期间最多每秒为此额外唤醒一次。
REVIEW_REFILL_SECONDS = 1
# 首条异常直接派发。同接口重复请求可在首查进行中短暂接续，不能挤占新告警的第二个名额。
WEB_FOLLOWUP_SECONDS = 5
# 常规本地取证可能等待模型首答，认证记录回读不与它争用同一批线程。
_local_workers = review_wait.ReviewPool("local-review", queued=2)
_network_workers = review_wait.ReviewPool("network-review")
# 先行限速仍走完整核验流程。单独留一个执行位置，防止两条只读取证或恒脑请求耗尽时效。
_guard_worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix="queued-guard")
MEMORY_INSTRUCTION = (
    " memory 仅供参考。逐条核对适用条件，采用时请在 unknown_items 写明"
    "“已采用[卡号@v版本号]”及本案核对依据。未采用时不加标记。结论只引用本次实际查到的日志。"
)


def recent(query, *, references=None):
    # 按入库时刻筛选，保留离线采集时间用于模型调查。排除回放和独立靶机数据。
    condition = "ingest_time >= now() - INTERVAL 30 MINUTE"
    if references is not None:
        # 取证时间窗与轮询窗口不同，补查只读取本次明确引用的编号。
        if not 1 <= len(references) <= 200 or not all(
            re.fullmatch(r"LOG-[0-9]{8}-[0-9]{4}", value) for value in references
        ):
            return []
        condition = "log_id IN (" + ",".join(f"'{key}'" for key in sorted(references)) + ")"
    rows = query(
        "SELECT * EXCEPT(ingest_time,source_file,raw_log,user_name,timestamp),user_name AS user,"
        "extract(source_file,'/pcap/([a-f0-9]{64})$') AS capture_id,"
        "formatDateTime(timestamp,'%Y-%m-%dT%H:%i:%SZ','UTC') AS timestamp "
        "FROM log_ai.full_chain_logs WHERE startsWith(trace_id,'STREAM-') AND startsWith(source_file,'stream/') "
        f"AND {condition} ORDER BY timestamp,log_id "
        "SETTINGS output_format_json_quote_64bit_integers=0 FORMAT JSONEachRow"
    )
    return [json.loads(line) for line in rows.splitlines()]


def prior_failures(query, current):
    """仅为新到达的认证失败补齐前一天的同源证据，旧记录不会自行产生告警。"""
    subjects = {(r["asset_id"], r["src_ip"]) for r in current if r.get("log_source") == "auth_log"
                and r.get("action_or_method") == "login_failure" and r.get("src_ip") and r.get("user")}
    if not subjects:
        return []
    # 固定条件在 ClickHouse 内筛选，避免把日志字段拼入 SQL。历史过大时放弃跨窗推断。
    sql = (
        "SELECT * EXCEPT(ingest_time,source_file,raw_log,user_name,timestamp),user_name AS user,"
        "formatDateTime(timestamp,'%Y-%m-%dT%H:%i:%SZ','UTC') AS timestamp "
        "FROM log_ai.full_chain_logs AS facts WHERE startsWith(trace_id,'STREAM-') AND startsWith(source_file,'stream/') "
        "AND src_ip!='' AND ((log_source='auth_log' AND action_or_method='login_failure' AND user_name!='') "
        "OR (log_source='zeek_conn' AND lower(action_or_method)='tcp' AND dest_port=22)) "
        "AND ingest_time < now() - INTERVAL 30 MINUTE AND facts.timestamp >= now() - INTERVAL 25 HOUR "
        "ORDER BY facts.timestamp DESC LIMIT 10001 FORMAT JSONEachRow"
    )
    rows = [json.loads(line) for line in query(sql).splitlines()]
    if len(rows) > 10000:
        return []
    known = {r["log_id"] for r in current}
    registry = stream_ingest.asset_registry()
    destinations = {(registry[asset], src) for asset, src in subjects if asset in registry}
    return [
        r for r in rows if r["log_id"] not in known and (
            ((r["asset_id"], r["src_ip"]) in subjects and r.get("action_or_method") == "login_failure"
             and r.get("log_source") == "auth_log")
            or (r.get("log_source") == "zeek_conn" and r.get("dest_port") == 22
                and r["asset_id"] in registry and (r.get("dest_ip"), r["src_ip"]) in destinations)
        )
    ]


def prior_uploads(query, current):
    """只在出现上传目录脚本访问时补查同名文件，SQL 不接收外部路径或文件名。"""
    wanted = {(r["asset_id"], r["src_ip"], key) for r in current
              if r.get("src_ip") and 200 <= (r.get("status_code") or 0) < 300 and (key := access_key(r))}
    if not wanted:
        return []
    sql = (
        "SELECT * EXCEPT(ingest_time,source_file,raw_log,user_name,timestamp),user_name AS user,"
        "formatDateTime(timestamp,'%Y-%m-%dT%H:%i:%SZ','UTC') AS timestamp "
        "FROM log_ai.full_chain_logs AS facts WHERE startsWith(trace_id,'STREAM-') AND startsWith(source_file,'stream/') "
        "AND log_source='nginx_access' AND status_code BETWEEN 200 AND 299 "
        "AND position(payload_summary,'上传文件摘要')>0 AND ingest_time < now() - INTERVAL 30 MINUTE "
        "AND facts.timestamp >= now() - INTERVAL 25 HOUR ORDER BY facts.timestamp DESC "
        "LIMIT 10001 SETTINGS output_format_json_quote_64bit_integers=0 FORMAT JSONEachRow"
    )
    rows = [json.loads(line) for line in query(sql).splitlines()]
    if len(rows) > 10000:
        return []
    known = {r["log_id"] for r in current}
    return [r for r in rows if r["log_id"] not in known and (r["asset_id"], r["src_ip"], upload_key(r)) in wanted]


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


def cases(rows, *, history=(), failures=(), uploads=()):
    assets = defaultdict(list)
    for row in rows:
        if not row.get("asset_id") or row["asset_id"] == "unknown":
            continue
        assets[row["asset_id"]].append(row)
    for asset, records in assets.items():
        groups = defaultdict(list)
        prior = [r for r in history if r["asset_id"] == asset]
        previous = [r for r in failures if r["asset_id"] == asset]
        submitted = [r for r in uploads if r["asset_id"] == asset]
        for batch in stream_evidence.blocked_object_attempts(records):
            groups[batch["src_ip"]].append({
                "attack_type": "Path_Traversal_Privilege", "src_ip": batch["src_ip"],
                "related_event_ids": batch["log_ids"], "rule_hits": ["针对他人对象的连续写操作被拦截"],
                "reason_codes": ["denied_attempts"], "risk_level": "medium",
            })
        for row in records:
            if stream_evidence.audit_fact(row) == "denied_completed":
                groups[row["src_ip"]].append({
                    "attack_type": "Path_Traversal_Privilege", "src_ip": row["src_ip"],
                    "related_event_ids": [row["log_id"]], "rule_hits": ["应用拒绝授权后实际执行"],
                    "reason_codes": ["denied_completed"], "risk_level": "high",
                })
        for upload, visit, gap in upload_links(submitted + records):
            groups[visit["src_ip"]].append({
                "attack_type": "Upload_Access", "src_ip": visit["src_ip"],
                "related_event_ids": [upload["log_id"], visit["log_id"]],
                "upload_gap": gap,
                "rule_hits": ["上传后访问同名脚本"], "risk_level": "medium",
            })
        auth_clues = list(stream_evidence.authentication_leads(records, previous))
        for clue in auth_clues:
            groups[clue["src_ip"]].append(clue)
        if auth_clues:
            # 仅合并本资产的证据，不能把另一台主机上看到的连接当作本案的处置授权。
            current = {r["log_id"] for r in records}
            for trail in stream_evidence.authentication_trails(records + previous, stream_ingest.asset_registry()):
                if not current.intersection(trail["failure_ids"]):
                    continue
                groups[trail["source"]].append({
                    "src_ip": trail["source"], "attack_type": "Paired_Authentication",
                    "related_event_ids": trail["failure_ids"] + trail["flow_ids"] + trail["probe_ids"],
                    "users": trail["users"], "pairs": len(trail["failure_ids"]),
                    "rule_hits": ["多个账号失败可与同一服务连接逐条匹配"], "risk_level": "high",
                })
        for clue in stream_evidence.dns_leads(records):
            groups[clue["src_ip"]].append(clue)
        for clue in stream_evidence.network_probes(records):
            groups[clue["src_ip"]].append(clue)
        for batch in stream_evidence.detect_parameter_enumeration(records):
            if batch.get("pivot_id"):
                # 原会话来源只解释触发原因，调查与处置证据限于后续来源自身的请求。
                groups[batch["src_ip"]].append({
                    "attack_type": "Object_Access", "src_ip": batch["src_ip"],
                    "related_event_ids": object_evidence(batch),
                    "evidence": {"subsequent_operations": len(batch.get("operation_ids", [])),
                                 "related_reads": len(batch.get("followups", []))},
                    "reason_codes": ["idor_enumeration"], "risk_level": "medium",
                    "rule_hits": ["账号会话切换来源后访问多个对象"],
                })
        for clue in watch.run_detection(records, watch.ROOT, history=prior):
            source = clue.get("src_ip") or (clue.get("evidence") or {}).get("src_ip")
            if source and (watch.is_high_suspicion(clue) or _profile_signal(clue)):
                groups[source].append(clue)
        for source, clues in groups.items():
            related = [r for r in records if r["src_ip"] == source]
            if not related:
                continue
            auth_ids = {key for clue in clues if clue.get("attack_type") in {"Multiple_Account_Failures", "Paired_Authentication"}
                        for key in clue["related_event_ids"]}
            extra = [r for r in previous if r["log_id"] in auth_ids and r.get("src_ip") == source]
            upload_ids = {key for clue in clues if clue.get("attack_type") == "Upload_Access"
                          for key in clue["related_event_ids"]}
            extra.extend(r for r in submitted if r["log_id"] in upload_ids and r.get("src_ip") == source)
            related.extend(extra)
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
            if auth_ids or any(str(clue.get("attack_type", "")).lower() in {"brute_force", "credential_stuffing"} for clue in clues):
                # 同批更晚的网站告警不能把此前的认证失败挤出调查。
                attempts = stream_evidence.authentication_evidence(related, ids) | (auth_ids & set(ids))
                if attempts:
                    ids = sorted(set(ids) | attempts)
                    context += "请按账号、来源和事件时间核对认证失败、后续成功及会话活动，排除正常重试。"
            for item in clues:
                if item["attack_type"] == "Paired_Authentication":
                    context += (
                        f"本资产有{item['pairs']}条认证失败与连接端点、端口和时间匹配，涉及{item['users']}个账号。"
                        "按编号复核，连接状态不能证明登录成功。"
                    )
            scan_keys = {key for clue in clues if clue["attack_type"] == "Scanning_Probe"
                         for key in clue.get("related_event_ids", [])}
            if scan_keys:
                probes = [r for r in related if r["log_id"] in scan_keys]
                visitors = {probe_subject(r) for r in probes}
                end = max(datetime.fromisoformat(r["timestamp"]) for r in probes) if probes else None
                misses = [
                    r for r in related
                    if r["log_source"] == "nginx_access" and r["status_code"] in {403, 404}
                    and end and len(visitors) == 1 and None not in visitors and probe_subject(r) in visitors
                    and 0 <= (end - datetime.fromisoformat(r["timestamp"])).total_seconds() <= 30
                ]
                if misses:
                    ids = sorted(set(ids) | {r["log_id"] for r in misses})
                    paths = {(r["uri_or_target"] or "").partition("?")[0] for r in misses}
                    context += (
                        f"网站30秒内记录{len(misses)}次403或404，涉及{len(paths)}个不同路径。"
                        "请复核路径去重、是否授权、是否为单一失效链接重试，区分探测行为和后续利用。"
                    )
            # 同一被拒路径随后出现成功响应时，把独立的配置文件探测一并交给调查器核实。
            for link in path_revisits(related):
                if link["followup_id"] in ids:
                    ids = sorted(set(ids) | set(link["probe_ids"]))
            fingerprint = json.dumps([asset, source, ids]).encode()
            alert.update(case_id="INV-STREAM-" + hashlib.sha256(fingerprint).hexdigest()[:18], evidence_log_ids=ids)
            seed = watch.investigation_input(alert, related)
            context += stream_evidence.web_failure_note(related, ids)
            if profile:
                seed["profile_deviations"] = ["new_source_ip", "outside_active_hours"]
                seed["profile_only"] = not any(watch.is_high_suspicion(clue) and not _profile_signal(clue) for clue in clues)
            if any(r["log_source"] == "auth_log" and r["log_id"] in ids for r in related):
                context += "查询认证日志后，使用本案 case_id 和登录记录的 login_log_id 调用 get_context 核对历史行为。"
            if upload_ids:
                if any(c.get("upload_gap") for c in clues):
                    context += (
                        "提交后出现同名脚本访问，来源归属未核实。请分别核对会话、账号与目标。"
                        "同网段或文件同名不能证明是同一人，缺少独立证据时建议 none 并人工复核。"
                    )
                else:
                    context += (
                        "同一来源提交文件后访问了上传目录内的同名脚本。请按时间引用提交与访问编号，"
                        "核对上传前的入口访问、授权和执行结果。单次打开上传页不能证明扫描。"
                    )
            if any("denied_completed" in (c.get("reason_codes") or []) for c in clues):
                context += stream_evidence.AUDIT_PROMPT
            if any("idor_enumeration" in (clue.get("reason_codes") or []) for clue in clues):
                if any(c.get("attack_type") == "Object_Access" for c in clues):
                    context += "同一账号的会话近期变更了来源，请核实会话归属和正常网络切换。"
                context += (
                    "同一接口短时返回多个不同对象的成功响应。核对账号、会话、对象归属及批量任务授权。"
                    "对象摘要用于去重和关联，授权依据缺失时保留待核实，不据此封禁。"
                )
                if any((c.get("evidence") or {}).get("subsequent_operations") for c in clues):
                    context += "按操作对象摘要比对提交记录和先前的查询。"
                if any((c.get("evidence") or {}).get("related_reads") for c in clues):
                    context += (
                        "随后还查询了提交中关联的另一类对象。请按时间引用读取、提交、回查的完整日志编号，"
                        "用应用审计核实授权决定和事务结果。"
                    )
            if any(clue.get("attack_type") == "Port_Probe" for clue in clues):
                context += "按目标地址和不同端口核对 zeek_conn 连接状态，查明是否有授权探测和后续成功连接。"
            if any(clue.get("attack_type") == "DNS_Query_Burst" for clue in clues):
                channels = [c for c in clues if c.get("dns_statistics")]
                if len(channels) == 1:
                    stats = channels[0]["dns_statistics"]
                    context += (
                        f"采集端统计同一组 TXT 查询包含 {stats['distinct']} 个不同长标签，"
                        f"查询间隔中位数 {stats['interval']:.0f} 秒，"
                    )
                    if matched := channels[0].get("dns_matches"):
                        context += f"有 {matched} 条连接与查询的会话和时间匹配。请核对编号、方向和授权。"
                    else:
                        context += f"同期有 {stats['connections']} 条周期性 DNS 连接。请核对编号、方向和授权。"
                elif channels:
                    context += "本案有多组周期性查询，请按采集记录、解析器和域名分别核查。"
                context += (
                    "核对 zeek_dns 的查询类型、域名变化及频次，按会话关联 zeek_conn。"
                    "区分解析器、业务主机和外部通信方。仅见域名异常时需补证，不封禁解析器或业务主机。"
                )
            seed["alert_summary"] = (
                "该资产出现异常活动。请按证据编号核对访问、认证、网络日志与授权。"
                "公网地址已按网段脱敏，同网段记录未必来自同一主体。" + context
            )
            # 本地先查触发记录前后的独立旁证。恒脑仍只查询收窄后的单一资产范围。
            if auth_ids:
                summary = stream_evidence.linked_authentication(
                    seed, [*rows, *failures], stream_ingest.asset_registry(),
                )
                if summary:
                    seed["network_support"] = summary
                    seed["alert_summary"] += (
                        "跨资产关联只用于调查。请独立判断本资产的认证风险，保留失败日志编号。"
                        "本案无自动或审批封禁权限，recommended_action 填 none，转人工复核。"
                    )
            stream_evidence.bind_scope(seed, rows + extra)
            if (upload_ids and not any(c.get("upload_gap") for c in clues)
                    and stream_evidence.upload_followup(seed, source, records + extra)):
                # 同名访问后出现独立外连时追加一次调查。后续同类连接不再反复改变案件编号。
                seed["upload_followup"] = True
                seed["case_id"] = "INV-STREAM-" + hashlib.sha256(fingerprint + b":egress").hexdigest()[:18]
            # 冻结日志保留原地址，现场日志已脱敏。只在本地用当前分组的来源核对，提示里不写入地址。
            seed["alert_summary"] += stream_evidence.web_stage_note(related, {**seed, "src_ip": source})
            stream_recheck.focus_audit(seed, rows + extra)
            if any("denied_attempts" in c.get("reason_codes", []) for c in clues):
                seed["alert_summary"] += (
                    "按请求号去重后核对以下条件。5 分钟内同一账号对同一资源接口的至少 5 个不同对象"
                    "使用同一写方法，且 ownership=other、permission=deny、outcome=blocked、HTTP 403。"
                    "全部满足时按 Path_Traversal_Privilege 记录连续越权尝试，说明已拦截，引用全部对应编号。"
                    "授权允许的代办、同一对象重试和不同账号的访问排除在计数外。仅有应用审计时 recommended_action 填 none。"
                )
            if not upload_ids and not seed.get("profile_only"):
                seed["alert_summary"] += stream_evidence.inbound_note(
                    {**seed, "src_ip": source}, records + extra, stream_ingest.asset_registry(),
                )
            seed["alert_summary"] += stream_response.source_policy_note(seed, records + extra)
            seed["alert_summary"] += stream_evidence.outbound_note(seed, records + extra, stream_ingest.asset_registry())
            yield seed, records + extra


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


def _attach_memory(seed, cards):
    """以完整条目分配上下文。纠错经验要同时给出错误原因和修订步骤。"""
    notes = []
    for card in cards:
        if card["review_status"] != "approved" or card["card_type"] not in {
            "verified_correct_case", "verified_error_revision",
        }:
            continue
        details = card["case_details"]
        correction = card["card_type"] == "verified_error_revision"
        steps = details["corrected_steps"] if correction else card["investigation_steps"][:1]
        reason = card.get("error_revision_note") or ""
        if not steps or (correction and not reason):
            continue
        note = {
            "card_id": card["card_id"], "version": card["version"],
            "reference": details["verification"]["reference"],
            "condition": card["trigger_conditions"][0], "steps": steps, "revision": reason,
        }
        # 仅携带人工核实的实际处置结果，不传原申请、地址或执行单。容量不足时优先保留调查依据。
        summary = details.get("response_summary")
        if (details.get("response_result") == "effective" and details.get("outcome") == "confirmed_attack"
                and (details.get("dimension_labels") or {}).get("response") == "correct"
                and details["verification"].get("method") == "human_evidence_review"
                and isinstance(summary, str) and re.fullmatch(
                    r"(?:(?:先行)?限速期限|(?:短时|长效)封禁批准) [1-9][0-9]{0,4} 分钟，实际生效 [0-9]{1,7} 秒后解除。"
                    r"(?:同一接口的目标和对照访客均已恢复。|仅保留本次记录，不复用常规限速建议。|完整申请期限的效果未经核实。)?",
                    summary,
                )):
            historical = {**note, "prior_response": summary}
            if len(json.dumps([*notes, historical], ensure_ascii=False)) <= 1800:
                note = historical
        if len(json.dumps([*notes, note], ensure_ascii=False)) <= 1800:
            notes.append(note)
        if len(notes) == 3:
            break
    if notes:
        seed["memory"] = notes
        seed["alert_summary"] += MEMORY_INSTRUCTION
        if any("prior_response" in note for note in notes):
            seed["alert_summary"] += "prior_response 仅记录历史效果。本案须独立核实目标、授权和期限。"


def _context(kb, seed, rows):
    """实时调查只接收人工核准的正式经验，排除同案以及同来源、同窗口的关联日志。"""
    if kb is MEMORY_UNAVAILABLE:
        seed["memory_unavailable"] = True
        return
    selected = [r for r in rows if r["log_id"] in seed["evidence_log_ids"]]
    if not selected:
        return
    refs = {r["trace_id"] for r in selected}
    if seed.get("time_start") and seed.get("time_end"):
        start, end = (datetime.fromisoformat(seed[k]) for k in ("time_start", "time_end"))
        refs.update(r["trace_id"] for r in rows if r["src_ip"] == seed.get("src_ip")
                    and r["asset_id"] == seed.get("asset_id") and start <= datetime.fromisoformat(r["timestamp"]) <= end)
    sources = sorted({r["log_source"] for r in selected})
    # 多类告警合并后摘要可能超过 small 的输入上限。只缩短检索问题，恒脑仍收到完整告警和证据。
    question = seed["alert_summary"]
    if len(question) > 420:
        question = question[:290] + "…" + question[-129:]
    try:
        cards = kb.search(question, top_k=8, filters={
            "exclude_investigation_id": seed["case_id"], "exclude_scenario_ids": sorted(refs), "log_sources": sources,
        })
        _attach_memory(seed, (
            card for card in cards if card["dataset_split"] == "production"
            and (card.get("case_details") or {}).get("verification", {}).get("method") == "human_evidence_review"
        ))
    except Exception as exc:  # noqa: BLE001 - 案例为可选旁证，失败时保留原始告警继续取证
        print(seed["case_id"], "memory_search_error", type(exc).__name__, flush=True)
        seed["memory_unavailable"] = True


def _cited_memory(seed, verdict):
    """只记录本次实际提供且被明确引用的具体版本；卡号不能代替本案日志证据。"""
    stated = set(re.findall(
        r"(?:^|[\s。；，,;])已采用\[(MEM-[a-zA-Z0-9_-]+@v[1-9][0-9]*)\]",
        verdict.get("unknown_items") or "",
    ))
    return [ref for item in seed.get("memory", [])
            if (ref := f"{item['card_id']}@v{item['version']}") in stated]


def _early_check(seed, records, folder, attempt):
    """独立会话先查证。只有请求已提交时才占用处置单，拒收重试沿用已存回执。"""
    receipt = folder / "disposition.json"
    local = folder / "local_review.json"
    if not receipt.exists() and attempt == 1:
        try:
            scope = stream_investigation.early_scope(seed, records)
            if not scope:
                return None, None
            review = stream_investigation.examine(scope, records, for_response=True)
            verdict = review.pop("proposal", None)
            write(local, review)
            if verdict:
                # 不向恒脑的调查编号登记本地查到的证据。执行端按本地会话校验和追踪。
                local_seed = {**scope, "case_id": review["case_id"]}
                evidence = [r for r in records if r["log_id"] in verdict["evidence_log_ids"]]
                if stream_investigation.early_candidate(scope, records):
                    stream_response.submit(folder, local_seed, verdict, evidence, provisional=True)
        except (OSError, RuntimeError, KeyError, TypeError, ValueError) as exc:
            print(seed["case_id"], "local_check_error", type(exc).__name__, flush=True)
    review = json.loads(local.read_text(encoding="utf-8")) if local.exists() else None
    if not receipt.exists():
        return review, None
    try:
        action = json.loads(receipt.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        action = {"status": "unknown"}
    return review, action


def _restore_action(folder, record):
    """模型调用中断时仍保留已经执行的处置单，后续继续核对到期和恢复状态。"""
    receipt = folder / "disposition.json"
    if not receipt.exists():
        return
    try:
        record["input"] = json.loads((folder / "seed.json").read_text(encoding="utf-8"))
        action = json.loads(receipt.read_text(encoding="utf-8"))
        record["disposition"] = action
        if action.get("status") == "executed":
            record["action"] = action
    except (ValueError, OSError, AttributeError):
        record["disposition"] = {"status": "unknown"}


def _supplement(seed, relevant, result, query):
    """补查模型调用期间才入库的同源日志。仅核对已引用编号，恒脑仍须独立登记这些证据。"""
    ids = result.get("evidence_log_ids") or []
    if query is None or not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
        return []
    missing = set(ids) - {r["log_id"] for r in relevant}
    if not missing:
        return []
    start, end = (datetime.fromisoformat(seed[k]) for k in ("time_start", "time_end"))
    try:
        return [
            row for row in recent(query, references=missing)
            if row["log_id"] in missing and row["asset_id"] == seed["asset_id"] and row["src_ip"] == seed["src_ip"]
            and start <= datetime.fromisoformat(row["timestamp"]) < end
        ]
    except (OSError, RuntimeError, ValueError, KeyError):
        return []


def _recheck_network(seed, query):
    """按已存编号回读两端记录，原始字段、配对或资产台账变化时停留在未核实状态。"""
    support = seed.get("network_support")
    if not query or not support:
        return False
    try:
        keys = support["references"]
        rows = recent(query, references=set(keys))
        if len(rows) != len(keys) or {r["log_id"] for r in rows} != set(keys):
            return False
        original = {**seed, "time_start": support["start"], "time_end": support["end"]}
        if stream_evidence.linked_authentication(original, rows, stream_ingest.asset_registry()) != support:
            return False
        if os.getenv("SECLOG_SCOPE_DATABASE"):
            from src import investigation_scope

            try:
                investigation_scope.bind(seed, verified_rows=rows)
            except (OSError, sqlite3.Error, ValueError, KeyError, TypeError):
                # 本地核查已完成。登记失败时仅保留本地结果，平台无法使用未登记的证据。
                print(seed["case_id"], "login_receipt_unavailable", flush=True)
        return True
    except (KeyError, OSError, TypeError, ValueError, RuntimeError):
        return False


def _review_login(result, check):
    """在 NAS 复用恒脑候选节点，仅记录核验通过的只读结论，原始模型结果独立保留。"""
    from design.hengnao_workflows.platform_nodes import v3_code_login_review

    def verify(value):
        return stream_response.call_api("verify_results", {"case_id": value["case_id"], "results": value})

    try:
        corrected = v3_code_login_review.review(result, verify=verify)
    except (KeyError, TypeError, ValueError, OSError):
        return None
    if (corrected is result or corrected["attack_type"] != check["finding"]
            or corrected["recommended_action"] != "none" or not corrected["requires_human_approval"]):
        return None
    return corrected


def _evidence_gap(seed, result, known, valid):
    """只登记拒绝原因，不把未经核验的模型内容存入回执或案例。"""
    if result.get("case_id") != seed["case_id"]:
        return "case_mismatch"
    if result.get("victim_asset") != seed["asset_id"]:
        return "asset_mismatch"
    if len(set(known)) != len(known):
        return "duplicate_snapshot"
    ids = result.get("evidence_log_ids")
    if not isinstance(ids, list) or not all(isinstance(key, str) for key in ids):
        return "invalid_verdict"
    if set(ids) - set(known):
        return "outside_snapshot"
    if not set(ids).intersection(seed["evidence_log_ids"]):
        return "missing_trigger"
    if seed.get("patrol") and result.get("attacker_ip") != seed["src_ip"]:
        return "patrol_source_mismatch"
    return None if valid else "invalid_verdict"


def _read_only_review(seed, records):
    try:
        return stream_investigation.examine(seed, records)
    except Exception as exc:  # noqa: BLE001 - 本地取证失败不能中断恒脑或重发处置
        return {"verified": False, "failures": [type(exc).__name__]}


def _review_while_waiting(done, started, directory, seed, records, attempt, *, queued=False, required=False):
    delay = 0 if queued else LOCAL_REVIEW_DELAY
    if not required and done.wait(max(0, delay - (time.monotonic() - started))):
        return None
    review = _read_only_review(seed, records)
    alert = stream_investigation.current_alert(seed, review, records)
    review["prepared_seconds"] = round(time.monotonic() - started, 3)
    if queued:
        review["before_dispatch"] = True
    if not done.is_set():
        try:
            with queue.connect(directory) as db:
                # 只更新当前尝试的进度，禁止晚到的本地结果覆盖已完成、重试或中断的调查。
                db.execute(
                    """UPDATE investigations SET updated=?,result=json_set(result,'$.local_review',json(?),
                       '$.local_alert',json(?))
                       WHERE case_id=? AND state='investigating' AND json_extract(result,'$.local_review') IS NULL
                       AND ((json_extract(result,'$.phase') IN ('running','receiving_late')
                       AND json_extract(result,'$.attempts')=?)
                       OR (? AND json_extract(result,'$.phase')='ready' AND json_extract(result,'$.attempts')=0))""",
                    (time.time(), json.dumps(review, ensure_ascii=False), json.dumps(alert), seed["case_id"], attempt, queued),
                )
        except sqlite3.Error as exc:
            print(seed["case_id"], "progress_error", type(exc).__name__, flush=True)
    return review


def _guard_ready(directory, case, state, local, early):
    """先行核查结束后归还给模型队列，同一事务保留执行单，不增加恒脑调用次数。"""
    ready = {**state, "phase": "ready", "guard_checked": True, "local_review": local, "early": early}
    with queue.connect(directory) as db:
        db.execute(
            """UPDATE investigations SET result=?,updated=?,action_id=coalesce(?,action_id)
               WHERE case_id=? AND state='investigating' AND json_extract(result,'$.phase')='prechecking'""",
            (json.dumps(ready, ensure_ascii=False), time.time(), (early or {}).get("action_id"), case),
        )


def _guard_while_queued(directory, job, records):
    case = job["case_id"]
    state = json.loads(job["result"])
    seed, folder = state["input"], directory / case
    folder.mkdir(exist_ok=True)
    write(folder / "seed.json", seed)
    local, early = _early_check(seed, records, folder, 1)
    if local:
        local.update(before_dispatch=True, prepared_seconds=round(max(0, time.time() - job["started"]), 3))
        state["local_alert"] = stream_investigation.current_alert(seed, local, records)
        write(folder / "local_review.json", local)
    _guard_ready(directory, case, state, local, early)


def _resume_guard(directory, case, state):
    # 中断可能发生在后台已受理、调用方尚未取得回执时。只恢复已有文件，绝不重发。
    folder = directory / case
    record = {}
    _restore_action(folder, record)
    try:
        local = json.loads((folder / "local_review.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        local = {"verified": False, "before_dispatch": True, "failures": ["interrupted"]}
    _guard_ready(directory, case, state, local, record.get("disposition"))


def _run(seed, records, config, directory, kb, *, attempt=1, can_defer=False, query=None,
         queued_review=None, previous_review=None, lead=None, queued_guard=None, queue_seconds=None):
    case = seed["case_id"]
    folder = directory / case
    folder.mkdir(exist_ok=True)
    triggers = [r for r in records if r["log_id"] in seed["evidence_log_ids"]]
    audit = _audit_signal(seed, triggers)
    queue.register(directory, {"case_id": case, "source": seed["src_ip"],
                               "diagnosis": audit.get("diagnosis", "unknown")}, triggers)
    if (folder / "result.json").exists():
        return json.loads((folder / "result.json").read_text(encoding="utf-8"))
    if kb is not None:
        _context(kb, seed, records)
    prompt_release.bind(seed, config)
    write(folder / "seed.json", seed)
    exercise = any(stream_evidence.is_audit_exercise(r) for r in triggers)
    if queued_guard is not None:
        local, early = previous_review, queued_guard.get("early")
    else:
        local, early = (None, None) if exercise else _early_check(seed, records, folder, attempt)
    local = local or previous_review
    signal = stream_investigation.current_alert(seed, local, records)
    if early or signal:
        with queue.connect(directory) as db:
            db.execute(
                """UPDATE investigations SET action_id=coalesce(?,action_id),updated=?,result=json_set(
                   coalesce(result,'{}'),'$.early',json(?),'$.local_review',json(?),'$.local_alert',json(?))
                   WHERE case_id=? AND state='investigating'""",
                ((early or {}).get("action_id"), time.time(), json.dumps(early), json.dumps(local), json.dumps(signal), case),
            )
    # 版本名保存在本地，模型只接收实际提示内容，保持与只读评测的输入方式一致。
    model_started = time.time()
    started = time.monotonic()
    done = threading.Event()
    pending = queued_review if not local else None
    # 周期性 DNS 的判断依赖独立查询。即使恒脑立即返回，也要核对通信方向和共同引用。
    dns_check = lead == "periodic_dns" and not exercise
    priority = lead in PRIORITY_REVIEW and not exercise
    if can_defer and not local and not early and pending is None:
        pending = _local_workers.submit_check(
            _review_while_waiting, done, started, directory, seed, records, attempt, required=priority,
        )
    parallel_check = _network_workers.submit_check(_recheck_network, seed, query) if seed.get("network_support") else None
    request = {k: v for k, v in seed.items() if k not in {"request_prompt", "network_support", "memory_unavailable"}}
    late = False
    try:
        if can_defer and os.getenv("SECLOG_LATE_REVIEW") == "1" and request.get("run_mode") == "evaluation":
            response, duration, late = stream_recheck.receive(request, config, directory, attempt, started)
        else:
            response = watch.post_to_hengnao(request, config)
            duration = time.monotonic() - started
    finally:
        model_ended = time.time()
        done.set()
    # 注册核验与补查期间后台任务继续运行。两项核查不能在模型返回后分别再等待一整段时间。
    deadline = time.monotonic() + (DNS_REVIEW_WAIT if dns_check else REVIEW_WAIT_SECONDS)
    elapsed = round(duration, 3)
    # 跨进程事件按同一系统时钟关联。单调时钟只计算等待时长，不能跨时钟相加推导结束时间。
    timing = {"queue_seconds": queue_seconds, "started": model_started, "ended": model_ended}
    # 平台明确未受理才重试。服务超时、结论不确定和证据冲突不重复请求或自动处置。
    code = response.get("code")
    if (
        can_defer and not late and attempt < 3 and response.get("status") == "failed" and "result" not in response
        and response.get("error") == "platform_rejected" and code in {-301, -303}
    ):
        if pending is not None and pending.done() and not pending.cancelled() and pending.exception() is None:
            local = pending.result()
        return {
            "phase": "cooldown", "input": seed, "attempts": attempt, "platform_code": code, "lead": lead,
            "model_timing": timing,
            **audit,
            "retry_at": time.time() + 30 * 2 ** (attempt - 1),
            "early": early, "local_review": local,
            "local_alert": stream_investigation.current_alert(seed, local, records),
            "model_wait_seconds": elapsed, "transport": response.get("transport"),
        }
    result = response.get("result", {})
    start, end = (datetime.fromisoformat(seed[key]) for key in ("time_start", "time_end"))
    relevant = [
        r for r in records if start <= datetime.fromisoformat(r["timestamp"]) < end
        and (not seed.get("patrol") or r["src_ip"] == seed["src_ip"])
    ]
    supplemental = _supplement(seed, relevant, result, query)
    relevant.extend(supplemental)
    known = [r["log_id"] for r in relevant]
    check = verify_triage(result, evidence_log_ids=known, case_id=case)
    gap = _evidence_gap(seed, result, known, check.ok) if response.get("status") == "sent" else None
    context_ids = []
    if late and not gap and response.get("status") == "sent":
        host = stream_ingest.asset_registry().get(seed["asset_id"])
        gap, context_ids = stream_recheck.late_scope(seed, result, relevant, host)
    in_scope = response.get("status") == "sent" and gap is None
    verification = stream_response.call_api(
        "verify_results", {"case_id": case, "results": result}
    ) if in_scope else {}
    verified = verification.get("verified") is True
    record = {
        "input": seed, "case_id": case, "status": "needs_review", "checked_at": time.time(), "lead": lead,
        "link_signals": stream_evidence.link_signals(seed, triggers, stream_ingest.asset_registry()),
        "attempts": attempt, "platform_code": code,
        "model_timing": timing,
        "platform_category": response.get("category"), "http_status": response.get("http_status"),
        "model_wait_seconds": elapsed, "transport": response.get("transport"),
        "result": result if verified else None, "registry_verified": verified,
        "supplemental_ids": [r["log_id"] for r in supplemental] if verified else [],
        "error": None if verified else response.get("error", "unregistered" if in_scope else "invalid_evidence"),
        "evidence_gap": gap,
        "out_of_scope_count": len(set(result.get("evidence_log_ids", [])) - set(known)),
    }
    if late:
        # 首查保留原超时，复核结果只单列展示。未登记的返回不落盘，不能用于修订或生成候选。
        record["late_review"] = {
            "case_id": case, "seconds": elapsed, "verified": verified, "status": "manual_only",
            "error": gap or record["error"], "diagnosis": None,
            "evidence_log_ids": [k for k in result["evidence_log_ids"] if k not in context_ids] if verified else [],
            "context_ids": context_ids if verified else [],
        }
        record.update(error="TimeoutError", model_wait_seconds=watch.INVESTIGATION_TIMEOUT_SECONDS,
                      result=None, registry_verified=False, disposition=early or {"status": "manual_only"})
    # 仅依赖服务端已验签且属于本次触发范围的事务。即使模型超时或未引用，也保留独立告警。
    attempts = audit.get("audit_attempt_ids", [])
    breaches = set(audit.get("audit_violation_ids", []))
    if exercise:
        record["audit_exercise"] = True
    fallback = not verified and not early and (can_defer or response.get("status") == "failed")
    # 恒脑直接判为越权时仍需展示已核实的操作范围，和正常判定共用同一个截止时间。
    decision_pending = verified and priority and (
        lead in {"object_followup", "outbound_pattern", "same_file_accessed"}
        or result.get("attack_type") in {"none", "insufficient_evidence"}
    )
    if not local and pending is not None and (pending.done() or fallback or dns_check or decision_pending):
        local = review_wait.collect(pending, "local", deadline, directory, record)
    if not local and "local" not in record.get("review_status", {}):
        if fallback:
            # 快速失败时，延迟启动的任务可能在实际查询前就退出。补查同样受截止点和并发上限约束。
            task = _local_workers.submit_check(_read_only_review, seed, relevant)
            local = review_wait.collect(task, "local", deadline, directory, record)
        elif dns_check and pending is None and can_defer:
            record.setdefault("review_status", {})["local"] = "busy"
    if local:
        record["local_review"] = local
        signal = stream_investigation.current_alert(seed, local, relevant)
        if signal:
            record["local_alert"] = signal
    link = None
    if seed.get("network_support"):
        matched = review_wait.collect(parallel_check, "network", deadline, directory, record)
        link = stream_evidence.network_review(seed, relevant, result if verified else {},
                                              rechecked=matched is True)
        record["network_review"] = link
        if link.get("finding"):
            record["diagnosis"] = link["finding"]
            if verified:
                corrected = _review_login(result, link)
                if corrected:
                    record["login_review"] = corrected
                    link["receipt_verified"] = True
    record.update(audit)
    if signal and not record.get("diagnosis") and (not verified or late):
        # 本地证据可保留告警。平台原判、登记状态与迟到回执仍各自独立，不能触发审批或生成记忆。
        record.update(diagnosis=signal["diagnosis"], diagnosis_source="local")
    if early:
        record["disposition"] = early
        if early["status"] in {"executed", "revoked"}:
            record["action"] = early
            if early.get("post_check"):
                record["post_check"] = early["post_check"]
            record["early_agreement"] = None if not verified else (
                result["attack_type"] == (local or {}).get("diagnosis", "Scan") and result["is_malicious"] is True
                and result["attacker_ip"] == seed["src_ip"] and result["recommended_action"] == "rate_limit"
                and result["requires_human_approval"] is False
            )
    elif fallback:
        record["disposition"] = {"status": "manual_only"}
    if verified:
        record["memory_citations"] = _cited_memory(seed, result)
        record["model_reused"] = bool(record["memory_citations"])
        evidence = [
            {k: v for k, v in r.items() if k not in {"attack_stage_hint", "raw_log", "source_file"}}
            for r in relevant if r["log_id"] in result["evidence_log_ids"]
        ]
        clear = (
            seed.get("patrol") and result["is_malicious"] is False and result["attack_type"] == "none"
            and result["recommended_action"] == "none" and not result["requires_human_approval"]
        )
        # 复核仍只采信引用。保留同窗口内其他日志用于排除已归属其他会话的连接。
        scope = [r for r in relevant if r["log_id"] not in context_ids] if context_ids else relevant
        conflict, record["stage_review"] = stream_evidence.review(
            result, scope, patrol=clear, triggers=triggers, seed=seed, local=local,
        )
        # 上传者与外连主机分案。共同引用只支持保留本案告警，不把外连归因于文件执行。
        flows = [] if exercise else stream_evidence.flow_signals(
            seed, result, record["stage_review"], signal, scope, stream_ingest.asset_registry(),
        )
        record["link_signals"].extend(flows)
        host_flows = any(s["kind"] == "egress" for s in flows)
        if host_flows and "Malicious_Upload" in result["attack_type"].split("_After_"):
            conflict = conflict or "upload_outbound_review"
        if signal and result["attack_type"] in {"none", "insufficient_evidence"}:
            if signal.get("observation") == "object_followup":
                conflict = conflict or "object_permission_unknown"
            else:
                conflict = conflict or "local_alert_review"
        # 只信任本次服务端回读。即使工作流仍返回校正前动作，也不进入执行、审批或正向案例流程。
        dns_policy = verification.get("dns_policy")
        if dns_policy:
            record["dns_policy"] = dns_policy
            conflict = dns_policy["reason"]
        dns = stream_evidence.review_dns(seed, result, local, scope)
        if dns:
            record["dns_review"] = dns
            conflict = conflict or "dns_risk_review"
        elif dns_check and not conflict and result["attack_type"] in {"none", "insufficient_evidence", "C2_Exfiltration"}:
            # 复核未完成或共同引用不足时保留线索，禁止按正常访问或已确认泄露生成案例。
            conflict = "dns_pending"
        # 关联能帮助判断口令尝试，不能让未登记在本案下的连接成为处置或自动学习的依据。
        if link and conflict in {None, "unconfirmed_auth_pattern", "unverified_chain"}:
            conflict = "network_review_only" if link["aligned"] else "network_pending"
        exercise = exercise or any(stream_evidence.is_audit_exercise(r) for r in evidence)
        if exercise:
            record["audit_exercise"] = True
        required = breaches.union(attempts)
        if required and (not required.issubset(result["evidence_log_ids"])
                         or result["attacker_ip"] != seed["src_ip"] or not result["is_malicious"]
                         or "Path_Traversal_Privilege" not in result["attack_type"].split("_After_")):
            conflict = "audit_missed"
        elif attempts and result["recommended_action"] != "none":
            conflict = "audit_ip_action"
        restriction = stream_response.restriction(result)
        if verification.get("address_policy"):
            record["address_policy"] = verification["address_policy"]
            restriction = record["address_policy"]["reason"]
        if restriction:
            record["policy_restriction"] = restriction
        if late:
            # 迟到建议不再具有实时性。保留证据和策略核对结果，禁止申请、延长动作或送入学习队列。
            record["late_review"].update(
                diagnosis=None if conflict else result["attack_type"], error=conflict or restriction,
                status="manual_only" if conflict or restriction else "verified",
            )
            write(folder / "late_evidence.json", evidence)
            write(folder / "late_hengnao.json", result)
            write(folder / "result.json", record)
            return record
        if conflict:
            # 保留可追溯的模型原判，争议记录单独复查，不能用于自动执行或正向学习。
            record["error"] = conflict
            record["diagnosis"] = record["stage_review"].get("supported_primary", "insufficient_evidence")
            if host_flows and conflict in {"upload_outbound_review", "unconfirmed_remote_endpoint"}:
                record.update(diagnosis="C2_Exfiltration", diagnosis_source="local")
            if (conflict == "unconfirmed_web_signal" and signal and not exercise
                    and record["diagnosis"] == "insufficient_evidence"
                    and (shared := stream_evidence.shared_web_request(seed, result, record["stage_review"], signal, scope))):
                record["stage_review"]["shared_request_ids"] = shared
                record.update(diagnosis=signal["diagnosis"], diagnosis_source="local")
            if (signal and result["attack_type"] in {"none", "insufficient_evidence"}
                    and conflict in {"local_alert_review", "unexplained_activity"}):
                record.update(diagnosis=signal["diagnosis"], diagnosis_source="local")
            if link and link.get("finding") and conflict in {"network_review_only", "network_pending"}:
                record["diagnosis"] = link["finding"]
            if required:
                record["diagnosis"] = "Path_Traversal_Privilege"
            if dns and conflict in {"dns_peer_only", "dns_source_only", "dns_risk_review", "unconfirmed_remote_endpoint"}:
                # 两次查询共同支持通信异常。保留模型原判，不把解析器当成封禁目标或确认已泄露。
                record["diagnosis"] = "C2_Exfiltration"
            record["disposition"] = early or {"status": "manual_only"}
            digest = case_feedback.correction_digest(record, evidence)
            if digest and not exercise:
                record["correction_digest"] = digest
            write(folder / "evidence.json", evidence)
            write(folder / "hengnao.json", result)
            write(folder / "result.json", record)
            return record
        # 在处置前算完可选的补充说明，处置模块始终收到已登记的原始回执。
        supplement = None if exercise else stream_evidence.web_chain_supplement(
            seed, result, record["stage_review"], scope,
        )
        if early:
            # 恒脑结果只用于复核，不能重复申请、延长时限或把本地动作升级为封禁。
            disposition = early
        elif restriction:
            # 诊断可以成立而动作越权。保留原判并单独记录拒绝原因，不改换对象或扩大权限。
            disposition = {"status": "blocked_by_policy", "action": "none"}
        elif clear:
            record["status"] = "patrol_clear"
            disposition = {"status": "no_action"}
        elif exercise or attempts:
            disposition = {"status": "manual_only", "action": "none"}
        else:
            disposition = stream_response.submit(folder, seed, result, evidence)
        record.update(diagnosis=result["attack_type"], disposition=disposition)
        if supplement:
            record["stage_review"]["supplement"] = supplement
            record["diagnosis"] = supplement["diagnosis"]
        if disposition["status"] == "executed":
            record["action"] = disposition
        if disposition["status"] == "approval_required":
            record["approval_id"] = disposition["approval_id"]
        try:
            ungrounded = (result["recommended_action"] in stream_response.BLOCK_ACTIONS
                          and disposition["status"] in {"stale", "no_direct_evidence", "no_block_trigger"})
            if exercise or attempts or ungrounded or disposition["status"] in stream_response.BLOCK_DUPLICATES:
                # 已拦截的尝试、重复申请和演练仅保留原始调查，不能直接当作成功处置经验。
                write(folder / "evidence.json", evidence)
                write(folder / "hengnao.json", result)
            else:
                record["candidate"] = _candidate(folder, result, evidence)
        except (ValueError, OSError) as exc:
            record["error"] = type(exc).__name__
    write(folder / "result.json", record)
    return record


def _audit_signal(seed, rows):
    """先于恒脑回执登记应用侧事实。只采信本案触发记录中已经验签的请求。"""
    keys = set(seed["evidence_log_ids"])
    scoped = [r for r in rows if r["log_id"] in keys and r["src_ip"] == seed["src_ip"]
              and r["asset_id"] == seed["asset_id"] and (not seed.get("dest_ip") or r.get("dest_ip") == seed["dest_ip"])
              and stream_evidence.audit_fact(r)]
    if not scoped:
        return {}
    start, end = (datetime.fromisoformat(seed[k]) for k in ("time_start", "time_end"))
    scoped = [r for r in scoped if start <= datetime.fromisoformat(r["timestamp"]) < end]
    breaches = {r["log_id"] for r in scoped if stream_evidence.audit_fact(r) == "denied_completed"}
    attempts = {key for batch in stream_evidence.blocked_object_attempts(scoped) for key in batch["log_ids"]}
    result = {}
    if attempts:
        result["audit_attempt_ids"] = sorted(attempts)
    if breaches:
        result["audit_violation_ids"] = sorted(breaches)
    if result:
        result["diagnosis"] = "Path_Traversal_Privilege"
        if any(stream_evidence.is_audit_exercise(r) for r in scoped):
            result["audit_exercise"] = True
    return result


def _prior_audit(state):
    """排队状态变化或调查进程中断时，保留原先登记的应用侧证据，避免覆盖为未知。"""
    if not (state.get("audit_attempt_ids") or state.get("audit_violation_ids")):
        return {}
    return {k: state[k] for k in ("diagnosis", "audit_attempt_ids", "audit_violation_ids", "audit_exercise") if k in state}


def _recover_local_alert(state):
    """只恢复中断前已经登记的独立告警。记录来源，禁止把本地编号补进云端回执。"""
    signal = state.get("local_alert")
    local = state.get("local_review") or {}
    if (not signal or local.get("verified") is not True or local.get("failures") or local.get("evidence_gap")
            or state.get("audit_attempt_ids") or state.get("audit_violation_ids")
            or signal.get("diagnosis") != local.get("diagnosis") or not signal.get("log_ids")
            or not set(signal["log_ids"]) <= set(local.get("evidence_log_ids") or [])):
        return {}
    return {"local_alert": signal, "local_review": local, "diagnosis": signal["diagnosis"],
            "diagnosis_source": "local", "registry_verified": False, "disposition": {"status": "manual_only"}}


def recover(directory):
    """进程重启时恢复已完成的回执。没有回执的旧任务只标记待核对，避免重复申请。"""
    queue.initialize(directory)
    with queue.connect(directory) as db:
        db.execute("UPDATE timeout_reviews SET result=? WHERE result IS NULL",
                   (json.dumps({"status": "manual_only", "verified": False, "error": "interrupted"}),))
        db.execute("UPDATE effect_checks SET result=? WHERE result IS NULL",
                   (json.dumps({"status": "manual_only", "error": "interrupted", "verified": False}),))
    for job in queue.active(directory):
        case = job["case_id"]
        progress = json.loads(job["result"] or "{}")
        if progress.get("phase") == "prechecking":
            _resume_guard(directory, case, progress)
            continue
        if progress.get("phase") in {"ready", "cooldown"}:
            continue
        folder = directory / case
        result_file = folder / "result.json"
        if result_file.is_file():
            record = json.loads(result_file.read_text(encoding="utf-8"))
        else:
            record = {**progress, "case_id": case, "status": "needs_review", "error": "interrupted"}
            record.update(_recover_local_alert(progress))
            if progress.get("phase") == "receiving_late":
                record.update(error="TimeoutError", registry_verified=False,
                              disposition=progress.get("early") or {"status": "manual_only"},
                              late_review={"case_id": case, "status": "manual_only", "verified": False,
                                           "error": "interrupted"})
            record.pop("phase", None)
            folder.mkdir(exist_ok=True)
            _restore_action(folder, record)
            write(result_file, record)
        queue.complete(directory, case, record)
        write(directory / (case + ".json"), record)


def _finish(directory, case, record):
    # 先行处置可能已在排队或等待模型时解除。迟到的旧执行回执不能把处置重新标为生效。
    receipt = record.get("early") or record.get("disposition") or {}
    if receipt.get("local_case_id") and receipt.get("status") in {"executed", "unknown"}:
        with queue.connect(directory) as db:
            snapshot = db.execute("SELECT result FROM investigations WHERE case_id=?", (case,)).fetchone()
        current = (json.loads(snapshot[0] or "{}").get("early") or {}) if snapshot else {}
        released = (receipt.get("action_id") and current.get("action_id") == receipt["action_id"]
                    and current.get("status") == "revoked")
        recovered = (receipt.get("status") == "unknown" and receipt.get("request_ref")
                     and current.get("request_ref") == receipt["request_ref"] and current.get("recovered"))
        if (released or recovered) and current.get("local_case_id") == receipt["local_case_id"]:
            if record.get("phase") == "cooldown":
                record["early"] = current
            else:
                record.update(disposition=current, action=current, post_check=current.get("post_check"))
                write(directory / case / "result.json", record)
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
        self.queued_reviews = {}
        self.local_waiting = False
        self.refill_after = 0.0
        self.followup_due = None
        self.guards = {}
        self.guard_waiting = False
        self.awaiting_logs = False
        self.effect = None
        marker = stream_wakeup.marker()
        self.wakeup = stream_wakeup.Wakeup(marker) if marker else None

    def begin_poll(self):
        if self.wakeup:
            self.wakeup.begin()

    def collect(self, directory):
        self._collect_guards(directory)
        for case, future in list(self.running.items()):
            if not future.done():
                continue
            try:
                result = future.result()
            except Exception as exc:  # noqa: BLE001 - 单件任务失败不能使其他调查丢失
                result = {"case_id": case, "status": "needs_review", "error": type(exc).__name__}
                with queue.connect(directory) as db:
                    saved = db.execute("SELECT result FROM investigations WHERE case_id=?", (case,)).fetchone()
                if saved:
                    stored = json.loads(saved[0] or "{}")
                    result.update(_prior_audit(stored))
                    result.update(_recover_local_alert(stored))
                folder = directory / case
                _restore_action(folder, result)
                if folder.exists():
                    write(folder / "result.json", result)
                print(case, "worker_error", type(exc).__name__, flush=True)
            _finish(directory, case, result)
            del self.running[case]

    def _collect_guards(self, directory):
        for case, (future, state) in list(self.guards.items()):
            if not future.done():
                continue
            if future.cancelled() or future.exception() is not None:
                print(case, "guard_interrupted", flush=True)
                _resume_guard(directory, case, state)
            del self.guards[case]

    def wait_for_poll(self, directory, interval=10):
        """处理任务完成与入库通知，保留定时轮询和原有补查时限。"""
        until = time.monotonic() + (min(interval, 2) if self.awaiting_logs else interval)
        if self.followup_due is not None:
            until = min(until, self.followup_due)
        while (remaining := until - time.monotonic()) > 0:
            tasks = [*self.running.values(), *(future for future, _ in self.guards.values())]
            if self.local_waiting:
                checks = [future for future in self.queued_reviews.values() if not future.done()]
                if len(checks) >= 2:
                    tasks.extend(checks)
                else:
                    remaining = min(remaining, self.refill_after - time.monotonic())
                    if remaining <= 0:
                        return
            if self.effect is not None:
                tasks.append(self.effect)
            delay = min(remaining, self.wakeup.delay()) if self.wakeup else remaining
            if delay <= 0:
                return
            if not tasks:
                time.sleep(delay)
                if delay >= remaining:
                    return
                continue
            if not wait(tasks, timeout=delay, return_when=FIRST_COMPLETED).done:
                if delay >= remaining:
                    return
                continue
            self.collect(directory)
            # 恒脑名额仍满时，先行核验线程也能独立接手下一个来源。先回读，再决定是否限速。
            if self.guard_waiting and not self.guards:
                return
            if self.effect is not None and self.effect.done():
                self.effect = None
            if len(self.running) + int(self.effect is not None) >= 2:
                continue
            # 重新读取最新窗口再派发。线程释放并不代表之前的触发证据仍在时效内。
            for job in queue.active(directory):
                state = json.loads(job["result"] or "{}")
                if (job["case_id"] not in self.running and state.get("phase") in {"ready", "cooldown"}
                        and state.get("retry_at", 0) <= time.time()):
                    return

    def dispatch(self, directory, rows, config, kb, *, query=None):
        self._collect_guards(directory)
        self.guard_waiting = False
        self.awaiting_logs = stream_investigation.awaiting_login_logs(rows)
        self.local_waiting = False
        self.refill_after = time.monotonic() + REVIEW_REFILL_SECONDS
        self.followup_due = None
        jobs = sorted(queue.active(directory), key=investigation_order.queue_order)
        running_web = defaultdict(list)
        for job in jobs:
            if job["case_id"] not in self.running:
                continue
            prior = json.loads(job["result"] or "{}")
            series = prior.get("pending_series") or ""
            if prior.get("phase") == "running" and series.startswith("web:"):
                running_web[series].append(set(json.loads(job["evidence"])))
        active = {job["case_id"] for job in jobs}
        for case in self.queued_reviews.keys() - active:
            self.queued_reviews.pop(case).cancel()
        for job in jobs:
            case = job["case_id"]
            state = json.loads(job["result"] or "{}")
            if case in self.running or state.get("phase") not in {"ready", "cooldown"}:
                continue
            if state.get("retry_at", 0) > time.time():
                continue
            seed = state["input"]
            busy = len(self.running) + int(self.effect is not None and not self.effect.done()) >= 2
            series = state.get("pending_series")
            if (not busy and state["phase"] == "ready" and not state["attempts"] and series in running_web
                    and any(previous < set(seed["evidence_log_ids"]) for previous in running_web[series])):
                # 首查完成可提前接手。等待上限按第一份未发送记录算，持续到达的日志不能反复续期。
                elapsed = max(0, time.time() - state.get("queued_since", job["started"]))
                if elapsed < WEB_FOLLOWUP_SECONDS:
                    due = time.monotonic() + WEB_FOLLOWUP_SECONDS - elapsed
                    self.followup_due = min(self.followup_due or due, due)
                    busy = True
            if busy and (seed.get("patrol") or state.get("local_review") or case in self.queued_reviews
                         or state["phase"] != "ready" or state.get("guard_checked")):
                continue
            records = [row for row in rows if row["asset_id"] == seed["asset_id"]]
            if not set(seed["evidence_log_ids"]) <= {row["log_id"] for row in records}:
                missed = {
                    "case_id": case, "input": seed, "status": "needs_review", "error": "window_elapsed",
                    "lead": state.get("lead"), "local_review": state.get("local_review"),
                    **_prior_audit(state),
                    **_recover_local_alert(state),
                }
                if state.get("early"):
                    missed["disposition"] = state["early"]
                    if state["early"]["status"] in {"executed", "revoked"}:
                        missed["action"] = state["early"]
                        missed["post_check"] = state["early"].get("post_check")
                    write(directory / case / "result.json", missed)
                _finish(directory, case, missed)
                continue
            if busy:
                # 只有符合先行规则的任务可进入专用线程。原子认领后，调度器和模型均不能重复提交。
                if (not state["attempts"] and not state.get("early")
                        and stream_investigation.early_candidate(seed, records)
                        and not any(stream_evidence.is_audit_exercise(r) for r in records
                                    if r["log_id"] in seed["evidence_log_ids"])):
                    if self.guards:
                        self.guard_waiting = True
                        continue
                    with queue.connect(directory) as db:
                        claimed = db.execute(
                            """UPDATE investigations SET updated=?,result=json_set(result,'$.phase','prechecking')
                               WHERE case_id=? AND state='investigating' AND result=?""",
                            (time.time(), case, job["result"]),
                        ).rowcount
                    if claimed:
                        self.guards[case] = (_guard_worker.submit(_guard_while_queued, directory, job, records), state)
                    continue
                if sum(not f.done() for f in self.queued_reviews.values()) >= 2:
                    self.local_waiting = True
                    continue
                started = time.monotonic() - max(0, time.time() - job["started"])
                task = _local_workers.submit_check(
                    _review_while_waiting, threading.Event(), started, directory, seed, records, 1, queued=True,
                )
                if task is not None:
                    self.queued_reviews[case] = task
                continue
            # Qdrant Local 和 SQLite 检索连接只在主线程访问。补交沿用首次输入。
            if kb is not None and state["phase"] == "ready":
                _context(kb, seed, records)
            attempt = state["attempts"] + 1
            # 合并任务沿用最早入队时间。平台拒收后重试，只保留首次排队时长，退避时间不计入排队。
            dispatch = time.time()
            queued = (round(max(0, dispatch - state.get("queued_since", job["started"])), 3)
                      if attempt == 1 else (state.get("model_timing") or {}).get("queue_seconds"))
            progress = {"phase": "running", "input": seed, "attempts": attempt, "lead": state.get("lead"),
                        "model_timing": {"queue_seconds": queued, "started": dispatch},
                        "pending_series": series,
                        "local_alert": stream_investigation.current_alert(seed, state.get("local_review"), records),
                        "early": state.get("early"), "local_review": state.get("local_review"), **_prior_audit(state)}
            with queue.connect(directory) as db:
                claimed = db.execute(
                    """UPDATE investigations SET result=?,updated=?
                       WHERE case_id=? AND state='investigating' AND result=?""",
                    (json.dumps(progress, ensure_ascii=False), time.time(), case, job["result"]),
                ).rowcount
            if claimed:
                if series and series.startswith("web:"):
                    running_web[series].append(set(seed["evidence_log_ids"]))
                self.running[case] = self.workers.submit(
                    _run, seed, records, config, directory, None, attempt=attempt, can_defer=True, query=query,
                    queued_review=self.queued_reviews.pop(case, None), previous_review=state.get("local_review"),
                    queue_seconds=queued,
                    lead=state.get("lead"),
                    queued_guard=state if state.get("guard_checked") or state.get("early") else None,
                )


def covered_by_previous(directory, seed):
    """窗口向前移动时，原调查中尚未移出窗口的部分证据不能单独再触发一次。"""
    ids = set(seed["evidence_log_ids"])
    with queue.connect(directory) as db:
        jobs = db.execute(
            """SELECT evidence,json_extract(result,'$.result.evidence_log_ids') AS confirmed FROM investigations
               WHERE started>=? AND source=? AND json_extract(result,'$.input.asset_id')=?
               AND coalesce(json_extract(result,'$.input.patrol'),0)=0
               AND coalesce(json_extract(result,'$.input.upload_followup'),0)>=?
               AND (state='investigating' OR json_extract(result,'$.registry_verified')=1)
               AND coalesce(json_extract(result,'$.input.profile_only'),0)<=?""",
            (time.time() - stream_patrol.WINDOW - 60, seed["src_ip"], seed["asset_id"],
             int(bool(seed.get("upload_followup"))),
             int(bool(seed.get("profile_only")))),
        )
        # 一条新证据也允许重新调查。不能把多起历史调查的证据合并后做排除。
        for job in jobs:
            # 恒脑可能补查到初筛时尚未到达的抓包证据。单独残留的同案网络记录也应去重。
            covered = set(json.loads(job["evidence"]))
            covered.update(json.loads(job["confirmed"] or "[]"))
            if ids < covered:
                return True
        return False


def record_gate_decisions(directory, rows):
    """提取已发生的入口处置。保留 ClickHouse 和请求编号，避免拒绝响应再次被统计为探测。"""
    remaining = []
    receipts = []
    for row in rows:
        if row.get("log_source") == "nginx_access" and row.get("status_code") in {403, 429}:
            summary = row.get("payload_summary") or ""
            if re.fullmatch(r"action_id=ACT-[0-9]{14}-[0-9a-f]{16}", summary):
                continue
            hit = re.fullmatch(r"guard=(query|script|path|upload|format|size);id=(GUARD-[0-9a-f]{18})", summary)
            if hit and row["status_code"] == 403:
                receipts.append({
                    "request_id": hit[2], "rule": hit[1], "source": row["src_ip"],
                    "method": row["action_or_method"], "timestamp": row["timestamp"],
                    "asset_id": row["asset_id"], "status_code": 403, "log_id": row["log_id"],
                })
                continue
        remaining.append(row)
    queue.record_blocks(directory, receipts)
    return remaining


def poll(query, config, directory, kb=None, *, scheduler=None):
    queue.initialize(directory)
    if scheduler:
        scheduler.begin_poll()
        scheduler.collect(directory)
    reconcile(directory)
    rows = record_gate_decisions(directory, recent(query))
    try:
        uploads = prior_uploads(query, rows)
    except (OSError, RuntimeError, ValueError, KeyError):
        print("prior_uploads_unavailable", flush=True)
        uploads = []
    try:
        failures = prior_failures(query, rows)
    except (OSError, RuntimeError, ValueError, KeyError):
        print("prior_failures_unavailable", flush=True)
        failures = []
    try:
        history = login_history(query, rows)
    except (OSError, RuntimeError, ValueError, KeyError) as exc:
        print("history_unavailable", type(exc).__name__, flush=True)
        history = []
    alerted = set()
    jobs = cases(rows, history=history, failures=failures, uploads=uploads)
    for seed, records, reason in investigation_order.rank(jobs, stream_ingest.asset_registry()):
        alerted.add((seed["asset_id"], seed["src_ip"]))
        path = directory / (seed["case_id"] + ".json")
        if path.exists() or (directory / path.name.replace("INV-STREAM-", "INV-", 1)).exists():
            continue
        if covered_by_previous(directory, seed):
            continue
        if scheduler:
            triggers = [r for r in records if r["log_id"] in seed["evidence_log_ids"]]
            job = {"phase": "ready", "input": seed, "attempts": 0, "lead": reason, **_audit_signal(seed, triggers)}
            if reason == "periodic_dns" and not seed.get("profile_deviations") and not seed.get("network_support"):
                # 只有全部触发记录都属于同一条已交叉核对的通道，才能接续此前等待中的任务。
                channels = stream_evidence.dns_channels(triggers)
                if len(channels) == 1 and set(seed["evidence_log_ids"]) == set(
                    channels[0]["query_ids"] + channels[0]["flow_ids"]
                ):
                    job["dns_peer"] = channels[0]["dest_ip"]
            elif series := investigation_order.pending_series(seed, triggers, reason):
                job["pending_series"] = series
            queue.register(directory, {"case_id": seed["case_id"], "source": seed["src_ip"],
                                       "diagnosis": job.get("diagnosis", "unknown")}, triggers,
                           job=job)
        else:
            _finish(directory, seed["case_id"], _run(seed, records, config, directory, kb, lead=reason))
    if scheduler:
        stream_patrol.schedule(directory, rows, alerted)
        scheduler.dispatch(directory, rows + failures + uploads, config, kb, query=query)
        if not scheduler.running and (scheduler.effect is None or scheduler.effect.done()) and not queue.active(directory):
            scheduler.effect = stream_effect.schedule(directory, scheduler.workers, config)
            if scheduler.effect is None:
                scheduler.effect = stream_recheck.schedule(
                    directory, scheduler.workers, config, rows, lookup=lambda ids: recent(query, references=ids),
                )


def reconcile(directory):
    """即使没有新日志，也继续追踪已有处置结果，凭据不写入调查记录。"""
    with queue.connect(directory) as db:
        pending = db.execute(
            """SELECT case_id,result FROM investigations WHERE state='investigating'
               AND json_extract(result,'$.early.status')='executed'"""
        ).fetchall()
        cases = db.execute(
            """SELECT case_id,result FROM investigations WHERE json_extract(result,'$.disposition.status')
               IN ('approval_required','executed') OR (json_extract(result,'$.disposition.status')='revoked'
               AND coalesce(json_extract(result,'$.post_check.recovery.state'),'waiting')='waiting')"""
        ).fetchall()
        # 每轮最多额外查回一张未知单据。正常审批及执行后的回读不受丢包积压影响。
        missing = db.execute(
            """SELECT case_id,result,state FROM investigations
               WHERE json_extract(result,'$.early.status')='unknown' AND state='investigating'
                 AND json_extract(result,'$.early.request_ref') IS NOT NULL
                 AND coalesce(json_extract(result,'$.early.lookup_after'),0)<=?
               OR state!='investigating' AND json_extract(result,'$.disposition.status')='unknown'
                 AND json_extract(result,'$.disposition.request_ref') IS NOT NULL
                 AND coalesce(json_extract(result,'$.disposition.lookup_after'),0)<=?
               ORDER BY updated LIMIT 1""", (time.time(), time.time()),
        ).fetchone()
        if missing:
            (pending if missing["state"] == "investigating" else cases).append(missing)
    for item in pending:
        state = json.loads(item["result"])
        check = {"case_id": item["case_id"], "input": state["input"], "disposition": dict(state["early"])}
        was_unknown = state["early"].get("status") == "unknown"
        if stream_response.refresh(check) and (was_unknown or check["disposition"].get("status") == "revoked"):
            # 只更新同一份先行回执，保留恒脑进度和独立证据。尚无最终调查文件。
            updated = check["disposition"]
            with queue.connect(directory) as db:
                db.execute(
                    """UPDATE investigations SET result=json_set(result,'$.early',json(?)),updated=?,
                       action_id=coalesce(?,action_id)
                       WHERE case_id=? AND state='investigating' AND json_extract(result,'$.early')=json(?)""",
                    (json.dumps(updated), time.time(), updated.get("action_id"), item["case_id"],
                     json.dumps(state["early"], ensure_ascii=False)),
                )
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


def refresh_memory(kb):
    """审核库不可用时本轮不引用旧经验，保留连接供下轮恢复，独立运行日志巡检。"""
    try:
        reviews = case_feedback.statuses()
        active = any(
            name.startswith("INV-") and item["state"] in {"queued", "published"}
            for name, item in reviews.items()
        )
        if not active:
            return kb, None
        if kb is None:
            kb = memory()
        case_feedback.process_one(STATE, ROOT, kb, stream=True)
    except Exception as exc:  # noqa: BLE001 - 审核或索引故障不能阻断事件采集与处置回读
        print("memory_refresh_error", type(exc).__name__, flush=True)
        return kb, MEMORY_UNAVAILABLE
    return kb, kb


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
        kb, available = refresh_memory(kb)
        try:
            poll(lambda sql: ch.ch_query(env, sql), config, STATE, available, scheduler=scheduler)
            scheduler.wait_for_poll(STATE)
        except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
            print("watch_error", type(exc).__name__, flush=True)
            time.sleep(10)
