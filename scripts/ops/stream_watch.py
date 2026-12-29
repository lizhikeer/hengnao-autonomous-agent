"""从 ClickHouse 的新增流式日志发现线索，按资产与来源分组，提交恒脑只读调查。"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import tempfile
import threading
import time
from collections import defaultdict
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import UTC, datetime, timedelta
from pathlib import Path

from scripts import ingest_clickhouse as ch
from scripts.ops import (
    agent_review,
    investigation_order,
    prompt_release,
    review_wait,
    stream_effect,
    stream_evidence,
    stream_ingest,
    stream_ingress,
    stream_investigation,
    stream_patrol,
    stream_receipts,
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
    " 随案 memory 来自独立的人工审核案例库。search_knowledge 的结果另行记录。"
    "请直接核对随案案例的适用条件，采用时在 unknown_items 写明"
    "“已采用[卡号@v版本号]”及本案核对依据。未采用时不加标记。结论只引用本次实际查到的日志。"
)
RESPONSE_HISTORY_NOTE = "prior_response 仅记录历史效果。本案须独立核实目标、授权和期限。"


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
    return _stream_rows(query, condition)


def _stream_rows(query, condition, *, limit=None):
    bound = f"LIMIT {limit} " if limit is not None else ""
    rows = query(
        "SELECT * EXCEPT(ingest_time,source_file,raw_log,user_name,timestamp),user_name AS user,"
        "extract(source_file,'/pcap/([a-f0-9]{64})$') AS capture_id,"
        "formatDateTime(timestamp,'%Y-%m-%dT%H:%i:%SZ','UTC') AS timestamp "
        "FROM log_ai.full_chain_logs AS facts WHERE startsWith(trace_id,'STREAM-') AND startsWith(source_file,'stream/') "
        f"AND {condition} ORDER BY timestamp,log_id {bound}"
        "SETTINGS output_format_json_quote_64bit_integers=0 FORMAT JSONEachRow"
    )
    return [json.loads(line) for line in rows.splitlines()]


def _subject_filter(columns, subjects):
    """列名来自固定模板。只把等长十六进制摘要写入查询，返回后仍逐项核对原值。"""
    if not subjects:
        return "0"
    encoded = {
        hashlib.sha256("\0".join(fields).encode("utf-8")).hexdigest().upper()
        for fields in subjects
    }
    expression = ",unhex('00'),".join(columns)
    values = ",".join(f"'{value}'" for value in sorted(encoded))
    return f"hex(SHA256(concat({expression}))) IN ({values})"


def _recheck_window(query, request):
    """按原触发日志确定补查窗口，独立取齐模型可见的记录。多读一行用于识别截断。"""
    start, end = (stream_evidence.parse_ts(request[k]) for k in ("time_start", "time_end"))
    if not start or not end or start >= end:
        return []
    fields = ("asset_id", "src_ip") + (("dest_ip",) if request.get("dest_ip") else ())
    match = _subject_filter(fields, [tuple(request[k] for k in fields)])
    # 流式事实表按秒保存时间。起点向上取整，右端保持半开区间。
    def cutoff(stamp):
        if stamp.microsecond:
            stamp += timedelta(seconds=1)
        return stamp.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")

    return _stream_rows(
        query, f"{match} AND facts.timestamp >= toDateTime('{cutoff(start)}', 'UTC') "
        f"AND facts.timestamp < toDateTime('{cutoff(end)}', 'UTC')", limit=101,
    )


def _icon_confirmed(query, seed, scope, result):
    # 抽样与恒脑返回之间可能补入同源日志。只有完整回读仍与唯一引用一致时才允许结案。
    if (query is None or not seed.get("subject_only") or result.get("risk_level") != "LOW"
            or result["evidence_log_ids"] != seed["evidence_log_ids"] or len(scope) != 1
            or seed["evidence_log_ids"] != [scope[0]["log_id"]]):
        return False
    try:
        return stream_patrol.single_icon(seed, scope) and stream_recheck._checked_history(
            seed, scope, lambda request: _recheck_window(query, request),
        ) == scope
    except (KeyError, TypeError, ValueError, RuntimeError, OSError):
        return False


# 一组最多生成两份摘要列表，每次查询文本约 135 KB。分批不增加每类补查的总行数上限。
_HISTORY_BATCH = 1000
_HISTORY_SELECT = (
    "SELECT * EXCEPT(ingest_time,source_file,raw_log,user_name,timestamp),user_name AS user,"
    "formatDateTime(timestamp,'%Y-%m-%dT%H:%i:%SZ','UTC') AS timestamp "
    "FROM log_ai.full_chain_logs AS facts WHERE startsWith(trace_id,'STREAM-') AND startsWith(source_file,'stream/') "
    "AND ingest_time < now() - INTERVAL 30 MINUTE AND facts.timestamp >= now() - INTERVAL 25 HOUR "
)


def _complete_history(query, subjects, select, partition, group, limit):
    """按主体分批。小组优先，多读一条判断最后一组是否被截断，禁止从残缺样本推断异常。"""
    keys = sorted(subjects)
    result = []
    for offset in range(0, len(keys), _HISTORY_BATCH):
        budget = limit - len(result)
        if budget <= 0:
            break
        batch = set(keys[offset:offset + _HISTORY_BATCH])
        # 单个主体已经超出剩余额度时，在库内整组排除，不把无用的半组日志传回巡检器。
        size = f"count() OVER (PARTITION BY {partition})"
        sql = (
            f"{select(batch)} QUALIFY {size} <= {budget} ORDER BY {size}, {partition}, facts.timestamp DESC, log_id "
            f"LIMIT {budget + 1} SETTINGS output_format_json_quote_64bit_integers=0 FORMAT JSONEachRow"
        )
        rows = [json.loads(line) for line in query(sql).splitlines()]
        if len(rows) > budget:
            boundary = group(rows[budget])
            rows = [r for r in rows[:budget] if group(r) != boundary]
        result.extend(rows)
    return result


def prior_failures(query, current):
    """认证按资产和来源匹配，网络证据按目标主机与来源匹配，保留跨采集点的同一连接。"""
    subjects = {(r["asset_id"], r["src_ip"]) for r in current if r.get("log_source") == "auth_log"
                and r.get("action_or_method") == "login_failure" and r.get("src_ip") and r.get("user")}
    if not subjects:
        return []
    registry = stream_ingest.asset_registry()

    def select(batch):
        auth = _subject_filter(("facts.asset_id", "facts.src_ip"), batch)
        flows = _subject_filter(("facts.dest_ip", "facts.src_ip"),
                                {(registry[asset], src) for asset, src in batch if asset in registry})
        return _HISTORY_SELECT + (
            f"AND src_ip!='' AND ((log_source='auth_log' AND action_or_method='login_failure' AND user_name!='' AND {auth}) "
            f"OR (log_source='zeek_conn' AND lower(action_or_method)='tcp' AND dest_port=22 AND {flows}))"
        )

    # 网络连接与认证事件可来自不同采集资产，按实际收发端点一起判断是否完整。
    rows = _complete_history(query, subjects, select, "facts.dest_ip, facts.src_ip",
                             lambda r: (r.get("dest_ip"), r["src_ip"]), 10000)
    known = {r["log_id"] for r in current}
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
    """只用当前上传目录访问对应的资产、来源和文件摘要补查，保留同名多次提交的歧义。"""
    wanted = {(r["asset_id"], r["src_ip"], key) for r in current
              if r.get("src_ip") and 200 <= (r.get("status_code") or 0) < 300 and (key := access_key(r))}
    digest = "JSONExtractString(facts.payload_summary,'web_v1','上传文件摘要')"

    def select(batch):
        match = _subject_filter(("facts.asset_id", "facts.src_ip", digest), batch)
        return _HISTORY_SELECT + (
            "AND log_source='nginx_access' AND status_code BETWEEN 200 AND 299 "
            f"AND position(payload_summary,'上传文件摘要')>0 AND {match}"
        )

    def subject(row):
        return row["asset_id"], row["src_ip"], upload_key(row)

    rows = _complete_history(query, wanted, select, f"facts.asset_id, facts.src_ip, {digest}", subject, 10000)
    known = {r["log_id"] for r in current}
    return [r for r in rows if r["log_id"] not in known and subject(r) in wanted]


def _profile_history(query, users, end, limit):
    start = end - timedelta(days=30)

    def select(batch):
        match = _subject_filter(("facts.asset_id", "facts.user_name"), batch)
        return (
            "SELECT log_id,trace_id,asset_id,src_ip,user_name AS user,action_or_method,log_source,"
            "formatDateTime(timestamp,'%Y-%m-%dT%H:%i:%SZ','UTC') AS timestamp "
            "FROM log_ai.full_chain_logs AS facts WHERE startsWith(trace_id,'STREAM-') AND startsWith(source_file,'stream/') "
            "AND log_source='auth_log' AND action_or_method='login_success' AND user_name!='' AND src_ip!='' "
            f"AND facts.timestamp >= toDateTime('{start}', 'UTC') AND facts.timestamp < toDateTime('{end}', 'UTC') "
            f"AND ingest_time < now() - INTERVAL 30 MINUTE AND {match}"
        )

    rows = _complete_history(query, users, select, "facts.asset_id, facts.user_name",
                             lambda r: (r["asset_id"], r["user"]), limit)
    return [
        r for r in rows if (r.get("asset_id"), r.get("user")) in users and r.get("src_ip")
        and r.get("action_or_method") == "login_success" and r.get("log_source") == "auth_log"
        and r.get("trace_id", "").startswith("STREAM-")
        and start <= datetime.fromisoformat(r["timestamp"]).astimezone(UTC).date() < end
    ]


def login_history(query, current):
    """按资产分开初筛，每台资产只取其当前批次之前 30 个完整 UTC 日的成功认证。"""
    users = {(r["asset_id"], r["user"]) for r in current if r.get("log_source") == "auth_log" and r.get("user")}
    if not users:
        return []
    # 与 cases 按资产交给检测器的窗口一致，另一资产的迟到日志不能挪动本资产的基线日期。
    assets = {asset for asset, _ in users}
    earliest = {}
    for row in current:
        asset = row.get("asset_id")
        if asset in assets:
            day = datetime.fromisoformat(row["timestamp"]).astimezone(UTC).date()
            earliest[asset] = min(day, earliest.get(asset, day))
    by_date = defaultdict(set)
    for asset, user in users:
        by_date[earliest[asset]].add((asset, user))
    history = []
    for end in sorted(by_date, reverse=True):
        history.extend(_profile_history(query, by_date[end], end, 50000 - len(history)))
    return history


def _profile_signal(clue):
    deviations = {
        d["deviation_type"] for d in clue.get("baseline_deviations", [])
        if d.get("sample_days", 0) >= 3 and d.get("confidence", 0) >= 0.6
    }
    return {"new_source_ip", "outside_active_hours"} <= deviations


def cases(rows, *, history=(), failures=(), uploads=()):
    assets = defaultdict(list)
    registry = stream_ingest.asset_registry()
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
                "related_event_ids": batch["log_ids"], "rule_hits": ["针对他人对象的连续访问被拦截"],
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
        # 多账号线索按账号去重，单账号连续失败需另行查找相同服务的连接。
        if auth_clues or sum(r.get("action_or_method") == "login_failure" and r.get("uri_or_target") == "sshd"
                              for r in records) >= 5:
            # 仅合并本资产的证据，不能把另一台主机上看到的连接当作本案的处置授权。
            current = {r["log_id"] for r in records}
            for trail in stream_evidence.authentication_trails(records + previous, stream_ingest.asset_registry()):
                if not current.intersection(trail["failure_ids"]):
                    continue
                groups[trail["source"]].append({
                    "src_ip": trail["source"], "attack_type": "Paired_Authentication",
                    "related_event_ids": trail["failure_ids"] + trail["flow_ids"] + trail["probe_ids"],
                    "users": trail["users"], "pairs": len(trail["failure_ids"]),
                    "rule_hits": ["连续认证失败可与同一服务连接逐条匹配"], "risk_level": "high",
                })
        for clue in stream_evidence.dns_leads(records):
            groups[clue["src_ip"]].append(clue)
        if outbound := stream_evidence.outbound_lead(asset, records, registry):
            groups[outbound["src_ip"]].append(outbound)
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
        # 通用检测器按 IP 计数。脱敏 SSH 失败只走按来源代号分组的入口，避免同网段不同人相互补足次数。
        scoped_ssh = {r["log_id"] for r in records if r.get("log_source") == "auth_log"
                      and r.get("action_or_method") == "login_failure" and stream_evidence.ssh_origin(r)}
        for clue in watch.run_detection(records, watch.ROOT, history=prior):
            source = clue.get("src_ip") or (clue.get("evidence") or {}).get("src_ip")
            if scoped_ssh and str(clue.get("attack_type", "")).lower() in {"credential_stuffing", "brute_force"}:
                refs = set(clue.get("related_event_ids") or ())
                if clue.get("event_id") in scoped_ssh:
                    refs.add(clue["event_id"])
                if refs and refs <= scoped_ssh:
                    continue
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
            if scoped_ssh.intersection(ids):
                context = (
                    "SSH 来源地址已脱敏。只按同一资产、同一天、相同 ssh_origin_v1 的认证及连接逐对核实。"
                    "不同代号不能合计，缺少代号时保留待查，禁止对网段执行处置，动作填 none。"
                )
            if profile:
                context += (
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
                misses = []
                if len(visitors) == 1 and None not in visitors:
                    web = [r for r in related if r["log_source"] == "nginx_access"
                           and r["status_code"] in {403, 404} and probe_subject(r) in visitors]
                    first_end = max(datetime.fromisoformat(r["timestamp"]) for r in probes)
                    timed = [(datetime.fromisoformat(r["timestamp"]), r) for r in web]
                    # 五分钟内的扫描告警可能早于三十秒内的高频访问。保留此前触发的完整证据，
                    # 只在短窗口跨过阈值时接续，避免后续每条 404 都触发一次调查。
                    fast = investigation_order.rate_probe_windows(web)
                    end = max((stamp for stamp, r in timed if r["log_id"] in fast and stamp > first_end),
                              default=first_end)
                    if end > first_end:
                        ids = sorted(set(ids) | {r["log_id"] for stamp, r in timed
                                                 if 0 <= (first_end - stamp).total_seconds() <= 30})
                    misses = [r for stamp, r in timed if 0 <= (end - stamp).total_seconds() <= 30]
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
            # 下载量规则也会单独触发。只有同一签名会话内的关联导出可降为旁证；
            # 其他规则同时命中的记录必须继续作为触发证据。
            export = None
            if not upload_ids and not profile:
                export = stream_evidence.export_followup(asset, source, registry.get(asset), ids, records)
            if export and export["context_ids"]:
                standalone, other = set(), set()
                for clue in clues:
                    # 维护时段和白名单只影响风险评估。它们不能把同会话下载变成新的攻击触发记录。
                    codes = set(clue.get("reason_codes") or []) - {"maintenance_window", "allowlisted_context"}
                    download = "download_volume_spike" in codes and codes <= {
                        "download_volume_spike", "sensitive_resource_access",
                    }
                    group = standalone if download else other
                    group.update(clue.get("related_event_ids") or [])
                    group.add(clue.get("event_id"))
                only_downloads = set(export["context_ids"]) & (standalone - other)
                ids = [key for key in ids if key not in only_downloads]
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
                        "若报告其他攻击阶段，逐段引用对应的异常请求。外连需单独核实发起主机与对端。"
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
            # 同一组异常请求只追加一次导出复查。导出本身不加入封禁触发编号，不能刷新处置时限。
            # 上传与同名访问已有独立调查，提交之前的其他导出不能作为文件执行或回连的依据。
            if export and not seed.get("network_support") and not seed.get("related_asset_count"):
                seed["export_followup"] = True
                seed["case_id"] = "INV-STREAM-" + hashlib.sha256((seed["case_id"] + ":export").encode()).hexdigest()[:18]
                # 查询采用半开区间，补上正好发生在第十五分钟的响应。
                stamp = stream_evidence.parse_ts(export["timestamp"])
                if stamp >= stream_evidence.parse_ts(seed["time_end"]):
                    seed["time_end"] = (stamp + timedelta(seconds=1)).isoformat()
            # 冻结日志保留原地址，现场日志已脱敏。只在本地用当前分组的来源核对，提示里不写入地址。
            subject = {**seed, "src_ip": source}
            seed["alert_summary"] += stream_evidence.web_stage_note(related, subject)
            if stream_evidence.session_access(subject, records):
                seed["alert_summary"] += (
                    "按本案时段查 nginx_access，保留其他访客。核对脚本提交、另一来源查看同页、"
                    "同一账号和会话换源后读取多个对象的顺序，逐条引用。区分会话异常和已证实的越权，"
                    "缺少对象授权依据时转人工复核。"
                )
            if any(r["log_id"] in ids and r["log_source"] in {"nginx_access", "zeek_http"} for r in related):
                seed["alert_summary"] += (
                    "补查其他访客时，query_logs 传本案 case_id、起止时间和单一 log_source，"
                    "查全部来源须指定 src_ip 或 dest_ip。核对资产时 get_context 传本案 asset_id。"
                )
            stream_recheck.focus_audit(seed, rows + extra)
            if any("denied_attempts" in c.get("reason_codes", []) for c in clues):
                seed["alert_summary"] += (
                    "按请求号去重后核对以下条件。5 分钟内同一账号对同一资源接口的至少 5 个不同对象"
                    "使用同一请求方法，且 ownership=other、permission=deny、outcome=blocked、HTTP 403。"
                    "GET 还须有相同的 read_scope。分别核对读取和写入，说明被拦截的请求方法。"
                    "全部满足时按 Path_Traversal_Privilege 记录连续越权尝试，说明已拦截，引用全部对应编号。"
                    "授权允许的代办、同一对象重试和不同账号的访问排除在计数外。仅有应用审计时 recommended_action 填 none。"
                )
            if not upload_ids and not seed.get("profile_only"):
                seed["alert_summary"] += stream_evidence.inbound_note(
                    {**seed, "src_ip": source}, records + extra, registry,
                )
            seed["alert_summary"] += stream_response.source_policy_note(seed, records + extra)
            seed["alert_summary"] += stream_evidence.outbound_note(seed, records + extra, registry)
            yield seed, records + extra


def _store_candidate_input(path, data, *, existing):
    """首次提交独占写入。已生成候选时只核对原件，拒绝替换或补造缺失记录。"""
    content = json.dumps(data, ensure_ascii=False, sort_keys=True, allow_nan=False)
    if not existing and not path.exists():
        temp = None
        try:
            with tempfile.NamedTemporaryFile("w", dir=path.parent, encoding="utf-8", delete=False) as tmp:
                temp = Path(tmp.name)
                tmp.write(content)
            # 只发布完整文件，原件被并发写入时改为核对，不能用 replace 覆盖。
            os.link(temp, path)
            return
        except FileExistsError:
            pass
        finally:
            if temp is not None:
                temp.unlink(missing_ok=True)
    if path.is_symlink() or not path.is_file():
        raise ValueError("候选案例缺少原调查材料")
    saved = json.loads(path.read_text(encoding="utf-8"))
    if json.dumps(saved, ensure_ascii=False, sort_keys=True, allow_nan=False) != content:
        raise ValueError("候选案例与原调查材料不一致")


def _candidate(folder, verdict, evidence):
    card_id = "MEM-REVIEW-" + verdict["case_id"]
    pending = folder / "pending"
    existing = (pending / "manifest.json").exists() or (pending / f"{card_id}.json").exists()
    _store_candidate_input(folder / "evidence.json", evidence, existing=existing)
    _store_candidate_input(folder / "hengnao.json", verdict, existing=existing)
    receipt = propose_case_memory(
        folder / "hengnao.json", root=ROOT, raw_logs=folder / "evidence.json",
        card_id=card_id, output_dir=pending, dataset_split="production",
        stream_bindings={r["log_id"]: r["trace_id"] for r in evidence},
    )
    return receipt["card_id"]


def memory_instruction(notes):
    """单卡直接给出可核对的版本标记。多卡仍由模型按适用条件自主选择。"""
    if len(notes) != 1:
        return MEMORY_INSTRUCTION
    card = notes[0]
    version = card.get("version")
    if (type(version) is not int or version < 1
            or not re.fullmatch(r"MEM-[a-zA-Z0-9_-]{1,100}", card.get("card_id") or "")):
        return MEMORY_INSTRUCTION
    reference = f"{card['card_id']}@v{version}"
    return (
        " 随案 memory 是审核过的历史经验。先核对本案日志是否满足卡片的适用条件。"
        "缺少条件、情况不同或只是参考时，省略卡号和采用标记。"
        f"仅在条件吻合且实际使用该步骤时，才在 unknown_items 开头写“已采用[{reference}]”，并列出本案的匹配事实。"
        "历史卡号不能充当证据。"
    )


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
        seed["alert_summary"] += memory_instruction(notes)
        if any("prior_response" in note for note in notes):
            seed["alert_summary"] += RESPONSE_HISTORY_NOTE


def _check_memory(directory, seed):
    """排队期间可能收到新回执。发送前重查授权，审核库不可用时仍继续无记忆调查。"""
    if not seed.get("memory") or not seed["case_id"].startswith("INV-STREAM-"):
        return
    previous = memory_instruction(seed["memory"])
    try:
        current = case_feedback.current_memory(directory, seed["memory"])
    except (OSError, sqlite3.Error, KeyError, TypeError, ValueError):
        current = []
        seed["memory_unavailable"] = True
    # 版本化提示可能排在记忆说明之后，移除失效卡片时保留其余调查说明。
    if not any("prior_response" in note for note in current):
        seed["alert_summary"] = seed["alert_summary"].replace(RESPONSE_HISTORY_NOTE, "")
    # 旧版队列只保存通用说明。重试和下架时同步更新提示，不能遗留此前提供的卡号。
    instruction = memory_instruction(current) if current else ""
    seed["alert_summary"] = seed["alert_summary"].replace(previous, instruction).replace(MEMORY_INSTRUCTION, instruction)
    if current:
        seed["memory"] = current
    else:
        seed.pop("memory")


def _scan_revisit(seed, probes, rows):
    """将限速后的重访与最初的探测按网站访客、服务和发生时间配对。"""
    start, end = (stream_evidence.parse_ts(seed.get(key)) for key in ("time_start", "time_end"))
    if not start or not end:
        return False
    latest = {}
    for row in probes:
        if row.get("log_source") != "nginx_access" or row.get("status_code") != 404:
            continue
        subject = probe_subject(row)
        stamp = stream_evidence.parse_ts(row.get("timestamp"))
        if subject and stamp and start <= stamp < end:
            key = (row["asset_id"], subject)
            latest[key] = max(latest.get(key, stamp), stamp)
    for row in rows:
        if row.get("log_source") != "nginx_access" or row.get("status_code") != 429:
            continue
        prior = latest.get((row.get("asset_id"), probe_subject(row)))
        stamp = stream_evidence.parse_ts(row.get("timestamp"))
        if prior and stamp and prior < stamp < end:
            return True
    return False


def _context(kb, seed, rows):
    """实时调查仅用通过证据审核的正式案例，排除同案及同窗口的关联日志。"""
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
        applicable = []
        probes = None
        revisit = None
        for card in cards:
            detail = card.get("case_details") or {}
            method = detail.get("verification", {}).get("method")
            if card["dataset_split"] != "production":
                continue
            if method == "agent_evidence_review":
                if not agent_review.applicable(card, seed, rows):
                    continue
                applicable.append(card)
                continue
            if method != "human_evidence_review":
                continue
            # 登录重试和目录探测都可能包含网站失败记录。仅凭相似文本不能带入已确认的单类扫描案例。
            if (card.get("attack_category") == "Scan" and not card.get("related_attack_categories")
                    and detail.get("outcome") == "confirmed_attack"):
                if probes is None:
                    direct = [
                        r for r in selected if (not seed.get("src_ip") or r.get("src_ip") == seed["src_ip"])
                        and (not seed.get("asset_id") or r.get("asset_id") == seed["asset_id"])
                        and (not seed.get("dest_ip") or r.get("dest_ip") == seed["dest_ip"])
                    ]
                    scan_ids = stream_evidence._scan_refs(direct)
                    probes = [r for r in direct if r["log_id"] in scan_ids]
                if not probes:
                    continue
                # 只核对适用条件明确列出 429 的案例。处置步骤里提及 429 不构成前置条件。
                if any(re.search(r"(?<![0-9])429(?![0-9])", text) for text in card.get("trigger_conditions", [])):
                    if revisit is None:
                        revisit = _scan_revisit(seed, probes, rows)
                    if not revisit:
                        continue
            applicable.append(card)
        _attach_memory(seed, applicable)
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


def _recheck_network(seed, query, *, register=True):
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
        if register and os.getenv("SECLOG_SCOPE_DATABASE"):
            from src import investigation_scope

            try:
                investigation_scope.bind(seed, verified_rows=rows)
            except (OSError, sqlite3.Error, ValueError, KeyError, TypeError):
                # 本地核查已完成。登记失败时仅保留本地结果，平台无法使用未登记的证据。
                print(seed["case_id"], "login_receipt_unavailable", flush=True)
        return True
    except (KeyError, OSError, TypeError, ValueError, RuntimeError):
        return False


def _show_network_finding(task, seed, directory, attempt, done):
    """连接和登录记录回读完成即可显示本地告警，恒脑仍须按原案独立核验。"""
    if done.is_set() or task.cancelled() or task.exception() is not None or task.result() is not True:
        return
    # 只写不含账号、日志编号和模型引用的摘要。按尝试次数和原始证据摘要核对，不能覆盖重试或结案。
    link = stream_evidence.network_review(seed, [], {}, rechecked=True)
    try:
        with queue.connect(directory, timeout=0.05) as db:
            db.execute(
                """UPDATE investigations SET updated=?,result=json_set(result,'$.network_review',json(?))
                   WHERE state='investigating' AND case_id=? AND json_extract(result,'$.attempts')=?
                     AND json_extract(result,'$.phase') IN ('running','receiving_late')
                     AND json_extract(result,'$.input.network_support.digest')=?
                     AND json_extract(result,'$.network_review') IS NULL""",
                (time.time(), json.dumps(link), seed["case_id"], attempt, seed["network_support"]["digest"]),
            )
    except sqlite3.Error as exc:
        # 临时展示失败时，最终结果仍由调查线程写回。
        print(seed["case_id"], "network_progress_unavailable", type(exc).__name__, flush=True)


def _review_login(result, check, *, verification=None):
    """在 NAS 复用恒脑候选节点，仅记录核验通过的只读结论，原始模型结果独立保留。"""
    from design.hengnao_workflows.platform_nodes import v3_code_login_review

    def verify(value):
        # 复用本次原判核验。连接回读若晚于原判，仍须再次取得对应旁证。
        # 复核后的结论始终独立提交校验，确认关联依据未改变。
        if value is result and verification and verification.get("login_review"):
            return verification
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
    # 平台解析失败或未取到证据时会返回空白占位结果。单列原因，避免误判为其他资产串案。
    if (result.get("victim_asset") == "unknown" and result.get("attacker_ip") == "unknown"
            and result.get("attack_type") == "insufficient_evidence" and result.get("is_malicious") is False
            and result.get("recommended_action") == "none" and result.get("evidence_log_ids") == []):
        return "empty_platform_result"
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
    if seed.get("ssh_cadence") and not _cited_ssh_pairs(seed, ids):
        return "incomplete_ssh_pair"
    return None if valid else "invalid_verdict"


def _cited_ssh_pairs(seed, ids):
    """只计算本地先行配对且被模型同时引用的连接和认证，不按引用条数折算。"""
    keys = seed["evidence_log_ids"]
    cited = set(ids)
    return sum(flow in cited and login in cited for flow, login in zip(keys[::2], keys[1::2]))


def _read_only_review(seed, records):
    try:
        return stream_investigation.examine(seed, records)
    except Exception as exc:  # noqa: BLE001 - 本地取证失败不能中断恒脑或重发处置
        return {"verified": False, "failures": [type(exc).__name__]}


def _review_while_waiting(done, started, directory, seed, records, attempt, *, queued=False, required=False, query=None):
    delay = 0 if queued else LOCAL_REVIEW_DELAY
    if not required and done.wait(max(0, delay - (time.monotonic() - started))):
        return None
    review = _read_only_review(seed, records)
    alert = stream_investigation.current_alert(seed, review, records)
    # 入口中断或平台名额占满时均先回读两处采集记录。这里只展示本地结果。
    if queued and query and seed.get("network_support") and not any(
        stream_evidence.is_audit_exercise(r) for r in records if r["log_id"] in seed["evidence_log_ids"]
    ):
        matched = _recheck_network(seed, query, register=False)
        review["network_review"] = stream_evidence.network_review(seed, records, {}, rechecked=matched)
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


def _save_worker_result(folder, record, can_defer):
    """优先保存重启所需的回执。短暂的磁盘故障不应把已完成的调查降为工作线程异常。"""
    try:
        write(folder / "result.json", record)
    except OSError as exc:
        if not can_defer:
            raise
        print(record["case_id"], "result_file_deferred", type(exc).__name__, flush=True)
    return record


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
    if seed.get("ssh_cadence") and not stream_patrol.same_ssh_sample(seed, records, stream_ingest.asset_registry()):
        return _save_worker_result(folder, {
            "case_id": case, "input": seed, "status": "needs_review", "registry_verified": False,
            "diagnosis": "insufficient_evidence", "error": "ssh_sample_changed", "attempts": attempt - 1,
            "disposition": {"status": "manual_only"},
        }, can_defer)
    if kb is not None:
        _context(kb, seed, records)
    prompt_release.bind(seed, config)
    write(folder / "seed.json", seed)
    exercise = any(stream_evidence.is_audit_exercise(r) for r in triggers)
    if queued_guard is not None:
        local, early = previous_review, queued_guard.get("early")
    else:
        local, early = (None, None) if exercise or seed.get("ssh_cadence") else _early_check(seed, records, folder, attempt)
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
    if seed.get("memory"):
        _check_memory(directory, seed)
        write(folder / "seed.json", seed)
    model_started = time.time()
    started = time.monotonic()
    done = threading.Event()
    pending = queued_review if not local else None
    # 周期性 DNS 的判断依赖独立查询。即使恒脑立即返回，也要核对通信方向和共同引用。
    dns_check = lead == "periodic_dns" and not exercise
    priority = lead in PRIORITY_REVIEW and not exercise
    delayed = None
    if can_defer and not local and not early and pending is None and not seed.get("ssh_cadence"):
        args = (_review_while_waiting, done, started, directory, seed, records, attempt)
        if priority or LOCAL_REVIEW_DELAY <= 0:
            pending = _local_workers.submit_check(*args, required=priority)
        else:
            delayed = _local_workers.defer_check(LOCAL_REVIEW_DELAY, *args)
    parallel_check = _network_workers.submit_check(_recheck_network, seed, query) if seed.get("network_support") else None
    if can_defer and not exercise and parallel_check is not None:
        parallel_check.add_done_callback(lambda task: _show_network_finding(task, seed, directory, attempt, done))
    request = {k: v for k, v in seed.items()
               if k not in {"request_prompt", "network_support", "memory_unavailable", "export_followup",
                            "ssh_cadence", "single_icon"}}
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
        if delayed is not None:
            pending = delayed.finish()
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
    if gap == "empty_platform_result":
        record["platform_category"] = stream_recheck.empty_category(result) or record["platform_category"]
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
    if seed.get("ssh_cadence"):
        # 周期登录属于运维授权核查。即使平台给出封禁建议，也只保留通过引用校验的原判。
        record.update(diagnosis="insufficient_evidence", disposition={"status": "manual_only"})
        if verified and not late:
            record["ssh_cited_pairs"] = _cited_ssh_pairs(seed, result["evidence_log_ids"])
        return _save_worker_result(folder, record, can_defer)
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
                corrected = _review_login(result, link, verification=verification)
                if corrected:
                    record["login_review"] = corrected
                    link["receipt_verified"] = True
                    if not late and result == corrected == verification.get("login_triage"):
                        record["diagnosis_source"] = "platform_login_review"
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
            conflict = "network_review_only" if link["aligned"] or link.get("receipt_verified") else "network_pending"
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
        if clear and not conflict and seed.get("single_icon") and not _icon_confirmed(query, seed, scope, result):
            conflict = "icon_read_unverified"
        restriction = stream_response.restriction(result) or stream_response.action_issue(result)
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
            return _save_worker_result(folder, record, can_defer)
        if conflict:
            # 保留可追溯的模型原判，争议记录单独复查，不能用于自动执行或正向学习。
            record["error"] = conflict
            record["diagnosis"] = record["stage_review"].get("supported_primary", "insufficient_evidence")
            if (conflict == "missing_web_evidence" and not exercise and not early and not host_flows
                    and (source_ids := stream_evidence.local_web_source(
                        seed, result, signal, scope, stream_ingest.asset_registry(),
                    ))):
                record["stage_review"]["local_source_ids"] = source_ids
                record.update(diagnosis=signal["diagnosis"], diagnosis_source="local")
            if (conflict == "contradictory_diagnosis" and signal and not exercise
                    and result["attack_type"] != "C2_Exfiltration"
                    and signal["diagnosis"] == result["attack_type"] and seed["src_ip"] == result["attacker_ip"]
                    and set(signal["log_ids"]).intersection(seed["evidence_log_ids"], result["evidence_log_ids"])):
                record.update(diagnosis=signal["diagnosis"], diagnosis_source="local")
            if conflict == "unconfirmed_auth_pattern" and not exercise:
                logins = stream_evidence.independent_login_failures(seed, result, signal, scope)
                if not logins and not early:
                    logins = stream_evidence.shared_login_sequence(
                        seed, result, signal, scope, stream_ingest.asset_registry(),
                    )
                if logins:
                    record["stage_review"]["local_login_ids"] = logins
                    record.update(diagnosis="Brute_Force", diagnosis_source="local")
            if (conflict in {"unverified_chain", "unconfirmed_remote_endpoint", "unconfirmed_scan"}
                    and signal and not exercise
                    and not host_flows
                    and (chain := stream_evidence.shared_web_chain(seed, result, record["stage_review"], signal, scope))):
                cited = set(result["evidence_log_ids"])
                record["stage_review"].update(
                    supported_primary=signal["diagnosis"], shared_chain_ids=[k for k in chain if k in cited],
                    local_login_ids=[k for k in chain if k not in cited],
                )
                record.update(diagnosis=signal["diagnosis"], diagnosis_source="joint_web_review")
            if host_flows and conflict in {"upload_outbound_review", "unconfirmed_remote_endpoint"}:
                record.update(diagnosis="C2_Exfiltration", diagnosis_source="local")
            # 外连由业务主机发起，攻击对端是目的地址。不得把对端按入站来源匹配。
            unsupported = record["stage_review"]["unsupported"]
            outbound_gap = conflict == "unverified_chain" and not host_flows and unsupported == ["C2_Exfiltration"]
            complete_conflict = conflict == "contradictory_diagnosis" and not unsupported
            if ((outbound_gap or complete_conflict) and result["attack_type"] == "C2_Exfiltration"
                    and not exercise and not early
                    and not record["stage_review"]["order_conflict"]
                    and (anchors := stream_evidence.shared_outbound(
                        seed, result, signal, scope, stream_ingest.asset_registry(),
                    ))):
                record["stage_review"]["shared_outbound_ids"] = anchors
                # 区分两端共同引用和仅由本地独立核实的长连接，原始回执和处置权限保持不变。
                if exchange := signal.get("web_exchange"):
                    only_local = set(exchange["connections"]) - set(anchors)
                    if only_local:
                        record["stage_review"]["local_outbound_ids"] = sorted(only_local)
                record.update(diagnosis="C2_Exfiltration", diagnosis_source="local")
            # 单独的上传阶段也可独立成立。后续外连缺证时保留同名提交和访问，不认定已执行或外传。
            upload_only = (
                (conflict == "unconfirmed_remote_endpoint"
                 and result["attack_type"] == "C2_Exfiltration_After_Malicious_Upload"
                 and record["stage_review"]["unsupported"] == ["C2_Exfiltration"])
                or (conflict == "unverified_chain" and record["stage_review"]["order_conflict"] and not early
                    and result["attack_type"] == "Malicious_Upload_After_C2_Exfiltration")
            )
            if ((conflict == "unconfirmed_web_signal" or upload_only) and signal and not exercise
                    and record["diagnosis"] == "insufficient_evidence"):
                timeline = record["stage_review"]
                if not upload_only and (shared := stream_evidence.shared_web_request(seed, result, timeline, signal, scope)):
                    timeline["shared_request_ids"] = shared
                    record.update(diagnosis=signal["diagnosis"], diagnosis_source="local")
                elif upload := stream_evidence.shared_upload(seed, result, timeline, signal, flows=flows, rows=scope):
                    timeline.update(supported_primary="Malicious_Upload", shared_chain_ids=upload)
                    if timeline["order_conflict"] and (extra := set(signal["log_ids"]) - set(upload)):
                        timeline["local_upload_ids"] = sorted(extra)
                    record.update(diagnosis="Malicious_Upload", diagnosis_source="joint_web_review")
            # 平台可能同时返回恶意标记和证据不足。保留矛盾原判，只显示独立核验的本地告警。
            if (signal and result["attack_type"] in {"none", "insufficient_evidence"}
                    and signal.get("observation") != "object_followup"
                    and conflict in {"local_alert_review", "unexplained_activity", "unverified_chain"}):
                record.update(diagnosis=signal["diagnosis"], diagnosis_source="local")
            reversed_stages = conflict == "unverified_chain" and record["stage_review"]["order_conflict"]
            disputed_status = (conflict == "unverified_chain" and result["attack_type"] == "insufficient_evidence")
            if ((conflict in {"local_alert_review", "object_permission_unknown"} or reversed_stages or disputed_status)
                    and not exercise and not early
                    and (access := stream_evidence.shared_session_access(
                        seed, result, record["stage_review"], signal, scope, restriction=restriction,
                    ))):
                record["stage_review"]["session_access_ids"] = access
                record.update(diagnosis="Path_Traversal_Privilege_After_XSS", diagnosis_source="joint_web_review")
            if link and link.get("finding") and conflict in {"network_review_only", "network_pending"}:
                record["diagnosis"] = link["finding"]
                if link.get("receipt_verified") and not link["aligned"]:
                    record["diagnosis_source"] = "network_review"
            if required:
                record["diagnosis"] = "Path_Traversal_Privilege"
            if dns and conflict in {"dns_peer_only", "dns_source_only", "dns_risk_review", "unconfirmed_remote_endpoint"}:
                # 两次查询共同支持通信异常。保留模型原判，不把解析器当成封禁目标或确认已泄露。
                record["diagnosis"] = "C2_Exfiltration"
            elif (dns_check and conflict == "unconfirmed_remote_endpoint" and not exercise and not early
                  and not record["stage_review"]["order_conflict"]
                  and (observed := stream_evidence.local_dns_alert(
                      seed, result, local, signal, scope, stream_ingest.asset_registry(),
                  ))):
                # 只保留本地告警。双方共同引用仍不足以确认外连对端，禁止处置及自动入库。
                record["stage_review"]["local_dns"] = observed
                record.update(diagnosis="C2_Exfiltration", diagnosis_source="local")
            record["disposition"] = early or {"status": "manual_only"}
            digest = case_feedback.correction_digest(record, evidence)
            if digest and not exercise:
                record["correction_digest"] = digest
            write(folder / "evidence.json", evidence)
            write(folder / "hengnao.json", result)
            return _save_worker_result(folder, record, can_defer)
        # 在处置前算完可选的补充说明，处置模块始终收到已登记的原始回执。
        supplement = None if exercise else stream_evidence.web_chain_supplement(
            seed, result, record["stage_review"], scope,
        )
        authorized_scan = (
            not early and not restriction and not exercise and not attempts
            and stream_investigation.confirmed_scan(seed, result, local, scope, record["stage_review"])
        )
        if early:
            # 恒脑结果只用于复核，不能重复申请、延长时限或把本地动作升级为封禁。
            disposition = early
        elif restriction:
            # 诊断可以成立而动作越权。保留原判并单独记录拒绝原因，不改换对象或扩大权限。
            disposition = {"status": "blocked_by_policy", "action": "none"}
        elif (local or {}).get("authorized_scan_ids") and result["attack_type"] == "none" and not authorized_scan:
            # 抽查与告警复核共用同一授权要求。漏引、撤销授权等情况不能按普通访问直接结案。
            record["error"] = "incomplete_scan_authorization"
            disposition = {"status": "manual_only", "action": "none"}
        elif clear or authorized_scan:
            record["status"] = "patrol_clear"
            disposition = {"status": "no_action"}
            if authorized_scan:
                record["diagnosis_source"] = "authorized_scan"
        elif exercise or attempts:
            disposition = {"status": "manual_only", "action": "none"}
        else:
            disposition = stream_response.submit(folder, seed, result, evidence)
            if disposition.get("status") == "stale" and "expires_at_epoch" in disposition:
                disposition["expired_at_stage"] = stream_response.expiry_stage(
                    disposition["expires_at_epoch"], timing, attempt,
                )
        record.update(diagnosis=result["attack_type"], disposition=disposition)
        if supplement:
            record["stage_review"]["supplement"] = supplement
            record["diagnosis"] = supplement["diagnosis"]
        if disposition["status"] == "executed":
            record["action"] = disposition
        if disposition["status"] == "approval_required":
            record["approval_id"] = disposition["approval_id"]
        try:
            ungrounded = (result["recommended_action"] in {*stream_response.BLOCK_ACTIONS, "rate_limit"}
                          and disposition["status"] in {"stale", "no_direct_evidence", "no_block_trigger"})
            if (authorized_scan or record.get("error") == "incomplete_scan_authorization"
                    or exercise or attempts or ungrounded or disposition["status"] in stream_response.BLOCK_DUPLICATES):
                # 已拦截的尝试、重复申请和演练仅保留原始调查，不能直接当作成功处置经验。
                write(folder / "evidence.json", evidence)
                write(folder / "hengnao.json", result)
            else:
                record["candidate"] = _candidate(folder, result, evidence)
        except (ValueError, OSError) as exc:
            record["error"] = type(exc).__name__
    return _save_worker_result(folder, record, can_defer)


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
    # 派发后只信任本次重新回读的结果，排队阶段的摘要不能替代它。
    link = (local if state.get("phase") == "ready" else state).get("network_review") or {}
    if (link.get("rechecked") and link.get("finding") and (state.get("input") or {}).get("network_support")
            and not state.get("audit_attempt_ids") and not state.get("audit_violation_ids")):
        return {"network_review": link, "local_review": local, "diagnosis": link["finding"],
                "diagnosis_source": "network_review", "registry_verified": False, "disposition": {"status": "manual_only"}}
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
        _finish(directory, case, record)


def _sync_early(record, progress):
    """回执晚到或进程重启时，保留同一笔已解除或已找回的处置单。"""
    current = progress.get("early") or {}
    receipt = record.get("disposition") or record.get("early") or {}
    if not receipt.get("local_case_id") or current.get("local_case_id") != receipt["local_case_id"]:
        return False
    released = (receipt.get("action_id") and current.get("action_id") == receipt["action_id"]
                and current.get("status") == "revoked")
    recovered = (receipt.get("status") == "unknown" and receipt.get("request_ref")
                 and current.get("request_ref") == receipt["request_ref"] and current.get("recovered"))
    if not (released or recovered):
        return False
    if "early" in record:
        record["early"] = current
    if record.get("phase") != "cooldown":
        record.update(disposition=current, action=current, post_check=current.get("post_check"))
    return True


def _finish(directory, case, record, *, timeout=3):
    if record.get("phase") == "cooldown":
        with queue.connect(directory, timeout=timeout) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT result FROM investigations WHERE case_id=? AND state='investigating'",
                             (case,)).fetchone()
            if not row:
                return
            progress = json.loads(row[0] or "{}")
            _sync_early(record, progress)
            if progress.get("attempts") == record["attempts"] and progress.get("network_review"):
                record["network_review"] = progress["network_review"]
            db.execute(
                "UPDATE investigations SET result=?,updated=? WHERE case_id=? AND state='investigating'",
                (json.dumps(record, ensure_ascii=False), time.time(), case),
            )
        return

    def persist(progress):
        # 写文件中断时保留原回执，下次仍能按原请求编号核对找回的处置单。
        saved = dict(record)
        path = directory / case / "result.json"
        if _sync_early(saved, progress) or not path.is_file():
            path.parent.mkdir(exist_ok=True)
            write(path, saved)
        write(directory / (case + ".json"), saved)
        record.update(saved)

    queue.complete(directory, case, record, persist=persist, timeout=timeout)
    print(case, record["status"], record.get("error"), flush=True)


def _claim_investigation(directory, job, progress, records, queued_review):
    """独占本次派发。排队时的本地核验恰好写回时，沿用新证据再尝试一次。"""
    case = job["case_id"]
    with queue.connect(directory) as db:
        def claim(snapshot):
            return db.execute(
                """UPDATE investigations SET result=?,updated=?
                   WHERE case_id=? AND state='investigating' AND result=? AND action_id IS ?""",
                (json.dumps(progress, ensure_ascii=False), time.time(), case, snapshot, job["action_id"]),
            ).rowcount

        if claim(job["result"]):
            return True
        if queued_review is None or job["action_id"] or progress["attempts"] != 1:
            return False
        # 首次条件更新已取得写锁。只读取同一原案，不等待后台线程，也不在锁内访问模型或知识库。
        latest = db.execute(
            """SELECT result FROM investigations WHERE case_id=? AND state='investigating'
               AND action_id IS NULL AND started=? AND source=? AND evidence=?""",
            (case, job["started"], job["source"], job["evidence"]),
        ).fetchone()
        if not latest:
            return False
        original = json.loads(job["result"])
        current = json.loads(latest["result"] or "{}")
        review = current.get("local_review")
        if (original.get("phase") != "ready" or original.get("attempts") != 0
                or original.get("local_review") or original.get("local_alert")
                or original.get("guard_checked") or original.get("early")
                or not isinstance(review, dict) or review.get("before_dispatch") is not True):
            return False
        expected = {**original, "local_review": review, "local_alert": current.get("local_alert")}
        if current != expected or stream_investigation.session_changed(progress["input"], current, records):
            return False
        progress["local_review"] = review
        progress["local_alert"] = stream_investigation.current_alert(progress["input"], review, records)
        return bool(claim(latest["result"]))


class Scheduler:
    """恒脑并发上限为二。模型、本地核查与查单使用独立线程池，主循环负责调度与写回。"""

    def __init__(self, workers):
        self.workers = workers
        self.platform = stream_recheck.PlatformBackoff()
        self.ingress = stream_ingress.IngressMonitor()
        self.receipts = stream_receipts.ReceiptTracker()
        self.running = {}
        self.pending_writes = {}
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

    def _check_ingress(self, directory):
        if self.ingress.tick(directory):
            self.platform.require_trial()

    def cloud_waiting(self):
        return self.ingress.waiting or self.platform.waiting()

    def collect(self, directory):
        self._check_ingress(directory)
        self.receipts.collect(directory)
        self._collect_guards(directory)
        for case, (record, retry_at, delay) in list(self.pending_writes.items()):
            if time.monotonic() >= retry_at:
                self._save_result(directory, case, record, delay)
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
                    # 保留原案范围，核验过的应用回执在工作线程中断后仍可分级并关联资产。
                    if (stored.get("input") or {}).get("case_id") == case:
                        result["input"] = stored["input"]
                    result.update(_prior_audit(stored))
                    result.update(_recover_local_alert(stored))
                folder = directory / case
                _restore_action(folder, result)
                print(case, "worker_error", type(exc).__name__, flush=True)
            # 只统计实际完成的调用，回执写回重试不能重复计为平台故障。
            self.platform.observe(case, result)
            self._save_result(directory, case, result)
            del self.running[case]

    def _save_result(self, directory, case, result, delay=1):
        # 仅重试结案。已返回的模型结果不占用并发名额，也不重新执行调查、处置或案例提炼。
        try:
            # 主线程还要接收其他告警，写锁超过 50 毫秒时留给下轮；离线与重启恢复仍等待 3 秒。
            _finish(directory, case, result, timeout=0.05)
        except (OSError, sqlite3.OperationalError) as exc:
            self.pending_writes[case] = (result, time.monotonic() + delay, min(30, delay * 2))
            print(case, "result_write_deferred", type(exc).__name__, delay, flush=True)
        else:
            self.pending_writes.pop(case, None)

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
            if self.platform.probe is None and self.platform.until is not None and self.platform.waiting():
                until = min(until, self.platform.until)
                remaining = until - time.monotonic()
                if remaining <= 0:
                    return
            if self.pending_writes:
                until = min(until, min(due for _, due, _ in self.pending_writes.values()))
                remaining = until - time.monotonic()
                if remaining <= 0:
                    return
            tasks = [*self.running.values(), *(future for future, _ in self.guards.values())]
            if self.ingress.future is not None:
                tasks.append(self.ingress.future)
            elif self.ingress.enabled:
                # 首次失败后按检查间隔复测，不阻塞日志唤醒或先行防护。
                remaining = min(remaining, self.ingress.due - time.monotonic())
                if remaining <= 0:
                    return
            tasks.extend(self.receipts.running.values())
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
                if (job["case_id"] not in self.running and job["case_id"] not in self.pending_writes
                        and state.get("phase") in {"ready", "cooldown"}
                        and state.get("retry_at", 0) <= time.time()):
                    return

    def dispatch(self, directory, rows, config, kb, *, query=None):
        self._check_ingress(directory)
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
            if case in self.running or case in self.pending_writes or state.get("phase") not in {"ready", "cooldown"}:
                continue
            if state.get("retry_at", 0) > time.time():
                continue
            seed = state["input"]
            prior = self.queued_reviews.get(case)
            if (state["phase"] == "ready" and (not prior or prior.done())
                    and stream_investigation.session_changed(seed, state, rows)):
                # 仅撤销尚未发送的本地判断。保留触发编号、排队时间和尝试次数，继续使用原有调度限额。
                state.pop("local_review", None)
                state.pop("local_alert", None)
                fresh = json.dumps(state, ensure_ascii=False)
                try:
                    with queue.connect(directory, timeout=0.05) as db:
                        changed = db.execute(
                            "UPDATE investigations SET updated=?,result=? WHERE case_id=? AND state='investigating' AND result=?",
                            (time.time(), fresh, case, job["result"]),
                        ).rowcount
                except sqlite3.OperationalError:
                    # 下轮从库中重新读取，不能直接派发旧结论或延误其他案件。
                    print(case, "session_refresh_deferred", flush=True)
                    continue
                if not changed:
                    continue
                self.queued_reviews.pop(case, None)
                job = {**job, "result": fresh}
            # 平台暂停期间继续同一套独立取证和先行防护，调查仍保留在原队列。
            busy = (self.cloud_waiting()
                    or len(self.running) + int(self.effect is not None and not self.effect.done()) >= 2)
            # 断网时可积累多份已核验的抽查。恢复后串行处理，给新告警留出名额。
            if seed.get("patrol") and not busy and self.running:
                continue
            series = state.get("pending_series")
            if (not busy and state["phase"] == "ready" and not state["attempts"] and series in running_web
                    and any(previous < set(seed["evidence_log_ids"]) for previous in running_web[series])):
                # 首查完成可提前接手。等待上限按第一份未发送记录算，持续到达的日志不能反复续期。
                elapsed = max(0, time.time() - state.get("queued_since", job["started"]))
                if elapsed < WEB_FOLLOWUP_SECONDS:
                    due = time.monotonic() + WEB_FOLLOWUP_SECONDS - elapsed
                    self.followup_due = min(self.followup_due or due, due)
                    busy = True
            # 入口失联时，普通抽查也先在本地只读取证。已处理的任务等待恢复，证据过期则保留本地结果结案。
            checked = (state.get("local_review") or case in self.queued_reviews
                       or state["phase"] != "ready" or state.get("guard_checked"))
            expired = time.time() - job["started"] >= stream_patrol.WINDOW
            if busy and ((seed.get("patrol") and not self.ingress.waiting)
                         or (checked and not (self.ingress.waiting and expired))):
                continue
            records = [row for row in rows if row["asset_id"] == seed["asset_id"]]
            if not set(seed["evidence_log_ids"]) <= {row["log_id"] for row in records}:
                missed = {
                    "case_id": case, "input": seed, "status": "needs_review", "error": "window_elapsed",
                    "attempts": state["attempts"],
                    "lead": state.get("lead"), "local_review": state.get("local_review"),
                    **_prior_audit(state),
                    **_recover_local_alert(state),
                }
                if state.get("early"):
                    missed["disposition"] = state["early"]
                    if state["early"]["status"] in {"executed", "revoked"}:
                        missed["action"] = state["early"]
                        missed["post_check"] = state["early"].get("post_check")
                self._save_result(directory, case, missed)
                continue
            if busy:
                if checked:
                    continue
                # 只有符合先行规则的任务可进入专用线程。原子认领后，调度器和模型均不能重复提交。
                if (not seed.get("patrol") and not state["attempts"] and not state.get("early")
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
                    query=query,
                )
                if task is not None:
                    self.queued_reviews[case] = task
                else:
                    # 运行中的调查也占用本地线程。名额用完时按补查周期重试，避免空等十秒。
                    self.local_waiting = True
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
            if _claim_investigation(directory, job, progress, records, self.queued_reviews.get(case)):
                if series and series.startswith("web:"):
                    running_web[series].append(set(seed["evidence_log_ids"]))
                self.running[case] = self.workers.submit(
                    _run, seed, records, config, directory, None, attempt=attempt, can_defer=True, query=query,
                    queued_review=self.queued_reviews.pop(case, None), previous_review=progress["local_review"],
                    queue_seconds=queued,
                    lead=state.get("lead"),
                    queued_guard=state if state.get("guard_checked") or state.get("early") else None,
                )
                self.platform.started(case)


def _reviewed_dns(job, previous, seed):
    """只复用同一原案已登记、完整引用且明确证据不足的初查，不继承处置或正常结论。"""
    record = json.loads(job["dns_result"] or "{}")
    result = record.get("result") or {}
    original = record.get("input") or {}
    return (record.get("registry_verified") is True and record.get("lead") == "activity"
            and record.get("diagnosis") == result.get("attack_type") == "insufficient_evidence"
            and record.get("case_id") == result.get("case_id") == original.get("case_id") == job["case_id"]
            and original.get("src_ip") == seed["src_ip"] and result.get("victim_asset") == seed["asset_id"]
            and not original.get("related_asset_count") and not original.get("profile_deviations")
            and previous == set(original.get("evidence_log_ids") or [])
            and result.get("is_malicious") is False and result.get("recommended_action") == "none"
            and previous <= set(result.get("evidence_log_ids") or [])
            and not any(record.get(k) for k in ("local_alert", "action", "approval_id", "error", "evidence_gap")))


def covered_by_previous(directory, seed, *, records=(), lead=None):
    """窗口向前移动时，原调查中尚未移出窗口的部分证据不能单独再触发一次。"""
    ids = set(seed["evidence_log_ids"])
    prefixes = stream_evidence.dns_query_prefixes(seed, records) if lead == "activity" else ()
    with queue.connect(directory) as db:
        jobs = db.execute(
            """SELECT case_id,evidence,json_extract(result,'$.result.evidence_log_ids') AS confirmed,
                      json_extract(result,'$.lead') AS lead,
                      CASE WHEN ? AND state='needs_review' THEN result END AS dns_result FROM investigations
               WHERE started>=? AND source=? AND json_extract(result,'$.input.asset_id')=?
               AND coalesce(json_extract(result,'$.input.patrol'),0)=0
               AND coalesce(json_extract(result,'$.input.upload_followup'),0)>=?
               AND coalesce(json_extract(result,'$.input.export_followup'),0)>=?
               AND (state='investigating' OR json_extract(result,'$.registry_verified')=1)
               AND coalesce(json_extract(result,'$.input.profile_only'),0)<=?""",
            (bool(prefixes), time.time() - stream_patrol.WINDOW - 60, seed["src_ip"], seed["asset_id"],
             int(bool(seed.get("upload_followup"))),
             int(bool(seed.get("export_followup"))),
             int(bool(seed.get("profile_only")))),
        )
        # 每次只比较一份原案，不能把多起历史调查的证据拼成排除依据。
        for job in jobs:
            # 恒脑可能补查到初筛时尚未到达的抓包证据。单独残留的同案网络记录也应去重。
            covered = set(json.loads(job["evidence"]))
            if lead == "periodic_dns" and job["lead"] != lead:
                continue
            if covered in prefixes and _reviewed_dns(job, covered, seed):
                return True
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


def _record_sources(directory, rows):
    """复用本轮 ClickHouse 入库窗口，不把告警数量或恒脑入口状态当成采集状态。"""
    web = auth = connections = 0
    login_assets, network_assets = set(), set()
    for row in rows:
        asset = row.get("asset_id")
        if not asset or asset == "unknown":
            continue
        source = row.get("log_source")
        if source == "nginx_access":
            web += 1
        elif (source == "auth_log" and row.get("uri_or_target") == "sshd"
              and row.get("action_or_method") in {"login_failure", "login_success"}):
            auth += 1
            login_assets.add(asset)
        elif (source == "zeek_conn" and row.get("dest_port") == 22
              and str(row.get("action_or_method")).lower() == "tcp"
              and row.get("dest_ip") and row["dest_ip"] == stream_ingest.asset_registry().get(asset)):
            connections += 1
            network_assets.add(asset)
    # 只写入统计值。两类日志同属一台资产不代表具体连接已与登录配对。
    try:
        write(directory / "source_window.json", {
            "checked": time.time(), "web": web, "ssh_auth": auth, "ssh_connections": connections,
            "common_assets": len(login_assets & network_assets),
        })
    except OSError:
        print("source_window_unavailable", flush=True)


def poll(query, config, directory, kb=None, *, scheduler=None):
    queue.initialize(directory)
    if scheduler:
        scheduler.begin_poll()
        scheduler.collect(directory)
        scheduler.receipts.schedule(directory)
    else:
        reconcile(directory)
    rows = recent(query)
    if scheduler:
        _record_sources(directory, rows)
    rows = record_gate_decisions(directory, rows)
    queue.record_object_receipts(directory, rows)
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
        if covered_by_previous(directory, seed, records=records, lead=reason):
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
        # 健康检查仍在进行不代表入口已经失联。只有已收到失败结果时才放宽本地抽查的空闲条件。
        disconnected = scheduler.ingress.status in {"timeout", "connection_error", "http_error", "invalid_response"}
        stream_patrol.schedule(directory, rows, alerted, disconnected=disconnected)
        if not scheduler.cloud_waiting():
            stream_patrol.schedule_ssh(directory, rows, alerted, stream_ingest.asset_registry())
        scheduler.dispatch(directory, rows + failures + uploads, config, kb, query=query)
        if (not scheduler.running and (scheduler.effect is None or scheduler.effect.done())
                and not queue.active(directory) and not scheduler.cloud_waiting()):
            scheduler.effect = stream_effect.schedule(directory, scheduler.workers, config)
            if scheduler.effect is None:
                scheduler.effect = stream_recheck.schedule(
                    directory, scheduler.workers, config, rows, lookup=lambda ids: recent(query, references=ids),
                    read_window=lambda request: _recheck_window(query, request),
                    recovered=scheduler.ingress.status == "ok",
                )


def reconcile(directory):
    stream_receipts.reconcile(directory)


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
    # 只读回查在独立线程执行，索引写入仍由主线程串行处理。审核失败不占用实时调查名额。
    reviewer = ThreadPoolExecutor(max_workers=1) if os.getenv("SECLOG_AGENT_REVIEW") == "1" else None
    reviewed = set()
    reviewing = None
    next_review = 0
    print("READY", flush=True)
    while True:
        kb, available = refresh_memory(kb)
        try:
            poll(lambda sql: ch.ch_query(env, sql), config, STATE, available, scheduler=scheduler)
            if reviewer and time.monotonic() >= next_review and (not reviewing or reviewing.done()):
                if reviewing and reviewing.exception():
                    print("agent_review_error", type(reviewing.exception()).__name__, flush=True)
                reviewing = reviewer.submit(
                    agent_review.run, STATE, lambda request: _recheck_window(
                        lambda sql: ch.ch_query(env, sql), request),
                    stream_ingest.asset_registry(), apply=True, seen=reviewed,
                )
                next_review = time.monotonic() + 60
            scheduler.wait_for_poll(STATE)
        except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
            print("watch_error", type(exc).__name__, flush=True)
            time.sleep(10)
