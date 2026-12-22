"""巡检证据检查。聚合 DNS 异常，区分请求特征和已证实的攻击，阻止缺乏依据的干预。"""

from __future__ import annotations

import hashlib
import os
import re
from collections import OrderedDict, defaultdict
from datetime import timedelta
from ipaddress import ip_address
from itertools import pairwise
from urllib.parse import unquote_plus

from src.ai_engine.behavior_rules import assess_authentication, dns_channels, parse_ts
from src.web_signals import (
    SIGNAL_TYPES,
    STRUCTURES,
    confirmed_types,
    probe_windows,
    upload_pairs,
)

WEB_TYPES = {"SQL_Injection", "XSS", "Path_Traversal_Privilege", "Malicious_Upload"}


def bind_scope(seed, rows):
    """同一来源涉及多台资产时，分别核查各资产。不同端点的证据不相互授权。"""
    start, end = (parse_ts(seed[k]) for k in ("time_start", "time_end"))
    if not start or not end:
        return
    related = defaultdict(list)
    for row in rows:
        if row.get("src_ip") != seed["src_ip"] or row.get("asset_id") in {"unknown", "", None}:
            continue
        stamp = parse_ts(row.get("timestamp"))
        if stamp and start <= stamp <= end:
            related[row["asset_id"]].append(row)
    if len(related) < 2 or seed["asset_id"] not in related:
        return
    # 只向模型给出本次调查的端点。其他资产在各自任务下独立查证，不传跨案编号。
    seed["related_asset_count"] = len(related)
    current = related[seed["asset_id"]]
    targets = {r.get("dest_ip") for r in current}
    if len(targets) == 1 and None not in targets:
        target = targets.pop()
        try:
            seed["dest_ip"] = str(ip_address(target))
        except ValueError:
            # 部分历史认证日志用台账资产编号填写 dest_ip。工具对此字段做精确匹配。
            if target == seed["asset_id"] and re.fullmatch("[a-zA-Z0-9_-]{1,64}", target):
                seed["dest_ip"] = target
    if seed.get("dest_ip"):
        stamps = [parse_ts(r["timestamp"]) for r in current]
        seed["time_start"] = (min(stamps) - timedelta(seconds=1)).isoformat()
        seed["time_end"] = (max(stamps) + timedelta(seconds=1)).isoformat()
    focus = "查询时同时传 src_ip、dest_ip、case_id 和指定时间窗。" if seed.get("dest_ip") else (
        "按 case_id、src_ip 和给定时间窗查询，保留本资产的不同外连目的地址。"
    )
    seed["alert_summary"] += (
        "同一来源还出现在其他资产上，本案单独核查指定资产。" + focus
        + "只引用本资产的记录，核对授权与事件先后。缺少必要证据时说明局限，避免重复查询。"
    )


def network_probes(rows):
    """同源到同一目标的短时多端口失败连接。成功连接、重复重试不计入。"""
    groups = defaultdict(OrderedDict)
    for row in sorted(rows, key=lambda r: r.get("timestamp") or ""):
        if row.get("log_source") != "zeek_conn" or not row.get("src_ip") or not row.get("dest_ip"):
            continue
        fields = dict(p.split("=", 1) for p in (row.get("payload_summary") or "").split(";") if "=" in p)
        port = row.get("dest_port")
        if fields.get("conn_state") not in {"S0", "REJ", "RSTOS0"} or not isinstance(port, int) or not 0 < port < 65536:
            continue
        stamp = parse_ts(row.get("timestamp"))
        if not stamp or not row.get("log_id"):
            continue
        recent = groups[row["asset_id"], row["src_ip"], row["dest_ip"]]
        while recent and stamp - next(iter(recent.values()))[0] > timedelta(minutes=1):
            recent.popitem(last=False)
        crossed = len(recent) == 3 and port not in recent
        recent[port] = stamp, row["log_id"]
        recent.move_to_end(port)
        if crossed:
            yield {
                "src_ip": row["src_ip"], "attack_type": "Port_Probe",
                "related_event_ids": [key for _, key in recent.values()],
                "rule_hits": ["同一目标多个端口连接失败"], "risk_level": "medium",
            }


def link_signals(seed, rows, registry):
    """为跨资产的端口探测和认证失败保留时间与通信端点摘要，仅用于界面关联。"""
    source = seed["src_ip"]
    shared = os.getenv("SECLOG_SHARED_SOURCES", "172.17.0.1").split(",")
    try:
        ip = ip_address(source)
    except ValueError:
        return []
    # 外部地址可能已经合并为网段。只关联有台账的内部主机，跳过代理和回环测试流量。
    if source not in registry.values() or ip.is_loopback or source in {s.strip() for s in shared}:
        return []
    required = set(seed["evidence_log_ids"])
    batch = [r for r in rows if r.get("log_id") in required and r.get("src_ip") == source
             and r.get("asset_id") == seed["asset_id"]]
    probes = {key for item in network_probes(batch) for key in item["related_event_ids"]}
    signals = {}
    for row in batch:
        target = row.get("dest_ip")
        port = row.get("dest_port")
        if target == seed["asset_id"]:
            target = registry.get(seed["asset_id"])
        if target not in registry.values() or target == source or not isinstance(port, int) or not 0 < port < 65536:
            continue
        if row["log_id"] in probes:
            kind = "probe"
        elif (row["log_source"] == "auth_log" and row["action_or_method"] == "login_failure"
              and target == registry.get(seed["asset_id"])):
            kind = "login_failure"
        else:
            continue
        key = hashlib.sha256(f"{source}|{target}|{port}".encode()).hexdigest()[:32]
        signals[kind, key] = min(row["timestamp"], signals.get((kind, key), row["timestamp"]))
    return [{"kind": k, "endpoint": key, "time": stamp} for (k, key), stamp in signals.items()]


def dns_leads(rows):
    """同一主机向同一解析器反复查询一个域下的大量不同 TXT 名称，仅触发调查。"""
    windows = defaultdict(OrderedDict)
    channels = {key: group for group in dns_channels(rows) for key in group["query_ids"]}
    for row in sorted(rows, key=lambda r: r.get("timestamp") or ""):
        if row.get("log_source") != "zeek_dns" or not row.get("src_ip") or not row.get("dest_ip"):
            continue
        fields = dict(p.split("=", 1) for p in (row.get("payload_summary") or "").split(";") if "=" in p)
        if fields.get("qtype") not in {"TXT", "16"}:
            continue
        label, _, suffix = fields.get("query", "").lower().rstrip(".").partition(".")
        # 排除固定名称的邮件验证、常规重试和无效标签。域名与应答正文不写入告警。
        if not re.fullmatch("[a-z0-9-]{12,63}", label):
            continue
        # 部分日志只给出单个标签。没有域名归属时，仅接受字符多样的长标签并提高数量门槛。
        if (suffix and "." not in suffix) or (not suffix and len(set(label)) < 7):
            continue
        stamp = parse_ts(row.get("timestamp"))
        if not stamp or not row.get("log_id"):
            continue
        recent = windows[row.get("asset_id"), row["src_ip"], row["dest_ip"], suffix]
        while recent and stamp - next(iter(recent.values()))[0] > timedelta(minutes=30):
            recent.popitem(last=False)
        fast = [key for key, (t, _) in recent.items() if stamp - t <= timedelta(minutes=5)]
        # 单标签查询缺少域名上下文。连续六个不同标签还需呈现稳定周期，排除突发重试和乱序请求。
        periodic = False
        if not suffix and len(recent) == 5 and label not in recent:
            times = [t for t, _ in recent.values()] + [stamp]
            gaps = [(b - a).total_seconds() for a, b in pairwise(times)]
            periodic = min(gaps) >= 10 and max(gaps) <= 1.25 * min(gaps)
        crossed = periodic or (bool(suffix) and len(fast) == 5 and label not in fast) or (
            len(recent) == 7 and label not in recent
        )
        recent[label] = stamp, row["log_id"]
        recent.move_to_end(label)
        if crossed:
            ids = [key for _, key in recent.values()]
            group = channels.get(row["log_id"])
            stats = None
            if group:
                # 告警只送编号和计数。保留原始查询用于本地审计，连接与查询按各自类型计数。
                ids = list(dict.fromkeys(ids + group["query_ids"][:12] + group["flow_ids"][:6]))
                stats = {k: group[k] for k in ("distinct", "connections", "interval")}
            yield {
                "src_ip": row["src_ip"], "attack_type": "DNS_Query_Burst",
                "related_event_ids": ids, "dns_statistics": stats,
                "rule_hits": ["同一解析器出现多个不同长标签的 TXT 查询"], "risk_level": "medium",
            }


def authentication_leads(rows, prior=()):
    """发现跨窗口的多账号失败。只作调查入口，不改变自动限速要求。"""
    current = {r["log_id"] for r in rows}
    groups = defaultdict(dict)
    for row in (*prior, *rows):
        if (row.get("log_source") == "auth_log" and row.get("action_or_method") == "login_failure"
                and row.get("user") and row.get("src_ip") and parse_ts(row.get("timestamp"))):
            groups[row["asset_id"], row["src_ip"]][row["log_id"]] = row
    for (_, source), group in groups.items():
        ordered = sorted(group.values(), key=lambda r: parse_ts(r["timestamp"]))
        if ordered[-1]["log_id"] not in current:
            continue
        end = parse_ts(ordered[-1]["timestamp"])
        # 同一账号只取最近一次，排除忘记密码后的多次重试。长窗口只触发复核。
        recent = {}
        for item in ordered:
            if end - parse_ts(item["timestamp"]) <= timedelta(hours=24):
                recent[item["user"]] = item
        burst = [item for item in recent.values() if end - parse_ts(item["timestamp"]) <= timedelta(minutes=5)]
        if len(burst) < 3 and len(recent) < 6:
            continue
        selected = burst if len(burst) >= 3 else list(recent.values())
        selected.sort(key=lambda r: parse_ts(r["timestamp"]))
        yield {
            "src_ip": source, "attack_type": "Multiple_Account_Failures",
            "related_event_ids": [r["log_id"] for r in selected[-32:]],
            "rule_hits": ["同一来源在多个账号上认证失败"], "risk_level": "medium",
        }


def _supports_request(row, kind):
    """实采与历史数据都须有对应请求结构，历史明文只在本地检查。"""
    if kind in confirmed_types(row):
        return True
    if str(row.get("trace_id", "")).startswith("STREAM-"):
        return False
    text = unquote_plus(str(row.get("uri_or_target") or "") + " " + str(row.get("payload_summary") or ""))
    if kind == "Malicious_Upload" and row.get("action_or_method") not in {"POST", "PUT", "PATCH"}:
        return False
    return any(SIGNAL_TYPES[name] == kind and pattern.search(text) for name, pattern in STRUCTURES.items())


def conflict(verdict, rows):
    """检查模型引用本身是否支持干预。原始判断仍保留，存疑时交由人工重新核对。"""
    if not verdict.get("is_malicious"):
        return None
    ids = set(verdict["evidence_log_ids"])
    source = verdict["attacker_ip"]
    cited = [r for r in rows if r["log_id"] in ids and r.get("asset_id") == verdict["victim_asset"]]
    direct = [r for r in cited if r.get("src_ip") == source]
    final = verdict["attack_type"].split("_After_")[0]
    if final == "Scan":
        probes = probe_windows(
            (parse_ts(r["timestamp"]), r["asset_id"], source, r.get("uri_or_target") or "", r["log_id"])
            for r in direct if r["log_source"] in {"nginx_access", "zeek_http"}
            and r.get("status_code") in {403, 404} and parse_ts(r.get("timestamp"))
        )
        if not probes and not any(network_probes(direct)):
            return "unconfirmed_scan"
    if final in WEB_TYPES:
        web = [r for r in direct if r["log_source"] in {"nginx_access", "zeek_http"}]
        if not web:
            return "missing_web_evidence"
        # 其他路径的成功响应不能证明本次利用成功。仅见服务端错误和拒绝时保留请求证据，转人工补查。
        supported = [r for r in web if _supports_request(r, final)]
        if final == "Malicious_Upload" and not supported:
            supported = [visit for _, visit in upload_pairs(web)]
        statuses = [r["status_code"] for r in (supported or web) if r.get("status_code") is not None]
        if any(500 <= status < 600 for status in statuses) and all(400 <= status < 600 for status in statuses):
            return "server_errors_only"
        if not supported:
            return "unconfirmed_web_signal"
    if final == "Brute_Force" and source not in assess_authentication(direct).brute_sources:
        return "unconfirmed_auth_pattern"
    if final == "C2_Exfiltration":
        endpoints = [r for r in cited if r.get("dest_ip") == source
                     and r["log_source"] in {"zeek_conn", "zeek_http"}]
        if not endpoints:
            return "unconfirmed_remote_endpoint"
        if verdict.get("recommended_action") not in (None, "none") and all(
            r.get("dest_port") == 53 for r in endpoints
        ):
            return "dns_peer_only"
    return None
