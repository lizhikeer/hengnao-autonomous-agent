"""实时限速依据。巡检与执行端独立从已确认的访问记录中选出同一服务、有效时段内的证据。"""

from __future__ import annotations

import os
from collections import OrderedDict, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network


def address(value):
    """统一 IPv4、IPv6 和 IPv4 映射地址，用于核对目标、对照访客及共享入口。"""
    try:
        ip = ip_address(str(value).strip())
    except ValueError:
        return None
    if getattr(ip, "scope_id", None):
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def protected_source(value):
    ip = address(value)
    if not ip or ip.is_unspecified or ip.is_multicast:
        return "invalid_target"
    if ip == address(os.getenv("SECLOG_STREAM_CONTROL_IP")):
        return "control_source"
    shared = os.getenv("SECLOG_SHARED_SOURCES", "172.17.0.1").split(",")
    if str(ip) in {"127.0.0.1", "::1"} or ip in {address(item) for item in shared}:
        return "shared_source"
    if ip.is_global and ip_network((ip, 24 if ip.version == 4 else 64), strict=False).network_address == ip:
        return "masked_source"
    return None


@dataclass(frozen=True)
class RateEvent:
    log_id: str
    timestamp: str
    source: str
    destination: str
    port: int | None
    category: str
    value: str
    identity: tuple[str, str] = ("", "")


def valid_web_port(port):
    """同一网站服务必须有可核对的监听端口，未知值不能合并为一个服务。"""
    return type(port) is int and 1 <= port <= 65535


def event(row):
    """只保留 404 路径或明确的认证失败。访问参数、正文、客户端标识不参与计数。"""
    if not str(row.get("trace_id") or "").startswith("STREAM-") or not row.get("log_id"):
        return None
    if not row.get("src_ip"):
        return None
    port = row.get("dest_port")
    if row.get("log_source") == "nginx_access" and row.get("status_code") == 404:
        if (row.get("payload_summary") or "").startswith('{"object_audit_v1":'):
            return None
        category = "Scan"
        value = (row.get("uri_or_target") or "").partition("?")[0].partition("#")[0]
        if not value.startswith("/"):
            return None
    elif row.get("log_source") == "auth_log" and row.get("action_or_method") == "login_failure":
        category = "Brute_Force"
        value = row.get("user") or ""
        if not port and row.get("uri_or_target") == "sshd":
            port = 22
    else:
        return None
    # 初筛允许仅有资产编号的记录独立计数，实际提交与写入还要核实目标地址。
    # 认证失败允许跨账号核查。网站路径按实际账号和会话计数，避免共享出口下相互累加。
    identity = (row.get("user") or "", row.get("session_id") or "") if category == "Scan" else ("", "")
    return RateEvent(row["log_id"], row.get("timestamp"), row["src_ip"], row.get("dest_ip") or "",
                     port, category, value, identity)


def _paths(events):
    # 每个路径只保留最近一次失败。后续首页访问或其他服务的新日志不能刷新这个窗口。
    recent = OrderedDict()
    end = None
    for stamp, item in events:
        while recent and stamp - next(iter(recent.values()))[0] > timedelta(seconds=30):
            recent.popitem(last=False)
        recent[item.value] = (stamp, item.log_id)
        recent.move_to_end(item.value)
        if len(recent) >= 5:
            end = stamp
    if not end:
        return []
    return [item.log_id for stamp, item in events if end - timedelta(seconds=30) <= stamp <= end]


def _failures(events):
    from src.ai_engine.behavior_rules import assess_authentication
    from src.config import settings

    attempts = [{"src_ip": item.source, "dest_ip": item.destination, "user": item.value,
                 "timestamp": item.timestamp, "log_id": item.log_id, "log_source": "auth_log",
                 "action_or_method": "login_failure"} for _, item in events]
    auth = assess_authentication(attempts)
    if (auth.brute_force and events[0][1].source in auth.brute_sources
            and (auth.attempts >= settings.threshold_ip_fail_5m
                 or auth.distinct_users >= settings.threshold_multi_user_fail_ip_5m)):
        return [item.log_id for _, item in events]
    return []


def select(events, *, now, category=None, max_age=300, for_response=True):
    """按实际事件时刻逐条校验。网站与认证、不同服务端口及不同来源各自计数。"""
    groups = defaultdict(list)
    seen = set()
    for item in events:
        if not item or (category and item.category != category) or item.log_id in seen:
            continue
        # 行为告警仍可报告同一资产上的探测。缺端口的路径不参与自动限速计数。
        if item.category == "Scan" and not valid_web_port(item.port) and (for_response or item.port is not None):
            continue
        try:
            stamp = datetime.fromisoformat(item.timestamp)
            age = (now - stamp).total_seconds()
        except (TypeError, ValueError):
            continue
        if not 0 <= age <= max_age:
            continue
        seen.add(item.log_id)
        groups[item.source, item.destination, item.port, item.identity, item.category].append((stamp, item))
    for key in sorted(groups, key=lambda x: (x[0], x[1], x[2] or 0, x[3], x[4])):
        entries = groups[key]
        entries.sort(key=lambda x: (x[0], x[1].log_id))
        ids = _paths(entries) if key[-1] == "Scan" else _failures(entries)
        if ids:
            return ids
    return []
