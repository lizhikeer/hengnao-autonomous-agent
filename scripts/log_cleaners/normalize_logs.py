#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SecLog-Agent 多源日志清洗与字段标准化脚本。

把三类原始日志统一转换为《全链路日志统一 Schema》（18 字段）：

    1. Nginx 访问日志      -> log_source = nginx_access
       - 支持默认 combined / main 文本格式
       - 支持 log_format json_escape 输出的 JSON 行
    2. 登录认证日志        -> log_source = auth_log
       - 支持 OpenSSH 标准 auth.log（Failed/Accepted password 等）
       - 支持应用侧 key=value 结构化认证日志（auth_event=... user=... result=...）
    3. Zeek 网络日志       -> log_source = zeek_conn / zeek_http
       - 支持 Zeek 默认 TSV 输出（#fields 表头驱动）
       - 支持 LogAscii::use_json=T 的 JSON 输出

统一 Schema 的 18 个字段（顺序固定，缺失值为 null）：

    log_id, trace_id, timestamp, log_source, src_ip, src_port, dest_ip,
    dest_port, asset_id, user, session_id, action_or_method, uri_or_target,
    payload_summary, status_code, bytes_out, user_agent, attack_stage_hint

字段口径约定（详见 data/full_chain_logs/README.md）：
    * log_id       格式 LOG-<YYYYMMDD>-<NNNN>；后端用该编号做全局唯一证据校验。
                   多个 Case 会合进同一张 ClickHouse 表，因此用 --id-segment N 按 Case 分号段
                   （Case01 -> 01xx、Case02 -> 02xx…），避免不同 Case 撞号
    * timestamp    统一转成 UTC 的 ISO8601（形如 2026-10-27T14:20:05Z）
    * bytes_out    该条日志中"响应/回传方向"的字节数：
                   nginx 取 $body_bytes_sent，zeek_http 取 response_body_len，
                   zeek_conn 取 resp_bytes，auth_log 为 null
    * src_port     Nginx 默认格式不含源端口（需 $remote_port 自定义格式），故为 null
    * attack_stage_hint  仅由弱特征规则给出提示，不构成定性结论；未知时为 null

用法：
    python normalize_logs.py --selftest
    python normalize_logs.py --source nginx_access --input raw.log \
        --trace-id CHAIN-CASE-01 --asset-id web-prod-01 --asset-ip 10.0.0.15 \
        --id-segment 1 --out normalized.jsonl
    python normalize_logs.py --source auto --input ./raw_logs --out all.json --format json

无参数直接运行等价于 --selftest。
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

__all__ = [
    "FIELD_ORDER",
    "LOG_SOURCES",
    "STAGE_HINTS",
    "new_record",
    "parse_nginx_line",
    "parse_nginx_error",
    "parse_auth_line",
    "parse_zeek_conn_line",
    "parse_zeek_http_line",
    "parse_zeek_dns_line",
    "infer_stage_hint",
    "validate_record",
]

FIELD_ORDER = (
    "log_id", "trace_id", "timestamp", "log_source",
    "src_ip", "src_port", "dest_ip", "dest_port", "asset_id",
    "user", "session_id", "action_or_method", "uri_or_target",
    "payload_summary", "status_code", "bytes_out", "user_agent",
    "attack_stage_hint",
)

LOG_SOURCES = ("nginx_access", "nginx_error", "auth_log", "zeek_conn", "zeek_http", "zeek_dns")
STAGE_HINTS = ("recon", "brute_force", "exploitation", "c2_callback",
               "lateral_movement", "benign", "unknown")

ISO_Z = "%Y-%m-%dT%H:%M:%SZ"

# ---------------------------------------------------------------- 基础工具


def _clean(value):
    """Zeek 的 '-' / nginx 的 '-' 均表示空值，统一转 None。"""
    if value is None:
        return None
    value = str(value).strip()
    if value in ("", "-", "(empty)"):
        return None
    return value


def _to_int(value):
    try:
        if value is None:
            return None
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _to_utc_iso(dt):
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime(ISO_Z)


_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def _parse_nginx_time(text):
    """27/Oct/2026:22:02:18 +0800 -> datetime(UTC aware)"""
    m = re.match(
        r"^(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$",
        text.strip(),
    )
    if not m:
        raise ValueError("unrecognized nginx time: %r" % text)
    day, mon, year, hour, minute, second, sign, off_h, off_m = m.groups()
    offset = timedelta(hours=int(off_h), minutes=int(off_m))
    if sign == "-":
        offset = -offset
    tz = timezone(offset)
    return datetime(int(year), _MONTHS[mon], int(day), int(hour), int(minute),
                    int(second), tzinfo=tz)


def _parse_iso_time(text, default_year=None):
    """解析 ISO8601 / syslog 风格时间，返回 UTC aware datetime。"""
    text = text.strip()
    normalised = text.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalised)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except ValueError:
        pass
    # syslog: Oct 27 22:05:09（无年份，用 default_year 或当前年份补齐）
    m = re.match(r"^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$", text)
    if m:
        mon, day, hour, minute, second = m.groups()
        year = default_year or datetime.now(timezone.utc).year
        return datetime(year, _MONTHS[mon], int(day), int(hour), int(minute),
                        int(second), tzinfo=timezone.utc)
    raise ValueError("unrecognized time: %r" % text)


_LEADING_ISO_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")
_LEADING_SYSLOG_RE = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")


def _split_leading_time(line):
    """拆出行首时间戳，返回 (时间字符串, 余下内容)。"""
    m = _LEADING_ISO_RE.match(line) or _LEADING_SYSLOG_RE.match(line)
    if not m:
        return None, line
    return m.group(1), line[m.end():].lstrip()


def _from_epoch(value):
    return datetime.fromtimestamp(float(value), tz=timezone.utc)


def new_record(**kwargs):
    """按固定字段顺序构造一条标准日志记录，拒绝未定义字段。"""
    unknown = set(kwargs) - set(FIELD_ORDER)
    if unknown:
        raise ValueError("unknown field(s): %s" % ", ".join(sorted(unknown)))
    record = {name: None for name in FIELD_ORDER}
    record.update(kwargs)
    for name in ("src_port", "dest_port", "status_code", "bytes_out"):
        record[name] = _to_int(record[name])
    for name in FIELD_ORDER:
        if name in ("src_port", "dest_port", "status_code", "bytes_out"):
            continue
        if record[name] is not None:
            record[name] = str(record[name]).strip()
    return record


# ---------------------------------------------------------------- 阶段提示规则

_PRIVATE_RE = re.compile(r"^(10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)")
_SCANNER_RE = re.compile(
    r"(sqlmap|nikto|dirsearch|gobuster|ffuf|nmap|masscan|zgrab|whatweb|wpscan|hydra|wfuzz)",
    re.I)
_INJECTION_RE = re.compile(
    r"(union\s+select|sleep\s*\(\s*\d|benchmark\s*\(|into\s+outfile|into\s+dumpfile"
    r"|information_schema|'\s*or\s*'?1'?\s*=\s*'?1|<script|\.\./|%2e%2e|/etc/passwd"
    r"|cmd=|/bin/(?:ba)?sh|base64_decode|eval\s*\()",
    re.I)
_WEBSHELL_RE = re.compile(r"/[^\s/]*?(?:shell|webshell|c99|r57|cmd)\.(?:php|jsp|jspx|asp|aspx)\b", re.I)
_SENSITIVE_PATH_RE = re.compile(
    r"(/\.git|/\.svn|/\.env|/\.DS_Store|/backup|\.zip$|\.tar\.gz$|\.bak$|\.sql$"
    r"|/phpmyadmin|/wp-admin|/config\.|/server-status|/actuator)", re.I)
_LOGIN_RE = re.compile(r"/(?:[\w./-]*/)?(?:login|signin|auth|logon)\b", re.I)


def _is_private(ip):
    return bool(ip and _PRIVATE_RE.match(ip))


def infer_stage_hint(log_source, method=None, uri=None, payload=None,
                     user_agent=None, src_ip=None, dest_ip=None, status_code=None):
    """基于单条日志的弱特征给出攻击阶段提示。

    注意：这里只做"提示"，不是定性结论。真实数据集该字段由人工标注，
    Agent 侧不应把它当作唯一线索（否则会造成标签泄漏）。
    """
    target = " ".join(x for x in (uri, payload) if x)
    ua = user_agent or ""

    if log_source in ("zeek_conn", "zeek_http"):
        if _is_private(src_ip) and not _is_private(dest_ip):
            return "c2_callback"
        if _is_private(src_ip) and _is_private(dest_ip):
            return "benign"

    if _INJECTION_RE.search(target):
        return "exploitation"
    if _WEBSHELL_RE.search(uri or ""):
        return "exploitation"
    if _SCANNER_RE.search(ua):
        return "exploitation" if "sqlmap" in ua.lower() else "recon"
    if _SENSITIVE_PATH_RE.search(uri or "") and status_code in (401, 403, 404):
        return "recon"
    if (method or "").upper() == "POST" and _LOGIN_RE.search(uri or ""):
        return "brute_force"
    if log_source == "auth_log" and method and "fail" in method:
        return "brute_force"
    if _is_private(src_ip):
        return "benign"
    return None


# ---------------------------------------------------------------- Nginx

_NGINX_RE = re.compile(
    r'^(?P<src_ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<request>(?:[^"\\]|\\.)*)"\s+(?P<status>\d{3}|-)\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)


def _split_request(request):
    """'GET /a?b=1 HTTP/1.1' -> ('GET', '/a?b=1')"""
    request = (request or "").strip()
    if not request or request == "-":
        return None, None
    parts = request.split(" ")
    method = parts[0] if parts else None
    target = parts[1] if len(parts) > 1 else None
    return method, target


def parse_nginx_line(line, trace_id, asset_id, dest_ip=None, dest_port=None):
    """解析一行 Nginx 访问日志（combined 文本或 JSON 行），返回 18 字段字典。"""
    line = (line or "").strip()
    if not line:
        return None

    if line.startswith("{"):
        try:
            obj = json.loads(line)
        except ValueError:
            return None
        time_text = obj.get("time_iso8601") or obj.get("time_local") or obj.get("time")
        src_ip = obj.get("remote_addr") or obj.get("src_ip")
        method, target = _split_request(obj.get("request"))
        if not method:
            method = obj.get("request_method")
            target = obj.get("request_uri") or obj.get("uri")
        try:
            timestamp = _to_utc_iso(_parse_iso_time(time_text))
        except (ValueError, TypeError):
            return None
        user = _clean(obj.get("remote_user"))
        payload = _clean(obj.get("request_body") or obj.get("http_request_body"))
        status_code = _to_int(obj.get("status"))
        bytes_out = _to_int(obj.get("body_bytes_sent"))
        user_agent = _clean(obj.get("http_user_agent"))
        src_port = _to_int(obj.get("remote_port"))
    else:
        m = _NGINX_RE.match(line)
        if not m:
            return None
        try:
            timestamp = _to_utc_iso(_parse_nginx_time(m.group("time")))
        except ValueError:
            return None
        src_ip = m.group("src_ip")
        method, target = _split_request(m.group("request"))
        user = _clean(m.group("user"))
        status_code = _to_int(m.group("status"))
        bytes_out = _to_int(m.group("bytes"))
        user_agent = _clean(m.group("ua"))
        payload = None
        src_port = None

    uri = (target or "").split("?", 1)[0] if target else None
    return new_record(
        trace_id=trace_id,
        timestamp=timestamp,
        log_source="nginx_access",
        src_ip=src_ip,
        src_port=src_port,
        dest_ip=dest_ip,
        dest_port=dest_port,
        asset_id=asset_id,
        user=user,
        session_id=None,
        action_or_method=method,
        uri_or_target=uri,
        payload_summary=payload,
        status_code=status_code,
        bytes_out=bytes_out,
        user_agent=user_agent,
        attack_stage_hint=infer_stage_hint(
            "nginx_access", method, uri, payload, user_agent, src_ip, dest_ip, status_code),
    )


def parse_nginx_error(line, trace_id, asset_id, dest_ip=None, dest_port=None, *, offset="+00:00"):
    """解析标准 Nginx 错误和 Filebeat 已过滤的错误。禁止将错误正文或请求路径写入证据摘要。"""
    from ipaddress import ip_address

    stamp = r"(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})"
    levels = r"(warn|error|crit|alert|emerg)"
    methods = r"(GET|HEAD|POST|OPTIONS|PUT|PATCH|DELETE)"
    reasons = {
        "upstream timed out": "upstream_timeout", "connect() failed": "connect_failed",
        "Permission denied": "permission_denied", "No such file or directory": "file_missing",
        "upstream prematurely closed": "upstream_closed",
    }
    head = re.match(stamp + r" \[" + levels + r"\] \d+#\d+: ", line)
    if head:
        timestamp, level = head.groups()
        client = re.search(r", client: ([a-fA-F0-9:.]+)(?:,|$)", line)
        request = re.search(r', request: "' + methods + " ", line)
        address = client.group(1) if client else "-"
        method = request.group(1) if request else "-"
        reason = next((key for text, key in reasons.items() if text in line), "other")
    else:
        fields = line.split("|")
        if len(fields) != 5:
            return None
        timestamp, level, reason, address, method = fields
        if not re.fullmatch(levels, level) or reason not in {*reasons.values(), "other"}:
            return None
        if method != "-" and not re.fullmatch(methods, method):
            return None
    if not re.fullmatch(r"[+-]\d\d:\d\d", offset):
        return None
    try:
        moment = datetime.strptime(timestamp + offset, "%Y/%m/%d %H:%M:%S%z")
        source = str(ip_address(address)) if address != "-" and "%" not in address else None
    except ValueError:
        return None
    return new_record(
        timestamp=_to_utc_iso(moment), trace_id=trace_id, log_source="nginx_error", asset_id=asset_id,
        src_ip=source, dest_ip=dest_ip, dest_port=dest_port,
        action_or_method=method if method != "-" else "service_error",
        payload_summary=f"severity={level};reason={reason}", attack_stage_hint="unknown",
    )


# ---------------------------------------------------------------- 认证日志

_SSHD_RE = re.compile(
    r"(?P<event>Failed password|Accepted password|Failed publickey|Accepted publickey"
    r"|Invalid user|session opened|session closed|Connection closed)"
    # 兼容三个变体：for admin / for user ops(uid=1000) / for invalid user test
    r"(?:\s+for\s+(?:(?:invalid\s+)?user\s+)?(?P<user>\S+))?"
    r"(?:\s+from\s+(?P<src_ip>\S+)\s+port\s+(?P<src_port>\d+))?"
)
# 真实 auth.log 里出现、但旧版本漏掉的断开/登出类事件（2026-11-02 用真机样本校准补入）
_SSHD_DISCONNECT_RE = re.compile(
    r"Disconnected from user (?P<user>\S+) (?P<src_ip>\S+) port (?P<src_port>\d+)")
_SSHD_RECV_DISC_RE = re.compile(
    r"Received disconnect from (?P<src_ip>\S+) port (?P<src_port>\d+)")
_PAM_LOGOUT_RE = re.compile(
    r"User: (?P<user>\S+) logon out from: (?P<src_ip>\S+)", re.I)
_KV_RE = re.compile(r"(\w+)=(\S+)")


def _auth_action_from_sshd(event):
    event = event.lower()
    if event.startswith("failed") or event.startswith("invalid"):
        return "login_failure"
    if event.startswith("accepted"):
        return "login_success"
    if "session opened" in event:
        return "session_opened"
    if "session closed" in event or "connection closed" in event:
        return "session_closed"
    return "auth_event"


def parse_auth_line(line, trace_id, asset_id, dest_ip=None, dest_port=None, year=None):
    """解析一行登录认证日志（sshd 标准格式或 key=value 应用认证格式）。"""
    line = (line or "").strip()
    if not line:
        return None

    user = src_ip = src_port = session_id = target_uri = None
    payload = None
    status_code = bytes_out = user_agent = None

    time_text, rest = _split_leading_time(line)
    if time_text is None:
        return None
    try:
        timestamp = _to_utc_iso(_parse_iso_time(time_text, default_year=year))
    except ValueError:
        return None

    if re.search(r"\b(?:user|src_ip|auth_event)=", rest):
        # 应用侧结构化认证日志：<ts> <host> <proc>[pid]: k=v k=v ...
        kv = dict(_KV_RE.findall(rest))
        event = (kv.get("auth_event") or kv.get("event") or "auth_event").lower()
        user = _clean(kv.get("user"))
        src_ip = _clean(kv.get("src_ip"))
        src_port = _to_int(kv.get("src_port"))
        session_id = _clean(kv.get("session_id"))
        target_uri = _clean(kv.get("uri"))
        result = (kv.get("result") or "").lower()
        if "fail" in event or result in ("fail", "failed", "failure"):
            action = "login_failure"
        elif "success" in event or result in ("success", "ok"):
            action = "login_success"
        elif "closed" in event:
            action = "session_closed"
        elif "opened" in event:
            action = "session_opened"
        else:
            action = event
        reason = _clean(kv.get("reason"))
        if reason:
            payload = "reason=%s" % reason
    else:
        # sshd_pam_ipblocker 是自定义 PAM 插件对登录/登出的二次审计记录，
        # 内容与 sshd 自身的 Accepted / session 事件重复，直接跳过以免重复计数。
        if "sshd_pam_ipblocker" in rest:
            return None
        m = _SSHD_RE.search(rest)
        if m:
            action = _auth_action_from_sshd(m.group("event"))
            user = _clean(m.group("user"))
            src_ip = _clean(m.group("src_ip"))
            src_port = _to_int(m.group("src_port"))
        else:
            m = _SSHD_DISCONNECT_RE.search(rest)
            if m:
                action = "session_closed"
                user = _clean(m.group("user"))
                src_ip = _clean(m.group("src_ip"))
                src_port = _to_int(m.group("src_port"))
            else:
                m = _SSHD_RECV_DISC_RE.search(rest)
                if m:
                    action = "session_closed"
                    src_ip = _clean(m.group("src_ip"))
                    src_port = _to_int(m.group("src_port"))
                else:
                    m = _PAM_LOGOUT_RE.search(rest)
                    if not m:
                        return None
                    action = "session_closed"
                    user = _clean(m.group("user"))
                    src_ip = _clean(m.group("src_ip"))
        # sshd 会把账号写成 ops(uid=1000)，这里只保留账号名
        if user and "(" in user:
            user = user.split("(", 1)[0]
        target_uri = "sshd"

    return new_record(
        trace_id=trace_id,
        timestamp=timestamp,
        log_source="auth_log",
        src_ip=src_ip,
        src_port=src_port,
        dest_ip=dest_ip,
        dest_port=dest_port,
        asset_id=asset_id,
        user=user,
        session_id=session_id,
        action_or_method=action,
        uri_or_target=target_uri,
        payload_summary=payload,
        status_code=status_code,
        bytes_out=bytes_out,
        user_agent=user_agent,
        attack_stage_hint=infer_stage_hint(
            "auth_log", action, target_uri, payload, user_agent, src_ip, dest_ip, status_code),
    )


# ---------------------------------------------------------------- Zeek

def _zeek_row(line, fields):
    if not fields:
        raise ValueError(
            "Zeek TSV line requires the '#fields' header (or use JSON output). "
            "Pass fields=... or run with --input on a full Zeek log file.")
    parts = line.rstrip("\r\n").split("\t")
    if len(parts) < len(fields):
        parts += [""] * (len(fields) - len(parts))
    return dict(zip(fields, parts))


def _zeek_dict(line, fields):
    """返回 Zeek 记录字典：既支持 JSON 行，也支持 TSV（需 fields 表头）。"""
    line = (line or "").strip()
    if not line:
        return None
    if line.startswith("{"):
        try:
            return json.loads(line)
        except ValueError:
            return None
    return _zeek_row(line, fields)


def parse_zeek_conn_line(line, trace_id, asset_id, fields=None, dest_ip=None, dest_port=None):
    """解析一行 Zeek conn 日志（TSV 需传入 #fields 表头，JSON 行可省略）。"""
    obj = _zeek_dict(line, fields)
    if not obj:
        return None
    try:
        timestamp = _to_utc_iso(_from_epoch(obj["ts"]))
    except (KeyError, TypeError, ValueError):
        return None

    src_ip = _clean(obj.get("id.orig_h"))
    dest = _clean(obj.get("id.resp_h"))
    sport = _to_int(obj.get("id.orig_p"))
    dport = _to_int(obj.get("id.resp_p"))
    service = _clean(obj.get("service"))
    duration = _clean(obj.get("duration"))
    conn_state = _clean(obj.get("conn_state"))
    payload = None
    if conn_state or duration:
        payload = "conn_state=%s;duration=%s" % (conn_state or "-", duration or "-")
    # bytes_out 沿用响应方字节数。发起方计数单独保留，缺失时不能用响应长度代替。
    sent = _to_int(obj.get("orig_bytes"))
    if sent is not None and sent >= 0:
        payload = f"{payload};orig_bytes={sent}" if payload else f"orig_bytes={sent}"

    return new_record(
        trace_id=trace_id,
        timestamp=timestamp,
        log_source="zeek_conn",
        src_ip=src_ip,
        src_port=sport,
        dest_ip=dest or dest_ip,
        dest_port=dport or dest_port,
        asset_id=asset_id,
        user=None,
        session_id=_clean(obj.get("uid")),
        action_or_method=_clean(obj.get("proto")),
        uri_or_target="%s:%s" % (dest, dport) if dest else None,
        payload_summary=payload,
        status_code=None,
        bytes_out=_to_int(obj.get("resp_bytes")),
        user_agent=None,
        attack_stage_hint=infer_stage_hint(
            "zeek_conn", _clean(obj.get("proto")), None, payload, None, src_ip, dest),
    )


def parse_zeek_http_line(line, trace_id, asset_id, fields=None, dest_ip=None, dest_port=None):
    """解析一行 Zeek http 日志（TSV 需传入 #fields 表头，JSON 行可省略）。"""
    obj = _zeek_dict(line, fields)
    if not obj:
        return None
    try:
        timestamp = _to_utc_iso(_from_epoch(obj["ts"]))
    except (KeyError, TypeError, ValueError):
        return None

    src_ip = _clean(obj.get("id.orig_h"))
    dest = _clean(obj.get("id.resp_h"))
    sport = _to_int(obj.get("id.orig_p"))
    dport = _to_int(obj.get("id.resp_p"))
    method = _clean(obj.get("method"))
    uri = _clean(obj.get("uri"))
    status_code = _to_int(obj.get("status_code"))
    user_agent = _clean(obj.get("user_agent"))
    request_body_len = _to_int(obj.get("request_body_len"))
    payload = None
    if request_body_len:
        payload = "request_body_len=%s" % request_body_len

    return new_record(
        trace_id=trace_id,
        timestamp=timestamp,
        log_source="zeek_http",
        src_ip=src_ip,
        src_port=sport,
        dest_ip=dest or dest_ip,
        dest_port=dport or dest_port,
        asset_id=asset_id,
        user=_clean(obj.get("username")),
        session_id=_clean(obj.get("uid")),
        action_or_method=method,
        uri_or_target=(uri or "").split("?", 1)[0] if uri else None,
        payload_summary=payload,
        status_code=status_code,
        bytes_out=_to_int(obj.get("response_body_len")),
        user_agent=user_agent,
        attack_stage_hint=infer_stage_hint(
            "zeek_http", method, uri, payload, user_agent, src_ip, dest, status_code),
    )


def parse_zeek_dns_line(line, trace_id, asset_id, fields=None, dest_ip=None, dest_port=None):
    """解析一行 Zeek dns 日志（TSV 需传入 #fields 表头，JSON 行可省略）。

    用途：识别 DNS 隧道类外传——单条查询看不出异常，需按「同一子域家族的高频小包」聚合判断。
    """
    obj = _zeek_dict(line, fields)
    if not obj:
        return None
    try:
        timestamp = _to_utc_iso(_from_epoch(obj["ts"]))
    except (KeyError, TypeError, ValueError):
        return None

    src_ip = _clean(obj.get("id.orig_h"))
    dest = _clean(obj.get("id.resp_h"))
    sport = _to_int(obj.get("id.orig_p"))
    dport = _to_int(obj.get("id.resp_p")) or 53
    # NOERROR 也可能没有答案。返回码与条数分开保存，TXT 等应答正文仅保留在原始抓包。
    qtype = _clean(obj.get("qtype_name")) or _clean(obj.get("qtype")) or "unknown"
    query = _clean(obj.get("query")) or "-"
    status = _clean(obj.get("rcode_name")) or _clean(obj.get("rcode")) or "unknown"
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", str(qtype)) or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", str(status)):
        return None
    if not re.fullmatch(r"[A-Za-z0-9_.*-]{1,254}", query):
        query = "[redacted]"
    count = _to_int(obj.get("answer_count"))
    if count is None:
        answers = obj.get("answers")
        count = len(answers) if isinstance(answers, list) else int(bool(_clean(answers)))
    if count < 0:
        return None
    payload = f"qtype={qtype};query={query};rcode={status};answer_count={count}"

    return new_record(
        trace_id=trace_id,
        timestamp=timestamp,
        log_source="zeek_dns",
        src_ip=src_ip,
        src_port=sport,
        dest_ip=dest or dest_ip,
        dest_port=dport,
        asset_id=asset_id,
        user=None,
        session_id=_clean(obj.get("uid")),
        action_or_method="DNS",
        uri_or_target="%s:%s" % (dest, dport) if dest else None,
        payload_summary=payload,
        status_code=None,
        bytes_out=_to_int(obj.get("resp_bytes")),
        user_agent=None,
        attack_stage_hint=None,
    )


PARSERS = {
    "nginx_access": parse_nginx_line,
    "nginx_error": parse_nginx_error,
    "auth_log": parse_auth_line,
    "zeek_conn": parse_zeek_conn_line,
    "zeek_http": parse_zeek_http_line,
    "zeek_dns": parse_zeek_dns_line,
}


# ---------------------------------------------------------------- 校验

_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})$")
_LOG_ID_RE = re.compile(r"^LOG-\d{8}-\d{4,}$")


def validate_record(record):
    """校验一条记录是否符合统一 Schema，返回错误字符串列表（空列表即通过）。"""
    errors = []
    if not isinstance(record, dict):
        return ["record is not a dict"]
    if list(record.keys()) != list(FIELD_ORDER):
        missing = [k for k in FIELD_ORDER if k not in record]
        extra = [k for k in record if k not in FIELD_ORDER]
        if missing:
            errors.append("missing fields: %s" % ",".join(missing))
        if extra:
            errors.append("unexpected fields: %s" % ",".join(extra))
    if record.get("log_source") not in LOG_SOURCES:
        errors.append("bad log_source: %r" % record.get("log_source"))
    ts = record.get("timestamp")
    if ts is None or not _ISO_RE.match(str(ts)):
        errors.append("bad timestamp: %r" % ts)
    hint = record.get("attack_stage_hint")
    if hint is not None and hint not in STAGE_HINTS:
        errors.append("bad attack_stage_hint: %r" % hint)
    log_id = record.get("log_id")
    if log_id is not None and not _LOG_ID_RE.match(str(log_id)):
        errors.append("bad log_id: %r" % log_id)
    for name in ("src_port", "dest_port", "status_code", "bytes_out"):
        value = record.get(name)
        if value is not None and not isinstance(value, int):
            errors.append("%s must be int or null, got %r" % (name, value))
    return errors


# ---------------------------------------------------------------- 文件处理

def _read_lines(path):
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read().splitlines()


def _zeek_fields(lines):
    fields = None
    for line in lines:
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
            break
    return fields


def guess_source(path, lines):
    name = Path(path).name.lower()
    if "zeek" in name and "http" in name:
        return "zeek_http"
    if "zeek" in name and "conn" in name:
        return "zeek_conn"
    if "zeek" in name and "dns" in name:
        return "zeek_dns"
    if "auth" in name or "secure" in name:
        return "auth_log"
    if name == "error.log" or "nginx_error" in name:
        return "nginx_error"
    if "nginx" in name or "access" in name:
        return "nginx_access"
    sample = "\n".join(lines[:40])
    if "#fields" in sample:
        if re.search(r"\bquery\b", sample):
            return "zeek_dns"
        return "zeek_http" if re.search(r"\bmethod\b", sample) else "zeek_conn"
    if "sshd[" in sample or "auth_event=" in sample:
        return "auth_log"
    return "nginx_access"


def normalize_file(path, source, trace_id, asset_id, asset_ip=None, asset_port=None,
                   year=None, log_id_prefix=None, id_segment=None):
    lines = _read_lines(path)
    if source == "auto":
        source = guess_source(path, lines)
    parser = PARSERS[source]
    fields = _zeek_fields(lines) if source.startswith("zeek") else None

    records = []
    skipped = 0
    for line in lines:
        if not line.strip() or line.startswith("#"):
            continue
        if source.startswith("zeek"):
            record = parser(line, trace_id, asset_id, fields=fields,
                            dest_ip=asset_ip, dest_port=asset_port)
        else:
            kwargs = {"dest_ip": asset_ip, "dest_port": asset_port}
            if source == "auth_log":
                kwargs["year"] = year
            record = parser(line, trace_id, asset_id, **kwargs)
        if record is None:
            skipped += 1
            continue
        records.append(record)

    tag = log_id_prefix or datetime.now(timezone.utc).strftime("%Y%m%d")
    for index, record in enumerate(records, start=1):
        if id_segment:
            # 按 Case 分号段：Case01 -> 01xx、Case02 -> 02xx（合进同一张表后仍全局唯一）
            record["log_id"] = "LOG-%s-%04d" % (tag, int(id_segment) * 100 + index)
        else:
            record["log_id"] = "LOG-%s-%04d" % (tag, index)
    return records, skipped


def write_records(records, out_path, fmt="jsonl", indent=2):
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="\n") as handle:
        if fmt == "json":
            json.dump(records, handle, ensure_ascii=False, indent=indent)
            handle.write("\n")
        else:
            for record in records:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")


# ---------------------------------------------------------------- 自检

_SAMPLE_NGINX = (
    '198.51.100.23 - - [27/Oct/2026:22:02:18 +0800] "GET /.git/config HTTP/1.1" '
    '404 162 "-" "dirsearch/0.4.3"'
)
_SAMPLE_NGINX_JSON = json.dumps({
    "time_iso8601": "2026-10-27T22:05:09+08:00",
    "remote_addr": "198.51.100.23",
    "remote_user": "-",
    "request": "POST /admin/login.php HTTP/1.1",
    "status": 200,
    "body_bytes_sent": 3980,
    "http_user_agent": "python-requests/2.31.0",
    "request_body": "username=admin&password=Admin@123",
}, ensure_ascii=False)

_SAMPLE_AUTH_APP = (
    "2026-10-27T22:05:09+08:00 web-prod-01 webadmin[1188]: auth_event=login_failure "
    "user=admin src_ip=198.51.100.23 src_port=54321 app=web_admin uri=/admin/login.php "
    "session_id=- result=fail reason=invalid_password"
)
_SAMPLE_AUTH_SSHD = (
    "2026-10-30T02:30:00+08:00 web-prod-01 sshd[20431]: Accepted password for ops_zhang "
    "from 10.0.0.66 port 61234 ssh2"
)
_ZEEK_FIELDS = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                "proto", "service", "duration", "orig_bytes", "resp_bytes",
                "conn_state", "local_orig", "local_resp", "missed_bytes", "history",
                "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "tunnel_parents"]
_SAMPLE_ZEEK_CONN_TSV = (
    "1793182053.000000\tC9a1c4e77b0d3f28\t10.0.0.15\t49712\t45.77.128.203\t4444\t"
    "TCP\t-\t512.3\t1240\t880\tSF\tT\tF\t0\tShADadFf\t8\t1560\t8\t1200\t-"
)
_SAMPLE_ZEEK_HTTP_JSON = json.dumps({
    "ts": 1793181980.0, "uid": "C1d8e7a3409b2f61",
    "id.orig_h": "203.0.113.45", "id.orig_p": 51244,
    "id.resp_h": "10.0.0.15", "id.resp_p": 80,
    "method": "POST", "host": "shop.anheng-lab.cn", "uri": "/uploads/shell.php",
    "user_agent": "Mozilla/5.0", "request_body_len": 96,
    "response_body_len": 120, "status_code": 200,
})

# ---- 以下三行摘自 data/full_chain_logs/raw/ 的真实采集样本（2026-11-02 @lizhikeer 交付）
# ---- W3 新增：DNS 隧道（zeek_dns）
_SAMPLE_ZEEK_DNS_JSON = json.dumps({
    "ts": datetime(2026, 11, 19, 2, 0, 5, tzinfo=timezone.utc).timestamp(),
    "uid": "Cd9f2a4b6e8c1d35",
    "id.orig_h": "10.0.0.15", "id.orig_p": 53120,
    "id.resp_h": "91.219.236.7", "id.resp_p": 53,
    "proto": "udp", "trans_id": 41207,
    "query": "awjhb3BsYWMudC5iYWQtY2RuLmV4YW1wbGU",
    "qclass": 1, "qclass_name": "C_INTERNET",
    "qtype": 16, "qtype_name": "TXT",
    "rcode": 0, "rcode_name": "NOERROR",
    "AA": False, "TC": False, "RD": True, "RA": True, "Z": 0,
    "answers": "1.2.3.4", "TTLs": [60.0], "rejected": False,
    "resp_bytes": 182,
})

_REAL_NGINX = (
    '172.17.0.1 - - [01/Nov/2026:16:29:07 +0000] "POST /admin/login.php HTTP/1.1" '
    '401 40 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1" "-"'
)
_REAL_SSHD = (
    "2026-11-02T00:33:19.239043+08:00 nas-host-01 sshd[1898194]: "
    "Disconnected from user ops 2001:db8::1 port 64795"
)
_REAL_ZEEK_FIELDS = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                     "proto", "service", "duration", "orig_bytes", "resp_bytes",
                     "conn_state", "local_orig", "local_resp", "missed_bytes", "history",
                     "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes",
                     "tunnel_parents", "ip_proto"]
_REAL_ZEEK_CONN = (
    "1793550548.109304\tCfjGre4uVZbpwyvdlg\t127.0.0.1\t39096\t127.0.0.1\t18081\t"
    "tcp\thttp\t0.000589\t173\t190\tSF\tT\tT\t0\tShADTadtFf\t12\t986\t8\t812\t-\t6"
)


def _selftest():
    cases = []

    def expect(label, record, trace_id="CHAIN-CASE-01", **fields):
        base = new_record(trace_id=trace_id, asset_id="web-prod-01")
        base.update(fields)
        cases.append((label, record, base))

    expect(
        "nginx combined",
        parse_nginx_line(_SAMPLE_NGINX, "CHAIN-CASE-01", "web-prod-01",
                         dest_ip="10.0.0.15", dest_port=443),
        timestamp="2026-10-27T14:02:18Z", log_source="nginx_access",
        src_ip="198.51.100.23", dest_ip="10.0.0.15", dest_port=443,
        action_or_method="GET", uri_or_target="/.git/config",
        status_code=404, bytes_out=162, user_agent="dirsearch/0.4.3",
        attack_stage_hint="recon",
    )
    expect(
        "nginx json",
        parse_nginx_line(_SAMPLE_NGINX_JSON, "CHAIN-CASE-01", "web-prod-01",
                         dest_ip="10.0.0.15", dest_port=443),
        timestamp="2026-10-27T14:05:09Z", log_source="nginx_access",
        src_ip="198.51.100.23", dest_ip="10.0.0.15", dest_port=443,
        action_or_method="POST", uri_or_target="/admin/login.php",
        payload_summary="username=admin&password=Admin@123",
        status_code=200, bytes_out=3980, user_agent="python-requests/2.31.0",
        attack_stage_hint="brute_force",
    )
    expect(
        "auth app kv",
        parse_auth_line(_SAMPLE_AUTH_APP, "CHAIN-CASE-01", "web-prod-01", dest_ip="10.0.0.15"),
        timestamp="2026-10-27T14:05:09Z", log_source="auth_log",
        src_ip="198.51.100.23", src_port=54321, dest_ip="10.0.0.15",
        user="admin", action_or_method="login_failure", uri_or_target="/admin/login.php",
        payload_summary="reason=invalid_password", attack_stage_hint="brute_force",
    )
    expect(
        "auth sshd",
        parse_auth_line(_SAMPLE_AUTH_SSHD, "CHAIN-CASE-03", "web-prod-01", dest_ip="10.0.0.15"),
        trace_id="CHAIN-CASE-03",
        timestamp="2026-10-29T18:30:00Z", log_source="auth_log",
        src_ip="10.0.0.66", src_port=61234, dest_ip="10.0.0.15",
        user="ops_zhang", action_or_method="login_success", uri_or_target="sshd",
        attack_stage_hint="benign",
    )
    expect(
        "zeek conn tsv",
        parse_zeek_conn_line(_SAMPLE_ZEEK_CONN_TSV, "CHAIN-CASE-02", "web-prod-01",
                             fields=_ZEEK_FIELDS),
        trace_id="CHAIN-CASE-02",
        timestamp="2026-10-28T10:07:33Z", log_source="zeek_conn",
        src_ip="10.0.0.15", src_port=49712, dest_ip="45.77.128.203", dest_port=4444,
        session_id="C9a1c4e77b0d3f28", action_or_method="TCP",
        uri_or_target="45.77.128.203:4444",
        payload_summary="conn_state=SF;duration=512.3;orig_bytes=1240",
        bytes_out=880, attack_stage_hint="c2_callback",
    )
    expect(
        "zeek http json",
        parse_zeek_http_line(_SAMPLE_ZEEK_HTTP_JSON, "CHAIN-CASE-02", "web-prod-01"),
        trace_id="CHAIN-CASE-02",
        timestamp="2026-10-28T10:06:20Z", log_source="zeek_http",
        src_ip="203.0.113.45", src_port=51244, dest_ip="10.0.0.15", dest_port=80,
        session_id="C1d8e7a3409b2f61", action_or_method="POST",
        uri_or_target="/uploads/shell.php", payload_summary="request_body_len=96",
        status_code=200, bytes_out=120, user_agent="Mozilla/5.0",
        attack_stage_hint="exploitation",
    )

    # ---- 真实采集样本回归（data/full_chain_logs/raw/，2026-11-02 交付）
    expect(
        "real nginx",
        parse_nginx_line(_REAL_NGINX, "CHAIN-001", "web-prod-01",
                         dest_ip="10.0.0.15", dest_port=80),
        trace_id="CHAIN-001",
        timestamp="2026-11-01T16:29:07Z", log_source="nginx_access",
        src_ip="172.17.0.1", dest_ip="10.0.0.15", dest_port=80,
        action_or_method="POST", uri_or_target="/admin/login.php",
        status_code=401, bytes_out=40,
        user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1",
        attack_stage_hint="brute_force",
    )
    expect(
        "real sshd disconnect",
        parse_auth_line(_REAL_SSHD, "CHAIN-001", "web-prod-01", dest_ip="10.0.0.15"),
        trace_id="CHAIN-001",
        timestamp="2026-11-01T16:33:19Z", log_source="auth_log",
        src_ip="2001:db8::1", src_port=64795, dest_ip="10.0.0.15",
        user="ops", action_or_method="session_closed", uri_or_target="sshd",
    )
    expect(
        "real zeek conn (22 cols)",
        parse_zeek_conn_line(_REAL_ZEEK_CONN, "CHAIN-001", "web-prod-01",
                             fields=_REAL_ZEEK_FIELDS),
        trace_id="CHAIN-001",
        timestamp="2026-11-01T16:29:08Z", log_source="zeek_conn",
        src_ip="127.0.0.1", src_port=39096, dest_ip="127.0.0.1", dest_port=18081,
        session_id="CfjGre4uVZbpwyvdlg", action_or_method="tcp",
        uri_or_target="127.0.0.1:18081",
        payload_summary="conn_state=SF;duration=0.000589;orig_bytes=173",
        bytes_out=190, attack_stage_hint="benign",
    )
    # ---- W3 新增：DNS 隧道判定依赖 zeek_dns
    expect(
        "zeek dns tunnel",
        parse_zeek_dns_line(_SAMPLE_ZEEK_DNS_JSON, "CHAIN-CASE-15", "web-prod-01"),
        trace_id="CHAIN-CASE-15",
        timestamp="2026-11-19T02:00:05Z", log_source="zeek_dns",
        src_ip="10.0.0.15", src_port=53120, dest_ip="91.219.236.7", dest_port=53,
        session_id="Cd9f2a4b6e8c1d35", action_or_method="DNS",
        uri_or_target="91.219.236.7:53",
        payload_summary="qtype=TXT;query=awjhb3BsYWMudC5iYWQtY2RuLmV4YW1wbGU;rcode=NOERROR;answer_count=1",
        bytes_out=182,
    )

    failures = 0
    for label, record, expected in cases:
        if record is None:
            print("  [FAIL] %-16s -> parser returned None" % label)
            failures += 1
            continue
        diff = {k: (expected[k], record.get(k)) for k in FIELD_ORDER
                if expected[k] != record.get(k)}
        if diff:
            failures += 1
            print("  [FAIL] %-16s" % label)
            for key, (want, got) in diff.items():
                print("         %-18s expected=%r got=%r" % (key, want, got))
        else:
            errors = validate_record(record)
            if errors:
                failures += 1
                print("  [FAIL] %-16s schema: %s" % (label, "; ".join(errors)))
            else:
                print("  [ OK ] %-16s -> %s %s" % (label, record["log_source"],
                                                   record["timestamp"]))

    if parse_nginx_line("this is not a log line", "T", "A") is not None:
        failures += 1
        print("  [FAIL] malformed line should be skipped, not parsed")

    if failures:
        print("SELFTEST FAILED: %d case(s)" % failures)
        return 1
    print("SELFTEST PASSED: %d cases, 18 fields aligned" % len(cases))
    return 0


# ---------------------------------------------------------------- CLI

def main(argv=None):
    parser = argparse.ArgumentParser(
        description="多源日志清洗：nginx / auth / zeek -> 全链路日志统一 Schema")
    parser.add_argument("--input", help="原始日志文件或目录")
    parser.add_argument("--source", default="auto", choices=("auto",) + LOG_SOURCES)
    parser.add_argument("--out", help="输出文件路径（.jsonl 或 .json）")
    parser.add_argument("--format", default="jsonl", choices=("jsonl", "json"))
    parser.add_argument("--trace-id", default="TRACE-UNSPECIFIED")
    parser.add_argument("--asset-id", default="unknown-asset")
    parser.add_argument("--asset-ip", default=None, help="目标资产 IP，回填 dest_ip")
    parser.add_argument("--asset-port", type=int, default=None, help="目标资产端口")
    parser.add_argument("--year", type=int, default=None, help="syslog 无年份时补齐")
    parser.add_argument("--log-id-prefix", default=None, help="log_id 日期段，默认当天 YYYYMMDD")
    parser.add_argument("--id-segment", type=int, default=None, metavar="N",
                        help="按 Case 分号段：Case01 传 1 -> LOG-YYYYMMDD-01xx（保证合表后全局唯一）")
    parser.add_argument("--strict", action="store_true", help="Schema 校验不通过则退出码 1")
    parser.add_argument("--selftest", action="store_true", help="运行内置自检用例")
    args = parser.parse_args(argv)

    if args.selftest or not args.input:
        return _selftest()

    input_path = Path(args.input)
    if not input_path.exists():
        print("ERROR: input not found: %s" % input_path, file=sys.stderr)
        return 2

    files = sorted(input_path.glob("*.log")) if input_path.is_dir() else [input_path]
    if not files:
        print("ERROR: no *.log file under %s" % input_path, file=sys.stderr)
        return 2

    all_records = []
    total_skipped = 0
    for file_path in files:
        records, skipped = normalize_file(
            file_path, args.source, args.trace_id, args.asset_id,
            asset_ip=args.asset_ip, asset_port=args.asset_port,
            year=args.year, log_id_prefix=args.log_id_prefix,
            id_segment=args.id_segment)
        all_records.extend(records)
        total_skipped += skipped
        print("parsed %-40s %4d records, %d skipped" % (file_path.name, len(records), skipped))

    invalid = 0
    for record in all_records:
        errors = validate_record(record)
        if errors:
            invalid += 1
            print("SCHEMA ERROR %s: %s" % (record.get("log_id"), "; ".join(errors)),
                  file=sys.stderr)

    if args.out:
        write_records(all_records, args.out, args.format)
        print("wrote %s (%d records, format=%s)" % (args.out, len(all_records), args.format))
    else:
        for record in all_records:
            print(json.dumps(record, ensure_ascii=False))

    print("total=%d skipped=%d schema_invalid=%d" % (len(all_records), total_skipped, invalid))
    if args.strict and (invalid or total_skipped):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
