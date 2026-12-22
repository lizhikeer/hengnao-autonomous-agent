"""流式解析和检测共用的 Web 特征。只保留固定描述与对象去重标识，不保存参数原值。"""

from __future__ import annotations

import hashlib
import json
import re
from collections import OrderedDict, defaultdict
from collections.abc import Iterable
from datetime import datetime, timedelta
from urllib.parse import unquote, unquote_plus

SQLI_PATTERN = re.compile(
    r"(union\s+(?:all\s+)?select|or\s+1\s*=\s*1|'\s*or\s*'|sleep\s*\(|benchmark\s*\("
    r"|information_schema|into\s+outfile|load_file\s*\(|;\s*drop\s+table)",
    re.IGNORECASE,
)
XSS_PATTERN = re.compile(
    r"(<script|onerror\s*=|onload\s*=|javascript:|alert\s*\(|document\.cookie)",
    re.IGNORECASE,
)
TRAVERSAL_PATTERN = re.compile(
    r"(\.\./|\.\.\\|%2e%2e|%252e|/etc/passwd|/etc/shadow|win\.ini|boot\.ini)",
    re.IGNORECASE,
)
PHP_OR_JSP_PAYLOAD = re.compile(r"(<\?php|<%|eval\s*\(|base64_decode\s*\()", re.IGNORECASE)
IDOR_URI_PATTERN = re.compile(
    r"^(/api/[a-z0-9_/-]+)\?(?:.*&)?(id|user_id|order_id|coupon_id|account_id)=(\d+)\b",
    re.IGNORECASE,
)
FEATURES = {
    "SQL 语句结构": SQLI_PATTERN,
    "浏览器脚本或事件属性": XSS_PATTERN,
    "上级目录或系统文件引用": TRAVERSAL_PATTERN,
    "服务端脚本结构": PHP_OR_JSP_PAYLOAD,
}
# 采集端保留宽松命中以触发调查。只有结构明确的输入才支持本地定性，单个关键词继续补查。
STRUCTURES = {
    "SQL 语句结构": re.compile(r"\bunion\s+(?:all\s+)?select\b|\bor\s+1\s*=\s*1\b|\binto\s+outfile\b", re.IGNORECASE),
    "浏览器脚本或事件属性": re.compile(r"<script\b[^>]*>|<[a-z][^>]*\bon(?:error|load)\s*=", re.IGNORECASE),
    "上级目录或系统文件引用": re.compile(r"(?:\.\.[/\\]){2,}|\.\.[/\\].*(?:/etc/|win\.ini)", re.IGNORECASE),
    "服务端脚本结构": re.compile(r"<\?php\b|<%[!=@]?", re.IGNORECASE),
}
SIGNAL_TYPES = {
    "SQL 语句结构": "SQL_Injection",
    "浏览器脚本或事件属性": "XSS",
    "上级目录或系统文件引用": "Path_Traversal_Privilege",
    "服务端脚本结构": "Malicious_Upload",
}


def probe_windows(
    events: Iterable[tuple[datetime, str, str, str, str]],
    window: timedelta = timedelta(minutes=5),
    threshold: int = 5,
) -> dict[str, list[str]]:
    """按资产和访客统计不同的失败路径，返回跨过阈值时每个路径最近的一条证据。"""
    groups = defaultdict(OrderedDict)
    hits = {}
    for stamp, asset, source, uri, event_id in sorted(events, key=lambda item: item[0]):
        path = uri.partition("?")[0].partition("#")[0]
        if not source or not path or not event_id:
            continue
        recent = groups[asset, source]
        while recent and stamp - next(iter(recent.values()))[0] > window:
            recent.popitem(last=False)
        # 网关与 Zeek 对同一路径重复上报时刷新记录，避免多个采集点放大失败次数。
        crossed = path not in recent and len(recent) == threshold - 1
        recent[path] = stamp, event_id
        recent.move_to_end(path)
        if crossed:
            hits[event_id] = [key for _, key in recent.values()]
    return hits


def _file_key(asset, filename):
    if not re.fullmatch(r"[^/\\\x00-\x1f]{1,255}\.(?:php\d*|aspx?|jspx?)", filename, re.IGNORECASE):
        return None
    return hashlib.sha256(json.dumps([asset, filename]).encode()).hexdigest()[:32]


def _submitted_file(asset, body):
    match = re.search(r"""\bfilename\s*=\s*["']?([^"'\s,;/&\\]{1,255})""", body, re.IGNORECASE)
    return _file_key(asset, unquote(match[1])) if match else None


def upload_key(row):
    """历史日志就地计算同名摘要。流式记录只能采用采集端生成的受控字段。"""
    if row.get("log_source") != "nginx_access" or row.get("action_or_method") not in {"POST", "PUT", "PATCH"}:
        return None
    payload = row.get("payload_summary") or ""
    if not str(row.get("trace_id", "")).startswith("STREAM-"):
        return _submitted_file(row.get("asset_id"), payload)
    if not payload.startswith('{"web_v1":'):
        return None
    try:
        key = json.loads(payload)["web_v1"]["上传文件摘要"]
    except (TypeError, ValueError, KeyError):
        return None
    return key if isinstance(key, str) and re.fullmatch("[a-f0-9]{32}", key) else None


def access_key(row):
    if row.get("log_source") not in {"nginx_access", "zeek_http"}:
        return None
    path = unquote((row.get("uri_or_target") or "").partition("?")[0])
    name = re.search(r"/uploads?/(?:[^/]+/)*([^/]+)$", path, re.IGNORECASE)
    return _file_key(row.get("asset_id"), name[1]) if name else None


def upload_pairs(rows):
    """关联同一资产、来源先提交后成功访问的同名脚本。只查当前调查前一天内的记录。"""
    uploads = {}
    for row in sorted(rows, key=lambda item: item.get("timestamp") or ""):
        if (not row.get("timestamp") or not row.get("src_ip") or not row.get("asset_id")
                or not 200 <= (row.get("status_code") or 0) < 300):
            continue
        stamp = datetime.fromisoformat(row["timestamp"])
        actor = row["asset_id"], row["src_ip"]
        if ((target := access_key(row)) and (earlier := uploads.get((actor, target)))
                and timedelta(0) < stamp - earlier[0] <= timedelta(days=1)):
            yield earlier[1], row
        if name := upload_key(row):
            uploads[actor, name] = stamp, row


def summarize(asset: str, path: str, query: str, body: str) -> str | None:
    data = {}
    if body and (name := _submitted_file(asset, body)):
        data["上传文件摘要"] = name
    structures = set()
    for location, raw in (("参数", query), ("正文", body)):
        if raw:
            decoded = unquote_plus(raw)
            matches = [key for key, pattern in FEATURES.items() if pattern.search(decoded)]
            if matches:
                data[location] = matches
                structures.update(key for key in matches if STRUCTURES[key].search(decoded)
                                  and (key != "服务端脚本结构" or location == "正文"))
    if structures:
        data["结构"] = sorted(structures)
    # 明文对象编号不进入事实库。按资产与接口隔离，摘要只用于窗口内对不同对象计数。
    if query and (matched := IDOR_URI_PATTERN.match(path + "?" + query)):
        api, field, value = matched.groups()
        identity = json.dumps([asset, api.lower(), field.lower(), value.lstrip("0") or "0"])
        data["字段"] = field.lower()
        data["对象摘要"] = hashlib.sha256(identity.encode()).hexdigest()[:32]
    return json.dumps({"web_v1": data}, ensure_ascii=False, separators=(",", ":")) if data else None


def read(trace_id: str, payload: str):
    """只接收受控采集器生成的字段，普通日志中的同名文本按原规则判断。"""
    if not re.fullmatch(r"STREAM-[0-9a-f]{24}", trace_id or "") or not payload.startswith('{"web_v1":'):
        return set(), None
    try:
        data = json.loads(payload)["web_v1"]
        if not isinstance(data, dict):
            return set(), None
        signals = {
            name for key in ("参数", "正文") for name in data.get(key, [])
            if name in FEATURES and (name != "服务端脚本结构" or key == "正文")
        }
        field, digest = data.get("字段"), data.get("对象摘要")
        if field in {"id", "user_id", "order_id", "coupon_id", "account_id"} and re.fullmatch(r"[0-9a-f]{32}", digest or ""):
            return signals, (field, digest)
        return signals, None
    except (KeyError, TypeError, ValueError):
        return set(), None


def confirmed_types(row: dict) -> set[str]:
    """返回可支持攻击尝试的脱敏特征，不据此推断利用结果。"""
    if row.get("log_source") not in {"nginx_access", "zeek_http"}:
        return set()
    payload = row.get("payload_summary") or ""
    signals, _ = read(row.get("trace_id"), payload)
    structures = json.loads(payload)["web_v1"].get("结构") if signals else None
    confirmed = {key for key in signals if isinstance(structures, list) and key in structures}
    # 采集端剥离查询参数后，路径本身仍可能留下系统文件引用等结构。
    path = unquote_plus(str(row.get("uri_or_target") or "").partition("?")[0])
    confirmed.update(key for key, pattern in STRUCTURES.items() if key != "服务端脚本结构" and pattern.search(path))
    if row.get("action_or_method") not in {"POST", "PUT", "PATCH"}:
        confirmed.discard("服务端脚本结构")
    return {SIGNAL_TYPES[key] for key in confirmed}
