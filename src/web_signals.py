"""流式解析和检测共用的 Web 特征。只保留固定描述与对象去重标识，不保存参数原值。"""

from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import unquote_plus

SQLI_PATTERN = re.compile(
    r"(union\s+select|or\s+1\s*=\s*1|'\s*or\s*'|sleep\s*\(|benchmark\s*\("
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


def summarize(asset: str, path: str, query: str, body: str) -> str | None:
    data = {}
    for location, raw in (("参数", query), ("正文", body)):
        if raw:
            decoded = unquote_plus(raw)
            matches = [key for key, pattern in FEATURES.items() if pattern.search(decoded)]
            if matches:
                data[location] = matches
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
