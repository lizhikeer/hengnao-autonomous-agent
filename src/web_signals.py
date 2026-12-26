"""流式解析和检测共用的 Web 特征。只保留固定描述与对象去重标识，不保存参数原值。"""

from __future__ import annotations

import hashlib
import json
import re
from collections import OrderedDict, defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network
from urllib.parse import parse_qsl, unquote, unquote_plus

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
OBJECT_FIELDS = {"id", "user_id", "order_id", "coupon_id", "account_id"}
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


def _probe_references(paths, path, stamp):
    """选取不同时间的敏感路径、回访接口和第三条路径，避免正常访问挤占证据名额。"""
    denied = [(t, ident) for name, (t, ident, status) in paths.items()
              if name in {"/.env", "/.git/config", "/.svn/entries"} and t < stamp
              and name != path and status in {403, 404}]
    visited = paths.get(path)
    if visited and visited[0] < stamp:
        for time, key in denied:
            if time == visited[0]:
                continue
            other = next(((t, i) for t, i, _ in paths.values() if t < stamp and t not in {time, visited[0]}), None)
            if other:
                refs = sorted([other, (time, key), visited[:2]])
                return [key], [ident for _, ident in refs]
    return [], [key for _, key in denied]


def web_probe_context(rows):
    """在请求已确认异常后，回看同一客户端此前的路径探测。只用于解释前置阶段。"""
    by_client = defaultdict(list)
    for row in rows:
        if row.get("log_source") != "nginx_access" or row.get("action_or_method") not in {"GET", "HEAD"}:
            continue
        asset, source, dest = (row.get(k) for k in ("asset_id", "src_ip", "dest_ip"))
        if not asset or asset == "unknown" or not source or not dest or not row.get("dest_port") or not row.get("log_id"):
            continue
        agent = (row.get("user_agent") or "").strip().lower()
        if not re.match(r"^(?:sqlmap|dirsearch|nikto|nuclei|nessus|acunetix)(?:[/ -]|$)", agent):
            continue
        try:
            stamp = datetime.fromisoformat(row["timestamp"])
            address = ip_address(source)
        except (KeyError, TypeError, ValueError):
            continue
        if not stamp.tzinfo or (address.is_global and address == ip_network(
            (address, 24 if address.version == 4 else 64), strict=False,
        ).network_address):
            continue
        path = (row.get("uri_or_target") or "").partition("?")[0].partition("#")[0]
        if not path.startswith("/"):
            continue
        key = asset, source, dest, row.get("dest_port"), row.get("user"), row.get("session_id"), agent
        by_client[key].append((stamp, path, row))

    result = []
    for events in by_client.values():
        paths = OrderedDict()
        candidate = None
        for stamp, path, row in sorted(events, key=lambda item: (item[0], item[2]["log_id"])):
            while paths and stamp - next(iter(paths.values()))[0] > timedelta(minutes=5):
                paths.popitem(last=False)
            signals = confirmed_types(row)
            if not str(row.get("trace_id") or "").startswith("STREAM-"):
                text = unquote_plus((row.get("uri_or_target") or "") + " " + (row.get("payload_summary") or ""))
                possible = any(pattern.search(text) for pattern in FEATURES.values())
                signals.update(SIGNAL_TYPES[k] for k, pattern in STRUCTURES.items()
                               if k != "服务端脚本结构" and pattern.search(text))
            else:
                possible = bool(read(row.get("trace_id"), row.get("payload_summary") or "")[0])
            if signals:
                if 200 <= (row.get("status_code") or 0) < 300:
                    # 单次配置文件访问只作线索。继续查找后续可独立复核的请求组合。
                    probes, context = _probe_references(paths, path, stamp)
                    if context and (probes or not candidate):
                        candidate = {"probe_ids": probes, "context_ids": context, "followup_id": row["log_id"]}
                    if probes:
                        break
                continue
            if not possible and row.get("status_code") in {200, 301, 302, 403, 404}:
                paths[path] = stamp, row["log_id"], row["status_code"]
                paths.move_to_end(path)
        if candidate:
            result.append(candidate)
    return result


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


def _source_tag(row):
    if not re.fullmatch(r"STREAM-[a-f0-9]{24}", row.get("trace_id") or ""):
        return None
    try:
        token = json.loads(row.get("payload_summary") or "{}")["web_v1"]["上传来源摘要"]
    except (TypeError, KeyError, ValueError):
        return None
    return token if isinstance(token, str) and re.fullmatch("[a-f0-9]{32}", token) else None


def upload_subject_gap(first, second):
    """同一地址下优先排除不同账号、会话和目标。脱敏后的公网网段需额外的来源摘要。"""
    if any(first.get(k) and second.get(k) and first[k] != second[k]
           for k in ("asset_id", "src_ip", "dest_ip", "user", "session_id")):
        return "upload_identity_conflict"
    try:
        source = ip_address(first["src_ip"])
    except (KeyError, ValueError):
        return "upload_identity_unknown"
    if source.is_global and source == ip_network((source, 24 if source.version == 4 else 64), strict=False).network_address:
        # 两条记录都需要采集端对原始地址和同名文件的独立摘要。连接编号不能替代业务会话。
        left, right = _source_tag(first), _source_tag(second)
        if not left or not right:
            return "upload_identity_unknown"
        if left != right:
            return "upload_identity_conflict"
    return None


def upload_links(rows):
    """按事件时刻匹配最近一次同名提交。主体归属有疑问时仍保留线索，供调查端核对。"""
    uploads = {}
    events = []
    for row in rows:
        if (not row.get("timestamp") or not row.get("src_ip") or not row.get("asset_id")
                or row.get("log_source") not in {"nginx_access", "zeek_http"}
                or not 200 <= (row.get("status_code") or 0) < 300):
            continue
        try:
            stamp = datetime.fromisoformat(row["timestamp"])
        except (TypeError, ValueError):
            continue
        if stamp.tzinfo:
            events.append((stamp.astimezone(UTC), row))
    for stamp, row in sorted(events, key=lambda pair: pair[0]):
        actor = row["asset_id"], row["src_ip"]
        if ((target := access_key(row)) and (earlier := uploads.get((actor, target)))
                and timedelta(0) < stamp - earlier[0] <= timedelta(days=1)):
            gap = "upload_identity_unknown" if earlier[2] else upload_subject_gap(earlier[1], row)
            yield earlier[1], row, gap
        if name := upload_key(row):
            previous = uploads.get((actor, name))
            # 秒级时间戳下同名并发上传的先后无法确定，不能靠输入顺序选择文件归属。
            tied = bool(previous and stamp == previous[0])
            uploads[actor, name] = stamp, row, tied


def upload_pairs(rows):
    """只有提交和访问能归属同一来源时，才用于阶段判断和调查优先级。"""
    for upload, access, gap in upload_links(rows):
        if not gap:
            yield upload, access


def _object_digest(asset, api, field, value):
    identity = json.dumps([asset, api.lower(), field.lower(), value.lstrip("0") or "0"])
    return hashlib.sha256(identity.encode()).hexdigest()[:32]


def _object_field(raw, allowed):
    # 重复参数的取值随框架而异。只有一个明确编号时才参与关联。
    try:
        items = [(key.lower(), value) for key, value in parse_qsl(raw, keep_blank_values=True, max_num_fields=64)
                 if key.lower() in allowed]
    except ValueError:
        return None
    if len(items) == 1 and re.fullmatch("[0-9]{1,32}", items[0][1]):
        return items[0]
    return None


def _operation_digest(asset, path, body):
    # 仅关联同一资源下的表单操作。父路径决定应取哪个字段，避免将订单号错配成用户号。
    parent, _, action = path.rpartition("/")
    if not body or not action or not re.fullmatch(r"/api/[a-zA-Z0-9_/-]+", parent):
        return None
    field = parent.rsplit("/", 1)[-1].lower() + "_id"
    if field not in OBJECT_FIELDS:
        return None
    if item := _object_field(body, {"id", field}):
        return _object_digest(asset, parent, "id", item[1])
    return None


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
    if query and re.fullmatch(r"/api/[a-zA-Z0-9_/-]+", path) and (item := _object_field(query, OBJECT_FIELDS)):
        data["字段"] = item[0]
        data["对象摘要"] = _object_digest(asset, path, *item)
    if operation := _operation_digest(asset, path, body):
        data["操作对象摘要"] = operation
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
        if field in OBJECT_FIELDS and re.fullmatch(r"[0-9a-f]{32}", digest or ""):
            return signals, (field, digest)
        return signals, None
    except (KeyError, TypeError, ValueError):
        return set(), None


def _operation(row, path):
    if row.get("action_or_method") not in {"POST", "PUT", "PATCH", "DELETE"}:
        return None
    trace, body = row.get("trace_id") or "", row.get("payload_summary") or ""
    if not trace.startswith("STREAM-"):
        return _operation_digest(row["asset_id"], path, body)
    if re.fullmatch(r"STREAM-[0-9a-f]{24}", trace) and body.startswith('{"web_v1":'):
        try:
            digest = json.loads(body)["web_v1"]["操作对象摘要"]
            if re.fullmatch("[a-f0-9]{32}", digest):
                return digest
        except (KeyError, ValueError, TypeError):
            return None
    return None


def object_windows(events, window=timedelta(minutes=5), threshold=5):
    """按不同业务对象计数。摘要只支持判重，不能证明编号连续或访问越权。"""
    groups = defaultdict(OrderedDict)
    hits = {}
    active = {}
    for stamp, row in sorted(((t, r) for t, r in events if t), key=lambda item: item[0]):
        asset, source, key = row.get("asset_id"), row.get("src_ip"), row.get("log_id")
        if not key or not source or not asset or asset == "unknown" or row.get("log_source") != "nginx_access":
            continue
        if str(row.get("status_code")) != "200":
            continue
        uri = row.get("uri_or_target") or ""
        path, _, query = uri.partition("?")
        if not re.fullmatch(r"/api/[a-zA-Z0-9_/-]+", path):
            continue
        trace = row.get("trace_id") or ""
        account = (row.get("user") or "", row.get("session_id") or "")
        if operation := _operation(row, path):
            parent = (asset, source, path.rpartition("/")[0], "id", *account)
            if parent in active:
                end, trigger, objects, writes = active[parent]
                if operation in objects and end < stamp <= end + window and objects[operation][0] < stamp:
                    writes.setdefault(operation, key)
                    hits[trigger]["operation_ids"] = list(writes.values())
            # 一条操作记录不能同时充当一次独立读取。
            continue
        if trace.startswith("STREAM-"):
            _, obj = read(trace, row.get("payload_summary") or "")
            if not obj:
                continue
            field, identity = obj
        else:
            item = _object_field(query, OBJECT_FIELDS)
            if not item:
                continue
            field, value = item
            identity = _object_digest(asset, path, field, value)
        # 分开统计不同资产、账号和会话。缺少会话时只能确认同一个来源键出现多次。
        scope = (asset, source, path, field.lower(), *account)
        recent = groups[scope]
        while recent and stamp - next(iter(recent.values()))[0] > window:
            recent.popitem(last=False)
        crossed = identity not in recent and len(recent) == threshold - 1
        recent[identity] = stamp, key
        recent.move_to_end(identity)
        if crossed:
            ids = [event_id for _, event_id in recent.values()]
            if len(set(ids)) == threshold:
                hits[key] = {"src_ip": source, "path": path, "parameter": field.lower(), "log_ids": ids}
                active[scope] = (stamp, key, dict(recent), {})
        elif scope in active:
            end, trigger, objects, _ = active[scope]
            # 触发仍要求五分钟内出现五个对象。后续同组读取沿用原调查的十五分钟取证范围。
            first = next(iter(objects.values()))[0]
            if identity not in objects and stamp <= first + timedelta(minutes=15) and len(objects) < 50:
                # 新读取也属于本批。预留同等数量的提交引用，控制在一次查询的 100 条上限内。
                objects[identity] = (stamp, key)
                hits[trigger]["log_ids"].append(key)
    return hits


def script_before_view(records, batch):
    """同一来源先提交脚本，另一来源查看同一路径，随后原会话从提交来源读取多个对象。"""
    pivot = records.get(batch.get("pivot_id"))
    if not pivot or pivot.get("action_or_method") != "GET" or pivot.get("status_code") != 200:
        return None
    path = (pivot.get("uri_or_target") or "").partition("?")[0]
    if not path:
        return None
    try:
        viewed = datetime.fromisoformat(pivot["timestamp"])
    except (ValueError, TypeError, KeyError):
        return None
    for key, row in records.items():
        if (row.get("asset_id") != pivot["asset_id"] or row.get("src_ip") != batch["src_ip"]
                or row.get("log_source") != "nginx_access" or row.get("action_or_method") not in {"POST", "PUT", "PATCH"}
                or (row.get("uri_or_target") or "").partition("?")[0] != path or row.get("status_code") != 200):
            continue
        try:
            gap = viewed - datetime.fromisoformat(row["timestamp"])
        except (ValueError, TypeError, KeyError):
            continue
        if not timedelta() < gap <= timedelta(minutes=15):
            continue
        if "XSS" in confirmed_types(row) or (
            not str(row.get("trace_id") or "").startswith("STREAM-")
            and STRUCTURES["浏览器脚本或事件属性"].search(unquote_plus(row.get("payload_summary") or ""))
        ):
            return key
    return None


def audit_fact(row):
    """解析采集端验签后生成的访问事实。核对请求号与事件标识，拒绝跨资产和普通请求正文。"""
    payload = row.get("payload_summary") or ""
    if row.get("log_source") != "nginx_access" or not payload.startswith('{"object_audit_v1":'):
        return None
    try:
        data = json.loads(payload)["object_audit_v1"]
        if (not isinstance(data, dict) or data["permission"] not in {"allow", "deny", "unknown"}
                or data["ownership"] not in {"self", "other", "unknown"}
                or data["outcome"] not in {"completed", "blocked", "failed"}
                or not all(re.fullmatch("[a-f0-9]{32}", data[k]) for k in ("actor", "object", "request"))):
            return None
        ref = json.dumps(["object-audit-v1", row["asset_id"], data["request"]], separators=(",", ":"))
        if row["trace_id"] != "STREAM-" + hashlib.sha256(ref.encode()).hexdigest()[:24]:
            return None
        if data["outcome"] == "completed" and 200 <= row["status_code"] < 300:
            return {"allow": "allowed_completed", "deny": "denied_completed"}.get(data["permission"], "audit_uncertain")
        if data["permission"] == "deny" and data["outcome"] == "blocked" and row["status_code"] in {401, 403}:
            return "denied_blocked"
        return "audit_uncertain"
    except (ValueError, TypeError, KeyError):
        return None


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
