"""流式解析和检测共用的 Web 特征。只保留固定描述与对象去重标识，不保存参数原值。"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
from collections import OrderedDict, defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network
from urllib.parse import parse_qsl, unquote, unquote_plus


def _patterns(*, legacy=False):
    """标识符只按完整名称匹配，历史事件重投时保留原版摘要。"""
    # 例如 retrieval() 中的 eval 和 darwin.ini 中的 win.ini 都只是名称的一部分。
    left = "" if legacy else r"(?<![a-z0-9_])"
    right = "" if legacy else r"(?![a-z0-9_])"
    return {
        "SQL 语句结构": re.compile(
            rf"({left}(?:union\s+(?:all\s+)?select|or\s+1\s*=\s*1|information_schema|into\s+outfile){right}"
            rf"|{left}(?:sleep|benchmark|load_file)\s*\(|'\s*or\s*'|;\s*drop\s+table{right})", re.IGNORECASE,
        ),
        "浏览器脚本或事件属性": re.compile(
            rf"(<script{right}|{left}(?:onerror\s*=|onload\s*=|javascript:|alert\s*\(|document\.cookie{right}))",
            re.IGNORECASE,
        ),
        "上级目录或系统文件引用": re.compile(
            rf"(\.\./|\.\.\\|%2e%2e|%252e|/etc/passwd|/etc/shadow|{left}(?:win|boot)\.ini{right})", re.IGNORECASE,
        ),
        "服务端脚本结构": re.compile(rf"(<\?php|<%|{left}(?:eval|base64_decode)\s*\()", re.IGNORECASE),
    }


FEATURES = _patterns()
_LEGACY_FEATURES = _patterns(legacy=True)
SQLI_PATTERN = FEATURES["SQL 语句结构"]
# 仅凭延时函数名不能确认注入尝试。要求同一个参数内出现引号边界、逻辑连接、
# 非零延时调用和语句尾部注释，不把搜索词、函数签名或相邻参数拼成一条证据。
_DELAY_VALUE = re.compile(
    r"""[0-9]{1,20}['"]\s+(?:and|or)\s+sleep\s*\(\s*[1-9][0-9]{0,4}\s*\)\s*--\s*""",
    re.IGNORECASE | re.ASCII,
)
XSS_PATTERN = FEATURES["浏览器脚本或事件属性"]
TRAVERSAL_PATTERN = FEATURES["上级目录或系统文件引用"]
PHP_OR_JSP_PAYLOAD = FEATURES["服务端脚本结构"]
OBJECT_FIELDS = {"id", "user_id", "order_id", "coupon_id", "account_id"}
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


def probe_subject(row):
    """同一访客、服务和身份才累加失败路径。Zeek 的连接编号不能当作网站会话。"""
    origin = web_origin(row)
    if not origin:
        return None
    client = row.get("log_source") == "nginx_access"
    return (origin, row.get("dest_ip") or "", row.get("dest_port") or 0,
            (row.get("user") or "") if client else "", (row.get("session_id") or "") if client else "")


def same_web_client(left, right):
    """探测与后续请求必须指向同一服务。缺失身份不能覆盖明确的账号或会话冲突。"""
    a, b = probe_subject(left), probe_subject(right)
    return bool(a and b and left.get("asset_id") == right.get("asset_id") and a[:3] == b[:3]
                and all(not x or not y or x == y for x, y in zip(a[3:], b[3:], strict=True)))


def probe_windows(
    events: Iterable[tuple[datetime, str, str | tuple | None, str, str]],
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


_CONFIG_PATHS = {"/.env", "/.git/config", "/.svn/entries"}


def protected_config_path(path):
    """核对已解码的请求路径。只匹配配置文件本身，公开说明页和近似文件名仍可访问。"""
    key = posixpath.normpath(path.replace("\\", "/")).lower()
    return any(key.endswith(name) for name in _CONFIG_PATHS)


def path_observation(row):
    """只识别路径本身的访问事实。查询参数、请求正文和客户端标识不能代替目标路径。"""
    if (row.get("log_source") != "nginx_access" or row.get("action_or_method") != "GET"
            or not row.get("dest_ip") or not row.get("dest_port") or row.get("status_code") not in {403, 404, 200}
            or (row.get("payload_summary") or "").startswith('{"object_audit_v1":')):
        return None
    path = unquote((row.get("uri_or_target") or "").partition("?")[0].partition("#")[0])
    if not path.startswith("/") or "\x00" in path or "\ufffd" in path:
        return None
    if protected_config_path(path) and ".." not in path.replace("\\", "/").split("/"):
        return ("config", path) if row["status_code"] in {403, 404} else None
    path = path.replace("\\", "/")
    if ".." not in path.split("/") or not STRUCTURES["上级目录或系统文件引用"].search(path):
        return None
    # 正常相对导航也会回退多级。只有路径尝试越过 URI 根目录时才计入这条线索。
    depth = 0
    for segment in path.split("/"):
        if segment in {"", "."}:
            continue
        depth += -1 if segment == ".." else 1
        if depth < 0:
            break
    else:
        return None
    if posixpath.normpath(path) == "/" or protected_config_path(path):
        return None
    return ("revisit" if row["status_code"] == 200 else "denied"), path


def path_revisits(rows):
    """五分钟内先探测配置文件，再访问两个不同的目录外目标，随后回访其中一个被拒路径。"""
    groups = defaultdict(list)
    shared = {ip.strip() for ip in os.getenv("SECLOG_SHARED_SOURCES", "172.17.0.1").split(",")}
    seen = set()
    for row in rows:
        observation = path_observation(row)
        ident = row.get("log_id")
        if not observation or not ident or row.get("asset_id") in {None, "", "unknown"}:
            continue
        if ident in seen:
            return []
        seen.add(ident)
        try:
            stamp = datetime.fromisoformat(row["timestamp"])
            source = ip_address(row["src_ip"])
        except (KeyError, ValueError, TypeError):
            continue
        if not stamp.tzinfo or source.is_multicast or source.is_unspecified or str(source) in shared:
            continue
        origin = None
        if source.is_global and source == ip_network(
            (source, 24 if source.version == 4 else 64), strict=False
        ).network_address:
            origin = _source_tag(row, "路径来源摘要")
            if not origin:
                continue
        key = (row["asset_id"], source, origin, row["dest_ip"], row["dest_port"],
               row.get("user") or "", row.get("session_id") or "", row.get("user_agent") or "")
        groups[key].append((stamp, ident, *observation))

    result = []
    for events in groups.values():
        config = None
        denied = OrderedDict()
        for stamp, ident, kind, path in sorted(events):
            if config and stamp - config[0] > timedelta(minutes=5):
                config = None
                denied.clear()
            if kind == "config":
                if not denied:
                    config = (stamp, ident)
                continue
            if not config or stamp <= config[0]:
                continue
            # 规范化只用于排除同一目标的不同写法。回访还须匹配解码后的完整路径。
            target = posixpath.normpath(path)
            if kind == "denied":
                denied[target] = (stamp, ident, path)
                denied.move_to_end(target)
                continue
            prior = denied.get(target)
            if not prior or prior[2] != path or prior[0] >= stamp:
                continue
            other = next((item for name, item in reversed(denied.items())
                          if name != target and item[0] < stamp and item[0] != prior[0]), None)
            if other:
                ids = [config[1], *(item[1] for item in sorted([other, prior]))]
                result.append({"probe_ids": ids, "context_ids": ids, "denied_id": prior[1], "followup_id": ident})
                break
    return result


def _probe_references(paths, path, stamp):
    """选取不同时间的敏感路径、回访接口和第三条路径，避免正常访问挤占证据名额。"""
    denied = [(t, ident) for name, (t, ident, status) in paths.items()
              if name in _CONFIG_PATHS and t < stamp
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


def _image_declaration(body):
    """仅核对同一文件的相邻元数据。多文件请求或正文中提及图片类型时不推断归属。"""
    if len(body) > 65536 or len(re.findall(r"(?i)\bfilename\s*=", body)) != 1:
        return False
    return bool(re.search(
        r'^(?:multipart/form-data|Content-Disposition:[ \t]*form-data)[ \t]*;[ \t]*'
        r'(?:name="[^"\r\n]{1,128}";[ \t]*)?filename="[^"\r\n]{1,255}"(?:;[ \t]*|\r?\n)'
        r'Content-Type:[ \t]*image/(?:png|jpeg|gif|webp)(?=[ \t]*(?:;|\r?$))',
        body, re.IGNORECASE | re.MULTILINE,
    ))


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


def _source_tag(row, field="上传来源摘要"):
    if not re.fullmatch(r"STREAM-[a-f0-9]{24}", row.get("trace_id") or ""):
        return None
    try:
        token = json.loads(row.get("payload_summary") or "{}")["web_v1"][field]
    except (TypeError, KeyError, ValueError):
        return None
    return token if isinstance(token, str) and re.fullmatch("[a-f0-9]{32}", token) else None


def web_origin(row):
    """完整地址直接比较。公网网段须同时核对采集端按资产和日期生成的访问来源摘要。"""
    try:
        ip = ip_address(row.get("src_ip"))
    except (ValueError, TypeError):
        return None
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if ip.is_unspecified or ip.is_multicast or str(ip) in {
        s.strip() for s in os.getenv("SECLOG_SHARED_SOURCES", "172.17.0.1").split(",")
    }:
        return None
    if ip.is_global and ip == ip_network((ip, 24 if ip.version == 4 else 64), strict=False).network_address:
        tag = _source_tag(row, "访问来源摘要")
        return (str(ip), tag) if tag else None
    return str(ip), ""


def export_path(path):
    """按路径段识别导出接口，忽略查询参数和片段里的文件名。"""
    route = (path or "").partition("?")[0].partition("#")[0]
    return bool(re.search(r"(?:^|[/_.-])(?:export|download|dump|backup)(?:[/_.-]|$)", route, re.IGNORECASE))


def upload_subject_gap(first, second):
    """服务端点、账号或网站会话有冲突时，同名文件不能用来证明关联。"""
    if any(first.get(k) and second.get(k) and first[k] != second[k]
           for k in ("asset_id", "src_ip", "dest_ip", "dest_port", "user")):
        return "upload_identity_conflict"
    # Zeek 的 session_id 是连接编号。只有两条网站日志的应用会话才可互相比较。
    if (first.get("log_source") == second.get("log_source") == "nginx_access"
            and first.get("session_id") and second.get("session_id") and first["session_id"] != second["session_id"]):
        return "upload_identity_conflict"
    if any(first.get(k) != second.get(k) for k in ("dest_ip", "dest_port")):
        return "upload_identity_unknown"
    port = first.get("dest_port")
    if port is not None and (type(port) is not int or not 1 <= port <= 65535):
        return "upload_identity_unknown"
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
    latest = {}
    incomplete = {}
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
            name = upload_key(row)
            target = access_key(row)
            if name or target:
                events.append((stamp.astimezone(UTC), row, name, target))
    # 同秒先登记提交。这样访问不能绕过同秒的新写入，错误关联到更早的文件。
    for stamp, row, name, target in sorted(events, key=lambda e: (e[0], not e[2], e[1].get("log_id") or "")):
        actor = row["asset_id"], row["src_ip"]
        endpoint = row.get("dest_ip"), row.get("dest_port")
        if name:
            previous = uploads.get((actor, name, endpoint))
            tied = bool(previous and stamp == previous[0])
            entry = stamp, row, tied
            uploads[actor, name, endpoint] = latest[actor, name] = entry
            if not all(endpoint):
                incomplete[actor, name] = entry
        if not target:
            continue
        # 不同服务可各自保留最近的提交。仅一方缺少端点时不能推定它属于哪个服务。
        earlier = latest.get((actor, target))
        if all(endpoint):
            earlier = uploads.get((actor, target, endpoint), earlier)
            uncertain = incomplete.get((actor, target))
            if uncertain and uncertain[0] >= earlier[0]:
                earlier = uncertain
        if earlier and timedelta(0) < stamp - earlier[0] <= timedelta(days=1):
            # 明确属于另一服务的访问不构成本服务的线索，也不应否定本服务已有的有效配对。
            if any(earlier[1].get(k) and row.get(k) and earlier[1][k] != row[k] for k in ("dest_ip", "dest_port")):
                continue
            gap = "upload_identity_unknown" if earlier[2] else upload_subject_gap(earlier[1], row)
            yield earlier[1], row, gap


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


def _related_digest(asset, path, body):
    """只关联同一 API 命名空间内唯一明确的关联对象，如优惠券提交中的订单。"""
    parent = path.rpartition("/")[0]
    namespace, _, name = parent.rpartition("/")
    item = _object_field(body, OBJECT_FIELDS - {"id", name.lower() + "_id"})
    if not item or not namespace:
        return None
    resource = item[0].removesuffix("_id")
    return _object_digest(asset, f"{namespace}/{resource}", "id", item[1])


def _resource_field(path, field):
    # 只有本资源的显式主键与 id 同义。订单页的 user_id 仍是用户筛选条件。
    return "id" if field == path.rsplit("/", 1)[-1].lower() + "_id" else field


def _delay_attempt(raw):
    """先划分表单字段，再逐个解码一次。编码后的分隔符仍属于原字段。"""
    if not raw:
        return False
    for part in raw.split("&"):
        name, separator, value = part.partition("=")
        if name and separator and len(value) <= 512 and _DELAY_VALUE.fullmatch(unquote_plus(value)):
            return True
    return False


def summarize(asset: str, path: str, query: str, body: str, *, link_objects=False, legacy_tokens=False,
              extended_structures=True) -> str | None:
    data = {}
    features = _LEGACY_FEATURES if legacy_tokens else FEATURES
    if body and (name := _submitted_file(asset, body)):
        data["上传文件摘要"] = name
        if extended_structures and not legacy_tokens and _image_declaration(body):
            data["脚本文件声明为图片"] = True
    structures = set()
    for location, raw in (("参数", query), ("正文", body)):
        if raw:
            decoded = unquote_plus(raw)
            matches = [key for key, pattern in features.items() if pattern.search(decoded)]
            if matches:
                data[location] = matches
                structures.update(key for key in matches if STRUCTURES[key].search(decoded)
                                  and (key != "服务端脚本结构" or location == "正文"))
                if extended_structures and not legacy_tokens and "SQL 语句结构" in matches and _delay_attempt(raw):
                    structures.add("SQL 语句结构")
    if structures:
        data["结构"] = sorted(structures)
    # 明文对象编号不进入事实库。按资产与接口隔离，摘要只用于窗口内对不同对象计数。
    if query and re.fullmatch(r"/api/[a-zA-Z0-9_/-]+", path) and (item := _object_field(query, OBJECT_FIELDS)):
        field = _resource_field(path, item[0]) if link_objects else item[0]
        data["字段"] = field
        data["对象摘要"] = _object_digest(asset, path, field, item[1])
    if operation := _operation_digest(asset, path, body):
        data["操作对象摘要"] = operation
        if link_objects and (related := _related_digest(asset, path, body)):
            data["关联对象摘要"] = related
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
        operation = _operation_digest(row["asset_id"], path, body)
        return (operation, _related_digest(row["asset_id"], path, body)) if operation else None
    if re.fullmatch(r"STREAM-[0-9a-f]{24}", trace) and body.startswith('{"web_v1":'):
        try:
            data = json.loads(body)["web_v1"]
            digest = data["操作对象摘要"]
            if re.fullmatch("[a-f0-9]{32}", digest):
                related = data.get("关联对象摘要")
                return digest, related if isinstance(related, str) and re.fullmatch("[a-f0-9]{32}", related) else None
        except (KeyError, ValueError, TypeError):
            return None
    return None


def _object_source(row):
    """脱敏网段内必须有采集端生成的来源标记。完整地址仍按原地址和账户、会话分别核对。"""
    try:
        address = ip_address(row["src_ip"])
    except (TypeError, ValueError):
        return None
    if not address.is_global or address != ip_network((address, 24 if address.version == 4 else 64),
                                                      strict=False).network_address:
        return ""
    if not re.fullmatch("STREAM-[a-f0-9]{24}", row.get("trace_id") or ""):
        return None
    try:
        tag = json.loads(row.get("payload_summary") or "{}")["web_v1"]["对象来源摘要"]
    except (KeyError, TypeError, ValueError):
        return None
    return tag if isinstance(tag, str) and re.fullmatch("[a-f0-9]{32}", tag) else None


def object_evidence(batch):
    """汇总本批读取、操作及后续关联查询，引用编号去重。"""
    extra = [item["followup_id"] for item in batch.get("followups", [])]
    return list(dict.fromkeys(batch["log_ids"] + batch.get("operation_ids", []) + extra))


def object_windows(events, window=timedelta(minutes=5), threshold=5):
    """按不同业务对象计数。摘要只支持判重，不能证明编号连续或访问越权。"""
    groups = defaultdict(OrderedDict)
    hits = {}
    active = {}
    references = {}
    # 同一订单还可能被另一笔未进入批量读取窗口的提交引用。按完整来源记录所有关联提交。
    submissions = {}
    seen = set()
    # 日志只精确到秒。同秒存在另一笔提交时，先消除歧义，不能让日志编号决定回查归属。
    for stamp, row in sorted(((t, r) for t, r in events if t), key=lambda item: (
        item[0], item[1].get("action_or_method") == "GET", item[1].get("log_id") or "",
    )):
        asset, source, key = row.get("asset_id"), row.get("src_ip"), row.get("log_id")
        if not key or key in seen or not source or not asset or asset == "unknown" or row.get("log_source") != "nginx_access":
            continue
        seen.add(key)
        if str(row.get("status_code")) != "200":
            continue
        uri = row.get("uri_or_target") or ""
        path, _, query = uri.partition("?")
        if not re.fullmatch(r"/api/[a-zA-Z0-9_/-]+", path):
            continue
        trace = row.get("trace_id") or ""
        origin = _object_source(row)
        if origin is None:
            continue
        subject = (asset, source, origin, row.get("dest_ip"), row.get("dest_port"),
                   row.get("user") or "", row.get("session_id") or "")
        if operation_info := _operation(row, path):
            operation, related = operation_info
            if related:
                previous = submissions.get((subject, related))
                submissions[subject, related] = stamp
                references.pop((subject, related), None)
            parent = (*subject, path.rpartition("/")[0], "id")
            if parent in active:
                end, trigger, objects, writes = active[parent]
                if operation in objects and end < stamp <= end + window and objects[operation][0] < stamp:
                    if len(object_evidence(hits[trigger])) >= 100:
                        continue
                    writes.setdefault(operation, key)
                    hits[trigger]["operation_ids"] = list(writes.values())
                    if related and writes[operation] == key and (not previous or stamp - previous > timedelta(minutes=30)):
                        references[subject, related] = (stamp, trigger, objects[operation][1], key)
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
            field = _resource_field(path, field)
            identity = _object_digest(asset, path, field, value)
        # 分开统计不同资产、账号和会话。缺少会话时只能确认同一个来源键出现多次。
        if row.get("action_or_method") == "GET" and (link := references.get((subject, identity))):
            submitted, trigger, read_id, operation_id = link
            # 仅引用首次回查，后续刷新页面不能反复创建新调查。
            if timedelta() < stamp - submitted <= timedelta(minutes=30):
                batch = hits[trigger]
                if len(object_evidence(batch)) < 100:
                    batch.setdefault("followups", []).append({
                        "read_id": read_id, "operation_id": operation_id, "followup_id": key,
                    })
                del references[subject, identity]
        scope = (*subject, path, field.lower())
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
            if (identity not in objects and stamp <= first + timedelta(minutes=15)
                    and 2 * (len(objects) + 1) + len(hits[trigger].get("followups", [])) <= 100):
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
    selected = None
    for key, row in records.items():
        if (row.get("asset_id") != pivot["asset_id"] or row.get("src_ip") != batch["src_ip"]
                or any(row.get(k) != pivot.get(k) for k in ("dest_ip", "dest_port"))
                or row.get("log_source") != "nginx_access" or row.get("action_or_method") not in {"POST", "PUT", "PATCH"}
                or (row.get("uri_or_target") or "").partition("?")[0] != path or row.get("status_code") != 200):
            continue
        try:
            gap = viewed - datetime.fromisoformat(row["timestamp"])
        except (ValueError, TypeError, KeyError):
            continue
        if not timedelta() < gap <= timedelta(minutes=15):
            continue
        submitted = "XSS" in confirmed_types(row) or (
            not str(row.get("trace_id") or "").startswith("STREAM-")
            and STRUCTURES["浏览器脚本或事件属性"].search(unquote_plus(row.get("payload_summary") or ""))
        )
        if submitted and (selected is None or (gap, key) < selected):
            selected = gap, key
    return selected[1] if selected else None


def blocked_object_attempts(rows):
    """核对同一账号对多个他人对象的拒绝回执。读取必须能绑定到同一访客、会话与服务。"""
    entries = {}
    ambiguous = set()
    for row in rows:
        if (row.get("status_code") != 403 or not row.get("log_id") or not row.get("src_ip")
                or not row.get("dest_ip") or row.get("asset_id") in (None, "", "unknown")
                or row.get("action_or_method") not in {"GET", "POST", "PUT", "PATCH", "DELETE"}
                or not re.fullmatch("/api/[a-z][a-z0-9_]{0,31}", row.get("uri_or_target") or "")
                or audit_fact(row) != "denied_blocked"):
            continue
        data = json.loads(row["payload_summary"])["object_audit_v1"]
        if data["ownership"] != "other" or type(data.get("exercise")) is not bool:
            continue
        if row["action_or_method"] == "GET" and not all(
            isinstance(data.get(k), str) and re.fullmatch("[a-f0-9]{32}", data[k])
            for k in ("read_scope", "request_link")
        ):
            continue
        try:
            stamp = datetime.fromisoformat(row["timestamp"])
        except (KeyError, ValueError, TypeError):
            continue
        if not stamp.tzinfo:
            continue
        scope = (row["asset_id"], row["src_ip"], row["dest_ip"], row.get("dest_port"),
                 row["uri_or_target"], row["action_or_method"], data["actor"], data["exercise"],
                 data.get("read_scope") if row["action_or_method"] == "GET" else None)
        request = row["trace_id"]
        entry = (stamp, row["log_id"], scope, data["object"])
        if entries.setdefault(request, entry) != entry:
            ambiguous.add(request)

    # 每次请求、每个对象只计一次。首次达到五个对象时固定证据，持续重试不再重复发起调查。
    active = defaultdict(OrderedDict)
    batches = []
    for stamp, key, scope, obj in sorted((v for k, v in entries.items() if k not in ambiguous),
                                          key=lambda v: (v[0], v[1])):
        recent = active[scope]
        while recent and stamp - next(iter(recent.values()))[0] > timedelta(minutes=5):
            recent.popitem(last=False)
        crossed = obj not in recent and len(recent) == 4
        recent[obj] = stamp, key
        recent.move_to_end(obj)
        if crossed:
            ids = list(dict.fromkeys(k for _, k in recent.values()))
            if len(ids) == 5:
                batches.append({"src_ip": scope[1], "log_ids": ids})
    return batches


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
    raw_path, _, query = str(row.get("uri_or_target") or "").partition("?")
    path = unquote_plus(raw_path)
    # 冻结库保留原始请求，可在本地做同等复核。实采记录只认入库时生成的参数和正文标记。
    if (not str(row.get("trace_id") or "").startswith("STREAM-")
            and (_delay_attempt(query) or _delay_attempt(payload))):
        confirmed.add("SQL 语句结构")
    confirmed.update(key for key, pattern in STRUCTURES.items() if key != "服务端脚本结构" and pattern.search(path))
    if row.get("action_or_method") not in {"POST", "PUT", "PATCH"}:
        confirmed.discard("服务端脚本结构")
    elif upload_key(row):
        # 文件摘要证明扩展名属于服务端脚本。媒体类型来自提交者，只能说明请求伪装，不能证明执行。
        trace = row.get("trace_id") or ""
        if str(trace).startswith("STREAM-"):
            if (re.fullmatch(r"STREAM-[0-9a-f]{24}", trace)
                    and json.loads(payload)["web_v1"].get("脚本文件声明为图片") is True):
                confirmed.add("服务端脚本结构")
        elif _image_declaration(payload):
            confirmed.add("服务端脚本结构")
    return {SIGNAL_TYPES[key] for key in confirmed}
