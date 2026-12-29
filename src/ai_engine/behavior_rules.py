"""行为事实抽取（V2）：只用日志字段特征，不读场景编号、不读标准答案。

为什么单独成模块
----------------
V1 的判定散落在 ``investigation.py`` 里，规则与"下结论"耦合，导致三类盲区：

* 认证失败按"同源同账号 5 次"聚合，多账号试探（每个账号只失败一次的撞库/爆破）
  永远聚不起来，只能弃权；
* C2 只认 ``payload_summary`` 里写明的 beacon 字样，Zeek 连接日志没有 payload 时
  整段外连证据作废；
* 失败重试只看次数，不看节奏与后续登录结果，把人工输错与脚本爆破混为一谈。

本模块只回答"日志里到底发生了什么"，输出结构化事实；是否恶意、如何分类、
给出什么处置，仍由 ``investigation.py`` 决定。所有规则只用以下通用日志特征：

* 认证：来源、账号、服务、结果、时间间隔、账号数量；
* 外连：目的地址是否外网、目的端口、连接次数、间隔、持续时长、字节量、方法；
* Web：请求路径、参数个数与取值序列、状态码、响应字节、会话标识与来源变化。

**禁止**在这里出现任何 ``case_id`` / 场景编号判断——场景编号只用于回放与回归测试。
"""

from __future__ import annotations

import ipaddress
import json
import re
import statistics
from bisect import bisect_left, bisect_right
from collections import Counter, OrderedDict, defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from typing import Any, Iterable, Optional
from urllib.parse import unquote

if __package__ == "src.ai_engine":
    from src.operations.rate_evidence import protected_source
    from src.web_signals import export_path, script_before_view, web_origin
else:
    from operations.rate_evidence import protected_source
    from web_signals import export_path, script_before_view, web_origin

#: 内网/保留地址段：命中即视为"本方资产侧"
_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(item)
    for item in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)

#: 常规出网端口：出现在这些端口上的连接本身不构成异常
_COMMON_EGRESS_PORTS = frozenset(
    {21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 993, 995, 3306, 3389, 5432, 6379, 8080}
)

#: 认证失败特征（大小写无关）。既覆盖 auth_log 的 reason=/action，也覆盖 Web 侧 401。
_FAILURE_MARKERS = (
    "invalid_password",
    "invalid user",
    "failed password",
    "authentication failure",
    "auth_fail",
    "login_failure",
    "登录失败",
    "认证失败",
)

#: 自动化口令工具 UA：出现即视为脚本爆破，不再要求次数门槛
_AUTOMATION_UA = ("hydra", "medusa", "ncrack", "patator", "crackmapexec")

_MAX_FAILURE_SPAN_SECONDS = 300     # 同账号口令猜测的短窗口
_MAX_MULTI_ACCOUNT_SPAN = 900       # 多账号试探的观察窗
_MULTI_ACCOUNT_MIN_USERS = 3
_MULTI_ACCOUNT_MIN_ATTEMPTS = 5
_HUMAN_RETRY_MIN_INTERVAL = 20      # 人工输入口令的合理间隔下限
_MAX_HUMAN_RETRY_ATTEMPTS = 4
_LOGIN_SUCCESS_LOOKAHEAD = 900      # 失败后多久内成功登录仍算"同一串行为"


def parse_ts(value: Any) -> Optional[datetime]:
    """解析时间戳为 UTC aware；无法解析返回 ``None``（不猜）。"""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def is_external_ip(value: Any) -> bool:
    """是否为公网地址；无法解析的一律按"非外网"处理，避免拿坏数据当攻击源。"""
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError:
        return False
    if address.is_loopback or address.is_link_local:
        return False
    return not any(address in network for network in _PRIVATE_NETWORKS)


def _text(log: dict[str, Any], *keys: str) -> str:
    return " ".join(str(log.get(key) or "") for key in keys)


def _seconds_between(later: dict[str, Any], earlier: dict[str, Any]) -> Optional[float]:
    a, b = parse_ts(later.get("timestamp")), parse_ts(earlier.get("timestamp"))
    if a is None or b is None:
        return None
    return (a - b).total_seconds()


def _median(values: Iterable[float]) -> Optional[float]:
    rows = [v for v in values if v is not None]
    return statistics.median(rows) if rows else None


# ---------------------------------------------------------------------------
# 认证行为
# ---------------------------------------------------------------------------


@dataclass
class AuthAssessment:
    """一次调查窗口内的认证行为事实。"""

    failure_logs: list[dict[str, Any]] = field(default_factory=list)
    attempts: int = 0
    distinct_users: int = 0
    distinct_sources: int = 0
    median_interval: Optional[float] = None
    brute_force: bool = False
    brute_reasons: list[dict[str, Any]] = field(default_factory=list)
    success_logs: list[dict[str, Any]] = field(default_factory=list)
    compromise: bool = False
    benign_retry: bool = False
    benign_reasons: list[str] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)

    @property
    def brute_sources(self) -> set[str]:
        return {reason["src_ip"] for reason in self.brute_reasons if reason.get("src_ip")}

    def as_finding(self) -> dict[str, Any]:
        return {
            "attempts": self.attempts,
            "distinct_users": self.distinct_users,
            "distinct_sources": self.distinct_sources,
            "median_interval_seconds": self.median_interval,
            "brute_force": self.brute_force,
            "brute_reasons": self.brute_reasons,
            "success_after_failure": bool(self.success_logs),
            "compromise": self.compromise,
            "benign_retry": self.benign_retry,
            "benign_reasons": self.benign_reasons,
        }


def _is_failure_log(log: dict[str, Any]) -> bool:
    """是否为认证失败记录。

    认证结论只认认证侧证据：``auth_log`` 的失败原因，或 Web 侧明确返回 401 的登录请求。
    不能对任意日志正文做关键词匹配——帮助页里的 "failed password recovery" 之类的
    文案会被读成"密码失败"，把正常浏览算成爆破（独立验收反例）。
    """
    source = log.get("log_source")
    if source == "auth_log":
        if log.get("action_or_method") in {"login_success", "session_opened", "session_closed"}:
            return False
        text = _text(log, "payload_summary", "action_or_method").lower()
        return any(marker in text for marker in _FAILURE_MARKERS)
    if source == "nginx_access":
        return log.get("status_code") == 401
    return False


def _login_after(failure, success):
    """认证日志确认登录，关联失败记录须核对来源、账号或会话、服务端点及时间顺序。"""
    if (success.get("log_source") != "auth_log" or success.get("action_or_method") != "login_success"
            or not failure.get("src_ip") or failure["src_ip"] != success.get("src_ip")):
        return False
    if failure.get("user") and success.get("user"):
        if failure["user"] != success["user"]:
            return False
    elif not failure.get("session_id") or failure["session_id"] != success.get("session_id"):
        return False
    if any(failure.get(k) and success.get(k) and failure[k] != success[k] for k in ("dest_ip", "dest_port")):
        return False
    before, after = (parse_ts(row.get("timestamp")) for row in (failure, success))
    return bool(before and after and 0 < (after - before).total_seconds() <= _LOGIN_SUCCESS_LOOKAHEAD)


def _is_automated_credential_tool(log: dict[str, Any]) -> bool:
    ua = str(log.get("user_agent") or "").lower()
    return any(tool in ua for tool in _AUTOMATION_UA)


def _matched_failures(entries, seconds, minimum, accounts=0):
    """返回最密集的失败窗口和全部已命中记录。移动左右边界，每个时间桶最多新增和移除一次。"""
    left = count = covered = 0
    users = Counter()
    matched = set()
    peak = None
    for right, entry in enumerate(entries):
        count += entry["count"]
        # 网站提交可能先于带账号的认证回执到达。按已核对的账号计数，避免行顺序改变结论。
        user = entry["user"]
        if user:
            users[user] += 1
        while (entry["stamp"] - entries[left]["stamp"]).total_seconds() > seconds:
            old = entries[left]
            left += 1
            count -= old["count"]
            previous = old["user"]
            if previous:
                users[previous] -= 1
                if not users[previous]:
                    del users[previous]
        if count < minimum or len(users) < accounts:
            continue
        if not peak or count > peak[0]:
            peak = count, left, right
        for bucket in entries[max(left, covered):right + 1]:
            matched.update(id(row) for row in bucket["logs"])
        covered = right + 1
    if not peak:
        return None, set()
    count, left, right = peak
    users = sorted({item["user"] for item in entries[left:right + 1] if item["user"]})
    span = int((entries[right]["stamp"] - entries[left]["stamp"]).total_seconds())
    return {"attempts": count, "window_seconds": span, "users": users}, matched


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


def ssh_origin(row):
    """普通来源返回空串。脱敏 SSH 必须具有采集端代号；缺少或冲突时不允许按网段合并。"""
    if row.get("log_source") == "auth_log":
        if row.get("uri_or_target") != "sshd":
            return ""
    elif row.get("log_source") != "zeek_conn" or row.get("dest_port") != 22:
        return ""
    try:
        ip = ipaddress.ip_address(row.get("src_ip"))
    except ValueError:
        return None
    if not ip.is_global or ip != ipaddress.ip_network((ip, 24 if ip.version == 4 else 64), strict=False).network_address:
        return ""
    stamp = parse_ts(row.get("timestamp"))
    if (not stamp or protected_source(str(ip)) != "masked_source"
            or not re.fullmatch(r"STREAM-[a-f0-9]{24}", row.get("trace_id") or "")):
        return None
    tags = [v for v in (row.get("payload_summary") or "").split(";") if v.startswith("ssh_origin_v1=")]
    if len(tags) != 1 or not re.fullmatch(r"ssh_origin_v1=[a-f0-9]{32}", tags[0]):
        return None
    return (row.get("asset_id"), stamp.astimezone(UTC).date(), tags[0])


def _ssh_failure_burst(paired, by_id, asset, source, registry, origin):
    """核对同一 SSH 服务的短时连续失败。每次尝试都要有认证记录和独立连接。"""
    if (len(paired) < _MULTI_ACCOUNT_MIN_ATTEMPTS or (protected_source(source) and not origin)
            or source in registry.values() or list(registry.values()).count(registry[asset]) != 1):
        return []
    single = len({p[2] for p in paired}) == 1
    recent = OrderedDict()
    for pair in paired:
        stamp, key, user, _, flow = pair
        login, connection = by_id[key], by_id[flow]
        if (connection.get("asset_id") != asset or login.get("uri_or_target") != "sshd"
                or not isinstance(user, str) or user.strip().casefold() in {"", "-", "unknown"}):
            continue
        # 单账号按独立尝试计数，多账号按账号去重。保留首个达标窗口，后续普通访问不刷新告警。
        identity = key if single else user.strip().casefold()
        recent[identity] = pair
        recent.move_to_end(identity)
        if len(recent) < _MULTI_ACCOUNT_MIN_ATTEMPTS:
            continue
        window = list(recent.values())
        recent.popitem(last=False)
        if (stamp - window[0][0]).total_seconds() > _MAX_FAILURE_SPAN_SECONDS:
            continue
        flows = [by_id[p[4]] for p in window]
        sessions = [row["session_id"] for row in flows if row.get("session_id")]
        if (len({p[0].replace(microsecond=0) for p in window}) == len(window)
                and len({row["src_port"] for row in flows}) == len(window)
                and len({row.get("capture_id") or "" for row in flows}) == 1
                and len(set(sessions)) == len(sessions)):
            return window
    return []


def authentication_trails(logs, registry, *, context=()):
    """按网络端点、时间和台账匹配认证失败。连接只作旁证，认证结果以服务端记录为准。"""
    by_id = {r["log_id"]: r for r in logs if r.get("log_id")}
    if len(by_id) != len(logs) or not registry:
        return []
    flows, failures, probes = defaultdict(list), defaultdict(list), defaultdict(list)
    for row in by_id.values():
        kind = row.get("log_source")
        if kind not in {"auth_log", "zeek_conn"}:
            continue
        source, dest = row.get("src_ip"), row.get("dest_ip")
        local, remote = row.get("src_port"), row.get("dest_port")
        if kind == "auth_log" and not remote and row.get("uri_or_target") == "sshd":
            # 标准 sshd 文本只给出客户端端口，仅允许与明确到达 22 端口的连接核对。
            remote = 22
        stamp = parse_ts(row.get("timestamp"))
        if not stamp or not source or not dest or not all(type(p) is int and 0 < p < 65536 for p in (local, remote)):
            continue
        try:
            ip = ipaddress.ip_address(source)
        except ValueError:
            continue
        if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local:
            continue
        origin = ssh_origin(row)
        if origin is None or (not origin and ip.is_global
                              and ip == ipaddress.ip_network((ip, 24 if ip.version == 4 else 64), strict=False).network_address):
            continue
        if kind == "zeek_conn":
            if (str(row.get("action_or_method") or "").lower() == "tcp"
                    and row.get("asset_id") not in (None, "", "unknown")
                    and _conn_state(row) in {"S0", "SF", "S1", "S2", "S3", "RSTO", "RSTR"}):
                flows[source, dest, local, remote, origin].append((stamp, row["log_id"]))
        elif row.get("action_or_method") == "login_failure" and row.get("user"):
            asset = row.get("asset_id")
            host = registry.get(asset)
            if host and asset and asset != "unknown" and host != source and dest in (host, asset):
                failures[asset, source, host, remote, origin].append((stamp, row["log_id"], local, row["user"]))
    # 引用之外的另一条同端点连接可以否定唯一性，但不能补足模型没有引用的连接。
    for row in context:
        if row.get("log_source") != "zeek_conn" or row.get("log_id") in by_id:
            continue
        endpoint = (row.get("src_ip"), row.get("dest_ip"), row.get("src_port"), row.get("dest_port"), ssh_origin(row))
        if (endpoint in flows and str(row.get("action_or_method") or "").lower() == "tcp"
                and (stamp := parse_ts(row.get("timestamp")))):
            flows[endpoint].append((stamp, ""))
    for group in network_probes(by_id.values()):
        ids = group["related_event_ids"]
        observations = [by_id[k] for k in ids]
        if not all(str(r.get("action_or_method")).lower() == "tcp" for r in observations):
            continue
        end = max(parse_ts(r["timestamp"]) for r in observations)
        for r in observations:
            probes[r["src_ip"], r["dest_ip"], r["dest_port"]].append((end, ids))
    for sequence in flows.values():
        sequence.sort()
    trails = []
    for (asset, source, host, service, origin), entries in failures.items():
        paired, used = [], set()
        for stamp, key, port, user in sorted(entries):
            # 一条连接不能同时为多个账号背书。多个候选连接无法区分时保留待查。
            candidates = flows.get((source, host, port, service, origin), ())
            left = bisect_left(candidates, stamp - timedelta(seconds=10), key=lambda row: row[0])
            right = bisect_right(candidates, stamp, key=lambda row: row[0])
            if right - left != 1 or not candidates[left][1] or candidates[left][1] in used:
                continue
            start, flow = candidates[left]
            used.add(flow)
            paired.append((stamp, key, user, start, flow))
        if len(paired) < 3:
            continue
        # 先找探测后紧接着出现的多账号失败，再看一天内分散出现的多账号尝试。
        burst = None
        # 公网代号只在本机 SSH 登录中有效，不借用同网段的其他端口扫描。
        prior = () if origin else probes.get((source, host, service), ())
        for end, ids in sorted(prior, reverse=True):
            lo = bisect_right(paired, end, key=lambda row: row[0])
            hi = bisect_right(paired, end + timedelta(minutes=5), key=lambda row: row[0])
            after = [p for p in paired[lo:hi] if end < p[3]]
            if len({p[2] for p in after}) >= 3:
                burst = (after, ids)
                break
        if burst:
            selected, probe_ids = burst
        else:
            selected = [p for p in paired if paired[-1][0] - p[0] <= timedelta(hours=24)]
            if origin or len({p[2] for p in selected}) < 6:
                # 跨采集点、分散失败仍沿用全天门槛。短时 SSH 告警不依赖随后是否登录成功。
                selected = _ssh_failure_burst(selected, by_id, asset, source, registry, origin)
                if not selected:
                    continue
            probe_ids = []
        # 后续成功记录只说明同源活动。账号可能不同，不能由此声称口令猜中。
        last = selected[-1][0]
        ports = {service, *(by_id[k]["dest_port"] for k in probe_ids)}
        later = []
        for key, row in by_id.items():
            if row.get("src_ip") != source or row.get("dest_port") not in ports or ssh_origin(row) != origin:
                continue
            stamp = parse_ts(row.get("timestamp"))
            if not stamp or not last < stamp <= last + timedelta(minutes=15):
                continue
            login = (row.get("log_source") == "auth_log" and row.get("asset_id") == asset
                     and row.get("dest_ip") in {host, asset} and row.get("action_or_method") == "login_success")
            connected = (row.get("log_source") == "zeek_conn" and row.get("dest_ip") == host
                         and _conn_state(row) == "SF")
            if login or connected:
                later.append((stamp, key))
        trails.append({
            "asset": asset, "source": source, "port": service, "users": len({p[2] for p in selected}),
            "probe_ids": probe_ids, "failure_ids": [p[1] for p in selected], "flow_ids": [p[4] for p in selected],
            "followup_ids": [key for _, key in sorted(later)[:12]],
        })
    return trails


def unsupported_multi_user_failures(auth, trails):
    """多个账号各自少量输错只触发调查。缺少其他来源、成功登录或同账号密集失败时保留疑点。"""
    linked = {key for trail in trails for key in trail["failure_ids"]}
    matched = set(auth.evidence_ids)
    groups = defaultdict(list)
    for row in auth.failure_logs:
        if row.get("log_id") in matched:
            groups[row.get("asset_id"), row.get("src_ip"), ssh_origin(row)].append(row)
    insufficient = set()
    for subject, rows in groups.items():
        if subject[2] != "":
            # 单账号也不能仅凭同一网段累计失败数，必须有连接佐证。
            insufficient.update(r["log_id"] for r in rows if r["log_id"] not in linked)
            continue
        users = Counter(r.get("user") for r in rows if r.get("user"))
        if (len(users) >= 3 and max(users.values()) < 5
                and all(r.get("log_source") == "auth_log" and r["log_id"] not in linked for r in rows)
                and not any((r.get("asset_id"), r.get("src_ip"), ssh_origin(r)) == subject for r in auth.success_logs)):
            insufficient.update(r["log_id"] for r in rows)
    return insufficient


def _parallel_retry(parts):
    """同机网站与认证服务端口不同，仅在低频重试逐次对应时保留认证侧的正常重试线索。"""
    if len(parts) != 2 or any(p.brute_force for p in parts):
        return None
    auth, web = sorted(parts, key=lambda p: not p.benign_retry)
    if not auth.benign_retry or web.benign_retry or auth.attempts != web.attempts:
        return None
    # 同步记录只用于复核重试节奏，不能据此认定跨端口登录成功或授权处置。
    def events(part, source):
        keys = set()
        for row in part.failure_logs:
            key = tuple(row.get(k) for k in ("asset_id", "dest_ip", "src_ip", "user"))
            if (row.get("log_source") != source or not all(key) or key[0] == "unknown" or not row.get("dest_port")
                    or row.get("action_or_method") != ("POST" if source == "nginx_access" else "login_failure")):
                return None
            if source == "nginx_access":
                path = (row.get("uri_or_target") or "").partition("?")[0]
                if not re.search(r"/(?:login|logon|sign[_-]?in|auth)(?:\.\w+)?/?$", path, re.IGNORECASE):
                    return None
            keys.add((*key, parse_ts(row["timestamp"]), row.get("session_id") or ""))
        return keys if len(keys) == part.attempts else None

    observed = events(auth, "auth_log")
    if observed and observed == events(web, "nginx_access"):
        auth.failure_logs.extend(web.failure_logs)
        return auth
    return None


def assess_authentication(logs: list[dict[str, Any]]) -> AuthAssessment:
    """按资产、服务地址和端口独立判断，再汇总各组命中的证据。"""
    groups = defaultdict(list)
    for row in logs:
        asset = row.get("asset_id")
        # 一台资产可有多个登录服务。端点缺失时保留单独分组，不能给已有服务补足次数。
        target = asset if asset and asset != "unknown" else None
        origin = ssh_origin(row) if row.get("log_source") == "auth_log" else ""
        if origin is not None:
            groups[target, row.get("dest_ip") or None, row.get("dest_port") or None, origin].append(row)
    active = [a for items in groups.values() if (a := _assess_auth_asset(items)).attempts]
    if not active:
        return AuthAssessment()
    if len(active) == 1:
        return active[0]
    if retry := _parallel_retry(active):
        return retry
    merged = AuthAssessment()
    for part in active:
        merged.attempts += part.attempts
        merged.failure_logs.extend(part.failure_logs)
        merged.brute_reasons.extend(part.brute_reasons)
        merged.evidence_ids.extend(part.evidence_ids)
        if part.brute_force:
            merged.success_logs.extend(part.success_logs)
    merged.brute_force = bool(merged.brute_reasons)
    merged.compromise = bool(merged.success_logs)
    merged.distinct_sources = len({r["src_ip"] for r in merged.failure_logs if r.get("src_ip")})
    merged.distinct_users = len({r["user"] for r in merged.failure_logs if r.get("user")})
    return merged


def _assess_auth_asset(logs: list[dict[str, Any]]) -> AuthAssessment:
    """抽取认证事实：失败簇、账号发散度、节奏、失败后是否成功登录。

    失败记录先按 ``(来源, 账号, 秒级时间)`` 合并：同一次尝试在 nginx 与 auth_log
    两侧各留一条记录，直接计数会把"3 次输错"读成"6 次爆破"。
    """
    assessment = AuthAssessment()
    failures = [log for log in logs if _is_failure_log(log)]
    if not failures:
        return assessment

    # 网站在认证前可能还没有账号。仅借用逐条核对成功的认证回执做本轮计数，保留原行用于审计。
    users = {}
    if any(r.get("log_source") == "nginx_access" and not r.get("user") for r in failures):
        if __package__ == "src.ai_engine":
            from src.operations.web_evidence import login_posts
        else:
            from operations.web_evidence import login_posts
        linked = login_posts(logs)
        users = {id(linked[r["log_id"]]): r["user"] for r in failures
                 if r.get("log_source") == "auth_log" and r.get("log_id") in linked and r.get("user")}

    # 1) 同一次尝试双侧留痕合并：同一秒、同源、同账号的 nginx 记录与 auth_log 记录
    #    是同一次尝试的两侧。按**秒**分桶而不是按滑动窗口，否则同一秒内的多次脚本
    #    尝试会被合并成一次，把爆破读成"手滑"（V1 曾因此漏判）。
    buckets: dict[tuple[str, str, int], list[dict[str, Any]]] = {}
    for log in failures:
        stamp = parse_ts(log.get("timestamp"))
        if stamp is None:
            continue
        key = (str(log.get("src_ip") or ""), str(log.get("user") or users.get(id(log), "")), int(stamp.timestamp()))
        buckets.setdefault(key, []).append(log)

    attempts: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for (src, user, _second), rows in buckets.items():
        per_source: dict[str, int] = {}
        for row in rows:
            source = str(row.get("log_source") or "")
            per_source[source] = per_source.get(source, 0) + 1
        stamp = min(
            (parse_ts(row.get("timestamp")) for row in rows),
            key=lambda item: item or datetime.min.replace(tzinfo=timezone.utc),
        )
        attempts.setdefault((src, user), []).append(
            {
                "stamp": stamp,
                "logs": rows,
                "user": user,
                # 同一次尝试在两侧各留一条 → 计 1 次；同一侧多条 → 按条数计
                "count": max(per_source.values()) if per_source else 1,
            }
        )

    for entries in attempts.values():
        entries.sort(key=lambda item: item["stamp"])
        for entry in entries:
            assessment.failure_logs.extend(entry["logs"])

    assessment.attempts = sum(entry["count"] for entries in attempts.values() for entry in entries)
    assessment.distinct_users = len({user for _, user in attempts if user})
    assessment.distinct_sources = len({src for src, _ in attempts if src})

    intervals: list[float] = []
    for entries in attempts.values():
        for earlier, later in zip(entries, entries[1:]):
            gap = (later["stamp"] - earlier["stamp"]).total_seconds()
            if gap >= 0:
                intervals.append(gap)
    assessment.median_interval = _median(intervals)
    implicated = set()

    # 2) 同一账号反复失败。没有来源时不将多人的失败视为同一人所为。
    by_source = defaultdict(list)
    for (src, user), entries in attempts.items():
        if not src:
            continue
        by_source[src].extend(entries)
        reason, hits = _matched_failures(entries, _MAX_FAILURE_SPAN_SECONDS, 5)
        if reason:
            implicated.update(hits)
            assessment.brute_force = True
            assessment.brute_reasons.append({
                **reason, "rule": "same_account_repeated_failure" if user else "same_source_repeated_failure",
                "src_ip": src, "user": user,
            })

    # 3) 同一来源尝试多个账号。较早的单次失败不应掩盖或混入后续集中失败。
    for src, entries in by_source.items():
        entries.sort(key=lambda item: item["stamp"])
        reason, hits = _matched_failures(
            entries, _MAX_MULTI_ACCOUNT_SPAN, _MULTI_ACCOUNT_MIN_ATTEMPTS, _MULTI_ACCOUNT_MIN_USERS,
        )
        if reason:
            implicated.update(hits)
            assessment.brute_force = True
            assessment.brute_reasons.append({**reason, "rule": "multi_account_sequential_failure", "src_ip": src})
    # 4) 自动化口令工具 UA
    for log in failures:
        if _is_automated_credential_tool(log):
            implicated.add(id(log))
            assessment.brute_force = True
            assessment.brute_reasons.append(
                {"rule": "automation_user_agent", "src_ip": log.get("src_ip"), "user_agent": log.get("user_agent")}
            )
    if assessment.brute_force:
        matched = [row for row in assessment.failure_logs if id(row) in implicated]
        assessment.evidence_ids = [row["log_id"] for row in matched if row.get("log_id")]
        # 只关联触发爆破规则的来源，避免把同案正常用户重试后的成功算作失陷。
        attacker_sources = assessment.brute_sources
        for log in logs:
            if log.get("src_ip") not in attacker_sources or log.get("action_or_method") != "login_success":
                continue
            if any(_login_after(row, log) for row in matched):
                assessment.success_logs.append(log)
        assessment.compromise = bool(assessment.success_logs)
        return assessment

    # 5) 低频人工输错：次数少、同源同账号、节奏像人、随后正常登录成功
    if (
        1 <= assessment.attempts <= _MAX_HUMAN_RETRY_ATTEMPTS
        and len(attempts) == 1
        and (assessment.median_interval is None or assessment.median_interval >= _HUMAN_RETRY_MIN_INTERVAL)
    ):
        src, user = next(iter(attempts))
        last_failure = max(
            (parse_ts(row.get("timestamp")) for row in assessment.failure_logs if parse_ts(row.get("timestamp"))),
            default=None,
        )
        latest = [r for r in assessment.failure_logs if parse_ts(r.get("timestamp")) == last_failure]
        for log in logs:
            if any(_login_after(row, log) for row in latest):
                assessment.success_logs.append(log)
        if assessment.success_logs:
            assessment.benign_retry = True
            assessment.benign_reasons.append(
                f"同源 {src} 账号 {user} 失败 {assessment.attempts} 次"
                f"（中位间隔 {assessment.median_interval or 0:.0f}s），随后同源登录成功"
            )
    return assessment


# ---------------------------------------------------------------------------
# 对外连接（C2 / 数据外传）
# ---------------------------------------------------------------------------


@dataclass
class OutboundGroup:
    """同一 (目的地址, 目的端口) 上的一组对外连接。"""

    dest_ip: str
    dest_port: Optional[int]
    logs: list[dict[str, Any]] = field(default_factory=list)
    signals: dict[str, Any] = field(default_factory=dict)
    corroborated: bool = False
    reasons: list[str] = field(default_factory=list)

    def as_finding(self) -> dict[str, Any]:
        return {
            "dest_ip": self.dest_ip,
            "dest_port": self.dest_port,
            "connections": len(self.logs),
            "signals": self.signals,
            "corroborated": self.corroborated,
            "reasons": self.reasons,
            "log_ids": [log.get("log_id") for log in self.logs if log.get("log_id")],
        }


def _dest_port(log: dict[str, Any]) -> Optional[int]:
    try:
        value = log.get("dest_port")
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def dest_port(log: dict[str, Any]) -> Optional[int]:
    """对外暴露的端口读取（供证据相关性判断复用）。"""
    return _dest_port(log)


def is_unusual_egress_port(log: dict[str, Any]) -> bool:
    """目的端口是否属于非常规出网端口。"""
    port = _dest_port(log)
    return port is not None and port not in _COMMON_EGRESS_PORTS


def connection_duration(log: dict[str, Any]) -> Optional[float]:
    """从 ``payload_summary`` 读取连接持续秒数。"""
    return _duration(log)


def is_auth_failure(log: dict[str, Any]) -> bool:
    """是否为认证失败记录（供调查层核对授权豁免时复用）。"""
    return _is_failure_log(log)


def _duration(log: dict[str, Any]) -> Optional[float]:
    payload = str(log.get("payload_summary") or "")
    match = re.search(r"duration=([0-9.]+)", payload)
    if match:
        try:
            return float(match.group(1))
        except ValueError:
            return None
    return None


def _conn_state(log: dict[str, Any]) -> Optional[str]:
    payload = str(log.get("payload_summary") or "")
    match = re.search(r"conn_state=([A-Za-z0-9_]+)", payload)
    return match.group(1) if match else None


def _periodic(events: list[dict[str, Any]]) -> tuple[bool, Optional[float]]:
    """连接是否呈固定周期：多数间隔集中在同一个中位值附近。

    用"落在中位数 ±25% 内的间隔占比"而不是最大/最小比值：真实心跳会被重试、
    补发打乱，要求每次都严格等距会把真正的周期性信标判掉（V1 CASE-08 的成因之一）。
    """
    stamps = sorted(parse_ts(log.get("timestamp")) for log in events if parse_ts(log.get("timestamp")))
    if len(stamps) < 3:
        return False, None
    gaps = [(later - earlier).total_seconds() for earlier, later in zip(stamps, stamps[1:])]
    gaps = [gap for gap in gaps if gap > 0]
    if len(gaps) < 2:
        return False, None
    median = statistics.median(gaps)
    if median < 30:
        return False, None
    steady = sum(1 for gap in gaps if median * 0.75 <= gap <= median * 1.25)
    return steady / len(gaps) >= 0.6, median


def originator_bytes(source: str, payload: str | None) -> int | None:
    """只读发起方字节字段，历史数据缺少这一方向时返回未知。"""
    if not isinstance(payload, str):
        return None
    if source == "zeek_http" and payload.startswith('{"web_v1":'):
        try:
            count = json.loads(payload)["web_v1"]["request_body_len"]
        except (TypeError, ValueError, KeyError):
            return None
        return count if type(count) is int and 0 <= count < 2**64 else None
    field = {"zeek_conn": "orig_bytes", "zeek_http": "request_body_len"}.get(source)
    if not field:
        return None
    values = [part.partition("=")[2] for part in payload.split(";") if part.startswith(field + "=")]
    if len(values) != 1 or not re.fullmatch(r"[0-9]{1,20}", values[0]):
        return None
    count = int(values[0])
    return count if count < 2**64 else None


def _sent_counts(logs):
    # 同一连接已上报发起方总量时，不再累加该连接的 HTTP 请求体。
    measured = [(r, originator_bytes(r.get("log_source"), r.get("payload_summary"))) for r in logs]
    sessions = {r["session_id"] for r, n in measured
                if n is not None and r["log_source"] == "zeek_conn" and r.get("session_id")}
    return [n for r, n in measured if n is not None and (
        r["log_source"] != "zeek_http" or r.get("session_id") not in sessions
    )]


def _dns_windows(observations):
    """从最近的查询往前检查半小时窗口，窗口重叠 15 分钟，避免同一串查询被整点切断。"""
    observations.sort(key=lambda item: (item[0], item[2]["log_id"]))
    times = [stamp for stamp, _, _ in observations]
    right = len(times)
    while right >= 6:
        end = times[right - 1]
        left = bisect_left(times, end - timedelta(minutes=30), 0, right)
        if right - left >= 6:
            yield observations[left:right]
        if not left:
            break
        # 从已有事件定位下一窗。跳过空白时段，密集日志也不逐事件重复扫描整窗。
        right = bisect_right(times, end - timedelta(minutes=15), 0, right)
        if right and times[right - 1] < times[0] + timedelta(minutes=30):
            right = bisect_right(times, times[0] + timedelta(minutes=30))


def _dns_pairs(observations, flows):
    """按 Zeek 会话核对查询时刻、源端口和连接持续时间。每条连接只保留一个匹配编号。"""
    by_session = defaultdict(list)
    for timestamp, _, query in observations:
        if query.get("session_id"):
            by_session[query["session_id"]].append((timestamp, query))
    pairs = []
    for flow in flows:
        start = parse_ts(flow["timestamp"])
        duration = _duration(flow) or 0
        for timestamp, query in by_session.get(flow["session_id"], ()):
            if (query.get("src_port") and flow.get("src_port") and query["src_port"] != flow["src_port"]):
                continue
            # 日志归一化到秒，容许一个时间刻度的误差。
            if -1 <= (timestamp - start).total_seconds() <= duration + 1:
                pairs.append({"query_id": query["log_id"], "flow_id": flow["log_id"]})
                break
    return pairs


def dns_resolver(log):
    """完整地址无需摘要。现场日志只剩公网网段时，必须凭采集端摘要确认同一解析器。"""
    trace = str(log.get("trace_id") or "")
    if not trace.startswith("STREAM-"):
        return ""
    try:
        peer = ipaddress.ip_address(log.get("dest_ip"))
    except ValueError:
        return None
    prefix = 24 if peer.version == 4 else 64
    if not peer.is_global or peer != ipaddress.ip_network((peer, prefix), strict=False).network_address:
        return ""
    if not re.fullmatch(r"STREAM-[0-9a-f]{24}", trace):
        return None
    tags = [part.partition("=")[2] for part in str(log.get("payload_summary") or "").split(";")
            if part.startswith("resolver_v1=")]
    return tags[0] if len(tags) == 1 and re.fullmatch(r"[0-9a-f]{32}", tags[0]) else None


def _dns_scope(log):
    return (log.get("asset_id"), log.get("src_ip"), log.get("dest_ip"),
            log.get("capture_id") or "", dns_resolver(log))


def dns_channels(logs: list[dict[str, Any]], *, context=()) -> list[dict[str, Any]]:
    """在同一资产与通信双方内，交叉核对变化的 TXT 标签、查询节奏和已建立的连接。

    多条连接仅佐证观察时段内有持续通信。没有会话对应关系时不声称某个应答包含数据。
    """
    queries = defaultdict(list)
    connections = defaultdict(dict)
    dns_sessions = defaultdict(set)
    seen_ids = set()
    for log in logs:
        source = log.get("log_source")
        if source not in {"zeek_dns", "zeek_conn"} or _dest_port(log) != 53:
            continue
        stamp = parse_ts(log.get("timestamp"))
        key = _dns_scope(log)
        if (not stamp or not all(key[:3]) or key[4] is None or key[0] == "unknown" or not log.get("log_id")
                or is_external_ip(key[1]) or not is_external_ip(key[2])):
            continue
        try:
            client = ipaddress.ip_address(key[1])
        except ValueError:
            continue
        if client.is_unspecified or client.is_multicast:
            continue
        if log["log_id"] in seen_ids:
            continue
        seen_ids.add(log["log_id"])
        uid = log.get("session_id")
        if source == "zeek_conn":
            if uid:
                # 同一会话有多条不同的连接记录时，不能靠输入顺序决定采信哪条。
                good = re.search(r"(?:^|;)\s*conn_state=SF(?:;|$)", log.get("payload_summary") or "")
                connections[key][uid] = (stamp, log) if good and uid not in connections[key] else None
            continue
        if uid:
            # 普通 A 记录、其他域名和失败查询也能证明某条连接已另有归属。
            dns_sessions[key].add(uid)
        fields = dict(part.split("=", 1) for part in str(log.get("payload_summary") or "").split(";") if "=" in part)
        if fields.get("qtype") not in {"TXT", "16"} or fields.get("rcode") not in {None, "NOERROR", "0", "unknown"}:
            continue
        label, _, suffix = fields.get("query", "").lower().rstrip(".").partition(".")
        if (not re.fullmatch("[a-z0-9-]{12,63}", label) or len(set(label)) < 7
                or (suffix and "." not in suffix) or label.startswith("xn--")):
            continue
        queries[key, suffix].append((stamp, label, log))

    # 其他记录只用于排除矛盾。例如模型漏引了同一会话的 A 查询，不能再用该连接佐证 TXT。
    # 未引用的事件不会参与构造查询序列、补充连接或增加匹配数。
    if not queries or not connections:
        return []
    for row in context:
        uid = row.get("session_id")
        # 网页访问可能占绝大多数。先过滤日志来源，再解析地址和解析器摘要。
        if (row.get("log_source") not in {"zeek_dns", "zeek_conn"} or not uid or not row.get("log_id")
                or row["log_id"] in seen_ids or _dest_port(row) != 53):
            continue
        key = _dns_scope(row)
        if uid not in connections.get(key, {}):
            continue
        if row.get("log_source") == "zeek_dns":
            dns_sessions[key].add(uid)
        elif row.get("log_source") == "zeek_conn":
            connections[key][uid] = None

    findings = []
    for key, _suffix in sorted(queries):
        records = queries[key, _suffix]
        if len(connections[key]) < 3:
            continue
        peer = ipaddress.ip_address(key[2])
        prefix = 24 if peer.version == 4 else 64
        masked = peer == ipaddress.ip_network((peer, prefix), strict=False).network_address
        for observations in _dns_windows(records):
            first = {}
            for stamp, label, row in observations:
                first.setdefault(label, (stamp, row))
            # 同秒批量查询不能捏造多个周期。重复名称也不能增加独立采样时刻。
            if len({t for t, _ in first.values()}) < 6 or len(first) * 2 < len(observations):
                continue
            regular, interval = _periodic([r for _, r in first.values()])
            if not regular:
                continue
            start, end = observations[0][0], observations[-1][0]
            flows = []
            for item in connections[key].values():
                if not item:
                    continue
                ts, flow = item
                # 连接建立可能稍早于首条查询。只有会话明确对应时才允许按持续时间向前核对。
                if start <= ts <= end or (flow["session_id"] in dns_sessions[key]
                        and ts <= end + timedelta(seconds=1)
                        and (start - ts).total_seconds() <= (_duration(flow) or 0) + 1):
                    flows.append(flow)
            flows.sort(key=lambda row: (parse_ts(row["timestamp"]), row["log_id"]))
            pairs = _dns_pairs(observations, flows)
            # 抓包、脱敏网段和已知会话归属的解析器都要求直接配对。只在没有会话交集的
            # 完整地址历史日志中保留同期旁证，且连接本身也必须独立满足周期要求。
            if masked or key[3] or any(r["session_id"] in dns_sessions[key] for r in flows):
                matched = {pair["flow_id"] for pair in pairs}
                flows = [r for r in flows if r["log_id"] in matched]
                # 连接采样可能缺失。查询已经具有周期，至少三个不同时间的会话可直接佐证。
                times = {parse_ts(r["timestamp"]).replace(microsecond=0) for r in flows}
                if len(times) < 3 or (max(times) - min(times)).total_seconds() < 1.5 * interval:
                    continue
            elif len(flows) < 3 or not _periodic(flows)[0]:
                continue
            findings.append({
                "dest_ip": key[2], "interval": interval, "distinct": len(first), "connections": len(flows),
                "session_pairs": pairs,
                # 重复查询可能界定最后一次连接，保留原始编号供第二路完整重建。
                "query_ids": [r["log_id"] for _, _, r in observations], "flow_ids": [r["log_id"] for r in flows],
            })
            break
    return findings


def outbound_peer(trace, destination, source, payload):
    """完整地址沿用原分组。实采网段只用同一对端摘要归组，缺失或重复摘要时保留待查。"""
    if not str(trace or "").startswith("STREAM-"):
        return ""
    try:
        ip = ipaddress.ip_address(destination)
    except ValueError:
        return None
    if not ip.is_global or ip != ipaddress.ip_network((ip, 24 if ip.version == 4 else 64), strict=False).network_address:
        return ""
    if not re.fullmatch(r"STREAM-[0-9a-f]{24}", trace) or not isinstance(payload, str):
        return None
    if source == "zeek_conn":
        values = [s[8:] for s in payload.split(";") if s.startswith("peer_v1=")]
        tag = values[0] if len(values) == 1 else None
    elif source == "zeek_http" and payload.startswith('{"web_v1":'):
        try:
            tag = json.loads(payload)["web_v1"]["外连对端摘要"]
        except (ValueError, KeyError, TypeError):
            return None
    else:
        return None
    return tag if isinstance(tag, str) and re.fullmatch("[0-9a-f]{32}", tag) else None


def _web_exchange(events):
    """常用 Web 端口需同时核对周期读取、独立长连接与随后提交。只输出核对编号和时间间隔。"""
    reads, flows = defaultdict(list), []
    for row in events:
        stamp = parse_ts(row.get("timestamp"))
        if not stamp or not row.get("log_id"):
            continue
        if row["log_source"] == "zeek_conn":
            if _conn_state(row) == "SF" and (_duration(row) or 0) >= 120:
                flows.append((stamp, row))
            continue
        path = (row.get("uri_or_target") or "").partition("?")[0]
        method = row.get("action_or_method")
        if not path or not 200 <= (row.get("status_code") or 0) < 300:
            continue
        if method == "GET" and type(row.get("bytes_out")) is int and 0 < row["bytes_out"] <= 512:
            reads[path].append((stamp, row))
        if method != "POST" or originator_bytes("zeek_http", row.get("payload_summary")) == 0:
            continue
        # 以事件时间为准，只关联提交前半小时内的访问，避免日常访问跨时段拼接。
        cutoff = stamp - timedelta(minutes=30)
        for resource, items in reads.items():
            if path == resource or len(items) < 3:
                continue
            prior = [r for t, r in items if cutoff <= t < stamp]
            if len(prior) < 3 or len({r["bytes_out"] for r in prior}) > 2:
                continue
            periodic, gap = _periodic(prior)
            if not periodic or (stamp - parse_ts(prior[-1]["timestamp"])).total_seconds() > 2 * gap:
                continue
            first = parse_ts(prior[0]["timestamp"])
            connections = [(t, r) for t, r in flows if cutoff <= t < stamp
                           and (first - t).total_seconds() <= _duration(r)]
            if len({t for t, _ in connections}) < 2:
                continue
            # 两类日志均有会话编号时，至少要能对应一条读取或提交。缺少编号只能说明时间相关。
            requests = [*prior, row]
            http_ids = {r["session_id"] for r in requests if r.get("session_id")}
            conn_ids = {r["session_id"] for _, r in connections if r.get("session_id")}
            pairs = {
                req["session_id"] for req in requests if req.get("session_id")
                for t, conn in connections if conn.get("session_id") == req["session_id"]
                and 0 <= (parse_ts(req["timestamp"]) - t).total_seconds() <= _duration(conn)
            }
            if http_ids and conn_ids and not pairs:
                continue
            return {"reads": [r["log_id"] for r in prior], "interval": gap,
                    "connections": [r["log_id"] for _, r in connections], "post": row["log_id"],
                    "matched_sessions": len(pairs)}
    return None


def _outbound_transfer(events):
    """无法读取 HTTP 时，按实际外发字节核对周期小流量之后的突增。接收字节不能代替发送量。"""
    recent = []
    for row in events:
        if row["log_source"] != "zeek_conn" or _conn_state(row) != "SF":
            continue
        stamp = parse_ts(row.get("timestamp"))
        size = originator_bytes("zeek_conn", row.get("payload_summary"))
        if not stamp or size is None or not row.get("log_id"):
            continue
        recent = [(t, r) for t, r in recent if stamp - t <= timedelta(minutes=30)]
        if size >= 1_000_000 and len(recent) >= 3:
            prior = [r for t, r in recent if t < stamp]
            periodic, gap = _periodic(prior)
            if (periodic and sum((_duration(r) or 0) >= 120 for r in prior) >= 2
                    and (stamp - parse_ts(prior[-1]["timestamp"])).total_seconds() <= 2 * gap):
                return {"connections": [r["log_id"] for r in prior], "interval": gap,
                        "transfer": row["log_id"], "sent": size}
        # 遇到其他传输模式重新建立序列，连续大文件备份不构成小流量后的突增。
        if 0 < size <= 4096:
            recent.append((stamp, row))
        else:
            recent.clear()
    return None


def assess_outbound(logs: list[dict[str, Any]]) -> list[OutboundGroup]:
    """按目的地址聚合对外连接，并用多信号共同确认可疑外连。

    单一信号不足以定性（V1 的教训）：

    * 只有端口可疑 —— 正常业务也可能用高位端口；
    * 只有字节量大 —— 备份、CDN 回源、软件更新都会产生大流量；
    * 只有一次长连接 —— 流媒体/长轮询同样如此。

    非常规端口要求重复出现，且具有周期或长连接特征。常用 Web 端口另核对请求顺序。
    """
    candidates = [
        log
        for log in logs
        if log.get("log_source") in {"zeek_conn", "zeek_http"}
        and not is_external_ip(log.get("src_ip"))
        and is_external_ip(log.get("dest_ip"))
    ]
    groups = {}
    hosts = {}
    seen = set()
    for log in candidates:
        host = (log.get("asset_id"), log.get("src_ip"))
        peer = outbound_peer(log.get("trace_id"), log.get("dest_ip"), log["log_source"], log.get("payload_summary"))
        key = (host, str(log.get("dest_ip")), _dest_port(log), peer)
        # 同一连接的重复上报不能补足三次外连。失败连接只作探测线索。
        if log["log_source"] == "zeek_conn":
            if (_conn_state(log) or "").upper() in {"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR"}:
                continue
            session = log.get("session_id") or log.get("timestamp")
            if not session or (key, session) in seen:
                continue
            seen.add((key, session))
        groups.setdefault(key, OutboundGroup(dest_ip=key[1], dest_port=key[2])).logs.append(log)
        hosts.setdefault(host, []).append(log)

    # 该主机全部对外连接的字节基线，用于判断"相对自身基线是否突增"
    baselines = {host: statistics.median(measured) if (measured := _sent_counts(items)) else 0
                 for host, items in hosts.items()}

    result: list[OutboundGroup] = []
    for (host, _, _, peer), group in groups.items():
        baseline_median = baselines[host]
        group.logs.sort(key=lambda log: parse_ts(log.get("timestamp")) or datetime.min.replace(tzinfo=timezone.utc))
        events = group.logs
        # 同一个会话可能同时出现在连接和 HTTP 两份日志中。次数以独立会话或实际请求计数。
        sessions = {r.get("session_id") or r.get("timestamp") for r in events}
        # 心跳周期性按应用层请求计算；连接层日志常与技术请求交错，会把间隔打散
        http_events = [log for log in events if log.get("log_source") == "zeek_http"]
        count = max(len(sessions), len({r.get("timestamp") for r in http_events}))
        periodic, median_gap = _periodic(http_events if len(http_events) >= 3 else events)
        durations = [value for value in (_duration(log) for log in events) if value is not None]
        long_lived = bool(durations) and statistics.median(durations) >= 120
        long_lived_count = sum(1 for value in durations if value >= 240)
        outbound_upload = any(
            str(log.get("action_or_method") or "").upper() == "POST"
            and 200 <= int(log.get("status_code") or 0) < 300
            for log in events
        )
        # 定长心跳：同一路径反复请求且响应体恒定且很小（指令通道的典型形态）
        by_path: dict[str, list[dict[str, Any]]] = {}
        for log in http_events:
            by_path.setdefault(str(log.get("uri_or_target") or ""), []).append(log)
        beacon_paths: list[dict[str, Any]] = []
        for path, rows in by_path.items():
            if len(rows) < 3:
                continue
            sizes = {row.get("bytes_out") for row in rows}
            if len(sizes) > 2 or not all(isinstance(size, (int, float)) and size <= 512 for size in sizes):
                continue
            if not all(200 <= int(row.get("status_code") or 0) < 300 for row in rows):
                continue
            beacon_paths.append({"path": path, "requests": len(rows), "sizes": sorted(sizes)})
        fixed_beacon = bool(beacon_paths)
        unusual_port = group.dest_port is not None and group.dest_port not in _COMMON_EGRESS_PORTS
        sent = _sent_counts(events)
        total_bytes = sum(sent)
        volume_spike = (
            baseline_median > 0
            and total_bytes >= 5 * baseline_median
            and total_bytes >= 1_000_000
        )
        established = any((_conn_state(log) or "").lower() == "sf" for log in events)
        web_service = group.dest_port in {80, 443, 8080}
        exchange = _web_exchange(events) if web_service else None
        transfer = _outbound_transfer(events) if web_service and not exchange else None

        group.signals = {
            "connections": count,
            "periodic": periodic,
            "median_interval_seconds": median_gap,
            "long_lived": long_lived,
            "long_lived_connections": long_lived_count,
            "fixed_beacon": fixed_beacon,
            "beacon_paths": beacon_paths,
            "outbound_upload": outbound_upload,
            "unusual_port": unusual_port,
            "established": established,
            "total_bytes_out": total_bytes if sent else None,
            "volume_spike": volume_spike,
            "web_exchange": exchange,
            "transfer": transfer,
        }

        # 证据门槛：重复出现 + (周期性 或 长时保持) + 至少一条方向性信号
        directional = unusual_port or outbound_upload or fixed_beacon or (long_lived and long_lived_count >= 2)
        supported = bool(exchange or transfer) if web_service else (periodic or long_lived) and directional
        if peer is not None and count >= 3 and supported:
            group.corroborated = True
            if exchange:
                group.reasons.append("同一对端周期读取后向其他路径提交，另有多次成功长连接，需核实进程和业务用途")
            if transfer:
                group.reasons.append(f"多次周期性小流量通信后外发 {transfer['sent']} 字节，传输内容待核实")
            if periodic:
                group.reasons.append(f"{count} 次连接间隔中位 {median_gap:.0f}s，呈固定周期")
            if long_lived:
                group.reasons.append(f"连接时长中位数 {statistics.median(durations):.0f} 秒，其中 {long_lived_count} 次达到 240 秒")
            if fixed_beacon:
                group.reasons.append("同一路径多次返回大小稳定的成功响应")
            if outbound_upload:
                group.reasons.append("资产侧向外部地址发送 POST 并收到成功响应，传输内容待核实")
            if unusual_port:
                group.reasons.append(f"目的端口 {group.dest_port} 非常规出网端口")
            if volume_spike:
                group.reasons.append(f"外发合计 {int(total_bytes)} 字节，超过该主机对外连接基线 5 倍")
        result.append(group)

    # 共享地址的其他端口须独立满足判据，不能继承主通道的判断。
    result.sort(key=lambda group: (-len(group.logs), group.dest_ip))
    return result


# ---------------------------------------------------------------------------
# 会话与 Web 行为
# ---------------------------------------------------------------------------


_FOLLOWUP_WINDOW = timedelta(minutes=15)


def _response_origin(row):
    """只有网站响应能提供访问依据。公网网段还需采集端的来源摘要。"""
    if (row.get("log_source") != "nginx_access" or not row.get("log_id") or not row.get("dest_ip")
            or row.get("asset_id") in (None, "", "unknown") or row.get("action_or_method") not in
            {"GET", "POST", "PUT", "PATCH", "DELETE"} or not isinstance(row.get("status_code"), int)
            or not 200 <= row["status_code"] < 300):
        return None
    return web_origin(row)


def _web_subject(row):
    return tuple(row.get(k) for k in ("asset_id", "dest_ip", "dest_port", "user", "session_id"))


def _known_web_session(row):
    """账号和会话均有实际标识，缺省值相等不能证明属于同一访客。"""
    return all(str(row.get(k) or "").strip().lower() not in {"", "-", "unknown", "null", "anonymous", "none", "n/a"}
               for k in ("user", "session_id"))


@dataclass
class RetryActivity:
    """登录重试后，同一网站会话内的登录回执、浏览和待核实的下载。"""

    requests: list[dict] = field(default_factory=list)
    reads: list[dict] = field(default_factory=list)
    exports: list[dict] = field(default_factory=list)
    unbound_exports: list[dict] = field(default_factory=list)


def retry_activity(auth: AuthAssessment, logs: list[dict]) -> RetryActivity:
    """认证服务证明登录成功。认证日志缺少会话时，只用同秒唯一的网站登录回执定位会话。"""
    result = RetryActivity()
    if not auth.benign_retry or len(auth.success_logs) != 1:
        return result
    login = auth.success_logs[0]
    start = parse_ts(login.get("timestamp"))
    origin = web_origin(login)
    if (not start or not origin or not login.get("log_id") or not login.get("dest_ip") or not login.get("user")
            or login.get("asset_id") in (None, "", "unknown")):
        return result
    events = []
    for row in logs:
        if (row.get("log_source") != "nginx_access"
                or any(row.get(k) != login.get(k) for k in ("asset_id", "dest_ip", "user"))
                or type(row.get("dest_port")) is not int or not 1 <= row["dest_port"] <= 65535
                or _response_origin(row) != origin):
            continue
        stamp = parse_ts(row.get("timestamp"))
        if not stamp or not start <= stamp <= start + _FOLLOWUP_WINDOW:
            continue
        path = unquote((row.get("uri_or_target") or "").split("?", 1)[0].split("#", 1)[0]).lower()
        if not path:
            continue
        if re.search(r"/(?:login|logon|sign[_-]?in|auth)(?:\.\w+)?/?$", path):
            if stamp == start and row["action_or_method"] == "POST":
                result.requests.append(row)
        elif stamp > start:
            events.append((stamp, path, row))

    # 认证端口和网站端口可能不同，网站内的会话和服务端口必须一致。
    sessions = {(r["session_id"], r["dest_port"]) for r in result.requests if _known_web_session(r)}
    services = {r["dest_port"] for r in result.requests}
    # 同账号在登录服务上有下载响应，但会话无法核对时，只保留待查编号，不推定下载者。
    for stamp, path, row in events:
        if not export_path(path) or (services and row["dest_port"] not in services):
            continue
        if not _known_web_session(row) or (not sessions and not _known_web_session(login)):
            result.unbound_exports.append(row)
    if sessions:
        if len(sessions) != 1 or len(services) != 1:
            return result
        session, port = sessions.pop()
        if _known_web_session(login) and login["session_id"] != session:
            return result
    elif _known_web_session(login):
        session = login["session_id"]
        ports = {r["dest_port"] for _, _, r in events if r.get("session_id") == session}
        if len(ports) != 1 or (services and services != ports):
            return result
        port = ports.pop()
    else:
        return result
    related = [(stamp, path, r) for stamp, path, r in events
               if (r.get("session_id"), r["dest_port"]) == (session, port)]
    logout = min((stamp for stamp, path, _ in related
                  if re.search(r"/(?:logout|sign[_-]?out)(?:\.\w+)?/?$", path)), default=None)
    for stamp, path, row in related:
        if logout and stamp >= logout:
            continue
        if export_path(path):
            result.exports.append(row)
        elif row["action_or_method"] == "GET":
            result.reads.append(row)
    return result


def detect_session_reuse(logs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """同一服务、账号和会话在两个来源先后出现。仅在脚本提交与页面访问也匹配时关联到 XSS。"""
    groups = defaultdict(list)
    submissions = defaultdict(dict)
    for row in logs:
        if not (origin := _response_origin(row)) or not (stamp := parse_ts(row.get("timestamp"))):
            continue
        if row["action_or_method"] in {"POST", "PUT", "PATCH"}:
            path = (row.get("uri_or_target") or "").partition("?")[0]
            submissions[origin, path][row["log_id"]] = row
        if _known_web_session(row):
            groups[_web_subject(row)].append((stamp, row, origin))

    findings = []
    for subject, events in groups.items():
        events.sort(key=lambda item: (item[0], item[1]["log_id"]))
        original = events[0][2]
        change = next((i for i, (_, _, visitor) in enumerate(events) if visitor != original), None)
        if change is None:
            continue
        first, new, reused = events[change]
        # 同一秒的两次请求不能推导先后。第三个来源或切回原来源时结束本次观察。
        if first == events[change - 1][0]:
            continue
        prior = [r for t, r, _ in events[:change] if first - t <= _FOLLOWUP_WINDOW]
        if not prior:
            continue
        following = []
        for stamp, row, visitor in events[change:]:
            if visitor != reused or stamp - events[change - 1][0] > _FOLLOWUP_WINDOW:
                break
            following.append(row)
        finding = {"session_id": subject[-1], "original_src": original[0], "reused_src": reused[0],
                   "logs": following, "pivot_logs": prior,
                   "external_reuse": is_external_ip(reused[0]) and not is_external_ip(original[0])}
        # 受影响用户可能在换源前还打开过别的页面，从近到远核对实际访问过的路径。
        for pivot in reversed(prior):
            path = (pivot.get("uri_or_target") or "").partition("?")[0]
            candidates = submissions.get((reused, path))
            if not candidates or pivot["action_or_method"] != "GET":
                continue
            batch = {"pivot_id": pivot["log_id"], "src_ip": new["src_ip"]}
            records = {**candidates, pivot["log_id"]: pivot}
            viewed = parse_ts(pivot["timestamp"])
            if first - viewed > _FOLLOWUP_WINDOW:
                break
            if script := script_before_view(records, batch):
                finding.update(script_id=script, view_id=pivot["log_id"])
                finding["logs"] = [r for r in following if parse_ts(r["timestamp"]) - viewed <= _FOLLOWUP_WINDOW]
                break
        findings.append(finding)
    return findings


def detect_parameter_enumeration(logs: list[dict[str, Any]], *, sessions=None) -> list[dict[str, Any]]:
    """复用采集端的对象去重规则，向研判层返回计数依据和对应日志。"""
    if __package__ == "src.ai_engine":
        from src.web_signals import object_evidence, object_windows
    else:
        from web_signals import object_evidence, object_windows

    indexed = {row["log_id"]: row for row in logs if row.get("log_id")}
    hits = object_windows((parse_ts(row.get("timestamp")), row) for row in indexed.values())
    covered = {key: hit for hit in hits.values() for key in hit["log_ids"]}
    # 会话在另一来源出现后，单独记录短时间内访问的多个对象，供人工核对归属。
    # 此处按原会话的账号、来源和时间核对，连接标识和不同用户不能补作同一会话。
    for session in sessions if sessions is not None else detect_session_reuse(logs):
        linked = ((parse_ts(r["timestamp"]), r) for r in session["logs"])
        for item in object_windows(linked, threshold=3).values():
            existing = next((covered[k] for k in item["log_ids"] if k in covered), None)
            if existing:
                item = existing
            else:
                hits[item["log_ids"][-1]] = item
            item["pivot_id"] = session.get("view_id") or session["pivot_logs"][-1]["log_id"]
            if session.get("script_id"):
                item["script_id"] = session["script_id"]
    return [{**item, "logs": [indexed[key] for key in object_evidence(item)]}
            for item in hits.values()]


def web_followups(logs, kinds, sessions):
    """只输出关联编号和响应大小。脚本投递、会话换源、后续导出都需要独立的访问记录。"""
    changes = []
    reuses = set()
    for session in sessions:
        script = session.get("script_id")
        if not script or "XSS" not in kinds.get(script, ()):
            continue
        ids = [r["log_id"] for r in session["logs"]]
        changes.append({"script_id": script, "view_id": session["view_id"], "reuse_ids": ids})
        reuses.add(ids[0])

    # 只关联成功响应之后同一主体的独立大文件请求。缺少账号或会话时，最多说明同一来源的时间顺序。
    exports = []
    latest = {}
    events = [(stamp, r, origin) for r in logs
              if (origin := _response_origin(r)) and (stamp := parse_ts(r.get("timestamp")))]
    for stamp, row, origin in sorted(events, key=lambda pair: (pair[0], pair[1]["log_id"])):
        key = row["log_id"]
        subject = (origin, *_web_subject(row))
        if key in reuses or {"SQL_Injection", "Path_Traversal_Privilege", "Malicious_Upload"}.intersection(
            kinds.get(key, ())
        ):
            latest[subject] = stamp, key
            continue
        if subject not in latest or row["action_or_method"] not in {"GET", "POST"}:
            continue
        when, request = latest[subject]
        size = row.get("bytes_out")
        if (not timedelta() < stamp - when <= _FOLLOWUP_WINDOW or row["status_code"] not in {200, 206}
                or not isinstance(size, int) or size < 50_000
                or not export_path(row.get("uri_or_target"))):
            continue
        # subject 已核对资产、服务、账号和会话。只有端口和身份均明确的关联可用作时长依据。
        port = row.get("dest_port")
        exports.append({"request_id": request, "export_id": key, "bytes_out": size,
                        "same_session": type(port) is int and 1 <= port <= 65535 and _known_web_session(row)})
    return {"sessions": changes, "exports": exports}


def window_matches(window: dict[str, Any], timestamp: Any) -> bool:
    """日志时间是否落在单个维护窗口内（配置时区固定为 UTC+8）。"""
    moment = parse_ts(timestamp)
    if moment is None:
        return False
    local = moment.astimezone(timezone(timedelta(hours=8)))
    weekday = local.strftime("%a").lower()[:3]
    days = [str(day).lower()[:3] for day in (window.get("days") or window.get("weekdays") or [])]
    if days and weekday not in days:
        return False
    try:
        start_h, start_m = (int(part) for part in str(window.get("start", "00:00")).split(":"))
        end_h, end_m = (int(part) for part in str(window.get("end", "00:00")).split(":"))
    except ValueError:
        return False
    start = local.replace(hour=start_h, minute=start_m, second=0, microsecond=0)
    end = local.replace(hour=end_h, minute=end_m, second=0, microsecond=0)
    if end <= start:
        end += timedelta(days=1)
    return start <= local <= end
