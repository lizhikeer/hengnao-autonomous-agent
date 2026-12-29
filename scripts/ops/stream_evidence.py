"""巡检证据检查。聚合 DNS 异常，区分请求特征和已证实的攻击，阻止缺乏依据的干预。"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import OrderedDict, defaultdict
from dataclasses import replace
from datetime import timedelta
from ipaddress import ip_address, ip_network
from itertools import pairwise
from urllib.parse import unquote

from src.ai_engine.behavior_rules import (
    assess_authentication,
    assess_outbound,
    authentication_trails,
    detect_parameter_enumeration,
    detect_session_reuse,
    dns_channels,
    dns_resolver,
    network_probes,
    outbound_peer,
    parse_ts,
    retry_activity,
    ssh_origin,
    unsupported_multi_user_failures,
    web_followups,
)
from src.operations import web_evidence
from src.web_signals import (
    audit_fact,
    blocked_object_attempts,
    export_path,
    path_revisits,
    probe_subject,
    probe_windows,
    same_web_client,
    upload_key,
    upload_links,
    upload_pairs,
    upload_subject_gap,
    web_origin,
    web_probe_context,
)

WEB_TYPES = {"SQL_Injection", "XSS", "Path_Traversal_Privilege", "Malicious_Upload"}
_supports_request = web_evidence.supports_request


AUDIT_PROMPT = (
    "核对本案 nginx_access 的 object_audit_v1 应用审计。permission 是授权决定，outcome 是执行结果，"
    "ownership 是对象归属。授权拒绝却执行完成时按 Path_Traversal_Privilege 调查，"
    "明确允许访问他人对象可属授权委托。已拦截与已执行分开判断。"
    "单独评估对象越权时，拒绝后仍执行为 HIGH，仅有应用已拦截的连续越权尝试为 MEDIUM。"
    "只引用应用授权回执时，recommended_action 必须填 none。回执不授予地址限速或封禁权限。"
    "按请求号追查账号和事务，已读取时核查数据暴露范围，已写入时核查是否需要回滚。"
)


def is_audit_exercise(row):
    return bool(audit_fact(row) and json.loads(row["payload_summary"])["object_audit_v1"].get("exercise"))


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
    by_id = {r["log_id"]: r for r in batch}
    probes = {}
    for probe in network_probes(batch):
        finished = max(by_id[key]["timestamp"] for key in probe["related_event_ids"])
        for key in probe["related_event_ids"]:
            probes[key] = finished
    signals = {}
    accounts = defaultdict(dict)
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
        stamp = row["timestamp"]
        signal = signals.setdefault((kind, key), {"kind": kind, "endpoint": key, "time": stamp})
        signal["time"] = min(stamp, signal["time"])
        if kind == "probe":
            signal["completed"] = min(probes[row["log_id"]], signal.get("completed", probes[row["log_id"]]))
        elif row.get("user"):
            # 仅存账号去重数量，界面关联不传递账号名或另一案件的证据。
            user = row["user"]
            accounts[key][user] = min(stamp, accounts[key].get(user, stamp))
    for key, users in accounts.items():
        signal = signals["login_failure", key]
        start = parse_ts(signal["time"])
        signal["accounts_in_five_minutes"] = sum(
            timedelta() <= parse_ts(stamp) - start <= timedelta(minutes=5) for stamp in users.values()
        )
    return list(signals.values())


def _dns_trigger(group, rows):
    """告警最多引用 100 条。超限时成对保留查询和连接，再从实际保留的编号重算统计。"""
    queries, flows = group["query_ids"], group["flow_ids"]
    if len(queries) + len(flows) <= 100:
        return group
    selected = set(flows[-36:])
    selected.update(p["query_id"] for p in group["session_pairs"] if p["flow_id"] in selected)
    selected.update(queries[:1])
    for key in reversed(queries):
        if len(selected) >= 100:
            break
        selected.add(key)
    kept = [r for r in rows if r.get("log_id") in selected]
    return next(iter(dns_channels(kept, context=rows)), None)


def dns_leads(rows):
    """同一主机向同一解析器反复查询一个域下的大量不同 TXT 名称，仅触发调查。"""
    windows = defaultdict(OrderedDict)
    channels = {}
    for group in dns_channels(rows):
        selected = _dns_trigger(group, rows)
        if selected:
            channels.update((key, selected) for key in selected["query_ids"])
    clues = {}
    events = [(stamp, r) for r in rows if r.get("log_source") == "zeek_dns"
              and (stamp := parse_ts(r.get("timestamp"))) and r.get("log_id")]
    for stamp, row in sorted(events, key=lambda item: (item[0], item[1]["log_id"])):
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
        # 旧采集数据仍可提示查询突增。缺少摘要的公网网段只留线索，不得升级为同一解析器的周期通信。
        resolver = dns_resolver(row)
        scope = row.get("asset_id"), row["src_ip"], row["dest_ip"], suffix, row.get("capture_id") or "", resolver
        # 一组查询与连接已经相互佐证时直接触发，不再要求六次查询都落在五分钟内。
        # 同一轮保留一个调查入口，后续达标的连接证据优先于较早的纯查询线索。
        group = channels.get(row["log_id"])
        if scope in clues and (not group or clues[scope]["dns_statistics"]):
            continue
        recent = windows[scope]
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
        if crossed or group:
            ids = [key for _, key in recent.values()]
            stats = None
            if group:
                # 告警只送编号和计数。保留原始查询用于本地审计，连接与查询按各自类型计数。
                ids = group["query_ids"] + group["flow_ids"]
                stats = {k: group[k] for k in ("distinct", "connections", "interval")}
            clues[scope] = {
                "src_ip": row["src_ip"], "attack_type": "DNS_Query_Burst",
                "related_event_ids": ids, "dns_statistics": stats,
                "dns_matches": len(group["session_pairs"]) if group else 0,
                "rule_hits": ["同一解析器出现多个不同长标签的 TXT 查询" if resolver is not None
                              else "同网段出现多个不同长标签的 TXT 查询，解析器归属待核实"], "risk_level": "medium",
            }
    yield from clues.values()


def dns_query_prefixes(seed, rows):
    """找出可以沿用首查的纯 TXT 查询前缀。新通道、突增或连接佐证仍立即调查。"""
    ids = set(seed["evidence_log_ids"])
    if (not 4 <= len(ids) <= 100 or len(ids) != len(seed["evidence_log_ids"])
            or any(seed.get(k) for k in ("profile_deviations", "related_asset_count", "network_support", "patrol"))):
        return ()
    selected = [r for r in rows if r["log_id"] in ids]
    if len(selected) != len(ids) or {r["log_id"] for r in selected} != ids:
        return ()
    scopes, points, sessions = set(), [], set()
    for row in selected:
        if (row.get("log_source") != "zeek_dns" or row.get("dest_port") != 53 or not row.get("dest_ip")
                or row.get("src_ip") != seed["src_ip"] or row.get("asset_id") != seed["asset_id"]
                or type(row.get("bytes_out")) is not int or not 0 < row["bytes_out"] <= 512):
            return ()
        resolver = dns_resolver(row)
        stamp = parse_ts(row.get("timestamp"))
        fields = [item.partition("=") for item in (row.get("payload_summary") or "").split(";")]
        values = {k: v for k, _, v in fields}
        label, _, suffix = values.get("query", "").lower().rstrip(".").partition(".")
        if (resolver is None or not stamp or len(fields) != len(values)
                or values.get("qtype") not in {"TXT", "16"} or values.get("rcode") not in {None, "NOERROR", "0"}
                or not re.fullmatch("[a-z0-9-]{12,63}", label) or len(set(label)) < 7
                or label.startswith("xn--") or (suffix and "." not in suffix)):
            return ()
        scopes.add((row["dest_ip"], resolver, row.get("capture_id") or "", suffix, values.get("rcode")))
        points.append((stamp, row["log_id"]))
        if row.get("session_id"):
            sessions.add(row["session_id"])
    if len(scopes) != 1 or any(
        r.get("log_source") == "zeek_conn" and r.get("session_id") in sessions for r in rows
    ):
        return ()
    points.sort()
    gaps = [(b[0] - a[0]).total_seconds() for a, b in pairwise(points)]
    if min(gaps) < 30 or max(gaps) > min(gaps) * 1.25:
        return ()
    # 跨过 TXT 突增阈值必须保留新调查。最多合并三条后续查询、五分钟，不能逐次滚动续期。
    required = {key for clue in dns_leads(selected) for key in clue["related_event_ids"]}
    prefixes = []
    for n in range(max(3, len(points) - 3), len(points)):
        prefix = {key for _, key in points[:n]}
        if required <= prefix and points[-1][0] - points[n - 1][0] <= timedelta(minutes=5):
            prefixes.append(prefix)
    return prefixes


def review_dns(seed, verdict, local, evidence):
    """仅用两次独立查询的共同引用重建 DNS 周期。对端或触发来源无法核实时不合并。"""
    if (not local or local.get("verified") is not True or not local.get("case_id")
            or local["case_id"] == seed["case_id"] or verdict.get("case_id") != seed["case_id"]
            or local.get("diagnosis") != "C2_Exfiltration" or local.get("recommendation") != "none"
            or local.get("failures") or local.get("evidence_gap") or local.get("retrieval") != "ok"
            or verdict.get("attack_type") not in {"none", "insufficient_evidence", "C2_Exfiltration"}
            or verdict.get("victim_asset") != seed["asset_id"] or not local.get("dns_peer")):
        return None
    common = set(local.get("evidence_log_ids") or ()) & set(verdict["evidence_log_ids"])
    triggers = set(seed["evidence_log_ids"])
    rows = [r for r in evidence if r["log_id"] in common and r.get("asset_id") == seed["asset_id"]
            and r.get("src_ip") == seed["src_ip"] and r.get("dest_ip") == local["dns_peer"]]
    if len({r["log_id"] for r in rows}) != len(rows):
        return None
    matches = [g for g in dns_channels(rows, context=evidence) if triggers.intersection(g["query_ids"])]
    if len(matches) != 1:
        return None
    group = matches[0]
    return {
        "distinct": group["distinct"], "connections": group["connections"], "interval": group["interval"],
        "session_pairs": group["session_pairs"],
        "common_ids": sorted(set(group["query_ids"] + group["flow_ids"])),
        "model_peer_match": verdict.get("attacker_ip") == group["dest_ip"],
    }


def local_dns_alert(seed, verdict, local, signal, rows, registry):
    """对端有争议时，单独核验本地周期通信。signal 已由 current_alert 校验案件和日志快照。"""
    kind = "C2_Exfiltration"
    if (not signal or signal.get("diagnosis") != kind or not local or not local.get("dns_peer")
            or local.get("recommendation") != "none" or registry.get(seed["asset_id"]) != seed["src_ip"]
            or verdict.get("case_id") != seed["case_id"] or verdict.get("victim_asset") != seed["asset_id"]
            or verdict.get("attack_type") != kind or verdict.get("is_malicious") is not True
            or verdict.get("recommended_action") != "none"):
        return None
    # 本地已登记的查询和连接必须独立构成一个完整周期。其他记录只用于排除会话冲突。
    proof = set(signal["log_ids"])
    selected = [r for r in rows if r["log_id"] in proof]
    if (len(selected) != len(proof) or any(
            r.get("asset_id") != seed["asset_id"] or r.get("src_ip") != seed["src_ip"] for r in selected)):
        return None
    groups = dns_channels(selected, context=rows)
    if len(groups) != 1:
        return None
    group = groups[0]
    queries, flows = set(group["query_ids"]), set(group["flow_ids"])
    cited = set(verdict["evidence_log_ids"])
    if (group["dest_ip"] != local["dns_peer"] or queries | flows != proof
            or not queries.intersection(seed["evidence_log_ids"]) or not queries <= cited or flows <= cited):
        return None
    return {"common_ids": sorted(proof & cited), "local_flow_ids": sorted(flows - cited)}


def _login_path(row):
    """401 也可能是业务接口的会话过期。只用明确的登录提交补齐失败序列。"""
    if (row.get("log_source") != "nginx_access" or row.get("action_or_method") != "POST"
            or row.get("status_code") != 401):
        return None
    path = (row.get("uri_or_target") or "").partition("?")[0].partition("#")[0]
    if re.search(r"/(?:login|logon|sign[_-]?in)(?:\.\w+)?/?$", path, re.IGNORECASE):
        return path
    return None


def web_login_window(rows, triggers):
    """仅有网站日志时，回查触发时刻前五分钟同一登录接口、同一账号的连续失败。"""
    groups = defaultdict(list)
    anchors = set(triggers)
    for r in rows:
        path = _login_path(r)
        account = str(r.get("user") or "").strip()
        stamp = parse_ts(r.get("timestamp"))
        if (not path or not stamp or not r.get("log_id") or account.lower() in {"", "-", "unknown"}
                or not r.get("asset_id") or not r.get("src_ip") or not r.get("dest_ip") or not r.get("dest_port")
                or web_evidence.protected_source(r["src_ip"])):
            continue
        key = (r["asset_id"], r["src_ip"], r["dest_ip"], r["dest_port"], path, account, r.get("session_id") or "")
        groups[key].append((stamp, r))
    matches = []
    for entries in groups.values():
        end = max((stamp for stamp, r in entries if r["log_id"] in anchors), default=None)
        if not end:
            continue
        active = [r for stamp, r in entries if timedelta() <= end - stamp <= timedelta(minutes=5)]
        if len(active) < 5 or len({r["log_id"] for r in active}) != len(active):
            continue
        if len({parse_ts(r["timestamp"]).replace(microsecond=0) for r in active}) < 3:
            continue
        result = assess_authentication(active)
        if result.brute_force and set(result.evidence_ids) == {r["log_id"] for r in active}:
            matches.append(set(result.evidence_ids))
    return matches[0] if len(matches) == 1 else set()


def authentication_evidence(rows, triggers):
    """用认证事件定位失败窗口，保留同一时刻同一接口的提交及后续登录回执。"""
    auth = [r for r in rows if r["log_source"] == "auth_log"]
    assessment = assess_authentication(auth)
    confirmed = set(assessment.evidence_ids)
    if not confirmed.intersection(triggers):
        return set() if auth else web_login_window(rows, triggers)
    confirmed.update(r["log_id"] for r in assessment.success_logs)

    posts = web_evidence.login_posts(rows)
    paired = {post["log_id"] for key, post in posts.items() if key in confirmed}
    if not paired and not assessment.success_logs:
        confirmed.update(separate_login_posts(rows, confirmed, triggers))
    return confirmed | paired


def separate_login_posts(rows, confirmed, triggers):
    """两个服务各自达到多账号阈值时补全本站引用。不得拿另一台主机的失败数给本站凑数。"""
    auth = [r for r in rows if r["log_id"] in confirmed and r.get("log_source") == "auth_log"
            and r.get("action_or_method") == "login_failure"]
    if (len(auth) < 5 or len({r.get("user") for r in auth}) < 5
            or len({(r.get("asset_id"), r.get("src_ip"), r.get("dest_ip"), r.get("dest_port")) for r in auth}) != 1
            or not auth[0].get("dest_ip") or not auth[0].get("dest_port")
            or web_evidence.protected_source(auth[0].get("src_ip"))):
        return set()
    subjects = {(r.get("user"), parse_ts(r["timestamp"])) for r in auth}
    web = [r for r in rows if _login_path(r) and r.get("asset_id") == auth[0].get("asset_id")
           and r.get("src_ip") == auth[0].get("src_ip") and r.get("dest_ip") != auth[0]["dest_ip"]
           and (r.get("user"), parse_ts(r["timestamp"])) in subjects]
    keys = {r["log_id"] for r in web}
    targets = {(r.get("dest_ip"), r.get("dest_port")) for r in web}
    if (len(targets) != 1 or not web[0].get("dest_ip") or not web[0].get("dest_port")
            or not keys.intersection(triggers) or len(web) != len(keys) or len(keys) != len(auth)
            or len(subjects) != len(auth) or subjects != {(r["user"], parse_ts(r["timestamp"])) for r in web}):
        return set()
    end = max(parse_ts(r["timestamp"]) for r in web)
    return keys if _confirmed_login_group(web, targets, end, keys) else set()


def authentication_leads(rows, prior=()):
    """发现跨窗口的多账号失败。只作调查入口，不改变自动限速要求。"""
    current = {r["log_id"] for r in rows}
    groups = defaultdict(dict)
    for row in (*prior, *rows):
        if (row.get("log_source") == "auth_log" and row.get("action_or_method") == "login_failure"
                and row.get("user") and row.get("src_ip") and parse_ts(row.get("timestamp"))):
            origin = ssh_origin(row)
            if origin is not None:
                groups[row["asset_id"], row["src_ip"], origin][row["log_id"]] = row
    for (_, source, origin), group in groups.items():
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
        if origin and len(burst) < 3:
            # 公网 SSH 的通用 IP 计数不可用于调查。单账号阈值按同一代号独立计算。
            active = [r for r in ordered if end - parse_ts(r["timestamp"]) <= timedelta(minutes=5)]
            if len(active) < 5 or len({r["user"] for r in active}) != 1:
                continue
            yield {"src_ip": source, "attack_type": "Multiple_Account_Failures",
                   "related_event_ids": [r["log_id"] for r in active[-32:]],
                   "rule_hits": ["同一来源代号出现单账号连续认证失败"], "risk_level": "medium"}
            continue
        if len(burst) < 3 and len(recent) < 6:
            continue
        selected = burst if len(burst) >= 3 else list(recent.values())
        selected.sort(key=lambda r: parse_ts(r["timestamp"]))
        yield {
            "src_ip": source, "attack_type": "Multiple_Account_Failures",
            "related_event_ids": [r["log_id"] for r in selected[-32:]],
            "rule_hits": ["同一来源在多个账号上认证失败"], "risk_level": "medium",
        }


def web_failure_note(rows, ids):
    """只统计本轮触发请求的应用侧响应。其他路径的成功响应不能佐证这些请求。"""
    selected = set(ids)
    events = [r for r in rows if r.get("log_id") in selected and r.get("log_source") == "nginx_access"]
    subjects = {(r.get("src_ip"), r.get("asset_id")) for r in events}
    if len(subjects) != 1:
        return ""
    signals = {r["log_id"]: r.get("status_code") for r in events
               if any(_supports_request(r, kind) for kind in WEB_TYPES)}
    if not signals or any(type(status) is not int or not 400 <= status < 600 for status in signals.values()):
        return ""
    errors = sum(status >= 500 for status in signals.values())
    if not errors:
        return ""
    return (
        f"本次触发的可疑网站请求中，{errors}条返回5xx，{len(signals)-errors}条返回4xx。"
        "请查询原始请求及对应错误，核对应用或数据库是否实际执行、是否存在同会话后续影响。"
        "其他接口的响应和无关联外连不能证明利用成功。仅有错误响应、缺少独立旁证时，"
        "保留尝试记录，结论填 insufficient_evidence，建议 none，转人工核查。"
    )


def _scan_refs(direct):
    probes = probe_windows(
        (parse_ts(r["timestamp"]), r["asset_id"], probe_subject(r), r.get("uri_or_target") or "", r["log_id"])
        for r in direct if r["log_source"] in {"nginx_access", "zeek_http"}
        and r.get("status_code") in {403, 404} and parse_ts(r.get("timestamp"))
    )
    ids = {key for group in probes.values() for key in group}
    ids.update(key for item in network_probes(direct) for key in item["related_event_ids"])
    return ids


def _prior_login_groups(prior, targets, earliest):
    """同一登录入口的失败记录分组，供告警提示和事后引用复核分别调用。"""
    groups = defaultdict(list)
    for row in prior:
        service = row.get("dest_ip"), row.get("dest_port")
        if service not in targets or not (path := _login_path(row)):
            continue
        if earliest - parse_ts(row["timestamp"]) <= timedelta(minutes=5):
            groups[service, path].append(row)
    for group in groups.values():
        auth, supported = _auth_support(group)
        failures = [r for r in auth.failure_logs if r["log_id"] in supported]
        if auth.brute_force and len(failures) >= 5 and len({parse_ts(r["timestamp"]) for r in failures}) >= 3:
            yield failures


def independent_login_failures(seed, verdict, signal, rows):
    """恒脑只引认证失败时，核对本地已登记的网站登录失败能否独立成案。两个服务的次数分别统计。"""
    if (not signal or signal["diagnosis"] != "Brute_Force" or verdict["attack_type"] != "Brute_Force"
            or seed["src_ip"] != verdict["attacker_ip"] or seed["asset_id"] != verdict["victim_asset"]
            or seed.get("network_support") or seed.get("profile_only")):
        return []
    keys = set(signal["log_ids"]).intersection(seed["evidence_log_ids"])
    cited = set(verdict["evidence_log_ids"])
    direct = [r for r in rows if r.get("log_id") in keys and r.get("asset_id") == seed["asset_id"]
              and r.get("src_ip") == seed["src_ip"]]
    auth = [r for r in direct if r["log_id"] in cited and r["log_source"] == "auth_log"
            and r.get("action_or_method") == "login_failure"]
    web = [r for r in direct if r["log_id"] not in cited and r["log_source"] == "nginx_access"]
    origins = {web_origin(r) for r in direct}
    if (len(auth) < 5 or len(web) < 5 or len({r["log_id"] for r in direct}) != len(direct)
            or any(not r.get("dest_ip") or not r.get("dest_port") or not parse_ts(r.get("timestamp")) for r in direct)
            or None in origins or len(origins) != 1
            or len({(r["dest_ip"], r["dest_port"]) for r in auth}) != 1):
        return []
    # 即使同秒出现，也不推断跨端口的登录是同一笔。只保留两边都重复出现的账号和时段线索。
    failures = set(assess_authentication(auth).evidence_ids)
    subjects = {(r.get("user"), parse_ts(r["timestamp"])) for r in auth if r["log_id"] in failures}
    matching = [r for r in web if (r.get("user"), parse_ts(r["timestamp"])) in subjects]
    services = {(r["dest_ip"], r["dest_port"]) for r in matching}
    if len(services) != 1 or len({r.get("user") for r in matching}) < 3:
        return []
    ids = [r["log_id"] for r in matching]
    end = max(parse_ts(r["timestamp"]) for r in matching)
    return sorted(ids) if _confirmed_login_group(matching, services, end, ids) else []


def shared_login_sequence(seed, verdict, signal, rows, registry):
    """平台漏引部分认证失败时，以本地独立回执计数。连接只核对端点和时刻，不推断凭据泄露。"""
    source, asset = seed["src_ip"], seed["asset_id"]
    host = registry.get(asset)
    if (not signal or signal["diagnosis"] != "Brute_Force" or verdict["attack_type"] != "Brute_Force"
            or verdict["is_malicious"] is not True or source != verdict["attacker_ip"] or asset != verdict["victim_asset"]
            or seed.get("network_support") or seed.get("profile_only") or seed.get("related_asset_count")
            or not host or host == source or web_evidence.protected_source(source)):
        return []
    ids, cited = set(signal["log_ids"]), set(verdict["evidence_log_ids"])
    if (not ids <= set(seed["evidence_log_ids"]) or ids <= cited or len(ids) != len(signal["log_ids"])
            or len(cited) != len(verdict["evidence_log_ids"])):
        return []
    lower, upper = (parse_ts(seed.get(k)) for k in ("time_start", "time_end"))
    if not lower or not upper:
        return []
    scoped = [r for r in rows if r.get("asset_id") == asset and r.get("src_ip") == source
              and (r.get("dest_ip") == host or (r.get("log_source") == "auth_log" and r.get("dest_ip") == asset))
              and (t := parse_ts(r.get("timestamp"))) and lower <= t < upper]
    facts = sorted((r for r in scoped if r.get("log_id") in ids), key=lambda r: parse_ts(r["timestamp"]))
    if (len(scoped) != len({r.get("log_id") for r in scoped}) or len(facts) < 6 or len(facts) != len(ids)
            or any(r["log_source"] != "auth_log" or not r.get("uri_or_target")
                   or str(r.get("user") or "").strip().lower() in {"", "-", "unknown", "null"}
                   or type(r.get("dest_port")) is not int or not 1 <= r["dest_port"] <= 65535 for r in facts)
            or len({(r["dest_port"], r.get("uri_or_target")) for r in facts}) != 1):
        return []
    failed, success = facts[:-1], facts[-1]
    first, last = (parse_ts(r["timestamp"]) for r in (failed[0], success))
    users = {r["user"] for r in failed}
    if (any(r.get("action_or_method") != "login_failure" for r in failed)
            or success.get("action_or_method") != "login_success" or success["user"] not in users
            or len(users) < 3 or len({parse_ts(r["timestamp"]).replace(microsecond=0) for r in failed}) < 5
            or not first < parse_ts(failed[-1]["timestamp"]) < last or last - first > timedelta(minutes=5)
            or not {failed[0]["log_id"], success["log_id"]} <= cited):
        return []
    # 窗口内的其他尝试和未引用的重复连接都可能打断配对。禁止一条连接为多次失败背书。
    flows = defaultdict(list)
    for row in scoped:
        if row.get("dest_port") != success["dest_port"]:
            continue
        if row["log_source"] == "zeek_conn" and str(row.get("action_or_method")).upper() == "TCP":
            flows[row.get("src_port")].append((parse_ts(row["timestamp"]), row["log_id"]))
        if (row["log_source"] == "auth_log" and row.get("action_or_method") in {"login_failure", "login_success"}
                and first <= parse_ts(row["timestamp"]) <= last and row["log_id"] not in ids):
            return []
    used = set()
    for row in failed:
        port = row.get("src_port")
        if type(port) is not int or not 1 <= port <= 65535:
            return []
        stamp = parse_ts(row["timestamp"])
        hits = [k for t, k in flows[port] if timedelta() <= stamp - t <= timedelta(seconds=10)]
        if len(hits) != 1 or hits[0] in used or hits[0] not in cited:
            return []
        used.add(hits[0])
    auth = assess_authentication(facts)
    if not auth.brute_force or not {r["log_id"] for r in failed} <= set(auth.evidence_ids):
        return []
    return [r["log_id"] for r in failed if r["log_id"] not in cited]


def _prior_login_note(prior, targets, earliest):
    failures = next(_prior_login_groups(prior, targets, earliest), None)
    if not failures:
        return ""
    return (
        f"异常输入出现前，同一来源对同一登录入口提交了{len(failures)}次认证请求，均返回401。"
        "核对账号、频次及后续登录结果。判为口令猜测时，在 evidence_log_ids 逐条列出至少5次失败的编号。"
        "登录失败与路径探测分别计证，按时间顺序报告已核实的阶段。"
    )


def _outbound_proofs(rows):
    """初筛和复核共用行为证据，取构成序列的日志，排除同一对端的其他流量。"""
    for group in assess_outbound(rows):
        if not group.corroborated:
            continue
        for name in ("web_exchange", "transfer"):
            facts = group.signals.get(name)
            if facts:
                ids = [*facts.get("reads", []), *facts["connections"], facts.get("post") or facts["transfer"]]
                yield group.dest_ip, name, facts, ids


def outbound_lead(asset, records, registry):
    """将周期通信及其后续提交一同交给调查器。多条并行序列不拼成一次提交。"""
    host = registry.get(asset)
    if not host or list(registry.values()).count(host) != 1:
        return None
    rows = [r for r in records if r.get("asset_id") == asset and r.get("src_ip") == host
            and r.get("log_source") in {"zeek_http", "zeek_conn"}]
    if not rows or len({r.get("log_id") for r in rows}) != len(rows):
        return None
    matches = list(_outbound_proofs(rows))
    if len(matches) != 1:
        return None
    peer, _, _, ids = matches[0]
    if peer in registry.values() or len(ids) > 100 or len(set(ids)) != len(ids):
        return None
    return {"attack_type": "Suspicious_Outbound", "src_ip": host, "risk_level": "medium",
            "related_event_ids": ids, "rule_hits": ["周期外连后出现提交或发送量突增"]}


def outbound_sequence(seed, records):
    """按本案来源和窗口重建外连顺序。多组同时触发时不选取其中一组代表整案。"""
    host = seed["src_ip"]
    start, end = (parse_ts(seed[k]) for k in ("time_start", "time_end"))
    triggers = set(seed["evidence_log_ids"])
    rows = [r for r in records if r["asset_id"] == seed["asset_id"] and r.get("src_ip") == host
            and (not seed.get("dest_ip") or r.get("dest_ip") == seed["dest_ip"])
            and (stamp := parse_ts(r["timestamp"])) and start <= stamp < end]
    if len(rows) != len({r["log_id"] for r in rows}):
        return None
    matches = [(peer, name, facts) for peer, name, facts, ids in _outbound_proofs(rows)
               if triggers.intersection(ids)]
    return matches[0] if len(matches) == 1 else None


def shared_outbound(seed, verdict, signal, rows, registry):
    """引用不完整或恶意标记矛盾时独立核对外连活动，不推断传输内容。"""
    kind = "C2_Exfiltration"
    host = registry.get(seed["asset_id"])
    if (not signal or signal["diagnosis"] != kind or verdict["attack_type"] != kind
            or type(verdict["is_malicious"]) is not bool or verdict["recommended_action"] != "none"
            or verdict["requires_human_approval"] is not True or verdict["victim_asset"] != seed["asset_id"]
            or not host or host != seed["src_ip"] or seed.get("network_support") or seed.get("profile_only")
            or seed.get("related_asset_count")):
        return []
    match = outbound_sequence(seed, rows)
    if not match:
        return []
    peer, name, facts = match
    if peer != verdict["attacker_ip"] or peer in registry.values() or facts != signal.get(name):
        return []
    address = ip_address(peer)
    subnet = ip_network((address, 24 if address.version == 4 else 64), strict=False)
    excluded = {s.strip() for s in os.getenv("SECLOG_SHARED_SOURCES", "172.17.0.1").split(",")}
    if address == subnet.network_address or peer in excluded or host in excluded:
        return []
    # 两边都要指向先前的通信和最后的提交或传输。独立复核可补齐中间的周期记录。
    cited = set(verdict["evidence_log_ids"])
    reads, flows = set(facts.get("reads", [])), set(facts["connections"])
    last = facts.get("post") or facts.get("transfer")
    proof = reads | flows | {last}
    shared = proof & cited
    # 恒脑同时报告攻击类型和非恶意标记时，只有完整引用同一链路才能保留本地告警。
    if not verdict["is_malicious"] and shared != proof:
        return []
    # 本地独立查回整组触发记录，恒脑查回全部周期读取、最后提交以及长连接中的一条。
    # 仅当两份证据恰好相差另一条触发连接时，保留本地告警。不能将这条连接算作恒脑引用。
    triggers = set(seed["evidence_log_ids"])
    local = set(signal["log_ids"])
    single_gap = (
        name == "web_exchange" and len(flows) == 2 and len(flows & shared) == 1
        and reads <= shared and proof <= triggers and local - cited == flows - shared and cited < local
    )
    if (not proof <= local or len(cited) != len(verdict["evidence_log_ids"])
            or last not in shared or not shared.intersection(triggers)
            or (len(shared & flows) < 2 and not single_gap) or (reads and len(shared & reads) < 2)):
        return []
    # 同机其他对端的背景流量不参与计证。涉及另一个触发点或独立异常时保留争议。
    refs = [r for r in rows if r["log_id"] in cited]
    if (len(refs) != len(cited) or {r["log_id"] for r in refs} != cited
            or any(r.get("src_ip") != host or r.get("asset_id") != seed["asset_id"]
                   or r.get("log_source") not in {"zeek_http", "zeek_conn"} for r in refs)):
        return []
    others = [r for r in refs if r.get("dest_ip") != peer]
    if (any(r["log_id"] in seed["evidence_log_ids"] for r in others)
            or any(g.corroborated for g in assess_outbound(others))):
        return []
    group = [r for r in refs if r.get("dest_ip") == peer]
    if (len({r.get("dest_port") for r in group}) != 1
            or not {r["log_id"] for r in group} <= set(signal["log_ids"])):
        return []
    return sorted(shared)


def outbound_note(seed, records, registry):
    """提示恒脑核对同一对端的通信顺序。只传计数，不传路径、标签、原始地址或未查询编号。"""
    host = registry.get(seed["asset_id"])
    if (not host or host != seed["src_ip"] or seed.get("patrol") or seed.get("network_support")
            or seed.get("profile_only") or seed.get("related_asset_count")):
        return ""
    match = outbound_sequence(seed, records)
    if not match or match[0] in registry.values():
        return ""
    _, kind, facts = match
    if kind == "transfer":
        return (
            f"本案 src_ip 是主动外连的业务主机。采集窗口内同一对端先有 {len(facts['connections'])} 次小流量通信，"
            f"间隔中位数 {facts['interval']:.0f} 秒，随后一条连接外发 {facts['sent']} 字节。"
            "请查询 zeek_conn，按时间引用连接编号，核对发起方字节、授权备份和业务基线。"
            "传输内容与进程仍待核实。"
        )
    return (
        f"本案 src_ip 是主动外连的业务主机。采集窗口内同一对端和端口出现 {len(facts['reads'])} 次同路径小响应 GET，"
        f"间隔中位数 {facts['interval']:.0f} 秒，其间有 {len(facts['connections'])} 条已建立的长连接，随后向另一接口 POST。"
        "用 case_id、src_ip 和给定时段查全来源。按时间将实际查回的周期 GET、同期长连接和最后的 POST "
        "逐条列入 evidence_log_ids。缺少哪类记录就说明缺口。"
        "核对是否为授权监控或备份，区分普通心跳、可疑控制通信与已证实外传。"
        "若多项证据支持可疑控制通信，按 C2_Exfiltration 告警，attacker_ip 填外连对端。"
        "POST 成功不能证明泄露。缺少进程和传输内容时保留待查项，不封禁业务主机。"
    )


def inbound_note(seed, records, registry):
    """仅提示本案采集快照的入站记录数量。查询仍须在服务端核对原始证据和调查范围。"""
    if (seed.get("patrol") or seed.get("subject_only") or seed.get("profile_deviations")
            or seed.get("network_support") or seed.get("related_asset_count") or seed.get("upload_followup")):
        return ""
    host = registry.get(seed["asset_id"])
    if not host or seed["src_ip"] == host:
        return ""
    start, end = (parse_ts(seed[k]) for k in ("time_start", "time_end"))
    if not start or not end or start >= end:
        return ""
    direct = [r for r in records if r.get("asset_id") == seed["asset_id"] and r.get("src_ip") == seed["src_ip"]
              and (stamp := parse_ts(r.get("timestamp"))) and start <= stamp < end]
    keys = set(seed["evidence_log_ids"])
    # 首查默认最多返回 50 条。跨页或混有不同来源时，保留原有补查流程。
    ids = {r["log_id"] for r in direct}
    if not keys or not 1 <= len(direct) <= 50 or len(ids) != len(direct) or not keys <= ids:
        return ""
    # 同网段内多个实际访客不能归为一个人。缺少采集端摘要时也不作完整性提示。
    origins = {web_origin(r) for r in direct}
    if None in origins or len(origins) != 1:
        return ""
    if any(r.get("dest_ip") != host or r.get("capture_id") or audit_fact(r)
           or r.get("log_source") not in {"nginx_access", "zeek_http", "auth_log", "zeek_conn"} for r in direct):
        return ""
    if not any(r["log_id"] in keys and r["log_source"] in {"nginx_access", "zeek_http"} for r in direct):
        return ""
    if any(upload_links(direct)):
        return ""
    return (
        f"采集窗口内该来源有 {len(direct)} 条入站记录，其中 {len(keys)} 条触发调查。"
        "先用本案 case_id、src_ip、time_start、time_end 一次查全来源。"
        "若已覆盖全部触发编号且无截断，直接核对时序、授权和知识依据。"
        "仅在缺证、需要访客对照或有主机外连线索时补查，避免按目的地址重复拉取整批入站记录。"
    )


def session_access(seed, rows):
    """重建脚本提交、另一访客浏览和会话换源后的对象读取。原始记录不进入提示或审核摘要。"""
    if seed.get("network_support") or seed.get("profile_only") or seed.get("patrol"):
        return []
    start, end = (parse_ts(seed.get(k)) for k in ("time_start", "time_end"))
    if not start or not end:
        return []
    scope = [r for r in rows if r.get("asset_id") == seed["asset_id"] and r.get("log_source") == "nginx_access"
             and (stamp := parse_ts(r.get("timestamp"))) and start <= stamp < end]
    index = {r["log_id"]: r for r in scope}
    triggers = set(seed["evidence_log_ids"])
    if (len(index) != len(scope) or not any(
            r["log_id"] in triggers and r.get("src_ip") == seed["src_ip"]
            and r.get("action_or_method") in {"POST", "PUT", "PATCH"} and _supports_request(r, "XSS")
            for r in scope)):
        return []
    # 用完整窗口排除引用之外的会话切换。只接受一个明确的提交、浏览、读取序列。
    sessions = detect_session_reuse(scope)
    batches = [b for b in detect_parameter_enumeration(scope, sessions=sessions)
               if b.get("script_id") in triggers and b["src_ip"] == seed["src_ip"]]
    if len(batches) != 1:
        return []
    batch = batches[0]
    script, view = batch["script_id"], batch["pivot_id"]
    reads = batch["log_ids"]
    if (len(reads) < 3 or not set(reads) <= triggers or batch.get("operation_ids")
            or not _supports_request(index[script], "XSS") or not index[script].get("dest_port")):
        return []
    pivot = index[view]
    visitor, submitter = web_origin(pivot), web_origin(index[script])
    if not visitor or not submitter or visitor == submitter or index[script]["src_ip"] != seed["src_ip"]:
        return []
    # 同一账号、同一会话只能从浏览者切换到提交来源一次，拒绝中途返回或第三个来源。
    subject = ("dest_ip", "dest_port", "user", "session_id")
    first = parse_ts(index[script]["timestamp"])
    last = max(parse_ts(index[k]["timestamp"]) for k in reads)
    if not first < parse_ts(pivot["timestamp"]) < last or last - first > timedelta(minutes=15):
        return []
    relevant = [r for r in scope if all(r.get(k) == pivot.get(k) for k in subject)
                and first <= parse_ts(r["timestamp"]) <= last]
    for row in relevant:
        before = parse_ts(row["timestamp"]) <= parse_ts(pivot["timestamp"])
        if web_origin(row) != (visitor if before else submitter) or audit_fact(row):
            return []
    if not any(s.get("script_id") == script and s.get("view_id") == view
               and set(reads) <= {r["log_id"] for r in s["logs"]} for s in sessions):
        return []
    return [script, view, *sorted(reads, key=lambda k: (parse_ts(index[k]["timestamp"]), k))]


def shared_session_access(seed, verdict, timeline, signal, rows, *, restriction=None):
    """本地复核脚本请求，平台须独立引用浏览和每次读取。只标记疑似越权，等待应用授权审计。"""
    # 证据不足却建议封禁时，保留拒绝原因及原建议。已被策略拦截的动作不影响对会话记录的复核。
    uncertain = (verdict["attack_type"] == "insufficient_evidence" and verdict["is_malicious"] is False
                 and (verdict["recommended_action"] == "none" or restriction == "no_attack_basis"))
    # “证据不足”与恶意标志冲突时，仍逐项核对已查回的会话变化，不采信恶意标志或处置建议。
    contradictory = (verdict["attack_type"] == "insufficient_evidence" and verdict["is_malicious"] is True
                     and verdict["recommended_action"] == "none" and timeline["unsupported"] == ["insufficient_evidence"])
    disputed = verdict["attack_type"] == "Path_Traversal_Privilege_After_XSS" and verdict["is_malicious"] is True
    # 仅处理已完整观察到的两个阶段恰好填反的情况。原始冲突仍保留，不能据此批准处置。
    reversed_order = verdict["attack_type"] == "XSS_After_Path_Traversal_Privilege" and verdict["is_malicious"] is True
    if (not signal or signal["diagnosis"] not in {"XSS", "Path_Traversal_Privilege_After_XSS"}
            or verdict["attacker_ip"] != seed["src_ip"]
            or verdict["victim_asset"] != seed["asset_id"] or verdict["requires_human_approval"] is not True
            or not (uncertain or disputed or reversed_order or contradictory) or timeline["object_audits"]
            or (timeline["unsupported"] and not contradictory)
            or timeline["order_conflict"] != reversed_order or timeline["web_client_conflict"]):
        return []
    stages = timeline["stages"]
    if [(s["kind"], s["observation"]) for s in stages] != [
        ("XSS", "response_only"), ("Path_Traversal_Privilege", "session_object_access"),
    ]:
        return []
    ids = session_access(seed, rows)
    # 同一脱敏网段的两名访客可能同时进入本地取证范围，完整本地告警必须覆盖整段证据。
    required = ids[:1] if signal["diagnosis"] == "XSS" else ids
    if (not ids or not set(required) <= set(signal["log_ids"]) or not set(ids) <= set(verdict["evidence_log_ids"])
            or stages[0]["log_ids"] != ids[:1] or stages[1]["log_ids"] != ids[1:]):
        return []
    return ids


def export_followup(asset, source, host, triggers, rows):
    """找出已触发调查的异常请求之后，首个能按访问来源和服务关联的导出响应。"""
    if not host or host == source or not triggers:
        return None
    web = [r for r in rows if r.get("log_source") == "nginx_access" and r.get("asset_id") == asset
           and r.get("dest_ip") == host and r.get("dest_port") and r.get("log_id")]
    if not any(r.get("src_ip") == source and export_path(r.get("uri_or_target")) for r in web):
        return None
    index = {r["log_id"]: r for r in web}
    if len(index) != len(web):
        return None
    keys = set(triggers)
    kinds = {k: [kind for kind in ("SQL_Injection", "Path_Traversal_Privilege", "XSS")
                 if _supports_request(r, kind)]
             for k, r in index.items() if k in keys and r.get("src_ip") == source and not audit_fact(r)}
    if not any(kinds.values()):
        return None
    links = web_followups(web, kinds, detect_session_reuse(web))
    matches = []
    for link in links["exports"]:
        first, last = (index[link[field]] for field in ("request_id", "export_id"))
        item = {**link, "timestamp": last["timestamp"]}
        if (first.get("src_ip") != source or last.get("src_ip") != source or audit_fact(last)
                or not same_web_client(first, last)):
            continue
        # 脚本提交者与浏览该页的用户分开核对。只有同一会话从提交来源再次出现才关联后续导出。
        changes = [s for s in links["sessions"] if first["log_id"] in s["reuse_ids"]
                   and last["log_id"] in s["reuse_ids"]]
        if len(changes) == 1 and item["same_session"]:
            matches.append({**item, "kind": "XSS", "script_id": changes[0]["script_id"], "view_id": changes[0]["view_id"]})
            continue
        direct = kinds.get(first["log_id"], [])
        if len(direct) == 1 and direct[0] in {"SQL_Injection", "Path_Traversal_Privilege"}:
            # 无账号或会话时只报告先后顺序。客户端标识冲突的匿名请求不可合并。
            if (not item["same_session"] and first.get("user_agent") and last.get("user_agent")
                    and first["user_agent"] != last["user_agent"]):
                continue
            matches.append({**item, "kind": direct[0]})
    if not matches:
        return None
    # 同一会话、同一前序事件、同一导出接口的多次下载共享一次调查，其他接口仍保留独立告警。
    primary = matches[0]
    path = index[primary["export_id"]]["uri_or_target"].partition("?")[0]
    combined = [m["export_id"] for m in matches if m["same_session"] and m["request_id"] == primary["request_id"]
                and index[m["export_id"]]["uri_or_target"].partition("?")[0] == path]
    return {**primary, "context_ids": combined}


def web_stage_note(rows, seed):
    """已有明确请求特征时，单独核查前置探测。仅统计调查窗口内同一资产、来源的失败路径。"""
    start, end = (parse_ts(seed[k]) for k in ("time_start", "time_end"))
    triggers = set(seed["evidence_log_ids"])
    direct = [r for r in rows if r.get("asset_id") == seed["asset_id"] and r.get("src_ip") == seed["src_ip"]
              and (stamp := parse_ts(r.get("timestamp"))) and start <= stamp < end]
    hits = [r for r in direct if r.get("log_id") in triggers
            and r.get("log_source") in {"nginx_access", "zeek_http"} and 200 <= (r.get("status_code") or 0) < 300
            and any(_supports_request(r, kind) for kind in WEB_TYPES)]
    if not hits:
        return ""
    if any(step["followup_id"] in triggers and set(step["probe_ids"]) <= triggers for step in path_revisits(direct)):
        return ("先核对配置文件探测和两个不同目录外目标的失败记录，再引用同一路径的失败与回访编号。"
                "区分多路径探测、目录遍历尝试和文件实际读取。响应码变化需结合文件访问审计或响应内容核实。")
    earliest = min(parse_ts(r["timestamp"]) for r in hits)
    prior = [r for r in direct if parse_ts(r["timestamp"]) < earliest]
    targets = {(r["dest_ip"], r["dest_port"]) for r in hits
               if r.get("dest_ip") and r.get("dest_port") and parse_ts(r["timestamp"]) == earliest}
    login = _prior_login_note(prior, targets, earliest)
    if login and len(targets) == 1 and any(
        not gap and upload["log_id"] in triggers and access["log_id"] in triggers
        and (upload.get("dest_ip"), upload.get("dest_port")) in targets
        and parse_ts(upload["timestamp"]) > earliest
        for upload, access, gap in _checked_upload_links(direct, direct)
    ):
        login += (
            "登录失败后出现上传及同名访问。分别检查上传前的查询参数、上传请求和后续访问，"
            "按时间引用各阶段编号。不同客户端的同源记录只能说明活动顺序，执行结果另查。"
        )
    if not login and not web_evidence.protected_source(seed["src_ip"]):
        pairs = web_evidence.failure_pairs(prior, triggers)
        if pairs and (pairs[0][0]["dest_ip"], pairs[0][0]["dest_port"]) in targets:
            login = (
                f"同一账号有{len(pairs)}组登录提交与认证失败记录，按时间和接口逐对引用，每组只计一次。"
                "登录页返回200时以认证回执为准。请按发生顺序分别报告已核实的阶段。"
            )
    for step in web_probe_context(direct):
        if step["probe_ids"] and step["followup_id"] in triggers:
            return login + (
                f"同一客户端先访问{len(step['context_ids'])}条不同路径，其中敏感配置文件访问失败。"
                "随后已访问的接口出现带异常输入的请求。请先核对这些请求的编号、先后顺序和授权，"
                "再分别判断前置探测与后续请求。客户端标识只作为线索。"
            )
    prior = [r for r in prior if any(same_web_client(r, hit) for hit in hits)]
    paths = {(r["uri_or_target"] or "").partition("?")[0].partition("#")[0] for r in prior
             if r.get("log_source") in {"nginx_access", "zeek_http"} and r.get("status_code") in {403, 404}
             and r.get("uri_or_target")}
    if not paths or _scan_refs(prior):
        return login
    counts = f"首条具有明确输入特征的成功响应前，采集窗口内同来源仅有{len(paths)}条不同路径返回403或404。"
    if login:
        return login + counts + (
            "反复访问同一登录入口的401只计认证失败，页面跳转和正常浏览不计入失败路径。"
            "独立扫描需核实5分钟内至少5个不同路径返回403或404，"
            "或另有端口探测、同一客户端探测后回访异常接口的证据。"
            "若只有孤立的敏感文件访问，在摘要记录线索，attack_type 不加入 Scan。"
        )
    return counts + (
        "请区分失败访问与独立扫描。补查后仍缺少同来源多路径或端口探测证据时，"
        "只报告有证据的请求类型，单独说明执行结果是否已核实。"
    )


def linked_authentication(seed, rows, registry):
    """核对另一个采集点的连接，保留本案认证编号，不传递异地连接的原始引用。"""
    asset, source = seed["asset_id"], seed["src_ip"]
    host = registry.get(asset)
    shared = {s.strip() for s in os.getenv("SECLOG_SHARED_SOURCES", "172.17.0.1").split(",")}
    if (not host or source in shared or list(registry.values()).count(host) != 1
            or seed.get("patrol") or seed.get("profile_only")):
        return None
    start, end = (parse_ts(seed[k]) for k in ("time_start", "time_end"))
    anchors = set(seed["evidence_log_ids"])
    relevant = []
    for row in rows:
        if row.get("src_ip") != source or row.get("asset_id") not in registry:
            continue
        stamp = parse_ts(row.get("timestamp"))
        if not stamp or not start <= stamp < end:
            continue
        flow = row.get("log_source") == "zeek_conn" and row.get("dest_ip") == host
        failure = (row.get("asset_id") == asset and row.get("log_source") == "auth_log"
                   and row.get("action_or_method") == "login_failure" and row.get("log_id") in anchors)
        if flow or failure:
            relevant.append(row)
    by_id = {r["log_id"]: r for r in relevant}
    candidates = []
    for trail in authentication_trails(relevant, {asset: host}):
        observers = {by_id[k]["asset_id"] for k in trail["flow_ids"] + trail["probe_ids"]}
        if len(observers) != 1 or asset in observers:
            continue
        stamps = [parse_ts(by_id[k]["timestamp"]) for k in trail["failure_ids"]]
        keys = sorted(trail["failure_ids"] + trail["flow_ids"] + trail["probe_ids"])
        if len(keys) > 200:
            continue
        # 仅保存服务端回读索引和摘要。账号、连接内容和外部编号不进入模型输入。
        fields = ("log_id", "trace_id", "timestamp", "log_source", "asset_id", "src_ip", "src_port",
                  "dest_ip", "dest_port", "user", "action_or_method", "payload_summary")
        facts = [[by_id[key].get(field) for field in fields] for key in keys]
        candidates.append({
            "port": trail["port"], "accounts": trail["users"], "pairs": len(trail["flow_ids"]),
            "elapsed_seconds": int((max(stamps) - min(stamps)).total_seconds()),
            "probed_ports": len(trail["probe_ids"]), "failure_ids": trail["failure_ids"],
            "references": keys, "digest": hashlib.sha256(json.dumps(facts).encode()).hexdigest(),
            "start": seed["time_start"], "end": seed["time_end"],
        })
    return candidates[0] if len(candidates) == 1 else None


def network_review(seed, evidence, verdict, *, rechecked=False):
    """模型只可引用服务端失败记录，外部连接仅用于单独的只读研判。"""
    summary = seed.get("network_support")
    if not summary:
        return None
    expected = set(summary["failure_ids"]) & set(seed["evidence_log_ids"])
    cited = set(verdict.get("evidence_log_ids") or ())
    accepted = expected & cited
    confirmed = {
        r["log_id"]: r["user"] for r in evidence
        if r["log_id"] in accepted and r.get("asset_id") == seed["asset_id"]
        and r.get("src_ip") == seed["src_ip"] and r.get("user")
        and r.get("log_source") == "auth_log" and r.get("action_or_method") == "login_failure"
        and (r.get("dest_port") or (22 if r.get("uri_or_target") == "sshd" else None)) == summary["port"]
    }
    minimum = 3 if summary["probed_ports"] >= 4 else 6
    finding = "Brute_Force_After_Scan" if summary["probed_ports"] else "Brute_Force"
    # 模型只报告了口令尝试时，前置探测仍属于跨采集点补充，不能算作模型命中整条攻击链。
    aligned = (
        verdict.get("attacker_ip") == seed["src_ip"] and verdict.get("victim_asset") == seed["asset_id"]
        and verdict.get("is_malicious") is True and verdict["attack_type"] == finding
        and len(set(confirmed.values())) >= minimum and len(confirmed) == summary["pairs"]
    )
    return {
        "port": summary["port"], "accounts": summary["accounts"], "pairs": summary["pairs"],
        "probed_ports": summary["probed_ports"], "elapsed_seconds": summary["elapsed_seconds"],
        "cited_failures": len(confirmed), "aligned": aligned and rechecked, "rechecked": rechecked,
        "finding": finding if rechecked else None,
    }


def _auth_support(rows, *, context=()):
    from scripts.ops.stream_ingest import asset_registry

    # 业务 API 反复返回 401 不能佐证口令爆破。非标准登录接口仍可凭认证服务的失败回执确认。
    auth = assess_authentication([r for r in rows if r.get("log_source") != "nginx_access"
                                  or r.get("status_code") != 401 or _login_path(r)])
    trails = authentication_trails(rows, asset_registry(), context=context) if auth.attempts >= 3 else []
    unsupported = unsupported_multi_user_failures(auth, trails)
    failures = set(auth.evidence_ids) - unsupported
    for trail in trails:
        failures.update(trail["failure_ids"])
        failures.update(trail["flow_ids"])
    return auth, failures


def _checked_upload_links(web, context):
    """未引用的日志仅用于排除同名覆盖等矛盾，不得补充任何处置证据。"""
    links = list(upload_links(web))
    if not context or not any(not gap for _, _, gap in links):
        return links
    valid = {(a["log_id"], b["log_id"]) for a, b in upload_pairs(context)}
    return [(a, b, gap or (None if (a["log_id"], b["log_id"]) in valid else "upload_identity_unknown"))
            for a, b, gap in links]


def _upload_steps(web, context=()):
    """附上提交前 15 分钟内最近的同一入口读取。只使用模型已引用的记录，不将访问入口计作扫描。"""
    reads = defaultdict(list)
    for row in web:
        if (row.get("action_or_method") == "GET" and row.get("uri_or_target")
                and 200 <= (row.get("status_code") or 0) < 300):
            reads[row["uri_or_target"].partition("?")[0]].append(row)
    steps = []
    for upload, access, gap in _checked_upload_links(web, context):
        entry = None
        if not gap:
            path = (upload.get("uri_or_target") or "").partition("?")[0]
            before = parse_ts(upload["timestamp"])
            matching = (r for r in reads.get(path, ())
                        if timedelta() < before - parse_ts(r["timestamp"]) <= timedelta(minutes=15)
                        and not upload_subject_gap(r, upload))
            entry = max(matching, key=lambda r: (parse_ts(r["timestamp"]), r["log_id"]), default=None)
        steps.append({"entry": entry["log_id"] if entry else None, "upload": upload["log_id"],
                      "access": access["log_id"], "gap": gap})
    return steps


def repeated_upload_visits(rows, eligible):
    """按提交编号和完整路径核对同一访客的重复访问，只计网站日志中的独立请求。"""
    # 在完整窗口上配对，未引用的覆盖写入能切断关联，但不能充当正面证据。
    web = [r for r in rows if r.get("log_source") == "nginx_access"]
    if any(not r.get("log_id") for r in web) or len({r["log_id"] for r in web}) != len(web):
        return []
    groups = defaultdict(list)
    for sent, visit in upload_pairs(web):
        # upload_pairs 已核对文件专用来源摘要。普通回访未必带有通用访客摘要，不能因此丢失已核实的记录。
        # 脱敏来源只用于说明行为，处置端仍禁止对整个网段申请封禁。
        if (sent["log_id"] not in eligible or visit["log_id"] not in eligible
                or not sent.get("dest_ip") or not sent.get("dest_port")
                or not sent.get("asset_id") or sent["asset_id"] != visit.get("asset_id")
                or visit.get("action_or_method") not in {"GET", "POST", "PUT", "PATCH"}
                or web_evidence.protected_source(sent.get("src_ip")) not in {None, "masked_source"}):
            continue
        path = (visit.get("uri_or_target") or "").partition("?")[0]
        groups[sent["log_id"], path].append((sent, visit))
    confirmed = []
    for pairs in groups.values():
        if len(pairs) < 2:
            continue
        sent = pairs[0][0]
        visits = [r for _, r in pairs]
        # 提交记录可能缺少身份字段，仍要核对后续访问之间是否属于同一账号和会话。
        if any(len({r[k] for r in visits if r.get(k)}) > 1 for k in ("user", "session_id")):
            continue
        seconds = {}
        for r in visits:
            seconds.setdefault(parse_ts(r["timestamp"]).replace(microsecond=0), r["log_id"])
        if len(seconds) < 2:
            continue
        first = parse_ts(sent["timestamp"])
        last = parse_ts(visits[-1]["timestamp"])
        # 上传入口未提供文件存储目录。期间其他访客提交同名文件时无法证明后续访问的归属。
        filename = upload_key(sent)
        if any(r["log_id"] != sent["log_id"] and r.get("asset_id") == sent["asset_id"]
               and r.get("dest_ip") == sent["dest_ip"] and r.get("dest_port") in (None, sent["dest_port"])
               and 200 <= (r.get("status_code") or 0) < 300 and upload_key(r) == filename
               and (at := parse_ts(r.get("timestamp"))) and first <= at <= last for r in web):
            continue
        confirmed.append({"upload": sent["log_id"], "visits": list(seconds.values()),
                          "seconds": int((last - first).total_seconds())})
    return confirmed


def _independent_flows(rows, host, registry, excluded=()):
    """仅考虑台账主机主动建立的外连，排除 DNS、其他资产和重复会话。"""
    candidates = [
        r for r in rows
        if r.get("src_ip") == host and r.get("log_source") in {"zeek_conn", "zeek_http"}
        and r.get("dest_ip") not in excluded and r.get("dest_ip") not in registry.values()
        and type(r.get("dest_port")) is int and 0 < r["dest_port"] <= 65535 and r["dest_port"] != 53
        and (r["log_source"] == "zeek_http" or "conn_state=SF" in (r.get("payload_summary") or "").split(";"))
    ]
    for group in assess_outbound(candidates):
        if not group.corroborated:
            continue
        # HTTP 用于判断常用端口的行为模式。跨案匹配仍只比较独立的已建立连接。
        group = replace(group, logs=[r for r in group.logs if r["log_source"] == "zeek_conn"])
        times = [parse_ts(row["timestamp"]) for row in group.logs]
        sessions = {row["session_id"] for row in group.logs if row.get("session_id")}
        if None in times or len(set(times)) < 3 or (sessions and len(sessions) != len(group.logs)):
            continue
        yield group, times


def _upload_outbound(pairs, records, asset):
    """按台账地址核对访问后的外连。只陈述时间和方向，不能由此认定上传文件已执行。"""
    from scripts.ops.stream_ingest import asset_registry

    if not pairs:
        return []
    registry = asset_registry()
    host = registry.get(asset)
    if not host:
        return []
    visits = [step for step in pairs if all(records[step[key]].get("dest_ip") == host
                                            for key in ("upload", "access"))]
    if not visits:
        return []
    uploads = {records[step["upload"]]["src_ip"] for step in visits}
    if host in uploads:
        return []
    links = []
    for group, times in _independent_flows(records.values(), host, registry, uploads):
        eligible = [v for v in visits if parse_ts(records[v["access"]]["timestamp"]) < min(times)
                    and max(times) - parse_ts(records[v["access"]]["timestamp"]) <= timedelta(minutes=15)]
        if len({v["upload"] for v in eligible}) != 1:
            continue
        step = max(eligible, key=lambda v: parse_ts(records[v["access"]]["timestamp"]))
        peer = ip_address(group.dest_ip)
        network = ip_network((peer, 24 if peer.version == 4 else 64), strict=False)
        links.append({"upload": step["upload"], "access": step["access"],
                      "flow_ids": [r["log_id"] for r in group.logs], "port": group.dest_port,
                      "masked": peer == network.network_address})
    return links


def flow_signals(seed, verdict, timeline, signal, rows, registry):
    """两份调查分别核对已引用的连接。关联摘要不授予另一案的处置权限。"""
    asset = seed["asset_id"]
    host = registry.get(asset)
    if not host or not signal or verdict.get("victim_asset") != asset:
        return []
    outgoing = seed["src_ip"] == host
    if outgoing:
        if signal["diagnosis"] != "C2_Exfiltration":
            return []
    elif ("Malicious_Upload" not in signal["diagnosis"].split("_After_")
          or seed["src_ip"] != verdict["attacker_ip"] or not timeline.get("upload_outbound")):
        return []
    start, end = (parse_ts(seed[k]) for k in ("time_start", "time_end"))
    cited = set(verdict["evidence_log_ids"])
    shared = cited.intersection(seed["evidence_log_ids"], signal["log_ids"])
    selected = [r for r in rows if r.get("asset_id") == asset and r.get("log_id") in cited
                and (stamp := parse_ts(r.get("timestamp"))) and start <= stamp < end]
    records = {r["log_id"]: r for r in selected}
    if len(records) != len(selected) or not shared:
        return []
    links = []
    for group, times in _independent_flows(selected, host, registry):
        ids = {r["log_id"] for r in group.logs}
        if max(times) - min(times) > timedelta(minutes=15):
            continue
        peer = ip_address(group.dest_ip)
        masked = peer == ip_network((peer, 24 if peer.version == 4 else 64), strict=False).network_address
        if masked and not all(outbound_peer(r.get("trace_id"), group.dest_ip, "zeek_conn", r.get("payload_summary"))
                              for r in group.logs):
            continue
        if outgoing:
            if not ids <= shared:
                continue
            stamp = min(times)
        else:
            matches = [link for link in timeline["upload_outbound"] if set(link["flow_ids"]) == ids
                       and {link["upload"], link["access"]} <= shared.intersection(records)]
            if len(matches) != 1:
                continue
            stamp = parse_ts(records[matches[0]["access"]]["timestamp"])
        # 对比整组原始事实，避免同一地址在另一个时间段、端口或会话上的连接被串案。
        fields = ("asset_id", "log_id", "trace_id", "timestamp", "src_ip", "dest_ip", "dest_port",
                  "src_port", "session_id", "capture_id", "action_or_method", "payload_summary")
        facts = [[records[k].get(field) for field in fields] for k in sorted(ids)]
        digest = hashlib.sha256(json.dumps(facts).encode()).hexdigest()
        links.append({"kind": "egress" if outgoing else "upload", "endpoint": digest,
                      "count": len(ids), "time": stamp.isoformat(), "masked": masked, "port": group.dest_port})
    return links


def upload_followup(seed, source, rows):
    """只根据本轮实际出现的记录提示补查。外连编号必须由恒脑查询后独立引用。"""
    if seed.get("dest_ip") or seed.get("subject_only") or seed.get("related_asset_count"):
        return False
    start, end = (parse_ts(seed[key]) for key in ("time_start", "time_end"))
    records = {r["log_id"]: r for r in rows if r.get("asset_id") == seed["asset_id"]
               and (stamp := parse_ts(r.get("timestamp"))) and start <= stamp < end}
    triggers = set(seed["evidence_log_ids"])
    direct = [r for key, r in records.items() if key in triggers and r.get("src_ip") == source]
    pairs = [step for step in _upload_steps(direct) if not step["gap"]]
    return bool(_upload_outbound(pairs, records, seed["asset_id"]))


def object_batches(cited, scope, *, sessions=None):
    """引用决定哪些记录能作为证据，完整窗口只用于剔除有歧义的关联。"""
    batches = detect_parameter_enumeration(cited, sessions=sessions)
    if any(b.get("followups") for b in batches):
        links = [link for b in detect_parameter_enumeration(scope) for link in b.get("followups", [])]
        for batch in batches:
            batch["followups"] = [link for link in batch.get("followups", []) if link in links]
    return batches


def stage_review(verdict, rows):
    """对本案已核验的引用分段取证。只展示有直接依据的阶段，不把同一资产的不同访客串成一人。"""
    cited = set(verdict["evidence_log_ids"])
    records = {r["log_id"]: r for r in rows if r.get("asset_id") == verdict["victim_asset"]
               and r.get("log_id") in cited and parse_ts(r.get("timestamp"))}
    actor = verdict["attacker_ip"]
    direct = [r for r in records.values() if r.get("src_ip") == actor]
    web = [r for r in direct if r["log_source"] in {"nginx_access", "zeek_http"}]
    stages = []

    def add(kind, keys, observation):
        keys = set(keys) & records.keys()
        if not keys:
            return
        ordered = sorted(keys, key=lambda k: (parse_ts(records[k]["timestamp"]), k))
        stages.append({"kind": kind, "observation": observation, "log_ids": ordered,
                       "first": records[ordered[0]]["timestamp"], "last": records[ordered[-1]]["timestamp"]})

    scan_ids = _scan_refs(direct)
    sequences = web_probe_context(web)
    revisits = path_revisits(web) if not scan_ids else []
    denied = {key for item in revisits for key in item["probe_ids"]}
    add("Scan", scan_ids, "distinct_probes")
    if denied:
        sequences = revisits
        add("Scan", denied, "denied_path_revisited")
    elif not scan_ids:
        add("Scan", [key for item in sequences for key in item["probe_ids"]], "protected_path_probe")
    audits = {r["log_id"]: fact for r in direct if (fact := audit_fact(r))}
    add("Path_Traversal_Privilege", [k for k, v in audits.items() if v == "denied_completed"], "denied_completed")
    for batch in blocked_object_attempts(direct):
        add("Path_Traversal_Privilege", batch["log_ids"], "denied_attempts")
    auth, failures = _auth_support(direct, context=rows)
    if failures:
        add("Brute_Force", list(failures) + [r["log_id"] for r in auth.success_logs],
            "login_after_failures" if auth.success_logs else "failed_logins")
    steps = _upload_steps(web, rows)
    pairs = [step for step in steps if not step["gap"]]
    cited_rows = list(records.values())
    sessions = detect_session_reuse(cited_rows)
    supported = defaultdict(list)
    batches = [
        {"log_ids": batch["log_ids"], "pivot_id": batch.get("pivot_id"), "script_id": batch.get("script_id"),
         "operation_ids": batch.get("operation_ids", []), "followups": batch.get("followups", [])}
        for batch in object_batches(cited_rows, rows, sessions=sessions) if batch["src_ip"] == actor
    ]
    for kind in sorted(WEB_TYPES):
        hits = [r for r in web if _supports_request(r, kind)]
        if kind == "Path_Traversal_Privilege" and denied:
            hits = [r for r in hits if r["log_id"] not in denied]
        for row in hits:
            supported[row["log_id"]].append(kind)
        if kind == "Malicious_Upload" and pairs:
            add(kind, [step[k] for step in pairs for k in ("upload", "access")], "same_file_accessed")
        elif kind == "Path_Traversal_Privilege" and not hits:
            add(kind, [key for b in batches if b["script_id"] for key in [b["pivot_id"], *b["log_ids"]]],
                "session_object_access")
        elif hits:
            statuses = [r.get("status_code") or 0 for r in hits]
            outcome = "response_only" if any(200 <= code < 300 for code in statuses) else "attempt_only"
            add(kind, [r["log_id"] for r in hits], outcome)
    # 解析器或外连目的地址只能佐证通信活动。它与入站来源相同也不能证明是同一操作者。
    outbound = [r for r in records.values() if r.get("dest_ip") == actor]
    for group in dns_channels(outbound, context=rows):
        add("C2_Exfiltration", group["query_ids"] + group["flow_ids"], "periodic_dns")
    for channel in assess_outbound(outbound):
        if channel.corroborated and channel.dest_port != 53:
            add("C2_Exfiltration", [r["log_id"] for r in channel.logs], "outbound_pattern")
            for name in ("web_exchange", "transfer"):
                if channel.signals.get(name):
                    stages[-1][name] = channel.signals[name]
    links = _upload_outbound(pairs, records, verdict["victim_asset"])
    for link in links:
        # 按网段脱敏后只能确认有外连，不能据此断言这些连接都指向同一服务器。
        if not link["masked"]:
            add("C2_Exfiltration", link["flow_ids"], "outbound_after_access")
    claimed = list(reversed(verdict["attack_type"].split("_After_"))) if verdict.get("is_malicious") else []
    # 先后顺序只描述时间。仅在出现真实的同源扫描窗口时，才把它和网站异常请求合为一案。
    detached = []
    if scan_ids and set(claimed) & WEB_TYPES:
        targets = [records[k] for step in stages if step["kind"] in WEB_TYPES and step["kind"] in claimed
                   for k in step["log_ids"] if records[k]["log_source"] in {"nginx_access", "zeek_http"}]
        if targets:
            detached = sorted(k for k in scan_ids if not any(same_web_client(records[k], r) for r in targets))
            stages = [step for step in stages if step["observation"] != "distinct_probes"]
            scan_ids -= set(detached)
            add("Scan", scan_ids, "distinct_probes")
    stages.sort(key=lambda stage: (parse_ts(stage["first"]), stage["kind"]))
    # 同一网段可能有多个访客。多个已声明的网站阶段须在同一服务中有共同的访客依据。
    web_stages = [s for s in stages if s["kind"] in claimed and (
        (s["kind"] in WEB_TYPES and s["observation"] in {"response_only", "attempt_only", "same_file_accessed"})
        or s["kind"] == "Brute_Force"
    )]
    client_conflict = any(
        not any(same_web_client(records[a], records[b]) for a in before["log_ids"] for b in after["log_ids"])
        for before, after in pairwise(web_stages)
    )
    observed = {step["kind"] for step in stages}
    missing = [kind for kind in claimed if kind not in observed]
    times = [(kind, min(parse_ts(s["first"]) for s in stages if s["kind"] == kind))
             for kind in claimed if kind in observed]
    order_conflict = False
    for (kind, start), (next_kind, following) in pairwise(times):
        # 首次 404 可能早于后续攻击，但探测阈值在攻击后才达到。只按当时已经出现的记录重建前置阶段。
        if start >= following:
            order_conflict = True
            break
        if kind != "Scan" or _scan_refs([r for r in direct if r["log_id"] in scan_ids
                                        and parse_ts(r["timestamp"]) < following]):
            continue
        next_ids = {key for s in stages if s["kind"] == next_kind for key in s["log_ids"]}
        if not any(step["probe_ids"] and step["followup_id"] in next_ids
                   and all(parse_ts(records[k]["timestamp"]) < following for k in step["context_ids"])
                   for step in sequences):
            order_conflict = True
            break
    followups = web_followups(cited_rows, supported, sessions)
    # 缺端口仍可展示会话换源的线索。长效审批另须核实提交、浏览和换源访问属于同一服务。
    confirmed_sessions = []
    for change in followups["sessions"]:
        keys = [change["script_id"], change["view_id"], *change["reuse_ids"]]
        ports = [records[k].get("dest_port") for k in keys]
        if all(type(port) is int and 0 < port <= 65535 for port in ports) and len(set(ports)) == 1:
            confirmed_sessions.append(change["view_id"])
    return {
        "stages": stages, "unsupported": missing,
        "independent_probes": detached,
        "web_client_conflict": client_conflict,
        "upload_steps": steps,
        "repeated_uploads": repeated_upload_visits(rows, {r["log_id"] for r in direct}) if pairs else [],
        "probe_context": sequences,
        "upload_outbound": links,
        # 关联只用于说明调查依据，不作为自动处置或追加攻击阶段的授权。
        "web_followups": followups,
        "session_service_views": confirmed_sessions,
        "object_access": batches,
        "object_audits": audits,
        "omitted": sorted(observed - set(claimed)),
        "order_conflict": order_conflict,
    }


def _confirmed_login_group(prior, services, start, ids):
    """同一入口须有五个不同秒的失败记录，排除同秒重放、缺失账号与混入的其他请求。"""
    groups = list(_prior_login_groups(prior, services, start))
    return (len(groups) == 1 and len({parse_ts(r["timestamp"]).replace(microsecond=0) for r in prior}) >= 5
            and all((r.get("user") or "").strip().lower() not in {"", "-", "unknown"} for r in prior)
            and {r["log_id"] for r in groups[0]} == set(ids))


def web_chain_supplement(seed, verdict, timeline, rows):
    """从已核验的引用补回一个阶段。原判与处置建议保持不变。"""
    missing = timeline["omitted"]
    if (missing == ["Scan"] and verdict.get("attack_type") == "Malicious_Upload"
            and any(s["observation"] == "distinct_probes" for s in timeline["stages"])):
        return web_evidence.upload_scan_supplement(seed, verdict, timeline, rows)
    if (not verdict.get("is_malicious") or timeline["unsupported"] or timeline["order_conflict"]
            or missing not in (["Brute_Force"], ["Scan"]) or seed.get("network_support")
            or seed.get("asset_id") != verdict["victim_asset"] or seed.get("src_ip") != verdict["attacker_ip"]):
        return None
    actor = seed["src_ip"]
    shared = {s.strip() for s in os.getenv("SECLOG_SHARED_SOURCES", "172.17.0.1").split(",")}
    try:
        address = ip_address(actor)
    except ValueError:
        return None
    subnet = ip_network((address, 24 if address.version == 4 else 64), strict=False)
    if (actor in shared or address.is_unspecified or address.is_multicast
            or (address.is_global and address == subnet.network_address)):
        return None

    if any(step.get("denied_id") for step in timeline.get("probe_context", [])):
        return web_evidence.revisit_supplement(seed, verdict, timeline, rows)
    # 认证服务给出失败回执时，逐条核对网站提交。该阶段可以位于探测与后续请求之间。
    if paired := web_evidence.login_supplement(seed, verdict, timeline, rows):
        return paired
    # 仅有网站访问证据时，仍按原有规则核对 401 或有客户端标识的前置探测。
    stages = timeline["stages"]
    claimed = verdict["attack_type"].split("_After_")
    if (not set(claimed) <= WEB_TYPES or [s["kind"] for s in stages] != missing + claimed[::-1]
            or any(s["observation"] not in {"response_only", "same_file_accessed"} for s in stages[1:])):
        return None
    first, following = stages[:2]
    start = parse_ts(following["first"])
    if any(parse_ts(a["last"]) >= parse_ts(b["first"]) for a, b in pairwise(stages)):
        return None
    ids = {k for step in stages for k in step["log_ids"]}
    if not set(seed["evidence_log_ids"]).intersection(ids):
        return None
    prefix_ids = set(first["log_ids"])
    if missing == ["Scan"]:
        # 需要补足同一客户端访问过的接口和第三个路径。孤立 404 及无关端口探测不参与。
        links = [s for s in timeline["probe_context"] if s["probe_ids"] == first["log_ids"]
                 and s["followup_id"] in following["log_ids"]]
        if first["observation"] != "protected_path_probe" or len(links) != 1:
            return None
        prefix_ids.update(links[0]["context_ids"])
        ids.update(prefix_ids)
    elif first["observation"] != "failed_logins":
        return None

    cited = set(verdict["evidence_log_ids"])
    proof = [r for r in rows if r["log_id"] in ids and r["log_id"] in cited]
    if (len(proof) != len(ids) or {r["log_id"] for r in proof} != ids
            or any(r["src_ip"] != actor or r["asset_id"] != seed["asset_id"]
                   or r["log_source"] not in {"nginx_access", "zeek_http"}
                   or not r.get("dest_ip") or not r.get("dest_port")
                   or (r["log_id"] not in prefix_ids and not 200 <= (r.get("status_code") or 0) < 300)
                   for r in proof)):
        return None
    services = {(r["dest_ip"], r["dest_port"]) for r in proof}
    if len(services) != 1 or any(len({r[k] for r in proof if r.get(k)}) > 1 for k in ("user", "session_id")):
        return None
    prior = [r for r in proof if parse_ts(r["timestamp"]) < start]
    if {r["log_id"] for r in prior} != prefix_ids:
        return None
    if missing == ["Brute_Force"] and not _confirmed_login_group(prior, services, start, first["log_ids"]):
        return None
    ordered = sorted(proof, key=lambda r: (parse_ts(r["timestamp"]), r["log_id"]))
    if parse_ts(ordered[-1]["timestamp"]) - parse_ts(ordered[0]["timestamp"]) > timedelta(minutes=15):
        return None
    return {"diagnosis": verdict["attack_type"] + "_After_" + missing[0], "added": missing[0],
            "log_ids": [r["log_id"] for r in ordered]}


def _supported_web_prefix(verdict, timeline, rows, reason, triggers):
    """末段外连或越权缺证时，独立核对之前的请求。保留告警，原处置与正向学习仍暂停。"""
    terminal, *previous = verdict["attack_type"].split("_After_")
    if (not verdict.get("is_malicious") or not previous or timeline["unsupported"] != [terminal]
            or timeline["order_conflict"] or len(set(previous)) != len(previous)):
        return None
    if (reason, terminal) == ("unconfirmed_web_signal", "Path_Traversal_Privilege"):
        if previous[0] != "XSS" or not timeline["web_followups"]["sessions"]:
            return None
    elif (reason, terminal) == ("unconfirmed_remote_endpoint", "C2_Exfiltration"):
        if previous[0] not in {"SQL_Injection", "XSS", "Path_Traversal_Privilege"}:
            return None
    else:
        return None
    stages = [s for s in timeline["stages"] if s["kind"] in previous]
    if ([s["kind"] for s in stages] != previous[::-1] or stages[-1]["observation"] != "response_only"
            or any(parse_ts(a["last"]) >= parse_ts(b["first"]) for a, b in pairwise(stages))):
        return None
    ids = {k for stage in stages for k in stage["log_ids"]}
    if triggers and not any(r["log_id"] in ids for r in triggers):
        return None
    proof = [r for r in rows if r["log_id"] in ids]
    if len(proof) != len(ids) or any(r.get("asset_id") != verdict["victim_asset"]
                                     or r.get("src_ip") != verdict["attacker_ip"] for r in proof):
        return None
    origins = {web_origin(r) for r in proof}
    endpoints = {(r.get("dest_ip"), r.get("dest_port")) for r in proof}
    if (None in origins or len(origins) != 1 or len(endpoints) != 1 or not proof[0].get("dest_ip")
            or parse_ts(stages[-1]["last"]) - parse_ts(stages[0]["first"]) > timedelta(minutes=15)):
        return None
    return "_After_".join(previous)


def _review_login_interval(verdict, timeline, signal, rows):
    """恒脑只引用首尾时，本地独立证据可核对中间的连续失败，原回执的引用保持不变。"""
    cited = set(verdict["evidence_log_ids"])
    local = stage_review({**verdict, "evidence_log_ids": signal["log_ids"]}, rows)
    stages = local["stages"]
    if (local["unsupported"] or local["order_conflict"] or local["web_client_conflict"]
            or not stages or stages[0]["kind"] != "Brute_Force" or stages[1:] != timeline["stages"]):
        return []
    failures = stages[0]["log_ids"]
    if failures[0] not in cited or failures[-1] not in cited:
        return []
    return stages


def _shared_web_stages(verdict, timeline, signal, rows):
    """只返回能按共同证据复核的网站阶段，外连活动独立判断。"""
    attack = verdict["attack_type"]
    missing = timeline["unsupported"]
    stages = timeline["stages"]
    if timeline["order_conflict"]:
        # 仅当分段完整、声明无重复，才按首条日志时间重排。调用方还要逐段验证时间不重叠、
        # 双方引用完全一致，且本地独立结论与重排结果相同。原始顺序冲突继续阻止处置和入库。
        claimed = attack.split("_After_")
        if missing or len(set(claimed)) != len(claimed) or timeline["omitted"] not in ([], ["Brute_Force"]):
            return "", []
        return "_After_".join(s["kind"] for s in reversed(stages)), stages
    if missing == ["Scan"] and attack.endswith("_After_Scan") and not timeline["omitted"]:
        return attack.removesuffix("_After_Scan"), stages
    if missing == ["Brute_Force"] and attack.endswith("_After_Brute_Force") and not timeline["omitted"]:
        return attack, _review_login_interval(verdict, timeline, signal, rows)
    # 外连属于主机发起的另一条通信。模型误将其插入入站过程时，独立重建本地已确认的入站顺序。
    # 其他入站阶段不得跳过。下游仍要求各阶段在同一服务、时间不重叠、两方逐条引用完整。
    if (missing == ["C2_Exfiltration"] and attack.startswith("Malicious_Upload_After_")
            and not timeline["omitted"] and not timeline["upload_outbound"] and timeline["upload_steps"]
            and not any(step["gap"] for step in timeline["upload_steps"])):
        parts = attack.split("_After_")
        if (parts.count("C2_Exfiltration") == 1 and "C2_Exfiltration" in parts[1:-1]
                and not any(group.corroborated for group in assess_outbound(rows))):
            return "_After_".join(kind for kind in parts if kind != "C2_Exfiltration"), stages
    # 上传者与主机外连对端分开核对。仅保留双方都引用的入站阶段，不认定文件执行或数据外传。
    if (missing == ["C2_Exfiltration"] and attack.startswith("C2_Exfiltration_After_Malicious_Upload")
            and not timeline["upload_outbound"] and not any(s.get("gap") for s in timeline["upload_steps"])
            and timeline["omitted"] in ([], ["Brute_Force"])):
        chain = attack.removeprefix("C2_Exfiltration_After_")
        return chain + ("_After_Brute_Force" if timeline["omitted"] else ""), stages
    return "", []


def shared_web_chain(seed, verdict, timeline, signal, rows):
    """按来源、服务和时序复核共同证据。仅供展示，保留原冲突。"""
    if (timeline.get("authorized_scan_ids") or timeline["independent_probes"] or timeline["web_client_conflict"]
            or timeline["object_access"] or timeline["object_audits"] or not verdict.get("is_malicious")
            or seed.get("network_support") or seed.get("profile_only")
            or seed["asset_id"] != verdict["victim_asset"] or seed["src_ip"] != verdict["attacker_ip"]):
        return []
    chain, stages = _shared_web_stages(verdict, timeline, signal, rows)
    kinds = [s["kind"] for s in stages]
    if (len(kinds) < 2 or len(kinds) != len(set(kinds)) or kinds != chain.split("_After_")[::-1]
            or signal["diagnosis"] != chain):
        return []
    # 登录失败只能作为首段，上传须有同名访问。普通 2xx 只说明收到了响应。
    login = kinds[0] == "Brute_Force"
    revisit = kinds == ["Scan", "Path_Traversal_Privilege"] and timeline["order_conflict"]
    expected = {"SQL_Injection": "response_only", "XSS": "response_only", "Malicious_Upload": "same_file_accessed"}
    if revisit:
        # 只纠正已引用的探测与同一路径回访的顺序，不从零散的拒绝响应推断扫描。
        expected.update(Scan="denied_path_revisited", Path_Traversal_Privilege="response_only")
    if ((login and stages[0]["observation"] != "failed_logins")
            or any(s["observation"] != expected.get(s["kind"]) for s in stages[int(login):])
            or any(parse_ts(a["last"]) >= parse_ts(b["first"]) for a, b in pairwise(stages))
            or parse_ts(stages[-1]["last"]) - parse_ts(stages[0]["first"]) > timedelta(minutes=15)):
        return []
    ids = [key for stage in stages for key in stage["log_ids"]]
    keys = set(ids)
    common = keys.intersection(verdict["evidence_log_ids"])
    if (len(keys) != len(ids) or keys != set(signal["log_ids"]) or not common.intersection(seed["evidence_log_ids"])
            or (timeline["unsupported"] != ["Brute_Force"] and common != keys)):
        return []
    proof = [r for r in rows if r["log_id"] in keys]
    prior = set(stages[0]["log_ids"]) if login or revisit else set()
    if (len(proof) != len(ids) or {r["log_id"] for r in proof} != keys
            or any(r.get("src_ip") != seed["src_ip"] or r.get("asset_id") != seed["asset_id"]
                   or r.get("log_source") not in {"nginx_access", "zeek_http"}
                   or not r.get("dest_ip") or not r.get("dest_port")
                   or (r["log_id"] not in prior and not 200 <= (r.get("status_code") or 0) < 300) for r in proof)):
        return []
    # 中间一条无账号的请求可能分别匹配两个访客，须在整个窗口核对身份。Zeek 连接号不参与会话比较。
    subjects = [probe_subject(r) for r in proof]
    if (None in subjects or len({s[:3] for s in subjects}) != 1
            or any(len({s[i] for s in subjects if s[i]}) > 1 for i in (3, 4))):
        return []
    if login and not _confirmed_login_group([r for r in proof if r["log_id"] in prior],
                                            {subjects[0][1:3]}, parse_ts(stages[1]["first"]), prior):
        return []
    if revisit:
        links = path_revisits(proof)
        if (web_evidence.protected_source(seed["src_ip"]) or len(links) != 1
                or links[0]["probe_ids"] != stages[0]["log_ids"]
                or links[0]["followup_id"] not in stages[1]["log_ids"]
                or not keys <= set(seed["evidence_log_ids"])):
            return []
    return ids


def _extra_upload_visits(seed, timeline, local_ids, common_ids, rows):
    """只有多出的本地记录全是同一提交的后续回访时，才允许保留双方共同核实的部分。"""
    shared = timeline.get("repeated_uploads") or []
    if (len(shared) != 1 or not common_ids < local_ids <= set(seed["evidence_log_ids"])
            or {shared[0]["upload"], *shared[0]["visits"]} != common_ids):
        return False
    start, end = (parse_ts(seed.get(k)) for k in ("time_start", "time_end"))
    selected = [r for r in rows if r.get("log_id") in local_ids]
    if (not start or not end or len(selected) != len(local_ids)
            or any(r.get("src_ip") != seed["src_ip"] or r.get("asset_id") != seed["asset_id"]
                   or (seed.get("dest_ip") and r.get("dest_ip") != seed["dest_ip"])
                   or not (at := parse_ts(r.get("timestamp"))) or not start <= at < end for r in selected)):
        return False
    checked = repeated_upload_visits(rows, local_ids)
    return (len(checked) == 1 and checked[0]["upload"] == shared[0]["upload"]
            and {checked[0]["upload"], *checked[0]["visits"]} == local_ids)


def shared_upload(seed, verdict, timeline, signal, *, flows=(), rows=()):
    """仅保留双方核实的同名上传和访问，不把业务主机后续的外连归因于上传者。"""
    if (signal["diagnosis"].split("_After_")[0] != "Malicious_Upload"
            or seed["asset_id"] != verdict["victim_asset"] or seed["src_ip"] != verdict["attacker_ip"]
            or timeline["web_client_conflict"] or timeline["object_audits"] or timeline.get("authorized_scan_ids")):
        return []
    links = timeline["upload_steps"]
    if not links or any(item["gap"] for item in links) or len({item["upload"] for item in links}) != 1:
        return []
    ids = {item[key] for item in links for key in ("upload", "access")}
    common = set(signal["log_ids"]).intersection(verdict["evidence_log_ids"], seed["evidence_log_ids"])
    if timeline["order_conflict"] or timeline["upload_outbound"]:
        # 只处理两段被填反的情况。独立核对的连接必须发生在同名访问后，且两端证据没有歧义。
        if (not timeline["order_conflict"] or len(flows) != 1 or flows[0]["kind"] != "upload"
                or len(timeline["upload_outbound"]) != 1 or timeline["upload_outbound"][0]["masked"]):
            return []
        if (timeline["unsupported"] or timeline["omitted"] or timeline["object_access"]
                or seed.get("related_asset_count") or seed.get("network_support") or seed.get("profile_only")):
            return []
        observations = [step["observation"] for step in timeline["stages"]]
        local_ids = set(signal["log_ids"])
        if (observations != ["same_file_accessed", "outbound_after_access"]
                or verdict["attack_type"] != "Malicious_Upload_After_C2_Exfiltration"
                or not verdict["is_malicious"] or verdict["requires_human_approval"] is not True
                or signal["diagnosis"] != "Malicious_Upload"
                or (local_ids != ids and not _extra_upload_visits(seed, timeline, local_ids, ids, rows))):
            return []
    return sorted(ids) if ids <= common else []


def local_web_source(seed, verdict, signal, rows, registry):
    """模型填写的来源无法对应本案日志时，核对独立本地告警。不能改写原地址或授权处置。"""
    asset, source = seed["asset_id"], seed["src_ip"]
    host, actor = registry.get(asset), verdict.get("attacker_ip")
    if (not signal or verdict["victim_asset"] != asset
            or verdict.get("is_malicious") is not True or verdict.get("requires_human_approval") is not True
            or not host or host == source or not actor or actor in registry.values() or actor == source
            or seed.get("network_support") or seed.get("profile_only") or seed.get("related_asset_count")
            or web_evidence.protected_source(source)):
        return []
    kinds = verdict["attack_type"].split("_After_")
    if kinds[0] not in WEB_TYPES or not set(kinds) <= WEB_TYPES | {"Brute_Force"}:
        return []
    # 来源未知且未建议处置时，允许保留本地独立核实的前置探测。要求整组引用和触发编号完全一致。
    revisit = (actor == "unknown" and verdict["recommended_action"] == "none"
               and verdict["attack_type"] == "Path_Traversal_Privilege"
               and signal["diagnosis"] == "Path_Traversal_Privilege_After_Scan")
    if signal["diagnosis"] != verdict["attack_type"] and not revisit:
        return []
    # 另一端点实际出现在本案中时，涉及归属争议，不能用本地来源替代。
    # 模型返回的无效地址只作为原判保留，不能成为告警或处置对象。
    if any(actor in (row.get("src_ip"), row.get("dest_ip")) for row in rows):
        return []
    keys = set(signal["log_ids"])
    cited = set(verdict["evidence_log_ids"])
    if (not keys <= cited or not keys.intersection(seed["evidence_log_ids"])
            or len(keys) != len(signal["log_ids"]) or len(cited) != len(verdict["evidence_log_ids"])):
        return []
    proof = [row for row in rows if row["log_id"] in keys]
    if (len(proof) != len(keys) or {row["log_id"] for row in proof} != keys
            or any(row.get("asset_id") != asset or row.get("src_ip") != source or row.get("dest_ip") != host
                   or not row.get("dest_port") or row.get("log_source") not in {"nginx_access", "zeek_http"}
                   or audit_fact(row) for row in proof)):
        return []
    subjects = [probe_subject(row) for row in proof]
    if (None in subjects or len({s[:3] for s in subjects}) != 1
            or any(len({s[i] for s in subjects if s[i]}) > 1 for i in (3, 4))):
        return []
    if revisit:
        links = path_revisits(proof)
        if (keys != cited or keys != set(seed["evidence_log_ids"]) or len(links) != 1
                or not (set(links[0]["probe_ids"]) | {links[0]["followup_id"]}) <= keys):
            return []
    return sorted(keys)


def shared_web_request(seed, verdict, timeline, signal, rows):
    """末段缺证时只保留本地与恒脑共同核实的异常请求，不推断会话失窃或越权结果。"""
    kind = (signal or {}).get("diagnosis")
    last, *earlier = verdict["attack_type"].split("_After_")
    if (kind not in {"XSS", "SQL_Injection"} or kind not in earlier or last == kind
            or not verdict.get("is_malicious") or timeline["unsupported"] != [last]
            or timeline["order_conflict"] or timeline["web_client_conflict"] or timeline["object_audits"]
            or seed["asset_id"] != verdict["victim_asset"] or seed["src_ip"] != verdict["attacker_ip"]):
        return []
    # 同网段不等于同一请求。共同编号须同时属于触发记录和两份独立登记的引用。
    common = set(signal["log_ids"]).intersection(seed["evidence_log_ids"], verdict["evidence_log_ids"])
    supported = {key for s in timeline["stages"] if s["kind"] == kind and s["observation"] == "response_only"
                 for key in s["log_ids"] if key in common}
    proof = [r for r in rows if r["log_id"] in supported]
    if (not proof or len(proof) != len(supported) or len({web_origin(r) for r in proof}) != 1
            or len({(r.get("dest_ip"), r.get("dest_port")) for r in proof}) != 1
            or any(not web_origin(r) or not r.get("dest_ip") or not r.get("dest_port")
                   or r.get("asset_id") != seed["asset_id"] or r.get("src_ip") != seed["src_ip"]
                   or not 200 <= (r.get("status_code") or 0) < 300 or not _supports_request(r, kind)
                   for r in proof)):
        return []
    return sorted(supported)


def _scan_coverage(seed, rows, local):
    """授权只覆盖本地核实的同一来源、同一资产、同一时间窗内的扫描记录。"""
    if (not local or local.get("verified") is not True or local.get("diagnosis") != "none"
            or local.get("failures") or local.get("evidence_gap") or not local.get("authorized_scan_ids")):
        return set()
    ids = set(local["authorized_scan_ids"]).intersection(local.get("evidence_log_ids") or [])
    start, end = (parse_ts(seed.get(k)) for k in ("time_start", "time_end"))
    if not start or not end or not ids.intersection(seed["evidence_log_ids"]):
        return set()
    return {r["log_id"] for r in rows if r["log_id"] in ids and r["src_ip"] == seed["src_ip"]
            and r["asset_id"] == seed["asset_id"] and r["log_source"] in {"nginx_access", "zeek_http"}
            and (not seed.get("dest_ip") or r.get("dest_ip") == seed["dest_ip"])
            and (stamp := parse_ts(r["timestamp"])) and start <= stamp < end}


def _unresolved_signals(seed, rows, local, authorized):
    """独立复核正常结论。只展示异常编号，未被模型引用的记录不进入处置、评分或案例。"""
    start, end = (parse_ts(seed.get(k)) for k in ("time_start", "time_end"))
    if not start or not end or start >= end:
        return []
    source = seed["src_ip"]
    groups = defaultdict(list)
    for row in rows:
        if (row.get("asset_id") == seed["asset_id"] and row.get("src_ip") == source
                and (not seed.get("dest_ip") or row.get("dest_ip") == seed["dest_ip"])
                and (stamp := parse_ts(row.get("timestamp"))) and start <= stamp < end):
            groups[row.get("dest_ip"), row.get("dest_port")].append(row)

    issues = []
    anchors = set(seed["evidence_log_ids"])
    local_ids = set()
    if (local and local.get("verified") is True and not local.get("evidence_gap")
            and local.get("diagnosis") not in {None, "none", "insufficient_evidence"}):
        local_ids = set(local.get("evidence_log_ids") or [])
        if not local_ids.intersection(anchors):
            local_ids.clear()
    for group in groups.values():
        # 一个服务内分别检查触发证据和本地实际查回的证据，不拼接两个不足阈值的集合。
        for channel, keys in (("trigger", anchors), ("local", local_ids)):
            matched = [r for r in group if r["log_id"] in keys and r["log_id"] not in authorized]
            if not matched or (channel == "local" and not any(r["log_id"] not in anchors for r in matched)):
                continue
            check = stage_review({"victim_asset": seed["asset_id"], "attacker_ip": source,
                                  "evidence_log_ids": [r["log_id"] for r in matched]}, matched)
            for stage in check["stages"]:
                if channel == "local" and set(stage["log_ids"]) <= anchors:
                    continue
                issues.append({"kind": stage["kind"], "log_ids": stage["log_ids"], "channel": channel})
            for batch in check["object_access"]:
                issues.append({"kind": "object_access", "log_ids": [*batch["log_ids"], *batch["operation_ids"]],
                               "channel": channel})
    return issues


def _retry_exports(seed, rows):
    """正常结论也要核对登录后的下载。只用于提示复核，不补入模型引用。"""
    start, end = (parse_ts(seed.get(k)) for k in ("time_start", "time_end"))
    if not start or not end:
        return None
    scoped = [r for r in rows if r.get("src_ip") == seed["src_ip"] and r.get("asset_id") == seed["asset_id"]
              and (not seed.get("dest_ip") or seed["dest_ip"] == r.get("dest_ip"))
              and (stamp := parse_ts(r.get("timestamp"))) and start <= stamp < end]
    if not any(export_path(unquote((r.get("uri_or_target") or "").partition("?")[0])) for r in scoped):
        return None
    return retry_activity(assess_authentication(scoped), scoped)


def pending_config_write(row):
    """识别已收到成功响应、仍需核对授权的后台配置写请求。查询参数中的路径不参与判断。"""
    if (row.get("log_source") != "nginx_access" or row.get("action_or_method") not in {"PUT", "PATCH", "POST", "DELETE"}
            or not 200 <= (row.get("status_code") or 0) < 300 or audit_fact(row) == "allowed_completed"):
        return False
    path = unquote((row.get("uri_or_target") or "").partition("?")[0].partition("#")[0])
    return bool(re.search(
        r"/(?:admin|manage|management|console)/(?:[^/]+/)*(?:config(?:uration)?|settings)"
        r"(?:[/_-](?:save|update|edit|delete|apply))?(?:\.\w+)?/?$", path, re.IGNORECASE,
    ))


def review(verdict, rows, *, patrol=False, triggers=(), seed=None, local=None):
    """线上与离线采用相同的证据检查。检测到矛盾时保留原判供复核。"""
    reason = conflict(verdict, rows)
    timeline = stage_review(verdict, rows)
    if timeline["web_client_conflict"]:
        reason = "web_client_conflict"
    if reason in {"unconfirmed_web_signal", "unconfirmed_remote_endpoint"} and (
        supported := _supported_web_prefix(verdict, timeline, rows, reason, triggers)
    ):
        timeline["supported_primary"] = supported
    # 同名文件关联由触发日志建立。即使模型只引用一侧，也不能将未核实的另一侧用于审批或案例学习。
    if (verdict.get("attack_type") in {"none", "insufficient_evidence"}
            or "Malicious_Upload" in verdict["attack_type"].split("_After_")):
        links = _checked_upload_links(triggers, rows)
        trigger_gap = next((gap for _, _, gap in links if gap), None)
        cited_gap = next((step["gap"] for step in timeline["upload_steps"] if step["gap"]), None)
        reason = trigger_gap or cited_gap or reason
        if not reason and verdict["attack_type"] == "none" and (links or timeline["upload_steps"]):
            reason = "unexplained_activity"
    if (reason == "unconfirmed_remote_endpoint"
            and verdict["attack_type"].split("_After_")[:2] == ["C2_Exfiltration", "Malicious_Upload"]
            and timeline["upload_outbound"] and not timeline["unsupported"] and not timeline["order_conflict"]):
        # 上传来源不是外连对端，授权仍按两段分别核查。仅保留有直接证据的上传判断。
        reason = "upload_outbound_review"
        if not seed or seed["src_ip"] == verdict["attacker_ip"]:
            timeline["supported_primary"] = "Malicious_Upload"
    authorized = _scan_coverage(seed, rows, local) if seed else set()
    if authorized:
        timeline["authorized_scan_ids"] = sorted(authorized)
    unexplained = [s for s in timeline["stages"] if not set(s["log_ids"]) <= authorized]
    if (authorized and verdict.get("is_malicious") and timeline["stages"] and not unexplained
            and not timeline["unsupported"] and not timeline["object_access"]):
        reason = reason or "authorized_scan_conflict"
    if not reason and (patrol or seed) and verdict["attack_type"] == "none" and (unexplained or timeline["object_access"]):
        reason = "unexplained_activity"
    # 批量提交后回查关联对象不证明越权，也不能仅凭成功响应确认业务正常。
    if not reason and verdict["attack_type"] == "none" and any(b.get("followups") for b in timeline["object_access"]):
        reason = "object_permission_unknown"
    if seed and verdict["attack_type"] == "none":
        if activity := _retry_exports(seed, rows):
            if activity.unbound_exports:
                timeline["unbound_export_ids"] = sorted({r["log_id"] for r in activity.unbound_exports})
                reason = reason or "export_session_unknown"
            if activity.exports:
                timeline["pending_export_ids"] = sorted({r["log_id"] for r in activity.exports})
                reason = reason or "export_permission_unknown"
        if seed.get("patrol"):
            pending = [r["log_id"] for r in rows if r.get("asset_id") == seed["asset_id"]
                       and r.get("src_ip") == seed["src_ip"] and pending_config_write(r)]
            if pending:
                timeline["pending_config_ids"] = sorted(pending)
                reason = reason or "config_permission_unknown"
        issues = _unresolved_signals(seed, rows, local, authorized)
        if issues:
            timeline["unresolved_signals"] = issues
            reason = reason or "unexplained_activity"
    if (reason == "object_permission_unknown" and verdict.get("is_malicious") and not timeline["order_conflict"]
            and "XSS" in verdict["attack_type"].split("_After_")):
        # 已引用的脚本提交有独立依据，后续对象归属仍待核查。继续保留冲突，禁止直接执行原建议。
        scripts = {b.get("script_id") for b in timeline["object_access"] if b.get("script_id")}
        if any(s["kind"] == "XSS" and s["observation"] == "response_only" and scripts.intersection(s["log_ids"])
               for s in timeline["stages"]):
            timeline["supported_primary"] = "XSS"
    if not reason and verdict.get("is_malicious") and (timeline["unsupported"] or timeline["order_conflict"]):
        reason = "unverified_chain"
        # 前置探测未被证实时仍保留直接观察到的末段。该独立判断不构成复合结论的处置授权。
        primary = verdict["attack_type"].split("_After_")[0]
        if primary not in timeline["unsupported"] and not timeline["order_conflict"]:
            timeline["supported_primary"] = primary
    if (not reason and verdict.get("is_malicious") is False
            and verdict["attack_type"] not in {"none", "insufficient_evidence"}):
        # 类型与恶意标志矛盾时，不能用攻击名称单独确认诊断、提交动作或沉淀正例。
        reason = "contradictory_diagnosis"
    return reason, timeline


def conflict(verdict, rows):
    """检查模型引用本身是否支持干预。原始判断仍保留，存疑时交由人工重新核对。"""
    ids = set(verdict["evidence_log_ids"])
    source = verdict["attacker_ip"]
    cited = [r for r in rows if r["log_id"] in ids and r.get("asset_id") == verdict["victim_asset"]]
    direct = [r for r in cited if r.get("src_ip") == source]
    final = verdict["attack_type"].split("_After_")[0]
    if not verdict.get("is_malicious"):
        if any(audit_fact(r) == "denied_completed" for r in cited) or blocked_object_attempts(direct):
            return "audit_missed"
        return None
    facts = [audit_fact(r) for r in direct]
    if facts and all(facts):
        if final != "Path_Traversal_Privilege" or ("denied_completed" not in facts and not blocked_object_attempts(direct)):
            return "audit_mismatch"
        return None if verdict.get("recommended_action") == "none" else "audit_ip_action"
    if final == "Scan" and not _scan_refs(direct):
        return "unconfirmed_scan"
    if final in WEB_TYPES:
        web = [r for r in direct if r["log_source"] in {"nginx_access", "zeek_http"}]
        if not web:
            return "missing_web_evidence"
        # 其他路径的成功响应不能证明本次利用成功。仅见服务端错误和拒绝时保留请求证据，转人工补查。
        supported = [r for r in web if _supports_request(r, final)]
        if final == "Path_Traversal_Privilege" and "denied_completed" in facts and not supported:
            return None if verdict.get("recommended_action") == "none" else "audit_ip_action"
        if final == "Malicious_Upload" and not supported:
            supported = [visit for _, visit in upload_pairs(web)]
        statuses = [r["status_code"] for r in (supported or web) if r.get("status_code") is not None]
        if any(500 <= status < 600 for status in statuses) and all(400 <= status < 600 for status in statuses):
            return "server_errors_only"
        if not supported:
            if final == "Path_Traversal_Privilege":
                batches = [b for b in detect_parameter_enumeration(cited) if b["src_ip"] == source]
                if batches:
                    if verdict.get("recommended_action") == "none" and any(b.get("script_id") for b in batches):
                        return None
                    return "object_permission_unknown"
            return "unconfirmed_web_signal"
    if final == "Brute_Force" and not _auth_support(direct, context=rows)[1]:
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
