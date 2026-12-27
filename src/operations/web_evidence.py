"""核对网站登录、认证回执与敏感路径回访。巡检和案例审核使用相同的证据约束。"""

from __future__ import annotations

import os
import re
from collections import defaultdict
from datetime import timedelta
from ipaddress import ip_address
from urllib.parse import unquote_plus

from .rate_evidence import protected_source

if __package__ == "src.operations":
    from src.ai_engine.behavior_rules import parse_ts
    from src.web_signals import (
        SIGNAL_TYPES,
        STRUCTURES,
        confirmed_types,
        path_revisits,
        probe_subject,
        probe_windows,
        upload_pairs,
    )
else:
    from ai_engine.behavior_rules import parse_ts
    from web_signals import (
        SIGNAL_TYPES,
        STRUCTURES,
        confirmed_types,
        path_revisits,
        probe_subject,
        probe_windows,
        upload_pairs,
    )


def supports_request(row, kind):
    """实采数据只用采集端结构标记，冻结回放还可在本地检查原始请求。"""
    if kind in confirmed_types(row):
        return True
    if str(row.get("trace_id", "")).startswith("STREAM-"):
        return False
    text = unquote_plus(str(row.get("uri_or_target") or "") + " " + str(row.get("payload_summary") or ""))
    if kind == "Malicious_Upload" and row.get("action_or_method") not in {"POST", "PUT", "PATCH"}:
        return False
    return any(SIGNAL_TYPES[name] == kind and pattern.search(text) for name, pattern in STRUCTURES.items())


def _path(row):
    return (row.get("uri_or_target") or "").partition("?")[0].partition("#")[0]


def login_posts(rows):
    """按账号、服务、接口和时间一对一核对。相同时间有多个候选时保留原始记录，放弃配对。"""
    auth = defaultdict(list)
    posts = defaultdict(list)
    for r in rows:
        source, action = r.get("log_source"), r.get("action_or_method")
        if source == "auth_log" and action in {"login_failure", "login_success"}:
            index = auth
        elif source == "nginx_access" and action == "POST":
            index = posts
        else:
            continue
        key = (r.get("asset_id"), r.get("src_ip"), r.get("dest_ip"), r.get("dest_port"),
               _path(r), parse_ts(r.get("timestamp")))
        if all(key) and key[4].startswith("/") and r.get("log_id"):
            index[key].append(r)
    paired = {}
    for key, matches in auth.items():
        if len(matches) != 1 or len(posts[key]) != 1:
            continue
        receipt, post = matches[0], posts[key][0]
        if not receipt.get("user") or protected_source(receipt["src_ip"]):
            continue
        # Nginx 登录前可能没有账号。此时要求两端记录同一客户端端口，账号只取认证回执。
        common_port = receipt.get("src_port")
        if post.get("src_port") and common_port and post["src_port"] != common_port:
            continue
        if post.get("user"):
            if post["user"] != receipt["user"]:
                continue
        elif type(common_port) is not int or not 1 <= common_port <= 65535 or post.get("src_port") != common_port:
            continue
        if receipt.get("session_id") and post.get("session_id") and receipt["session_id"] != post["session_id"]:
            continue
        paired[receipt["log_id"]] = post
    return paired


def failure_pairs(rows, ids):
    """同一登录入口五分钟内至少五次独立失败。网站和认证端的两条日志只计一次。"""
    posts = login_posts(rows)
    pairs = []
    for r in rows:
        if r.get("log_source") != "auth_log" or r.get("log_id") not in ids:
            continue
        post = posts.get(r["log_id"])
        if (r.get("action_or_method") != "login_failure" or not post or post["log_id"] not in ids
                or post.get("status_code") not in {200, 401}
                or str(r.get("user") or "").strip().lower() in {"", "-", "unknown"}
                or not re.search(r"/(?:login|logon|sign[_-]?in)(?:\.\w+)?/?$", _path(r), re.IGNORECASE)):
            return []
        pairs.append((post, r))
    if len(pairs) < 5:
        return []
    stamps = [parse_ts(r["timestamp"]) for _, r in pairs]
    if (len({stamp.replace(microsecond=0) for stamp in stamps}) != len(pairs)
            or max(stamps) - min(stamps) > timedelta(minutes=5)
            or len({(r["asset_id"], r["src_ip"], r["dest_ip"], r["dest_port"], _path(r), r["user"])
                    for _, r in pairs}) != 1):
        return []
    return sorted(pairs, key=lambda p: parse_ts(p[1]["timestamp"]))


def early_login_ids(seed, rows, *, now):
    """仅对授权的回环演练客户端核对最近 30 秒的登录失败。两端证据必须同时齐全。"""
    from src.config import settings

    source = seed.get("src_ip")
    asset = seed.get("asset_id")
    if (os.getenv("SECLOG_EARLY_RATE_LIMIT") != "1" or os.getenv("SECLOG_EARLY_LOGIN_LIMIT") != "1"
            or not asset or asset == "unknown" or asset != os.getenv("SECLOG_STREAM_RESPONSE_ASSET")
            or protected_source(source) or not ip_address(source).is_loopback
            or any(seed.get(k) for k in ("patrol", "profile_only", "profile_deviations", "network_support",
                                         "related_asset_count", "upload_followup"))):
        return set()
    triggers = seed.get("evidence_log_ids") or []
    ids = set(triggers)
    threshold = max(8, settings.threshold_ip_fail_5m)
    if len(triggers) != len(ids) or not 2 * threshold <= len(ids) <= 100:
        return set()
    recent = []
    for row in rows:
        if row.get("asset_id") != asset or row.get("src_ip") != source:
            continue
        if row.get("log_source") not in {"nginx_access", "auth_log", "nginx_error", "zeek_http"}:
            continue
        stamp = parse_ts(row.get("timestamp"))
        if not stamp or stamp > now:
            return set()
        if now - stamp > timedelta(seconds=30):
            continue
        # 近期有其他访问、成功登录或不同攻击特征时，交给完整调查。不能只挑出失败记录。
        if (row.get("log_id") not in ids or row.get("payload_summary")
                or not re.fullmatch(r"STREAM-[0-9a-f]{24}", row.get("trace_id") or "")):
            return set()
        recent.append(row)
    if len(recent) != len(ids) or len({r["trace_id"] for r in recent}) != len(ids):
        return set()
    pairs = failure_pairs(recent, ids)
    if len(pairs) < threshold or len(pairs) * 2 != len(ids):
        return set()
    return ids if {r["log_id"] for pair in pairs for r in pair} == ids else set()


def upload_scan_supplement(seed, verdict, timeline, rows):
    """从本案引用重建先探测、后提交并访问同名文件的证据。处置仍采用恒脑原始回执。"""
    source = seed.get("src_ip")
    stages = timeline.get("stages") or []
    if (verdict.get("attack_type") != "Malicious_Upload" or verdict.get("is_malicious") is not True
            or verdict.get("attacker_ip") != source or verdict.get("victim_asset") != seed.get("asset_id")
            or seed.get("network_support") or seed.get("profile_only") or seed.get("related_asset_count")
            or protected_source(source) not in {None, "masked_source"}
            or timeline.get("omitted") != ["Scan"] or timeline.get("authorized_scan_ids")
            or timeline.get("unsupported") or timeline.get("order_conflict") or timeline.get("web_client_conflict")
            or timeline.get("independent_probes") or timeline.get("object_audits")
            or [(s["kind"], s["observation"]) for s in stages] != [
                ("Scan", "distinct_probes"), ("Malicious_Upload", "same_file_accessed")]):
        return None
    probes, files = [s["log_ids"] for s in stages]
    keys = set(probes + files)
    cited = verdict["evidence_log_ids"]
    if (len(keys) != len(probes) + len(files) or len(set(cited)) != len(cited) or not keys <= set(cited)
            or not set(files) <= set(seed["evidence_log_ids"]) or len(files) != 2):
        return None
    proof = [r for r in rows if r.get("log_id") in keys]
    lower, upper = parse_ts(seed.get("time_start")), parse_ts(seed.get("time_end"))
    if (len(proof) != len(keys) or {r["log_id"] for r in proof} != keys
            or not lower or not upper
            or any(r.get("asset_id") != seed["asset_id"] or r.get("src_ip") != source
                   or not r.get("dest_ip") or not r.get("dest_port")
                   or not (stamp := parse_ts(r.get("timestamp"))) or not lower <= stamp < upper
                   or (seed.get("dest_ip") and seed["dest_ip"] != r["dest_ip"]) for r in proof)):
        return None
    # 未引用的同名覆盖可以排除错误配对，不能补充可用证据。
    if not any([a["log_id"], b["log_id"]] == files for a, b in upload_pairs(rows)):
        return None
    indexed = {r["log_id"]: r for r in proof}
    upload, access = [indexed[key] for key in files]
    visitor = probe_subject(upload)
    if not visitor:
        return None
    start, end = parse_ts(upload["timestamp"]), parse_ts(access["timestamp"])
    # 访问来源由同名文件配对核实。网站会话不能与 Zeek 连接编号混用。
    subjects = [probe_subject(indexed[k]) for k in probes]
    if any(not s or s[:3] != visitor[:3] for s in subjects):
        return None
    clients = [r for r in proof if r.get("log_source") == "nginx_access"]
    if any(len({r[k] for r in clients if r.get(k)}) > 1 for k in ("user", "session_id")):
        return None
    prior = [indexed[k] for k in probes]
    if any(r.get("log_source") not in {"nginx_access", "zeek_http"} or r.get("status_code") not in {403, 404}
           or r.get("action_or_method") not in {"GET", "HEAD"} or not _path(r).startswith("/")
           or parse_ts(r["timestamp"]) >= start for r in prior):
        return None
    hits = probe_windows((parse_ts(r["timestamp"]), r["asset_id"], probe_subject(r), _path(r), r["log_id"])
                         for r in prior)
    if (not hits or {k for ids in hits.values() for k in ids} != set(probes)
            or end - min(parse_ts(r["timestamp"]) for r in prior) > timedelta(minutes=15)):
        return None
    ordered = sorted(prior, key=lambda r: (parse_ts(r["timestamp"]), r["log_id"]))
    return {"diagnosis": "Malicious_Upload_After_Scan", "added": "Scan",
            "log_ids": [r["log_id"] for r in ordered] + files, "upload_access": files}


def revisit_supplement(seed, verdict, timeline, rows):
    """仅在模型已确认目录遍历且完整引用同一路径回访的情况下，补入前置探测。"""
    actor = seed.get("src_ip")
    stages = timeline.get("stages") or []
    if (not verdict.get("is_malicious") or verdict.get("attack_type") != "Path_Traversal_Privilege"
            or actor != verdict.get("attacker_ip") or seed.get("asset_id") != verdict.get("victim_asset")
            or seed.get("network_support") or protected_source(actor)
            or timeline.get("omitted") != ["Scan"] or timeline.get("unsupported") or timeline.get("order_conflict")
            or [(s["kind"], s["observation"]) for s in stages] != [
                ("Scan", "denied_path_revisited"), ("Path_Traversal_Privilege", "response_only")]):
        return None
    cited = set(verdict["evidence_log_ids"])
    proof = [r for r in rows if r.get("log_id") in cited and r.get("asset_id") == seed["asset_id"]
             and r.get("src_ip") == actor]
    links = path_revisits(proof)
    if len(links) != 1:
        return None
    link = links[0]
    followup = link["followup_id"]
    if (link["probe_ids"] != stages[0]["log_ids"] or followup not in stages[1]["log_ids"]
            or followup not in seed["evidence_log_ids"]):
        return None
    return {"diagnosis": "Path_Traversal_Privilege_After_Scan", "added": "Scan",
            "log_ids": [*link["probe_ids"], followup], "path_revisit": link}


def login_supplement(seed, verdict, timeline, rows):
    """从原判中只补一个有双端证据支持的阶段，审核时可用原始引用独立重算。"""
    actor = seed.get("src_ip")
    missing = timeline.get("omitted")
    stages = timeline.get("stages") or []
    if (missing not in (["Brute_Force"], ["Scan"]) or len(stages) not in {2, 3}
            or not verdict.get("is_malicious") or timeline.get("unsupported") or timeline.get("order_conflict")
            or seed.get("network_support") or protected_source(actor)
            or actor != verdict.get("attacker_ip") or seed.get("asset_id") != verdict.get("victim_asset")):
        return None
    kinds = [s["kind"] for s in stages]
    if (kinds[:-1] not in (["Scan", "Brute_Force"], ["Brute_Force"]) or kinds[-1] not in SIGNAL_TYPES.values()
            or missing[0] not in kinds[:-1] or stages[-1]["observation"] != "response_only"
            or stages[-2]["observation"] != "failed_logins"
            or [k for k in reversed(kinds) if k != missing[0]] != verdict["attack_type"].split("_After_")):
        return None

    cited = set(verdict["evidence_log_ids"])
    indexed = {r["log_id"]: r for r in rows if r.get("log_id") in cited}
    if len(indexed) != len(cited) or sum(r.get("log_id") in cited for r in rows) != len(cited):
        return None
    groups = [s["log_ids"] for s in stages]
    ids = {key for group in groups for key in group}
    if (not all(groups) or len(ids) != sum(map(len, groups)) or not ids <= cited
            or not set(seed["evidence_log_ids"]).intersection(ids)):
        return None
    requests = {k for k, r in indexed.items() if r.get("log_source") == "nginx_access"}
    pairs = failure_pairs(rows, set(groups[-2]) | requests)
    if not pairs:
        return None
    auth_ids = {r["log_id"] for _, r in pairs}
    paired_ids = auth_ids | {p["log_id"] for p, _ in pairs}
    if not auth_ids <= set(groups[-2]) <= paired_ids or paired_ids.intersection(ids - set(groups[-2])):
        return None
    proof = [indexed[k] for k in ids | paired_ids]
    if (any(r.get("src_ip") != actor or r.get("asset_id") != seed["asset_id"] or not parse_ts(r.get("timestamp"))
            or not r.get("dest_ip") or not r.get("dest_port") for r in proof)
            or len({(r["dest_ip"], r["dest_port"]) for r in proof}) != 1
            or any(len({r[k] for r in proof if r.get(k)}) > 1 for k in ("user", "session_id"))):
        return None
    # 按原始时间重建顺序，不能仅凭阶段名称或回执中填写的起止时间建立联系。
    first, last = (parse_ts(pair[1]["timestamp"]) for pair in (pairs[0], pairs[-1]))
    entry = _path(pairs[0][0])
    for key in groups[-1]:
        r = indexed[key]
        if (r.get("log_source") != "nginx_access" or _path(r) != entry or not 200 <= (r.get("status_code") or 0) < 300
                or parse_ts(r["timestamp"]) <= last or not supports_request(r, kinds[-1])):
            return None
    if len(groups) == 3:
        probes = [indexed[k] for k in groups[0]]
        if (stages[0]["observation"] != "distinct_probes" or any(
                r.get("log_source") != "nginx_access" or r.get("status_code") not in {403, 404}
                or r.get("action_or_method") not in {"GET", "HEAD"} or parse_ts(r["timestamp"]) >= first
                for r in probes)):
            return None
        hits = probe_windows((parse_ts(r["timestamp"]), r["asset_id"], actor, _path(r), r["log_id"]) for r in probes)
        if {key for group in hits.values() for key in group} != set(groups[0]):
            return None
    proof.sort(key=lambda r: (parse_ts(r["timestamp"]), r["log_id"]))
    end = parse_ts(proof[-1]["timestamp"])
    if end - parse_ts(proof[0]["timestamp"]) > timedelta(minutes=15):
        return None
    # 未引用的成功登录只能阻止推断。可能涉及会话切换，交由复核人核查。
    target = pairs[0][1]
    if any(r.get("log_source") == "auth_log" and r.get("action_or_method") == "login_success"
           and all(r.get(k) == target.get(k) for k in ("src_ip", "asset_id", "dest_ip", "dest_port", "user"))
           and (stamp := parse_ts(r.get("timestamp"))) and first <= stamp <= end for r in rows):
        return None
    return {"diagnosis": "_After_".join(reversed(kinds)), "added": missing[0],
            "log_ids": [r["log_id"] for r in proof],
            "login_pairs": [{"request_id": p["log_id"], "failure_id": r["log_id"]} for p, r in pairs]}
