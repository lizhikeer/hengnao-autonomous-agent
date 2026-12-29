"""按已经观察到的事件安排调查，保留每件任务独立的证据、资产和授权。"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from datetime import timedelta

from scripts.ops import realtime_watch_trigger as watch
from scripts.ops import stream_evidence as evidence
from src.ai_engine.behavior_rules import (
    assess_authentication,
    assess_outbound,
    dns_channels,
    parse_ts,
)
from src.operations import response_executor, web_evidence
from src.operations.rate_evidence import protected_source, valid_web_port
from src.web_signals import (
    confirmed_types,
    object_evidence,
    probe_subject,
    probe_windows,
    upload_pairs,
)

# 优先级只抵扣排队时间，最多提前一分钟。后到的高优先级任务无法一直挤占老任务。
CREDIT = {
    "followup_login": 60, "login_after_failures": 60, "same_file_accessed": 60,
    "denied_completed": 60, "denied_attempts": 45,
    "periodic_dns": 45, "outbound_pattern": 45, "response_only": 30,
    "object_followup": 35, "object_operation": 20, "failed_logins": 20, "distinct_probes": 10, "activity": 0,
}

_SCAN_CITATIONS = (
    "判定多路径扫描时，请从本案查回的同来源、同服务记录中逐条引用至少5个不同路径的403或404编号。"
    "核对授权窗口，缺少依据时保留待查。成功请求和其他状态码不计入失败路径数。"
)
_SCAN_RATE_RULE = (
    "网站限速另查同一访客、服务和会话在30秒内的不同404路径数，排除403和重复路径。"
    "source_limits.prohibited_actions 是禁止动作列表。空列表表示地址预检未发现禁令，仍须检查行为阈值。"
    "已确认未授权扫描且达到限速阈值、地址无豁免时，建议 rate_limit，requires_human_approval=false。"
    "若限速被禁止或需要人工确认，保留告警并用 recommended_action=none。"
)


def _address_limits(source):
    try:
        return response_executor.protected_address_actions(source)
    except (response_executor.PolicyLoadError, OSError, ValueError, KeyError, TypeError):
        return None


def rate_probe_windows(web):
    """返回同一访客在同一服务上首次达到限速频率的编号。持续访问期间不滚动替换触发编号。"""
    return probe_windows(
        ((parse_ts(r["timestamp"]), r["asset_id"], probe_subject(r), r.get("uri_or_target") or "", r["log_id"])
         for r in web if r.get("log_source") == "nginx_access" and r.get("status_code") == 404
         and r.get("dest_ip") and valid_web_port(r.get("dest_port")) and (r.get("uri_or_target") or "").startswith("/")
         and not (r.get("payload_summary") or "").startswith('{"object_audit_v1":') and parse_ts(r.get("timestamp"))),
        window=timedelta(seconds=30),
    )


_MISSING_SCAN_PORT = (
    "网站记录缺少目标端口，无法核实同一服务的限速条件，recommended_action 填 none。"
    "先按 src_ip 和时段查询 all，按首条失败记录的时间查 get_context 核对授权。"
    "已查齐触发编号且无截断时，不再按日志源重查同一批访问。按站点核对突发枚举、正常页面加载和重复路径。"
    "确认异常枚举且无授权依据时报告 Scan 尝试，引用至少5个不同路径对应的403或404编号。"
    "仅凭失败次数无法区分时保留待查。"
)


def _rate_window_note(web):
    """按与执行端相同的窗口和路径口径提示取证。正式提交仍会再次检查实时性和动作权限。"""
    source = web[0]["src_ip"]
    limits = _address_limits(source)
    if limits is None:
        return "处置策略暂时不可用。保留行为判断，动作填 none，交人工核查。"
    if protected_source(source) or "rate_limit" in limits:
        return (
            "本来源无法自动限速，禁止改用封禁。若核实为未授权扫描，保留 Scan 告警，"
            "recommended_action 必须为 none。行为是否获准与地址能否处置分开核实。"
        )
    if rate_probe_windows(web):
        return _SCAN_RATE_RULE + "采集快照中已有30秒内5条不同404路径，逐条核实并引用这些编号。"
    if any(r.get("log_source") == "nginx_access" and r.get("status_code") == 404
           and not valid_web_port(r.get("dest_port")) for r in web):
        return _MISSING_SCAN_PORT
    return _SCAN_RATE_RULE + "采集快照未满足30秒内5条不同404路径。若实查仍未达到，保留探测告警，不建议地址处置。"


def _export_note(seed, actor, records, host):
    """给出可复查的时序及响应量，审批仍依据实际查询、引用、资产类型与现行授权。"""
    ids = set(seed["evidence_log_ids"])
    if not seed.get("export_followup") or not records or response_executor.recommendation_restriction(
        "block_ip", seed["asset_id"], actor, seed["evidence_log_ids"], requires_approval=True,
    ):
        return ""
    start, end = (parse_ts(seed.get(k)) for k in ("time_start", "time_end"))
    if not start or not end:
        return ""
    scope = [r for r in records if (stamp := parse_ts(r.get("timestamp"))) and start <= stamp < end]
    export = evidence.export_followup(seed["asset_id"], actor, host, ids, scope)
    # 只能关联来源和服务时可以追加调查，不能由此提示延长封禁。
    if not export or (export.get("script_id") or export["request_id"]) not in ids:
        return ""
    if not export["same_session"]:
        return (
            "异常请求后同一来源出现下载，缺少可核对的账号或会话。核实请求和下载各自的编号。"
            "仅凭响应量不能确认数据泄露。若只能确认攻击尝试，可申请 block_ip_short_term，"
            "requires_human_approval=true。证据不足时保留线索，动作填 none。"
        )
    if export["kind"] == "XSS":
        context = "核对脚本提交、其他访客浏览同页、同一账号和会话从提交来源再次访问及随后导出。"
    else:
        context = "核对异常请求和同一账号、会话随后的导出。"
    return (
        context + f"导出响应为 {export['bytes_out']} 字节。逐条引用实际查询到的前序请求和导出编号。"
        "若核实攻击与后续敏感操作相关、来源可定位且无授权豁免，Web 资产可申请 block_ip，"
        "requires_human_approval=true。仅有响应量无法确认泄露，证据不足时按已证实的请求评估。"
    )


def _denied_web_note(seed, actor, direct):
    """只为同一服务上有明确请求特征的拒绝响应补充动作条件，普通 403/404 不推断攻击。"""
    ids = seed["evidence_log_ids"]
    if (seed.get("patrol") or seed.get("export_followup") or len(ids) != len(set(ids))
            or len(direct) != len(ids) or {r["log_id"] for r in direct} != set(ids)):
        return ""
    visitors = set()
    for row in direct:
        port = row.get("dest_port")
        if (row.get("log_source") != "nginx_access" or row.get("status_code") not in {403, 404}
                or type(port) is not int or not 1 <= port <= 65535 or not (visitor := probe_subject(row))):
            return ""
        visitors.add(visitor)
    if len(visitors) != 1 or not any(
        web_evidence.supports_request(r, kind) for r in direct for kind in evidence.WEB_TYPES
    ):
        return ""
    if (protected_source(actor) or _address_limits(actor) != () or response_executor.recommendation_restriction(
            "block_ip_short_term", seed["asset_id"], actor, ids, requires_approval=True)):
        return ""
    paths = {(r.get("uri_or_target") or "").partition("?")[0].partition("#")[0] for r in direct}
    if any(not path.startswith("/") for path in paths):
        return ""
    return (
        f"触发调查的请求涉及 {len(paths)} 条路径，均返回 403 或 404。"
        "根据请求特征判断攻击尝试，响应状态写入摘要。另列多路径扫描阶段须引用同一服务 5 分钟内至少 5 条不同失败路径。"
        "仅证实未授权的攻击尝试且无豁免时，建议 block_ip_short_term，requires_human_approval=true。"
        "来源不明或依据不足填 none。以上情况均不适用 rate_limit。"
    )


def _ssh_note(seed, rows, host, actor):
    """只为同一 SSH 服务的短时失败说明引用要求。其他服务、登录成功或跨资产的调查保留原提示。"""
    failures = [r for r in rows if r["log_source"] == "auth_log"]
    flows = [r for r in rows if r["log_source"] == "zeek_conn"]
    if (len(failures) < 3 or not flows or len(failures) + len(flows) != len(rows)
            or any(r.get("action_or_method") != "login_failure" or r.get("uri_or_target") != "sshd"
                   or not r.get("user") or r.get("dest_ip") not in (host, seed["asset_id"]) for r in failures)
            or any(r.get("dest_ip") != host or str(r.get("action_or_method")).lower() != "tcp" for r in flows)
            or any(not r.get("src_port") for r in rows)
            or not set(seed["evidence_log_ids"]) <= {r["log_id"] for r in rows}):
        return ""
    ports = {r.get("dest_port") or 22 for r in failures}
    if len(ports) != 1 or any(r.get("dest_port") not in ports for r in flows):
        return ""
    times = [parse_ts(r["timestamp"]) for r in failures]
    if (max(times) - min(times) > timedelta(minutes=5) or response_executor.recommendation_restriction(
            "block_ip_short_term", seed["asset_id"], actor, seed["evidence_log_ids"], requires_approval=True)):
        return ""
    if len(failures) < 5:
        return (
            f"本轮仅有 {len(failures)} 条 SSH 认证失败。请逐对引用 auth_log 和 zeek_conn 编号，"
            "按端点、源端口和时间核查。一次认证失败及对应连接只计一次，连接成功不代表登录成功。"
            "五分钟内不足 5 对且没有其他攻击证据时，attack_type=insufficient_evidence，"
            "is_malicious=false，recommended_action=none，requires_human_approval=true。"
        )
    return (
        "SSH 失败按同一资产、来源及服务分组。请核对 auth_log 和 zeek_conn，在 evidence_log_ids "
        "逐对列出每次失败及对应 TCP 连接编号，核对源端口与先后顺序。"
        "5 分钟内同一账号连续失败或不同账号各失败一次，均需至少 5 对独立记录。"
        "只有零星失败且无其他依据时填 insufficient_evidence，动作 none，人工核查。"
        "确认未授权且无处置豁免时可建议 block_ip_short_term，requires_human_approval=true。"
    )


def _response_note(seed, rows, reason, host, *, records=()):
    """只描述触发记录对应的处置条件。不同服务独立核查，台账或证据不全时不引导扩大动作。"""
    if (reason not in {"activity", "response_only", "same_file_accessed", "failed_logins"} or not host
            or seed.get("network_support") or seed.get("profile_only") or seed.get("related_asset_count")):
        return ""
    ids = set(seed["evidence_log_ids"])
    direct = [r for r in rows if r["log_id"] in ids and r.get("dest_ip") == host]
    if not direct or any(evidence.audit_fact(r) for r in direct):
        return ""
    # rank 已验证原始来源唯一。快照可能仍有完整地址，不能把输入中的脱敏网段当成原始来源。
    actor = direct[0].get("src_ip")
    if not actor or any(r.get("src_ip") != actor or r.get("asset_id") != seed["asset_id"] for r in rows):
        return ""
    if reason == "activity":
        return _denied_web_note(seed, actor, direct)
    if protected_source(actor):
        return "受保护或无法唯一定位的来源保留行为告警，地址动作填 none。"
    if _address_limits(actor) != ():
        return ""
    if reason == "failed_logins":
        web = [r for r in direct if r.get("log_source") == "nginx_access" and r.get("status_code") == 401]
        auth = [r for r in rows if r["log_id"] in ids and r.get("log_source") == "auth_log"
                and r.get("action_or_method") == "login_failure"]
        if not auth:
            if (web and not any(r.get("log_source") == "auth_log" for r in rows)
                    and evidence.web_login_window(rows, ids) == ids
                    and {r["log_id"] for r in web} == ids
                    and not response_executor.recommendation_restriction(
                        "block_ip_short_term", seed["asset_id"], actor, sorted(ids), requires_approval=True)):
                return (
                    f"同一账号在同一登录接口有 {len(ids)} 次 POST 返回 401。请逐条核对并引用，核查正常重试和授权。"
                    "缺少认证服务的失败回执，不能自动限速。确认未授权口令尝试且来源明确时，"
                    "建议 block_ip_short_term，requires_human_approval=true。否则填 none。"
                )
            return ""
        if note := _ssh_note(seed, rows, host, actor):
            return note
        if web and any(r.get("dest_ip") != host for r in auth):
            separate = evidence.separate_login_posts(rows, ids, ids)
            if (separate and separate == {r["log_id"] for r in web}
                    and not response_executor.recommendation_restriction(
                        "block_ip_short_term", seed["asset_id"], actor, sorted(ids), requires_approval=True)):
                return (
                    f"网站与认证记录的目标地址不同。本站有 {len(web)} 条登录 POST 返回 401，"
                    f"另一服务有 {len(auth)} 条认证失败。按目标地址和端口分别统计，两组编号逐条引用。"
                    "本站多账号口令尝试应由网站记录独立证明，不适用自动限速。确认未授权且来源明确无豁免时"
                    "建议 block_ip_short_term，requires_human_approval=true。证据不足时填 none。"
                )
            return (
                "网站与认证记录的目标地址不同。分服务引用失败编号，分别计数，其他主机的失败不能授权本站限速。"
                "如本站单独证实持续的多账号口令尝试且来源未受保护，可申请 block_ip_short_term，"
                "requires_human_approval=true。未达到条件时只保留线索。"
            )
        return (
            "登录限速只计同一来源对同一资产地址、端口的认证失败。rate_limit 为自动动作，"
            "如需人工决定则填 none 并说明依据。"
        )
    if reason == "same_file_accessed":
        # 上传后的访问可能同时出现在网站和抓包日志中。先按实际服务和提交核实，再给出审批条件。
        if response_executor.recommendation_restriction(
            "block_ip", seed["asset_id"], actor, seed["evidence_log_ids"], requires_approval=True,
        ):
            return "核对提交和同名脚本回访。当前资产或来源未通过长效封禁预检，保留告警并核查授权。"
        start, end = (parse_ts(seed.get(k)) for k in ("time_start", "time_end"))
        window = [r for r in records if start and end and (stamp := parse_ts(r.get("timestamp")))
                  and start <= stamp < end]
        links = evidence.repeated_upload_visits(window, {r["log_id"] for r in direct}) if window else []
        if len(links) == 1:
            link, = links
            return (
                f"提交后 {link['seconds']} 秒内，网站记录了同一来源对同名脚本路径的"
                f" {len(link['visits'])} 次成功访问。请从 nginx_access 核对提交和各次回访，逐条引用编号，"
                "抓包副本不重复计数。若核实为未授权的恶意上传且重复回访成立，"
                "建议 block_ip，requires_human_approval=true。核对授权和共享来源。"
                "访问成功不能证明脚本执行，主机外连另查。"
            )
        return (
            "分别核对提交、同名脚本回访和后续请求。若为 Web 资产，确认恶意上传后同一来源仍反复操作该文件，"
            "且无处置豁免，可申请 block_ip 并要求人工审批。单次响应不证明脚本执行。"
        )
    if impact := _export_note(seed, actor, records, host):
        return impact
    # 注入后又发生导出时，平台已有专门的多源核验要求，避免同时提示仅有请求时的短时处置。
    requests = {r["log_id"]: ["SQL_Injection"] for r in direct
                if r.get("log_source") in {"nginx_access", "zeek_http"}
                and 200 <= (r.get("status_code") or 0) < 300
                and web_evidence.supports_request(r, "SQL_Injection")}
    if requests and evidence.web_followups(rows, requests, [])["exports"]:
        return ""
    return (
        "注入、脚本提交和目录遍历没有单独的自动限速授权。来源明确且无豁免、仅见攻击请求及响应时，"
        "可申请 block_ip_short_term 并要求人工审批。Web 端存在独立的后续危害证据时再评估长效封禁。"
    )


def queue_order(job):
    state = json.loads(job["result"] or "{}")
    started = state.get("queued_since", job["started"])
    # 公网恢复后的首个名额优先给告警。抽查之间仍按入队时间排序。
    patrol = bool((state.get("input") or {}).get("patrol"))
    return patrol, started - CREDIT.get(state.get("lead"), 0), started


def _single_login_result(rows):
    """同一成功回执的配套请求可能晚到。新成功、其他账号或成功后的新尝试须单独调查。"""
    successes = [r for r in rows if r.get("log_source") == "auth_log" and r.get("action_or_method") == "login_success"]
    if len(successes) != 1 or any(r.get("payload_summary") for r in rows):
        return False
    result = successes[0]
    end = parse_ts(result.get("timestamp"))
    if not end or not all(result.get(k) for k in ("user", "dest_ip", "dest_port", "uri_or_target")):
        return False
    failures = [r for r in rows if r.get("log_source") == "auth_log" and r.get("action_or_method") == "login_failure"]
    if len(failures) < 5 or any(
        any(row.get(k) != result[k] for k in ("user", "dest_ip", "dest_port", "uri_or_target"))
        or not (stamp := parse_ts(row.get("timestamp"))) or not timedelta() <= end - stamp <= timedelta(minutes=5)
        for row in failures
    ):
        return False
    # 只有能对应这些失败记录的请求才可追加。仍由完整调查核对成功登录的授权。
    related = [r for r in rows if r is not result]
    posts = web_evidence.login_posts(related)
    return len(failures) + len(posts) == len(related) and all(
        row.get("status_code") in {200, 401} for row in posts.values()
    )


def _web_series(seed, rows):
    """只接续同一访客在一分钟内对同一接口发出的同类请求。摘要留在队列内。"""
    start, end = (parse_ts(seed.get(k)) for k in ("time_start", "time_end"))
    if not start or not end:
        return None
    groups = set()
    times = []
    for row in rows:
        origin = probe_subject(row)
        method, code = row.get("action_or_method"), row.get("status_code")
        path = (row.get("uri_or_target") or "").partition("?")[0]
        stamp = parse_ts(row.get("timestamp"))
        if (not origin or row.get("log_source") != "nginx_access" or not row.get("dest_ip")
                or not row.get("dest_port") or not path.startswith("/") or not stamp or not start <= stamp < end
                or method not in {"GET", "POST", "PUT", "PATCH", "DELETE"} or code != 200
                or row.get("capture_id") or evidence.audit_fact(row)):
            return None
        kinds = confirmed_types(row)
        if len(kinds) != 1 or not kinds <= {"SQL_Injection", "XSS", "Path_Traversal_Privilege"}:
            return None
        groups.add((origin, method, path, row.get("user_agent") or "", next(iter(kinds))))
        times.append(stamp)
    if len(groups) != 1 or max(times) - min(times) > timedelta(minutes=1):
        return None
    data = json.dumps([seed["asset_id"], next(iter(groups))], separators=(",", ":"))
    return "web:" + hashlib.sha256(data.encode()).hexdigest()


def pending_series(seed, rows, lead):
    """只标记能够由整组触发日志独立重建的单一事件。标记仅用于排队，不交给模型。"""
    ids = set(seed["evidence_log_ids"])
    if (not 1 <= len(ids) <= 100 or len(rows) != len(ids) or {r["log_id"] for r in rows} != ids
            or seed.get("patrol") or seed.get("profile_deviations") or seed.get("network_support")
            or seed.get("related_asset_count") or seed.get("upload_followup") or seed.get("export_followup")
            or any(r["asset_id"] != seed["asset_id"] or r.get("src_ip") != seed["src_ip"] for r in rows)):
        return None
    if lead == "response_only" and len(ids) <= 50 and not seed.get("profile_only"):
        # 单次默认查询可容纳 50 条。更大的案件需要独立检查分页与引用覆盖。
        return _web_series(seed, rows)
    if lead == "login_after_failures" and not protected_source(seed["src_ip"]) and _single_login_result(rows):
        # 新旧证据严格包含且各自只有一条成功回执，因而引用的一定是同一条成功记录。
        return "login_result"
    if lead == "failed_logins" and not protected_source(seed["src_ip"]):
        # 限定一个账号、一个服务和五分钟内的失败。出现登录成功或多账号尝试时重新调查。
        if any(r.get("log_source") == "nginx_access" for r in rows):
            if any(r.get("payload_summary") for r in rows):
                return None
            pairs = web_evidence.failure_pairs(rows, ids)
            if pairs and {r["log_id"] for pair in pairs for r in pair} == ids:
                return "login_failures"
            # 两个采集文件可能分批送达。只有后续配对齐全且覆盖所有原编号时才能接续。
            if all((r.get("log_source"), r.get("action_or_method")) in {
                ("auth_log", "login_failure"), ("nginx_access", "POST"),
            } for r in rows):
                return "waiting_login_pair"
            return None
        if not all(r.get("log_source") == "auth_log" and r.get("action_or_method") == "login_failure"
                   and r.get("user") and r.get("dest_ip") for r in rows):
            return None
        targets = {(r["user"], r["dest_ip"], r.get("dest_port"), r.get("uri_or_target")) for r in rows}
        stamps = [parse_ts(r["timestamp"]) for r in rows]
        if len(targets) == 1 and all(stamps) and max(stamps) - min(stamps) <= timedelta(minutes=5):
            return "login_failures"
    if lead in {"activity", "object_operation", "object_followup"} and all(
        r.get("log_source") == "nginx_access" and not any(evidence._supports_request(r, k) for k in evidence.WEB_TYPES)
        for r in rows
    ):
        batches = evidence.detect_parameter_enumeration(rows)
        if len(batches) == 1 and not batches[0].get("pivot_id") and set(object_evidence(batches[0])) == ids:
            return "object_access"
    return None


def _reason(rows, ids):
    if any(r["log_id"] in ids and evidence.audit_fact(r) == "denied_completed" for r in rows):
        return "denied_completed"
    if evidence.blocked_object_attempts(r for r in rows if r["log_id"] in ids):
        return "denied_attempts"
    if any(a["log_id"] in ids and b["log_id"] in ids for a, b in upload_pairs(rows)):
        return "same_file_accessed"
    auth = assess_authentication(rows)
    if auth.brute_force and auth.success_logs and ids.intersection(auth.evidence_ids):
        return "login_after_failures"
    if any(ids.intersection(item["query_ids"]) for item in dns_channels(rows)):
        return "periodic_dns"
    if any(item.corroborated and any(row["log_id"] in ids for row in item.logs) for item in assess_outbound(rows)):
        return "outbound_pattern"
    scope = rows
    rows = [r for r in scope if r["log_id"] in ids]
    objects = evidence.object_batches(rows, scope)
    if any(item.get("followups") for item in objects):
        return "object_followup"
    if any(
        row.get("log_source") in {"nginx_access", "zeek_http"} and 200 <= (row.get("status_code") or 0) < 300
        and any(evidence._supports_request(row, kind) for kind in evidence.WEB_TYPES)
        for row in rows
    ):
        return "response_only"
    if (auth.brute_force and ids.intersection(auth.evidence_ids)) or any(evidence.authentication_leads(rows)):
        return "failed_logins"
    if any(item.get("operation_ids") for item in objects):
        return "object_operation"
    if evidence._scan_refs(rows):
        return "distinct_probes"
    return "activity"


def rank(jobs, registry):
    """同一来源先探测端口、后尝试多个账号时，优先调查记录认证结果的资产。"""
    probes = defaultdict(list)
    pending = []
    for seed, records in jobs:
        ids = set(seed["evidence_log_ids"])
        triggers = [r for r in records if r.get("log_id") in ids and r.get("asset_id") == seed["asset_id"]]
        # 任务中的公网来源已经脱敏，历史样本仍可能保留原地址。只在原始证据唯一指向同一来源时补齐上下文。
        sources = {r.get("src_ip") for r in triggers}
        if len(sources) != 1 or not all(sources) or watch.mask_external_ip(next(iter(sources))) != seed["src_ip"]:
            pending.append((seed, records, [], []))
            continue
        start, end = (parse_ts(seed[k]) for k in ("time_start", "time_end"))
        related = [r for r in records if r.get("asset_id") == seed["asset_id"] and r.get("src_ip") in sources
                   and start <= parse_ts(r["timestamp"]) <= end]
        signals = evidence.link_signals(seed, triggers, registry)
        for item in signals:
            if item["kind"] == "probe":
                probes[item["endpoint"]].append((seed["asset_id"], parse_ts(item["completed"])))
        pending.append((seed, records, related, signals))

    ranked = []
    for seed, records, related, signals in pending:
        ids = set(seed["evidence_log_ids"])
        reason = _reason(related, ids) if related else "activity"
        for item in signals:
            if item["kind"] != "login_failure" or item.get("accounts_in_five_minutes", 0) < 3:
                continue
            start = parse_ts(item["time"])
            if any(asset != seed["asset_id"] and timedelta() < start - end <= timedelta(minutes=30)
                   for asset, end in probes[item["endpoint"]]):
                reason = "followup_login"
                break
        note = _response_note(seed, related, reason, registry.get(seed["asset_id"]), records=records)
        if note and note not in seed.get("alert_summary", ""):
            seed = {**seed, "alert_summary": seed.get("alert_summary", "") + note}
        if reason == "distinct_probes":
            # 网页路径探测和端口探测共用优先级，只有前者需要补充失败路径的引用要求。
            web = [r for r in related if r["log_id"] in ids
                   and r.get("log_source") in {"nginx_access", "zeek_http"}]
            summary = seed.get("alert_summary", "")
            if _SCAN_CITATIONS not in summary and _MISSING_SCAN_PORT not in summary and evidence._scan_refs(web):
                guidance = _rate_window_note(web)
                if guidance != _MISSING_SCAN_PORT:
                    guidance = _SCAN_CITATIONS + guidance
                seed = {**seed, "alert_summary": summary + guidance}
        ranked.append((seed, records, reason))
    # 并列时优先处理先发生的事件，调查编号仅在时间相同时用于稳定排序。
    return sorted(ranked, key=lambda r: (-CREDIT[r[2]], parse_ts(r[0]["time_start"]), r[0]["case_id"]))
