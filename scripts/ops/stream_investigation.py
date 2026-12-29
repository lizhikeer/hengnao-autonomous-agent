"""本地独立取证。核对登记日志、资产和知识，向处置模块提供经验证的调查结果。"""

from __future__ import annotations

import hashlib
import json
import os
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from uuid import uuid4

from scripts.ops import stream_evidence, stream_response
from src import investigation_scope
from src.ai_engine.investigation import InvestigationSession
from src.operations import rate_evidence, web_evidence
from src.web_signals import object_evidence, probe_subject


def scan_window(rows, seed, *, for_response=False):
    """缺端口的旧记录可以核对同源路径探测，自动限速须另行确认同一服务。"""
    if rate_evidence.protected_source(seed["src_ip"]):
        return set()
    misses = [
        r for r in rows
        if r["log_id"] in seed["evidence_log_ids"] and r["src_ip"] == seed["src_ip"]
        and r["asset_id"] == seed["asset_id"] and r["log_source"] == "nginx_access"
        and r.get("status_code") == 404 and r.get("uri_or_target")
    ]
    if not misses:
        return set()
    end = max(datetime.fromisoformat(r["timestamp"]) for r in misses)
    return set(rate_evidence.select(
        (rate_evidence.event(r) for r in misses), now=end, category="Scan", max_age=30, for_response=for_response,
    ))


def same_event(source, row):
    """核对快照和工具响应，仅对可空文本兼容 ClickHouse 空串与 JSON null。"""
    fixed = ("trace_id", "src_ip", "dest_ip", "asset_id", "log_source", "status_code", "uri_or_target",
             "action_or_method", "src_port", "dest_port", "bytes_out")
    if not source or any(source.get(k) != row.get(k) for k in fixed):
        return False
    for key in ("payload_summary", "user", "session_id", "user_agent"):
        left, right = source.get(key), row.get(key)
        if left != right and not (left in (None, "") and right in (None, "")):
            return False
    return datetime.fromisoformat(source["timestamp"]) == datetime.fromisoformat(row["timestamp"])


def _alert_key(seed, local_id, proof, rows):
    """绑定父案与本地实际读回的事件，防止重试或合并任务时套用其他样本的结论。"""
    fields = ("log_id", "trace_id", "asset_id", "src_ip", "dest_ip", "dest_port", "src_port", "timestamp",
              "log_source", "status_code", "uri_or_target", "action_or_method", "user", "session_id",
              "bytes_out", "payload_summary", "user_agent")
    events = [[r.get(k) for k in fields] for r in sorted(rows, key=lambda r: r["log_id"])]
    payload = [seed["case_id"], seed["asset_id"], seed["src_ip"], local_id,
               proof["diagnosis"], proof["risk"], proof["log_ids"], events]
    return hashlib.sha256(json.dumps(payload, separators=(",", ":")).encode()).hexdigest()


def _scan_key(seed, local_id, rows, window):
    """把扫描授权与原案、完整查询、触发编号和单个台账窗口绑定。队列只保留摘要。"""
    proof = {"diagnosis": "none", "risk": "LOW", "log_ids": sorted(seed["evidence_log_ids"])}
    digest = _alert_key(seed, local_id, proof, rows)
    data = [digest, seed["time_start"], seed["time_end"], window]
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def verified_scan_scope(seed, local, rows, timeline, *, original_seed=None):
    """核验本地扫描依据和现有台账。补查还需核对原始查询与新窗口的归属。"""
    source = seed["src_ip"]
    # 补查使用独立编号和更窄的时间窗。只用原案输入复算本地快照，模型引用始终按补查编号验证。
    if original_seed is not None:
        start, end = (stream_evidence.parse_ts(original_seed.get(k)) for k in ("time_start", "time_end"))
        begin, stop = (stream_evidence.parse_ts(seed.get(k)) for k in ("time_start", "time_end"))
        if (not original_seed.get("case_id") or original_seed["case_id"] in {seed["case_id"], (local or {}).get("case_id")}
                or original_seed.get("network_support") or original_seed.get("profile_deviations")
                or original_seed.get("profile_only") or original_seed.get("related_asset_count")
                or not all((start, end, begin, stop)) or not start <= begin < stop <= end
                or seed.get("subject_only") is not True or original_seed.get("src_ip") != source
                or original_seed.get("asset_id") != seed["asset_id"]
                or (original_seed.get("dest_ip") and original_seed["dest_ip"] != seed.get("dest_ip"))
                or len(original_seed.get("evidence_log_ids") or []) != len(set(seed["evidence_log_ids"]))
                or set(original_seed.get("evidence_log_ids") or []) != set(seed["evidence_log_ids"])
                or any(not (stamp := stream_evidence.parse_ts(r.get("timestamp"))) or not begin <= stamp < stop
                       or r.get("asset_id") != seed["asset_id"] or r.get("src_ip") != source
                       or (seed.get("dest_ip") and r.get("dest_ip") != seed["dest_ip"]) for r in rows)):
            return False
    if (not local or not local.get("scan_key") or not local.get("case_id") or local["case_id"] == seed["case_id"]
            or local.get("verified") is not True or local.get("failures") or local.get("evidence_gap")
            or local.get("retrieval") != "ok" or local.get("alert") or local.get("diagnosis") != "none"
            or local.get("risk_level") != "LOW" or local.get("recommendation") != "none"
            or rate_evidence.protected_source(source) or seed.get("network_support") or seed.get("profile_deviations")
            or timeline.get("object_access") or timeline.get("object_audits") or timeline.get("upload_steps")
            or timeline.get("unresolved_signals") or any(timeline.get("web_followups", {}).values())):
        return False
    group = [r for r in rows if r.get("src_ip") == source and r.get("asset_id") == seed["asset_id"]]
    ids = {r["log_id"] for r in group}
    web = {r["log_id"] for r in group if r["log_source"] in {"nginx_access", "zeek_http"}}
    if (not web or len(ids) != len(group) or not set(seed["evidence_log_ids"]) <= web
            or ids != set(local.get("authorized_scan_ids") or []) or ids != set(local.get("evidence_log_ids") or [])
            or web != set(timeline.get("authorized_scan_ids") or [])
            or len({(r.get("dest_ip"), r.get("dest_port")) for r in group}) != 1
            or any(r.get("user") or not r.get("dest_ip") or not r.get("dest_port")
                   or r["log_source"] not in {"nginx_access", "zeek_http", "zeek_conn"} for r in group)):
        return False
    # 本地调查可能提前完成。结案前重新读取当前窗口，已撤销或内容变化时保留人工复核。
    try:
        return any(
            local["scan_key"] == _scan_key(original_seed or seed, local["case_id"], group, window)
            and all(stream_response.window_matches(window, row["timestamp"]) for row in group)
            for window in stream_response.scan_windows(seed)
        )
    except (TypeError, ValueError, KeyError, OverflowError):
        return False


def confirmed_scan(seed, verdict, local, rows, timeline, *, original_seed=None):
    """授权、模型结论和完整引用全部一致时，才确认授权扫描。"""
    if (verdict.get("is_malicious") is not False or verdict.get("attack_type") != "none"
            or verdict.get("risk_level") != "LOW" or verdict.get("recommended_action") != "none"
            or verdict.get("requires_human_approval") is not False or verdict.get("attacker_ip") != seed["src_ip"]
            or verdict.get("victim_asset") != seed["asset_id"] or verdict.get("case_id") != seed["case_id"]
            or set(verdict.get("evidence_log_ids") or []) != set((local or {}).get("evidence_log_ids") or [])):
        return False
    return verified_scan_scope(seed, local, rows, timeline, original_seed=original_seed)


def _local_alert(seed, verdict, observed, known, context):
    """核对本地实际引用的各阶段。只产生独立告警，不生成处置申请或可入库的模型回执。"""
    kind = verdict["attack_type"]
    source = seed["src_ip"]
    if (not verdict["is_malicious"] or verdict["risk_level"] not in {"MEDIUM", "HIGH", "CRITICAL"}
            or verdict["victim_asset"] != seed["asset_id"] or seed.get("network_support")
            or seed.get("profile_only") or verdict["case_id"] == seed["case_id"]):
        return None
    ids = set(verdict["evidence_log_ids"])
    if not ids or not ids <= observed.keys() or len(ids) != len(verdict["evidence_log_ids"]):
        return None
    rows = [observed[k] for k in ids]
    if any(stream_evidence.audit_fact(r) for r in rows):
        return None  # 授权与事务结果已有独立告警。
    if kind == "C2_Exfiltration":
        # 只呈现与主机和对端对应的外连迹象。解析器和网络设备不据此成为处置目标。
        if context.get("ip") != source or not any(r.get("dest_ip") == verdict["attacker_ip"] for r in rows):
            return None
    elif verdict["attacker_ip"] != source:
        return None
    conflict, review = stream_evidence.review(verdict, list(observed.values()))
    if conflict or review["unsupported"] or review["order_conflict"]:
        return None
    stages = [s for s in review["stages"] if s["kind"] in kind.split("_After_")]
    proof = {k for step in stages for k in step["log_ids"]}
    if not proof.intersection(seed["evidence_log_ids"]) or not proof <= ids:
        return None
    alert = {"diagnosis": kind, "risk": verdict["risk_level"], "log_ids": sorted(proof)}
    if any(stage["observation"] == "session_object_access" for stage in stages):
        alert["observation"] = "session_object_access"
    alert["key"] = _alert_key(seed, verdict["case_id"], alert, [known[k] for k in ids])
    return alert


def _object_notice(seed, rows):
    """只提示已观察到的批量操作。缺少应用授权时保留原来的证据不足结论。"""
    triggers = set(seed["evidence_log_ids"])
    for batch in stream_evidence.detect_parameter_enumeration(rows, sessions=[]):
        operations = batch.get("operation_ids", [])
        links = batch.get("followups")
        if not links or len(operations) < 2:
            continue
        # 读取、两次不同对象的提交和关联回查必须同属本次触发，排除普通浏览后单次下单。
        ids = object_evidence(batch)
        if set(ids) <= triggers:
            return {"observation": "object_followup", "diagnosis": "insufficient_evidence", "risk": None,
                    "log_ids": ids, "reads": len(batch["log_ids"]), "operations": len(operations),
                    "followups": links}
    return None


def _session_chain(seed, records):
    """仅对已有脚本提交、页面浏览和至少三笔对象读取的告警核对访客。"""
    if (seed.get("subject_only") or seed.get("related_asset_count") or seed.get("run_mode") != "evaluation"
            or len(seed.get("evidence_log_ids", [])) < 4):
        return []
    return stream_evidence.session_access(seed, records)


def _read_session_view(seed, local_id, chain, records, observed):
    """独立回读同站访问，只向研判器提供经核对的浏览记录，不引入其他访客的活动。"""
    script, view, *reads = chain
    if not {script, *reads} <= observed.keys() or view in observed:
        return None
    host = observed[script]["dest_ip"]
    if not host or (seed.get("dest_ip") and seed["dest_ip"] != host):
        return None
    result = stream_response.call_api("query_logs", {
        "case_id": local_id, "dest_ip": host, "log_source": "nginx_access", "limit": 100,
        "time_start": seed["time_start"], "time_end": seed["time_end"],
    })
    meta = result.get("meta") or {}
    rows = result.get("items") or []
    if (meta.get("mock") or meta.get("backend_available") is False or meta.get("data_source") != "clickhouse"
            or not rows or meta.get("total") != len(rows) or len(rows) > 100):
        return None
    # 用本次完整回读排除第三个来源、重复编号及晚到的冲突请求，再核对每笔记录的原始字段。
    start, end = (stream_evidence.parse_ts(seed[k]) for k in ("time_start", "time_end"))
    if any(r.get("asset_id") != seed["asset_id"] or r.get("dest_ip") != host
           or r.get("log_source") != "nginx_access" or not r.get("log_id")
           or not (at := stream_evidence.parse_ts(r.get("timestamp"))) or not start <= at < end for r in rows):
        return None
    if stream_evidence.session_access(seed, rows) != chain:
        return None
    indexed = {r["log_id"]: r for r in rows}
    original = [r for r in records if r.get("log_id") in chain]
    if len(original) != len(chain) or any(not same_event(r, indexed[r["log_id"]]) for r in original):
        return None
    return next(r for r in original if r["log_id"] == view), indexed[view]


def session_changed(seed, state, records):
    """离线排队时，匹配的浏览记录晚到或原先的会话顺序被推翻，才重新取证。"""
    signal = state.get("local_alert") or {}
    review = state.get("local_review") or {}
    if not review.get("verified") or state.get("attempts") or state.get("guard_checked") or state.get("early"):
        return False
    if signal.get("session_access_ids"):
        # 整案已滑出采集窗口时沿用原来的到期处理，不能因日志自然过期撤销已核实的记录。
        return (set(seed["evidence_log_ids"]) <= {r["log_id"] for r in records}
                and not current_alert(seed, review, records))
    return (signal.get("diagnosis") == "XSS" and not review.get("session_checked")
            and bool(_session_chain(seed, records)))


def current_alert(seed, local, records):
    """对排队时提前完成的本地结果复核案件、时间、来源和证据快照，只向界面返回必要字段。"""
    if (not local or local.get("verified") is not True or local.get("failures") or local.get("evidence_gap")
            or local.get("retrieval") != "ok" or not local.get("case_id") or local["case_id"] == seed["case_id"]):
        return None
    proof = local.get("alert")
    if (not isinstance(proof, dict) or not proof.get("key") or not proof.get("log_ids")
            or "risk" not in proof or not proof.get("diagnosis") or proof["diagnosis"] != local.get("diagnosis")
            or not local.get("evidence_log_ids")
            or seed.get("network_support") or seed.get("profile_only")):
        return None
    ids = set(local["evidence_log_ids"])
    start, end = (stream_evidence.parse_ts(seed[k]) for k in ("time_start", "time_end"))
    rows = [r for r in records if r.get("log_id") in ids]
    view = None
    if proof.get("observation") == "session_object_access":
        chain = _session_chain(seed, records)
        if (proof["diagnosis"] != "Path_Traversal_Privilege_After_XSS" or not chain
                or set(chain) != set(proof["log_ids"]) or local.get("recommendation") != "none"):
            return None
        # 唯一例外是查看提交页面的那笔请求。浏览者不能作为攻击来源或处置目标。
        view = chain[1]
    if (not start or not end or len(rows) != len(ids) or {r["log_id"] for r in rows} != ids
            or not set(proof["log_ids"]) <= ids or not set(proof["log_ids"]).intersection(seed["evidence_log_ids"])
            or any(r.get("asset_id") != seed["asset_id"] or (r["log_id"] != view and r.get("src_ip") != seed["src_ip"])
                   or (seed.get("dest_ip") and r.get("dest_ip") != seed["dest_ip"])
                   or not (at := stream_evidence.parse_ts(r.get("timestamp"))) or not start <= at < end for r in rows)
            or proof["key"] != _alert_key(seed, local["case_id"], proof, rows)):
        return None
    if proof.get("observation") == "object_followup":
        # 排队后可能新增同一订单的其他提交，重新排除歧义。只展示独立查询已登记的证据。
        scope = [r for r in records if r.get("asset_id") == seed["asset_id"] and r.get("src_ip") == seed["src_ip"]
                 and (stamp := stream_evidence.parse_ts(r.get("timestamp"))) and start <= stamp < end]
        notice = _object_notice(seed, scope)
        return notice if notice and {**notice, "key": proof["key"]} == proof else None
    if not proof.get("risk") or proof["risk"] != local.get("risk_level"):
        return None
    alert = {k: proof[k] for k in ("diagnosis", "risk", "log_ids")}
    if view:
        alert["session_access_ids"] = chain
    if alert["diagnosis"] == "C2_Exfiltration":
        confirmed = set(alert["log_ids"])
        match = stream_evidence.outbound_sequence(seed, [r for r in rows if r["log_id"] in confirmed])
        if match:
            alert[match[1]] = match[2]
    return alert


def examine(seed, records, *, for_response=False, replay=False):
    # 使用与恒脑不同的调查编号，避免本地查询替另一条工作流登记证据。
    if replay and (for_response or seed.get("run_mode") != "evaluation" or seed["case_id"].startswith("INV-STREAM-")):
        raise ValueError("历史回放仅允许独立只读调查")
    local_id = "INV-STREAM-" + uuid4().hex[:18]
    if replay:
        local_id = "INV-" + uuid4().hex[:16]
    # 登记前确定范围。仅在原案已包含跨来源浏览证据时允许同站对照，先行处置和抽查仍只查单一来源。
    chain = [] if for_response else _session_chain(seed, records)
    cross_view = bool(chain and any(r.get("log_id") == chain[1] and r.get("src_ip") != seed["src_ip"] for r in records))
    investigation_scope.bind({**seed, "case_id": local_id, "subject_only": not cross_view})
    start, end = (datetime.fromisoformat(seed[name]) for name in ("time_start", "time_end"))
    known = {
        r["log_id"]: r for r in records
        if r["asset_id"] == seed["asset_id"] and r["src_ip"] == seed["src_ip"]
        and start <= datetime.fromisoformat(r["timestamp"]) < end
    }
    steps = []
    errors = []
    citations = []
    observed = {}
    complete_subject = False
    scan_ids = set()
    login_ids = web_evidence.early_login_ids(seed, records, now=datetime.now(UTC)) if for_response else set()
    context = {}

    class LocalSession(InvestigationSession):
        def _probe_ids(self):
            # 网站自身的证据已经达到阈值时，不再把同次访问的网络副本加入处置证据。
            network = {key for clue in stream_evidence.network_probes(self.logs) for key in clue["related_event_ids"]}
            return network | (scan_ids or super()._probe_ids())

        def _guess_attacker_ip(self, facts=None):
            # 断网靶机用回环地址表示不同客户端。仅当攻击记录全部属于查回的同源探测时采用该来源。
            source = super()._guess_attacker_ip(facts)
            attacks = (facts or {}).get("attack") or []
            if (not source and not for_response and attacks and set(facts.get("kinds", [])) == {"Scan"}
                    and all(r["src_ip"] == seed["src_ip"] and r["log_id"] in observed for r in attacks)):
                # 内网探测有明确发起方，也需要呈现来源。资产地址只供人工核查。
                return seed["src_ip"]
            if (not source and for_response and attacks and ip_address(seed["src_ip"]).is_loopback
                    and all(r["log_id"] in (login_ids or scan_ids) and r["src_ip"] == seed["src_ip"] for r in attacks)):
                return seed["src_ip"]
            return source

        def _evidence_plan(self, facts):
            plan = super()._evidence_plan(facts)
            if login_ids and login_ids <= observed.keys() and set(facts.get("kinds", [])) == {"Brute_Force"}:
                plan.append(("login_pairs", self._ordered_ids([observed[key] for key in login_ids])))
            return plan

        def _recommended_action(self, *, risk, scan_only, attacker_ip):
            if chain and set(chain) <= observed.keys():
                # 会话换源后的读取仍需核对应用授权，不能据此封禁任一访客。
                return "none"
            if not for_response and not self._is_external(attacker_ip):
                return "none"
            if login_ids and risk == "MEDIUM" and attacker_ip == seed["src_ip"] and login_ids <= observed.keys():
                return "rate_limit"
            return super()._recommended_action(risk=risk, scan_only=scan_only, attacker_ip=attacker_ip)

    def request(name, args):
        steps.append(name)
        result = stream_response.call_api(name, args)
        meta = result.get("meta") or {}
        if not result or meta.get("mock") or meta.get("backend_available") is False:
            errors.append(name)
            return {"code": "unavailable", "items": []}
        if name == "get_context":
            context.update(result.get("asset_context") or {})
        if for_response and name == "search_knowledge" and (
            meta.get("retrieval_mode") != "hybrid" or meta.get("degraded") is not False
        ):
            errors.append("knowledge_unavailable")
        return result

    def query(args):
        nonlocal complete_subject
        result = request("query_logs", {
            "case_id": local_id, "src_ip": seed["src_ip"], "time_start": seed["time_start"],
            **({"dest_ip": seed["dest_ip"]} if seed.get("dest_ip") else {}),
            "time_end": seed["time_end"], "log_source": args.get("log_source", "all"), "limit": 100,
        })
        if (result.get("meta") or {}).get("data_source") != "clickhouse":
            errors.append("query_logs")
            return {"items": []}
        if for_response and result["meta"].get("total") != len(result.get("items", [])):
            errors.append("incomplete")
        rows = []
        for row in result.get("items", []):
            if (for_response and not login_ids and row.get("src_ip") == seed["src_ip"] and row.get("asset_id") == seed["asset_id"]
                    and row.get("log_source") == "nginx_access" and row.get("status_code") != 404
                    and 0 <= (datetime.now(UTC) - datetime.fromisoformat(row["timestamp"])).total_seconds() <= 30):
                errors.append("mixed_access")
            source = known.get(row.get("log_id"))
            if same_event(source, row):
                rows.append(row)
                observed[row["log_id"]] = row
        if args.get("log_source", "all") == "all":
            # 截断或缺行时，另一笔同订单提交可能未进入本地复核。
            complete_subject = (result["meta"].get("total") == len(result["items"]) == len(rows) == len(known)
                                and {r["log_id"] for r in rows} == set(known))
            if complete_subject and cross_view and chain[1] not in observed:
                steps.append("query_logs")
                matched = _read_session_view(seed, local_id, chain, records, observed)
                if matched:
                    # 与同源日志一致，研判使用实库回读，排队复核绑定原快照。可空文本在两处可能分别为空串和 null。
                    known[chain[1]], observed[chain[1]] = matched
                    rows.append(observed[chain[1]])
        if login_ids and args.get("log_source", "all") == "all":
            # 按查询原结果核对。不能先排除初筛后才到达的成功或其他访问。
            current = web_evidence.early_login_ids(seed, result.get("items", []), now=datetime.now(UTC))
            if current != login_ids or not login_ids <= observed.keys():
                errors.append("login_window_changed")
        scan_ids.update(scan_window(observed.values(), seed, for_response=for_response))
        return {"items": rows}

    def knowledge(args):
        result = request("search_knowledge", {**args, "case_id": local_id})
        for card in result.get("items", [])[:5]:
            citations.append({"card_id": card["card_id"], "version": card.get("version")})
        return result

    session = LocalSession(
        case_id=local_id, seed_src_ip=seed["src_ip"], seed_asset_id=seed["asset_id"],
        tools={"query_logs": query, "get_context": lambda args: request("get_context", args),
               "search_knowledge": knowledge},
    )
    verdict = session.run().model_dump()
    ids = verdict["evidence_log_ids"]
    if verdict["attack_type"] == "insufficient_evidence":
        # 待核查时也要能回看已取回的原始线索，不能用尚未查回的编号填补证据缺口。
        ids.extend(key for key in seed["evidence_log_ids"] if key in observed and key not in ids)
    verified = (
        bool(set(ids) & set(seed["evidence_log_ids"])) and set(ids) <= set(known)
        and stream_response.call_api("verify_results", {"case_id": local_id, "results": verdict}).get("verified") is True
    )
    review = {
        "case_id": local_id, "tools": steps, "failures": errors, "cards": citations,
        "retrieval": session.retrieval_state, "verified": verified,
        "diagnosis": verdict["attack_type"] if verified else "insufficient_evidence",
        "evidence_log_ids": ids if verified else [],
    }
    if chain:
        # 补查截断或失败也已经检查过这批记录，不能在每轮轮询中反复查同一窗口。
        review["session_checked"] = True
    conflict = None
    if verified:
        conflict = stream_evidence.conflict(verdict, list(observed.values()))
        if conflict:
            review["diagnosis"] = "insufficient_evidence"
            review["evidence_gap"] = conflict
        elif (verdict["attack_type"] == "insufficient_evidence" and complete_subject and not errors
              and session.retrieval_state == "ok" and context.get("asset_id") == seed["asset_id"]
              and context.get("role") == "web" and context.get("ip")
              and context.get("in_maintenance_window") is False and context.get("whitelisted") is False
              and seed["src_ip"] not in context.get("whitelisted_ips", [])
              and (notice := _object_notice(seed, list(observed.values())))
              and set(notice["log_ids"]) <= set(ids) <= observed.keys()
              and all(observed[k].get("dest_ip") == context["ip"] for k in notice["log_ids"])):
            notice["key"] = _alert_key(seed, local_id, notice, [known[k] for k in set(ids)])
            review["alert"] = notice
        # 只传回本地实际查过且逐条落在授权时段内的编号，不能凭一个白名单地址豁免整案。
        elif not errors and verdict["attack_type"] == "none" and context.get("asset_id") == seed["asset_id"]:
            auth = session.findings.get("authorization") or {}
            proof = auth.get("evidence") or {}
            if auth.get("authorized") and not proof.get("never_exempt_hits"):
                covered = sorted({
                    r["log_id"] for r in proof.get("authorized_scan_logs", [])
                    if r.get("window") and r.get("log_id") in ids and r["log_id"] in observed
                    and r["src_ip"] == seed["src_ip"] and r["asset_id"] == seed["asset_id"]
                })
                if covered:
                    review["authorized_scan_ids"] = covered
                    decisions = proof["authorized_scan_logs"]
                    window = decisions[0].get("window")
                    if (complete_subject and window and context.get("timezone") == "Asia/Shanghai"
                            and context.get("role") == "web" and context.get("ip")
                            and len(decisions) == len(known) and set(covered) == known.keys()
                            and all(d.get("window") == window for d in decisions)
                            and all(r.get("dest_ip") == context["ip"] for r in known.values())):
                        review["scan_key"] = _scan_key(seed, local_id, known.values(), window)
        # 仅呈现已登记且核对通过的本地建议。模型失败时不代替它申请动作或发布记忆。
        if (not conflict and not errors and session.retrieval_state == "ok" and context.get("asset_id") == seed["asset_id"]
              and verdict["attack_type"] != "insufficient_evidence"):
            review["recommendation"] = verdict["recommended_action"]
            review["risk_level"] = verdict["risk_level"]
            if verdict["recommended_action"] == "block_ip":
                timeline = stream_evidence.stage_review(verdict, list(observed.values()))
                suggested = stream_response.block_request(verdict, timeline)
                if suggested != verdict["recommended_action"]:
                    review["original_recommendation"] = verdict["recommended_action"]
                    review["recommendation"] = suggested or "none"
            if signal := _local_alert(seed, verdict, observed, known, context):
                review["alert"] = signal
            if (verdict["attack_type"] == "C2_Exfiltration" and verdict["recommended_action"] == "none"
                    and context.get("ip") == seed["src_ip"]):
                # 仅保留本地研判实际指向的对端，不能用其他连接的判断替当前解析器背书。
                review["dns_peer"] = verdict["attacker_ip"]
    evidence = login_ids or scan_ids
    if login_ids:
        review["paired_failures"] = len(login_ids) // 2
    if for_response and (
        verified and not errors and not conflict and citations and evidence <= set(ids) and len(evidence) >= 5
        and session.retrieval_state == "ok"
        and (not login_ids or (login_ids == set(ids) and review.get("risk_level") == "MEDIUM"
                               and web_evidence.early_login_ids(seed, observed.values(), now=datetime.now(UTC)) == login_ids))
        and context.get("asset_id") == seed["asset_id"] and context.get("role") == "web"
        and context.get("ip") and all(observed[i].get("dest_ip") == context["ip"] for i in evidence)
        and context.get("whitelisted") is False and context.get("in_maintenance_window") is False
        and seed["src_ip"] not in context.get("whitelisted_ips", [])
        and verdict.get("is_malicious") is True and verdict.get("attack_type") == ("Brute_Force" if login_ids else "Scan")
        and verdict.get("recommended_action") == "rate_limit" and verdict.get("requires_human_approval") is False
        and verdict.get("attacker_ip") == seed["src_ip"] and verdict.get("victim_asset") == seed["asset_id"]
    ):
        review["proposal"] = verdict
    return review


def _login_window(seed, records, now):
    """恒脑保留完整调查。先行限速的独立会话只登记当前窗口，写端仍须回读全部近期访问。"""
    if os.getenv("SECLOG_EARLY_LOGIN_LIMIT") != "1":
        return None
    ids = set(seed["evidence_log_ids"])
    if len(ids) != len(seed["evidence_log_ids"]) or len(ids) < 16:
        return None
    triggers = [r for r in records if r.get("log_id") in ids]
    if len(triggers) != len(ids) or {r["log_id"] for r in triggers} != ids:
        return None
    cutoff = now - timedelta(seconds=30)
    recent = {r["log_id"] for r in triggers if (stamp := stream_evidence.parse_ts(r.get("timestamp"))) and stamp >= cutoff}
    if recent != ids:
        # 仅允许移出同一批中已过时的完整失败对，不丢弃登录成功、切换账号或其他类型的触发证据。
        pairs = web_evidence.failure_pairs(triggers, ids)
        if (not pairs or {r["log_id"] for pair in pairs for r in pair} != ids
                or any(r.get("payload_summary") for r in triggers)):
            return None
        start = stream_evidence.parse_ts(seed.get("time_start"))
        if not start or start > cutoff:
            return None
        seed = {**seed, "time_start": cutoff.isoformat(),
                "evidence_log_ids": [key for key in seed["evidence_log_ids"] if key in recent]}
    return seed if web_evidence.early_login_ids(seed, records, now=now) else None


def _recent_scan(seed, records, moment):
    """原案保留早期扫描。仅同一访客、同一服务的纯 404 序列可另取最近 30 秒先行核查。"""
    ids = set(seed["evidence_log_ids"])
    if len(ids) < 6 or len(ids) != len(seed["evidence_log_ids"]):
        return None
    triggers = [r for r in records if r.get("log_id") in ids]
    if len(triggers) != len(ids) or {r["log_id"] for r in triggers} != ids:
        return None
    start, end = (stream_evidence.parse_ts(seed.get(k)) for k in ("time_start", "time_end"))
    cutoff = moment - timedelta(seconds=30)
    if not start or not end or start >= cutoff:
        return None
    recent = set()
    visitors = set()
    for row in triggers:
        stamp = stream_evidence.parse_ts(row.get("timestamp"))
        visitor = probe_subject(row)
        if (not stamp or not start <= stamp < end or stamp > moment or not visitor
                or not row.get("dest_ip") or not row.get("dest_port")
                or row.get("asset_id") != seed["asset_id"] or row.get("src_ip") != seed["src_ip"]
                or row.get("log_source") != "nginx_access" or row.get("action_or_method") not in {"GET", "HEAD"}
                or row.get("status_code") != 404 or not rate_evidence.event(row)
                or row.get("capture_id") or row.get("payload_summary")):
            return None
        visitors.add(visitor)
        if stamp >= cutoff:
            recent.add(row["log_id"])
    if len(visitors) != 1 or len(recent) < 5 or recent == ids:
        return None
    current = {**seed, "time_start": cutoff.isoformat(),
               "evidence_log_ids": [key for key in seed["evidence_log_ids"] if key in recent]}
    return current if _early_scan(current, records, moment) else None


def early_scope(seed, records, *, now=None):
    """返回本次可供独立取证的范围。保留原案中的其他证据和权限限制。"""
    if (os.getenv("SECLOG_EARLY_RATE_LIMIT") != "1" or seed.get("patrol") or seed.get("profile_deviations")
            or seed["asset_id"] != os.getenv("SECLOG_STREAM_RESPONSE_ASSET")
            or seed["src_ip"] == os.getenv("SECLOG_STREAM_CONTROL_IP")):
        return None
    ip = ip_address(seed["src_ip"])
    if not ip.is_loopback or str(ip) in {"127.0.0.1", "::1"}:
        return None
    moment = now or datetime.now(UTC)
    if login := _login_window(seed, records, moment):
        return login
    return seed if _early_scan(seed, records, moment) else _recent_scan(seed, records, moment)


def early_candidate(seed, records, *, now=None):
    return early_scope(seed, records, now=now) is not None


def awaiting_login_logs(rows, *, now=None):
    """近期连续失败时提前再读一轮，等待另一端的日志。此处只决定轮询间隔。"""
    asset = os.getenv("SECLOG_STREAM_RESPONSE_ASSET")
    if (not asset or asset == "unknown" or os.getenv("SECLOG_EARLY_RATE_LIMIT") != "1"
            or os.getenv("SECLOG_EARLY_LOGIN_LIMIT") != "1"):
        return False
    now = now or datetime.now(UTC)
    times = defaultdict(set)
    for row in rows:
        if (row.get("asset_id") != asset or row.get("log_source") != "auth_log"
                or row.get("action_or_method") != "login_failure" or not row.get("user")):
            continue
        stamp = stream_evidence.parse_ts(row.get("timestamp"))
        if not stamp or not 0 <= (now - stamp).total_seconds() <= 30:
            continue
        source = rate_evidence.address(row.get("src_ip"))
        if not source or not source.is_loopback or rate_evidence.protected_source(source):
            continue
        key = (source, row.get("dest_ip"), row.get("dest_port"), row.get("uri_or_target"), row["user"])
        times[key].add(stamp.replace(microsecond=0))
    return any(len(group) >= 5 and (now - max(group)).total_seconds() < 8 for group in times.values())


def _early_scan(seed, records, moment):
    window = scan_window(records, seed, for_response=True)
    if not window:
        return False
    # 同一 HTTP 请求有时同时命中网站和网络规则。网络记录只做佐证，不能增加路径数。
    extra = set(seed["evidence_log_ids"]) - window
    if extra:
        primary = [r for r in records if r["log_id"] in window]
        for row in records:
            if row["log_id"] not in extra or row["log_source"] != "zeek_http":
                continue
            if any(
                all(row.get(k) == event.get(k) for k in (
                    "asset_id", "src_ip", "dest_ip", "dest_port", "action_or_method", "uri_or_target", "status_code",
                ))
                and abs((datetime.fromisoformat(row["timestamp"]) - datetime.fromisoformat(event["timestamp"])).total_seconds()) <= 2
                for event in primary
            ):
                extra.remove(row["log_id"])
        if extra:
            return False
    for row in records:
        if row["src_ip"] != seed["src_ip"] or row["asset_id"] != seed["asset_id"]:
            continue
        age = (moment - datetime.fromisoformat(row["timestamp"])).total_seconds()
        if row["log_id"] in window and not 0 <= age <= 30:
            return False
        if 0 <= age <= 30 and row["log_source"] == "nginx_access" and row.get("status_code") != 404:
            return False
    return True
