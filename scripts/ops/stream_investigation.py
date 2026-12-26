"""本地独立取证。核对登记日志、资产和知识，向处置模块提供经验证的调查结果。"""

from __future__ import annotations

import os
from datetime import UTC, datetime
from ipaddress import ip_address
from uuid import uuid4

from scripts.ops import stream_evidence, stream_response
from src import investigation_scope
from src.ai_engine.investigation import InvestigationSession
from src.operations import rate_evidence, web_evidence


def scan_window(rows, seed):
    """只按实际查回的同源请求计数，排除脱敏网段和共享入口。"""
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
    return set(rate_evidence.select((rate_evidence.event(r) for r in misses), now=end, category="Scan", max_age=30))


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


def examine(seed, records, *, for_response=False, replay=False):
    # 使用与恒脑不同的调查编号，避免本地查询替另一条工作流登记证据。
    if replay and (for_response or seed.get("run_mode") != "evaluation" or seed["case_id"].startswith("INV-STREAM-")):
        raise ValueError("历史回放仅允许独立只读调查")
    local_id = "INV-STREAM-" + uuid4().hex[:18]
    if replay:
        local_id = "INV-" + uuid4().hex[:16]
    # 独立取证同样登记来源和窗口，避免同源跨资产的日志先占满查询限额。
    investigation_scope.bind({**seed, "case_id": local_id, "subject_only": True})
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
        if login_ids and args.get("log_source", "all") == "all":
            # 按查询原结果核对。不能先排除初筛后才到达的成功或其他访问。
            current = web_evidence.early_login_ids(seed, result.get("items", []), now=datetime.now(UTC))
            if current != login_ids or not login_ids <= observed.keys():
                errors.append("login_window_changed")
        scan_ids.update(scan_window(observed.values(), seed))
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
    conflict = None
    if verified:
        conflict = stream_evidence.conflict(verdict, list(observed.values()))
        if conflict:
            review["diagnosis"] = "insufficient_evidence"
            review["evidence_gap"] = conflict
        # 仅呈现已登记且核对通过的本地建议。模型失败时不代替它申请动作或发布记忆。
        elif (not errors and session.retrieval_state == "ok" and context.get("asset_id") == seed["asset_id"]
              and verdict["attack_type"] != "insufficient_evidence"):
            review["recommendation"] = verdict["recommended_action"]
            review["risk_level"] = verdict["risk_level"]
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


def early_candidate(seed, records, *, now=None):
    """仅在授权演练资产上查证多路径探测或双端确认的登录失败。"""
    if (os.getenv("SECLOG_EARLY_RATE_LIMIT") != "1" or seed.get("patrol") or seed.get("profile_deviations")
            or seed["asset_id"] != os.getenv("SECLOG_STREAM_RESPONSE_ASSET")
            or seed["src_ip"] == os.getenv("SECLOG_STREAM_CONTROL_IP")):
        return False
    ip = ip_address(seed["src_ip"])
    if not ip.is_loopback or str(ip) in {"127.0.0.1", "::1"}:
        return False
    moment = now or datetime.now(UTC)
    if web_evidence.early_login_ids(seed, records, now=moment):
        return True
    window = scan_window(records, seed)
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
                    "asset_id", "src_ip", "dest_ip", "action_or_method", "uri_or_target", "status_code",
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
