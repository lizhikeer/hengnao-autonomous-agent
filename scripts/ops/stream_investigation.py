"""恒脑服务中断时的独立只读取证。核对已登记日志，查询资产和知识，保留人工复核依据。"""

from __future__ import annotations

import os
from datetime import datetime
from ipaddress import ip_address, ip_network
from uuid import uuid4

from scripts.ops import stream_response
from src.ai_engine.investigation import InvestigationSession


def scan_window(rows, seed):
    """只按实际查回的同源请求计数，排除脱敏网段和共享入口。"""
    ip = ip_address(seed["src_ip"])
    shared = {value.strip() for value in os.getenv("SECLOG_SHARED_SOURCES", "172.17.0.1").split(",")}
    if str(ip) in shared or (ip.is_global and ip == ip_network((ip, 24 if ip.version == 4 else 64), strict=False).network_address):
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
    window = [r for r in misses if (end - datetime.fromisoformat(r["timestamp"])).total_seconds() <= 30]
    if len({r["uri_or_target"].split("?")[0] for r in window}) < 5:
        return set()
    return {r["log_id"] for r in window}


def examine(seed, records):
    # 使用与恒脑不同的调查编号，避免本地查询替另一条工作流登记证据。
    local_id = "INV-STREAM-" + uuid4().hex[:18]
    start, end = (datetime.fromisoformat(seed[name]) for name in ("time_start", "time_end"))
    known = {
        r["log_id"]: r for r in records
        if r["asset_id"] == seed["asset_id"] and r["src_ip"] == seed["src_ip"]
        and start <= datetime.fromisoformat(r["timestamp"]) <= end
    }
    steps = []
    errors = []
    citations = []
    observed = {}
    scan_ids = set()

    class LocalSession(InvestigationSession):
        def _is_authorized_scan_candidate(self, log):
            return log.get("log_id") in scan_ids or super()._is_authorized_scan_candidate(log)

    def request(name, args):
        steps.append(name)
        result = stream_response.call_api(name, args)
        meta = result.get("meta") or {}
        if not result or meta.get("mock") or meta.get("backend_available") is False:
            errors.append(name)
            return {"code": "unavailable", "items": []}
        return result

    def query(args):
        result = request("query_logs", {
            "case_id": local_id, "src_ip": seed["src_ip"], "time_start": seed["time_start"],
            "time_end": seed["time_end"], "log_source": args.get("log_source", "all"), "limit": 100,
        })
        if (result.get("meta") or {}).get("data_source") != "clickhouse":
            return {"items": []}
        rows = []
        for row in result.get("items", []):
            source = known.get(row.get("log_id"))
            if source and all(source.get(k) == row.get(k) for k in (
                "trace_id", "src_ip", "asset_id", "log_source", "status_code", "uri_or_target",
            )) and datetime.fromisoformat(source["timestamp"]) == datetime.fromisoformat(row["timestamp"]):
                rows.append(row)
                observed[row["log_id"]] = row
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
    verified = (
        bool(set(ids) & set(seed["evidence_log_ids"])) and set(ids) <= set(known)
        and stream_response.call_api("verify_results", {"case_id": local_id, "results": verdict}).get("verified") is True
    )
    return {
        "case_id": local_id, "tools": steps, "failures": errors, "cards": citations,
        "retrieval": session.retrieval_state, "verified": verified,
        "diagnosis": verdict["attack_type"] if verified else "insufficient_evidence",
        "evidence_log_ids": ids if verified else [],
    }
