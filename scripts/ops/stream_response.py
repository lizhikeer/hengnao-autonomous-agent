"""流式调查的处置边界。恒脑给出建议，后端独立验证证据、时效、目标和授权。"""

from __future__ import annotations

import json
import os
import time
from datetime import UTC, datetime
from http.client import HTTPConnection, HTTPException
from ipaddress import ip_address, ip_network
from uuid import uuid4

from scripts.ops.patrol_hengnao import write
from src.ai_engine.behavior_rules import assess_authentication
from src.config import settings
from src.operations import response_executor
from src.web_signals import audit_fact

SERVICE = "api:8000"


def restriction(verdict):
    """解释处置建议与已登记资产、受保护目标或审批要求的冲突。通过预检仍须由 API 授权。"""
    action = verdict["recommended_action"]
    if action == "none":
        return None
    asset_id = verdict["victim_asset"]
    try:
        policy = response_executor.load_policy()
        matches = [item for item in policy["assets_by_ip"].values() if item["asset_id"] == asset_id]
        if len(matches) != 1 or not matches[0].get("type"):
            return "asset_type_mismatch"
        allowed, reason = response_executor.check_action(
            action, matches[0]["type"], verdict["attacker_ip"], "", verdict["evidence_log_ids"], asset_id=asset_id,
        )
        if not allowed:
            return reason.partition(":")[2].partition(":")[0] or "policy_unavailable"
        if not policy["actions"][action]["auto_execute"] and not verdict["requires_human_approval"]:
            return "missing_approval"
    except (KeyError, TypeError, OSError, response_executor.PolicyLoadError):
        return "policy_unavailable"
    return None


def call_api(tool, body, *, token=None):
    # 限定到内网服务，禁用自动重定向，避免处置凭据被传给其他地址。
    if tool not in {"verify_results", "request_response", "response_receipt", "query_logs", "get_context", "search_knowledge"}:
        raise ValueError("无效工具")
    if token and tool not in {"request_response", "response_receipt"}:
        raise ValueError("只读查询不传处置凭据")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    connection = HTTPConnection(SERVICE, timeout=2 if tool == "response_receipt" and body.get("request_ref") else 12)
    try:
        connection.request("POST", "/tools/" + tool, body=json.dumps(body).encode(), headers=headers)
        response = connection.getresponse()
        if response.status != 200:
            return {}
        data = json.load(response)
        return data if isinstance(data, dict) else {}
    except (HTTPException, OSError, ValueError):
        return {}
    finally:
        connection.close()


def proposal(seed, verdict, rows, *, now):
    """有授权的单一目标才可提交。高危动作只能申请审批，自动限速需核实实时扫描事实。"""
    target = verdict["attacker_ip"]
    decision = verdict["recommended_action"]
    if seed.get("network_support"):
        return None, "network_review_only"
    if seed.get("profile_only"):
        return None, "profile_only"
    if not verdict["is_malicious"] or verdict["attack_type"] == "insufficient_evidence" or decision == "none":
        return None, "no_action"
    if seed.get("dest_ip") and any(
        r.get("dest_ip") != seed["dest_ip"] for r in rows if r["log_id"] in verdict["evidence_log_ids"]
    ):
        return None, "scope_mismatch"
    if seed["asset_id"] == "unknown" or seed["asset_id"] != os.getenv("SECLOG_STREAM_RESPONSE_ASSET"):
        return None, "outside_scope"
    shared = os.getenv("SECLOG_SHARED_SOURCES", "172.17.0.1")
    if target in {s.strip() for s in shared.split(",")}:
        return None, "shared_source"
    try:
        ip = ip_address(target)
    except ValueError:
        return None, "invalid_target"
    if ip.is_global and ip_network((ip, 24 if ip.version == 4 else 64), strict=False).network_address == ip:
        return None, "masked_source"
    if (
        target != seed["src_ip"] or verdict["victim_asset"] != seed["asset_id"]
        or verdict["case_id"] != seed["case_id"]
        or any(r["asset_id"] != seed["asset_id"] for r in rows)
    ):
        return None, "scope_mismatch"
    direct = [
        r for r in rows if r["src_ip"] == target and r["log_id"] in seed["evidence_log_ids"]
        and not audit_fact(r)
        and r["log_source"] not in {"nginx_error", "zeek_dns"}
        and r["log_id"] in verdict["evidence_log_ids"] and r["dest_ip"] != target
    ]
    if not direct:
        return None, "no_direct_evidence"
    times = [datetime.fromisoformat(r["timestamp"]) for r in direct]
    if not 0 <= (now - max(times)).total_seconds() <= 300:
        return None, "stale"
    if decision == "rate_limit":
        if verdict["requires_human_approval"]:
            return None, "requires_review"
        misses = {
            r["uri_or_target"].split("?", 1)[0] for r in direct
            if r["log_source"] == "nginx_access" and r["status_code"] == 404 and r["uri_or_target"]
            and (max(times) - datetime.fromisoformat(r["timestamp"])).total_seconds() <= 30
        }
        if verdict["attack_type"] == "Brute_Force":
            # 响应限于同一来源近期认证失败，Web 侧重试不重复计数。来源不明时不得自动处置。
            attempts = [
                r for r in direct if r["log_source"] == "auth_log"
                and r["action_or_method"] == "login_failure"
                and 0 <= (now - datetime.fromisoformat(r["timestamp"])).total_seconds() <= 300
            ]
            auth = assess_authentication(attempts)
            if (
                not auth.brute_force or target not in auth.brute_sources
                or (auth.attempts < settings.threshold_ip_fail_5m
                    and auth.distinct_users < settings.threshold_multi_user_fail_ip_5m)
            ):
                return None, "requires_review"
        elif verdict["attack_type"] != "Scan" or len(misses) < 5:
            return None, "requires_review"
    elif decision not in {"block_ip", "block_ip_short_term"} or not verdict["requires_human_approval"]:
        return None, "requires_review"
    return {
        "case_id": seed["case_id"], "asset_id": seed["asset_id"], "action": decision,
        "target_ip": target, "evidence_log_ids": verdict["evidence_log_ids"],
        "reason": "实时调查建议，引用已核实的本次日志，按资产处置策略处理。",
    }, None


def submit(folder, seed, verdict, rows, *, provisional=False):
    body, reason = proposal(seed, verdict, rows, now=datetime.now(UTC))
    if reason:
        return {"status": reason}
    if provisional:
        if body["action"] != "rate_limit":
            return {"status": "requires_review"}
        body["provisional"] = True
        body["reason"] = "本地调查已核对多路径探测，先行限速不超过两分钟，恒脑继续独立复查。"
    token = os.getenv("SECLOG_RESPONSE_SUBMIT_TOKEN", "")
    if not token:
        return {"status": "unconfigured"}
    # 先落盘再发送。即使进程未收到单据编号，也只能按这次请求查回，不能重发处置。
    path = folder / "disposition.json"
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    body["request_ref"] = uuid4().hex
    marker = {"status": "unknown", "action": body["action"], "request_ref": body["request_ref"]}
    if provisional:
        marker["local_case_id"] = seed["case_id"]
    try:
        with path.open("x", encoding="utf-8") as handle:
            json.dump(marker, handle)
            handle.flush()
            os.fsync(handle.fileno())
    except FileExistsError:
        return {"status": "unknown"}
    response = call_api("request_response", body, token=token)
    if response.get("status") == "executed" and response.get("executed") is True and response.get("action_id"):
        receipt = {k: response.get(k) for k in ("status", "action_id", "expires_at")}
    elif response.get("status") == "approval_required" and response.get("approval_id"):
        receipt = {"status": "approval_required", "approval_id": response["approval_id"]}
    elif response.get("status") in {"blocked_by_policy", "rejected"}:
        receipt = {"status": response["status"]}
    else:
        return marker
    receipt["action"] = body["action"]
    if provisional:
        receipt["local_case_id"] = seed["case_id"]
    write(path, receipt)
    return receipt


def _matches_submission(current, case, seed, latest):
    """查回的单据须与原请求逐项一致。先行限速使用独立调查编号，只能对应限速执行单。"""
    if (latest.get("request_ref") != current["request_ref"] or latest.get("case_id") != case
            or latest.get("action") != current["action"] or latest.get("target") != seed["src_ip"]
            or latest.get("asset_id") != seed["asset_id"]):
        return False
    if latest.get("status") in {"approval_required", "rejected"}:
        return bool(not current.get("local_case_id") and latest.get("approval_id") and not latest.get("action_id"))
    return latest.get("status") in {"executed", "revoked"} and bool(latest.get("action_id"))


def refresh(record):
    """用后台回执更新审批、执行与解除状态；缺失回执时不推定处置已生效。"""
    current = record.get("disposition") or {}
    unknown = current.get("status") == "unknown"
    revoked = current.get("status") == "revoked"
    if unknown:
        if not current.get("request_ref") or not current.get("action") or current.get("lookup_after", 0) > time.time():
            return False
    elif revoked:
        recovery = (record.get("post_check") or {}).get("recovery") or {}
        if recovery.get("state") not in {None, "waiting"}:
            return False
    elif current.get("status") not in {"approval_required", "executed"}:
        return False
    token = os.getenv("SECLOG_RESPONSE_SUBMIT_TOKEN")
    if not token:
        return False
    body = {"case_id": current.get("local_case_id") or record["case_id"], "action_id": current.get("action_id"),
            "approval_id": current.get("approval_id")}
    if unknown:
        body["request_ref"] = current["request_ref"]
    latest = call_api("response_receipt", body, token=token)
    if unknown:
        if not _matches_submission(current, body["case_id"], record["input"], latest):
            # 只读查单退避至五分钟，避免单条异常记录始终占用下轮查单名额。
            attempts = current.get("lookup_attempts", 0) + 1
            delay = min(300, 10 * 2 ** min(attempts - 1, 5))
            current.update(lookup_attempts=attempts, lookup_after=time.time() + delay)
            if latest:
                current["lookup_conflict"] = True
            return True
        current = {k: v for k, v in current.items() if not k.startswith("lookup_")}
        current["recovered"] = True
        if latest.get("status") in {"approval_required", "rejected"}:
            record.update(disposition={**current, **latest}, approval_id=latest["approval_id"])
            return True
    if latest.get("asset_id") and latest["asset_id"] != record["input"]["asset_id"]:
        return False
    if latest.get("status") == "rejected" and current["status"] == "approval_required":
        current["status"] = "rejected"
        return True
    if (
        latest.get("status") not in {"executed", "revoked"} or latest.get("action") != current["action"]
        or (revoked and latest["status"] != "revoked")
        or not latest.get("action_id") or latest.get("target") != record["input"]["src_ip"]
        or (body["action_id"] and latest["action_id"] != body["action_id"])
    ):
        return False
    updated = {**current, **latest}
    if updated == current:
        return False
    if updated.get("approval_id"):
        record["approval_id"] = updated["approval_id"]
    record.update(action=updated, disposition=updated, post_check=updated.get("post_check"))
    return True
