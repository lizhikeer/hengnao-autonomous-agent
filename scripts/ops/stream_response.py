"""流式调查的处置边界。恒脑给出建议，后端独立验证证据、时效、目标和授权。"""

from __future__ import annotations

import json
import os
import time
from datetime import UTC, datetime
from http.client import HTTPConnection, HTTPException
from uuid import uuid4

from scripts.ops import stream_evidence
from scripts.ops.patrol_hengnao import write
from src.operations import rate_evidence, response_executor, web_evidence
from src.web_signals import audit_fact

SERVICE = "api:8000"
BLOCK_DUPLICATES = {"duplicate_pending_block", "duplicate_active_block"}
BLOCK_ACTIONS = {"block_ip", "block_ip_short_term"}


def source_policy_note(seed, records):
    """只提示触发来源的处置限制。行为是否授权仍按日志发生时的资产、时段和操作核实。"""
    source = seed.get("src_ip")
    keys = set(seed.get("evidence_log_ids") or [])
    if (not keys or len(keys) != len(seed["evidence_log_ids"]) or not seed.get("asset_id")
            or seed["asset_id"] == "unknown" or rate_evidence.protected_source(source) in {"invalid_target", "masked_source"}):
        return ""
    try:
        actions = response_executor.protected_address_actions(source)
    except (response_executor.PolicyLoadError, OSError, ValueError, TypeError, KeyError):
        # 读取失败不猜测授权，也不中断取证。提交处置时另行检查当前策略。
        return ""
    if not actions:
        return ""
    triggers = [row for row in records if row.get("log_id") in keys]
    if (len(triggers) != len(keys) or {r["log_id"] for r in triggers} != keys
            or any(r.get("src_ip") != source or r.get("asset_id") != seed["asset_id"] for r in triggers)):
        return ""
    choice = ("对该来源 recommended_action 填 none。" if len(actions) == 3
              else "不得改用其他动作规避限制。")
    return (
        "本案 src_ip 受处置策略保护，禁止对该来源执行 " + "、".join(actions) + "。" + choice
        + "请独立判断行为。按日志时间核对资产、授权来源、时段与允许操作，"
        "时段外的异常仍须报告，明确授权范围内的扫描按正常活动处理。"
    )


def restriction(verdict):
    """解释处置建议与已登记资产、受保护目标或审批要求的冲突。通过预检仍须由 API 授权。"""
    return response_executor.recommendation_restriction(
        verdict["recommended_action"], verdict["victim_asset"], verdict["attacker_ip"],
        verdict["evidence_log_ids"], requires_approval=verdict["requires_human_approval"],
    )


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


def block_request(verdict, timeline):
    """仅有请求和响应的 Web 尝试使用短时审批。原建议和实际提交分别保存，不能提升权限。"""
    proposed = verdict["recommended_action"]
    if proposed != "block_ip":
        return proposed
    final = verdict.get("attack_type", "").split("_After_")[0]
    observations = {step["observation"] for step in timeline["stages"]}
    if (final not in {"SQL_Injection", "XSS", "Path_Traversal_Privilege"}
            or not observations.intersection({"response_only", "attempt_only"})
            or not observations <= {"response_only", "attempt_only", "distinct_probes",
                                    "protected_path_probe", "denied_path_revisited", "failed_logins"}
            or timeline["unsupported"] or timeline["order_conflict"] or timeline["web_client_conflict"]
            or timeline["object_audits"] or timeline["upload_outbound"]
            or any(timeline["web_followups"].values())):
        return proposed
    short = "block_ip_short_term"
    if (not verdict.get("requires_human_approval") or restriction(verdict)
            or restriction({**verdict, "recommended_action": short}) or not response_executor.short_block_available()):
        return None
    return short


def _block_triggers(verdict, rows, direct, *, timeline=None):
    """封禁按末段实际行为计时。出现新访问或登录成功，不会刷新此前攻击证据的时间。"""
    if not verdict.get("attack_type"):
        return []
    final = verdict["attack_type"].split("_After_")[0]
    if timeline is None:
        timeline = stream_evidence.stage_review(verdict, rows)
    if timeline["unsupported"] or timeline["order_conflict"] or timeline["web_client_conflict"]:
        return []
    basis = {key for stage in timeline["stages"] if stage["kind"] == final
             and stage["observation"] not in {"session_object_access", "denied_attempts", "denied_completed"}
             for key in stage["log_ids"]}
    matches = [r for r in direct if r["log_id"] in basis]
    if final == "Brute_Force":
        matches = [r for r in matches if (r["log_source"] == "auth_log" and r.get("action_or_method") == "login_failure")
                   or (r["log_source"] == "nginx_access" and r.get("status_code") == 401)]
    return matches


def proposal(seed, verdict, rows, *, now):
    """有授权的单一目标才可提交。高危动作只能申请审批，自动限速需核实探测或认证失败。"""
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
    if reason := rate_evidence.protected_source(target):
        return None, reason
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
        and r["log_id"] in verdict["evidence_log_ids"] and r.get("dest_ip") and r["dest_ip"] != target
    ]
    if not direct:
        return None, "no_direct_evidence"
    if decision in BLOCK_ACTIONS:
        timeline = stream_evidence.stage_review(verdict, rows)
        direct = _block_triggers(verdict, rows, direct, timeline=timeline)
        if not direct:
            return None, "no_block_trigger"
        decision = block_request(verdict, timeline)
        if decision is None:
            return None, "blocked_by_policy"
    try:
        times = [datetime.fromisoformat(r["timestamp"]) for r in direct]
        fresh = 0 <= (now - max(times)).total_seconds() <= 300
    except (KeyError, ValueError, TypeError):
        fresh = False
    if not fresh:
        return None, "stale"
    ids = verdict["evidence_log_ids"]
    if decision == "rate_limit":
        if verdict["requires_human_approval"] or verdict["attack_type"] not in {"Scan", "Brute_Force"}:
            return None, "requires_review"
        ids = rate_evidence.select((rate_evidence.event(r) for r in direct), now=now, category=verdict["attack_type"])
        if not ids:
            return None, "requires_review"
    elif decision not in BLOCK_ACTIONS or not verdict["requires_human_approval"]:
        return None, "requires_review"
    return {
        "case_id": seed["case_id"], "asset_id": seed["asset_id"], "action": decision,
        "target_ip": target, "evidence_log_ids": ids,
        "reason": ("模型原建议长效封禁。现有证据仅支持网站攻击尝试，申请短时封禁，等待人工审批。"
                   if decision != verdict["recommended_action"] else "实时调查建议，引用已核实的本次日志，按资产处置策略处理。"),
    }, None


def submit(folder, seed, verdict, rows, *, provisional=False):
    body, reason = proposal(seed, verdict, rows, now=datetime.now(UTC))
    if reason:
        return {"status": reason}
    if provisional:
        if body["action"] != "rate_limit":
            return {"status": "requires_review"}
        body["provisional"] = True
        if verdict["attack_type"] == "Brute_Force":
            # 常规限速仅提交认证证据。先行处置还要让执行端逐对重查触发的访问记录。
            pairs = web_evidence.early_login_ids(seed, rows, now=datetime.now(UTC))
            if not pairs or pairs != set(verdict["evidence_log_ids"]):
                return {"status": "requires_review"}
            body["evidence_log_ids"] = list(verdict["evidence_log_ids"])
            detail = f"{len(pairs) // 2} 次同账号登录失败与网站提交"
        else:
            detail = "多路径探测"
        body["reason"] = f"本地调查已核对{detail}，先行限速不超过两分钟，恒脑继续独立复查。"
    token = os.getenv("SECLOG_RESPONSE_SUBMIT_TOKEN", "")
    if not token:
        return {"status": "unconfigured"}
    # 先落盘再发送。即使进程未收到单据编号，也只能按这次请求查回，不能重发处置。
    path = folder / "disposition.json"
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    body["request_ref"] = uuid4().hex
    marker = {"status": "unknown", "action": body["action"], "request_ref": body["request_ref"]}
    if body["action"] != verdict["recommended_action"]:
        marker["shortened"] = "web_request_only"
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
        reason = response.get("policy_reason")
        if response["status"] == "blocked_by_policy" and isinstance(reason, str) and reason in {
            "BLOCKED_BY_POLICY:" + key for key in BLOCK_DUPLICATES
        }:
            receipt["status"] = reason.split(":", 1)[1]
    else:
        return marker
    receipt["action"] = body["action"]
    if marker.get("shortened"):
        receipt["shortened"] = marker["shortened"]
    if provisional:
        receipt["local_case_id"] = seed["case_id"]
    write(path, receipt)
    return receipt


def _matches_submission(current, case, seed, latest):
    """查回的单据须与原请求逐项一致。先行限速使用独立调查编号，只能对应限速执行单。"""
    if (latest.get("request_ref") != current["request_ref"] or latest.get("case_id") != case
            or latest.get("action") != current["action"] or latest.get("target") != seed["src_ip"]
            or latest.get("asset_id") != seed["asset_id"]
            or ("provisional" in latest and latest["provisional"] is not bool(current.get("local_case_id")))):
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
    # 常规回读与丢包查单同样核对归属。拒批也必须匹配原审批单，不能提前结束其他申请。
    if (latest.get("case_id") != body["case_id"] or latest.get("asset_id") != record["input"].get("asset_id")
            or latest.get("target") != record["input"]["src_ip"] or latest.get("action") != current.get("action")
            or (body["approval_id"] and latest.get("approval_id") != body["approval_id"])
            or ("provisional" in latest and latest["provisional"] is not bool(current.get("local_case_id")))):
        return False
    if latest.get("status") == "rejected" and current["status"] == "approval_required":
        if not body["approval_id"] or latest.get("action_id"):
            return False
        current["status"] = "rejected"
        return True
    if (
        latest.get("status") not in {"executed", "revoked"}
        or (revoked and latest["status"] != "revoked")
        or not latest.get("action_id")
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
