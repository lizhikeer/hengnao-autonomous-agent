"""流式调查的处置边界。恒脑给出建议，后端独立验证证据、时效、目标和授权。"""

from __future__ import annotations

import json
import os
import time
from datetime import UTC, datetime, timedelta, timezone
from http.client import HTTPConnection, HTTPException
from uuid import uuid4

import yaml

from scripts.ops import stream_evidence
from scripts.ops.patrol_hengnao import write
from src.ai_engine.behavior_rules import window_matches
from src.api import asset_context
from src.operations import rate_evidence, response_executor, web_evidence
from src.web_signals import audit_fact

SERVICE = "api:8000"
BLOCK_DUPLICATES = {"duplicate_pending_block", "duplicate_active_block"}
BLOCK_ACTIONS = {"block_ip", "block_ip_short_term"}
RESPONSE_WINDOW_SECONDS = 300


def scan_windows(seed):
    """按资产和单一来源读取当期扫描计划。缺失、网段授权或不支持的时区仍交人工核实。"""
    try:
        path = response_executor.config_path() / "maintenance-windows.yaml"
        policy = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(policy, dict) or policy.get("timezone") != "Asia/Shanghai":
            return []
        return [
            w for w in policy.get("windows") or [] if isinstance(w, dict)
            and w.get("asset_id") == seed["asset_id"] and w.get("start") and w.get("end")
            and isinstance(w.get("authorized_src_ips"), list) and seed["src_ip"] in w["authorized_src_ips"]
            and isinstance(w.get("allowed_actions"), list) and "vuln_scan" in w["allowed_actions"]
        ]
    except (OSError, UnicodeError, yaml.YAMLError, TypeError, ValueError, KeyError):
        return []


def _scan_timeline(seed, records, windows):
    """按调查快照统计本来源的全时段记录。查回数与快照不同须先核实，不能靠补写编号凑数。"""
    start, end = (stream_evidence.parse_ts(seed.get(key)) for key in ("time_start", "time_end"))
    if not start or not end or start >= end or seed.get("patrol"):
        return ""
    rows = [r for r in records if r.get("asset_id") == seed["asset_id"] and r.get("src_ip") == seed["src_ip"]
            and (not seed.get("dest_ip") or r.get("dest_ip") == seed["dest_ip"])
            and (t := stream_evidence.parse_ts(r.get("timestamp"))) and start <= t < end]
    ids = {r.get("log_id") for r in rows}
    if (not rows or len(rows) > 50 or len(ids) != len(rows) or None in ids
            or not set(seed["evidence_log_ids"]) <= ids):
        return ""
    stamps = [stream_evidence.parse_ts(r["timestamp"]) for r in rows]
    outside = sum(not any(window_matches(w, r["timestamp"]) for w in windows) for r in rows)
    return (
        f"本资产同源快照共{len(rows)}条，首末时间为{min(stamps).astimezone(UTC):%H:%M:%SZ}"
        f"和{max(stamps).astimezone(UTC):%H:%M:%SZ}，其中{outside}条在扫描时段外。"
        "先核对实际查回的条数和首末记录，只引用 query_logs 返回的编号。"
    )


def _window_note(seed, triggers, records):
    """授权核查以实际触发时间为准。查询起止时间包含前后余量，不能用来判断是否在维护窗口内。"""
    try:
        times = [datetime.fromisoformat(row["timestamp"]) for row in triggers]
        if not times or any(t.tzinfo is None for t in times):
            return ""
        start, end = min(times).astimezone(UTC), max(times).astimezone(UTC)
        local = timezone(timedelta(hours=8))

        # 生成固定格式的时间，不把日志原文或台账备注拼入提示。窗口是否命中仍由资产工具核对。
        def display(stamp):
            dt = stamp.astimezone(local)
            return f"{dt:%Y-%m-%d}周{'一二三四五六日'[dt.weekday()]}{dt:%H:%M:%S}"

        periods = display(start) if start == end else f"{display(start)}至{display(end)}"
        windows = scan_windows(seed)
        note = ""
        if windows:
            # 处置保护和扫描授权可以同时存在。尤其要标出只满足前者的请求。
            count = sum(any(window_matches(w, row["timestamp"]) for w in windows) for row in triggers)
            note = f"本资产和来源的扫描时段覆盖{count}/{len(times)}条触发记录。" + _scan_timeline(seed, records, windows)
            if count < len(times):
                note += "窗口外的探测必须独立研判，处置白名单只限制动作。"
                if count == 0:
                    note += (
                        "如同一访客对同一服务在5分钟内探测5条以上不同路径且均返回403或404，"
                        "核对异常路径和业务重试后可报 Scan，扫描无需以成功利用为前提。"
                    )
            else:
                note += "判为授权扫描时，在 evidence_log_ids 逐条列全本来源的扫描请求和配套连接，遗漏则转人工。"
    except (KeyError, TypeError, ValueError, OverflowError):
        return ""
    return (
        f"触发记录按北京时间为{periods}。{note}调用 get_context 传本案 asset_id 和首条触发时刻"
        f" at_time={start.isoformat().replace('+00:00', 'Z')}。按返回时区逐条核对扫描来源和允许的操作，"
        "跨出窗口的请求、never_exempt 列出的行为单独判断。"
    )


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
        + _window_note(seed, triggers, records)
        + "按日志时间核对资产、授权来源、时段与允许操作。时段外的异常仍须报告，"
        "全部属于授权扫描且没有其他异常时使用 attack_type=none，在摘要列明授权依据。"
    )


def restriction(verdict):
    """解释处置建议与已登记资产、受保护目标或审批要求的冲突。通过预检仍须由 API 授权。"""
    return response_executor.recommendation_restriction(
        verdict["recommended_action"], verdict["victim_asset"], verdict["attacker_ip"],
        verdict["evidence_log_ids"], requires_approval=verdict["requires_human_approval"],
    )


def action_issue(verdict):
    """区分地址授权和动作适用条件。保留原判，不替模型改成封禁或取消人工复核。"""
    action = verdict["recommended_action"]
    if action == "none":
        return None
    if verdict.get("is_malicious") is not True or verdict.get("attack_type") in {"none", "insufficient_evidence"}:
        return "no_attack_basis"
    if action == "rate_limit":
        if verdict.get("attack_type") not in {"Scan", "Brute_Force"}:
            return "unsupported_rate_category"
        if verdict.get("requires_human_approval") is not False:
            return "rate_needs_review"
    return None


def _rate_targets(seed, direct):
    """和处置 API 使用同一资产地址。先过滤不同目的主机，再由限速器按端口分组。"""
    try:
        asset = asset_context.get_asset_context(seed["asset_id"])
    except (asset_context.AssetContextUnavailable, OSError, ValueError, TypeError):
        return []
    if not asset or asset.get("asset_id") != seed["asset_id"] or not asset.get("ip"):
        return []
    return [r for r in direct if r.get("dest_ip") == asset["ip"]]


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


def _linked_impact(verdict, timeline):
    """只有原判所涉请求的后续活动才参与封禁期限判断，排除同一调查中的其他请求。"""
    claimed = set(verdict["attack_type"].split("_After_"))
    cited = set(verdict["evidence_log_ids"])
    requests = {key for stage in timeline["stages"]
                if stage["kind"] in claimed and stage["observation"] == "response_only"
                for key in stage["log_ids"] if key in cited}
    follows = timeline["web_followups"]
    # 匿名下载保留在调查时间线中，不能单独把短时申请延长为长效封禁。
    if any(e.get("same_session") is True and e["request_id"] in requests and e["export_id"] in cited
           for e in follows.get("exports", [])):
        return True
    services = set(timeline.get("session_service_views", ()))
    return "XSS" in claimed and any(
        s["script_id"] in requests and s["view_id"] in services and s["view_id"] in cited
        and set(s["reuse_ids"]).intersection(cited)
        for s in follows.get("sessions", [])
    )


def block_request(verdict, timeline):
    """仅有请求和响应的 Web 尝试使用短时审批。原建议和实际提交分别保存，不能提升权限。"""
    proposed = verdict["recommended_action"]
    if proposed != "block_ip":
        return proposed
    final = verdict.get("attack_type", "").split("_After_")[0]
    observations = {step["observation"] for step in timeline["stages"]}
    if (final not in {"SQL_Injection", "XSS", "Path_Traversal_Privilege", "Malicious_Upload"}
            or not observations.intersection({"response_only", "attempt_only"})
            or not observations <= {"response_only", "attempt_only", "distinct_probes",
                                    "protected_path_probe", "denied_path_revisited", "failed_logins"}
            or timeline["unsupported"] or timeline["order_conflict"] or timeline["web_client_conflict"]
            or timeline["object_audits"] or timeline["upload_outbound"]
            or _linked_impact(verdict, timeline)):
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


def proposal(seed, verdict, rows, *, now, freshness=None):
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
    if decision == "rate_limit":
        if issue := action_issue(verdict):
            return None, issue
        direct = _rate_targets(seed, direct)
        if not direct:
            return None, "scope_mismatch"
        # 仅同类失败能刷新限速时效。首页访问、恢复回执和另一类认证错误均不能替旧扫描续期。
        direct = [r for r in direct if (item := rate_evidence.event(r)) and item.category == verdict["attack_type"]]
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
        last = max(times)
        age = (now - last).total_seconds()
    except (KeyError, ValueError, TypeError, OverflowError):
        if freshness is not None:
            freshness["expired_at_stage"] = "invalid_time"
        return None, "stale"
    if not 0 <= age <= RESPONSE_WINDOW_SECONDS:
        if freshness is not None:
            if age < 0:
                freshness["expired_at_stage"] = "future_time"
            else:
                freshness.update(evidence_age_seconds=round(age, 3),
                                 expires_at_epoch=last.timestamp() + RESPONSE_WINDOW_SECONDS)
        return None, "stale"
    ids = verdict["evidence_log_ids"]
    if decision == "rate_limit":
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


def expiry_stage(deadline, timing, attempt):
    """用同一系统时钟比较截止点。重试和退避时不能用首轮排队时长推断本轮入队时间。"""
    start, end = timing["started"], timing["ended"]
    if end < start:
        return "clock_change"
    if deadline < start:
        queued = timing.get("queue_seconds")
        if attempt != 1 or queued is None:
            return "before_model"
        return "before_queue" if deadline < start - queued else "queue"
    return "model" if deadline < end else "verification"


def submit(folder, seed, verdict, rows, *, provisional=False):
    freshness = {}
    body, reason = proposal(seed, verdict, rows, now=datetime.now(UTC), freshness=freshness)
    if reason:
        return {"status": reason, **freshness}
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
