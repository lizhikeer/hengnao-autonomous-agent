"""HTTP boundary for the project's simulated ABAC approval flow."""

import hmac
import json
import os
import sqlite3
import threading
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network
from typing import Any, Optional

from fastapi import HTTPException

from operations import dns_policy, rate_evidence, response_step

from . import asset_context
from .evidence_check import registry
from .schemas import (
    ApproveResponseRequest,
    RequestResponseRequest,
    RequestResponseResponse,
)

_lock = threading.Lock()
_orders: dict[str, response_step.DispositionRequest] = {}


def mode() -> str:
    return os.getenv("SECLOG_RESPONSE_MODE", "legacy").strip().lower()


def auth_mode() -> str:
    """enforced 写端点鉴权模式：off（默认，本地开发/联调过渡）或 token（强制 Bearer Token）。"""
    return os.getenv("SECLOG_RESPONSE_AUTH_MODE", "off").strip().lower() or "off"


def _is_strong_token(token: Any) -> bool:
    return (
        isinstance(token, str)
        and len(token) >= 24
        and token.isascii()
        and not any(c.isspace() for c in token)
    )


def _configured_tokens() -> tuple[str, dict[str, str]]:
    submit_token = os.getenv("SECLOG_RESPONSE_SUBMIT_TOKEN", "")
    try:
        reviewers = json.loads(os.getenv("SECLOG_RESPONSE_APPROVAL_TOKENS_JSON", "{}"))
        if not isinstance(reviewers, dict) or not reviewers or not all(
            isinstance(name, str) and name.strip() and isinstance(token, str)
            for name, token in reviewers.items()
        ):
            raise ValueError
        tokens = [submit_token, *reviewers.values()]
        if len(set(tokens)) != len(tokens) or not all(_is_strong_token(token) for token in tokens):
            raise ValueError
    except ValueError:
        raise HTTPException(503, "处置模拟入口未配置独立的提交与审批凭据") from None
    return submit_token, reviewers


def _configured_enforced_tokens() -> tuple[str, dict[str, str], str]:
    """校验 enforced token 模式凭据：submit / approval 分离，可选 admin token 用于 sweep。"""
    submit_token = os.getenv("SECLOG_RESPONSE_SUBMIT_TOKEN", "")
    admin_token = os.getenv("SECLOG_RESPONSE_ADMIN_TOKEN", "").strip()
    try:
        reviewers = json.loads(os.getenv("SECLOG_RESPONSE_APPROVAL_TOKENS_JSON", "{}"))
        if not isinstance(reviewers, dict) or not reviewers or not all(
            isinstance(name, str) and name.strip() and isinstance(token, str)
            for name, token in reviewers.items()
        ):
            raise ValueError("invalid reviewers")
        tokens = [submit_token, *reviewers.values()]
        if admin_token:
            if not _is_strong_token(admin_token) or _matches(admin_token, submit_token):
                raise ValueError("invalid admin token")
        if len(set(tokens)) != len(tokens) or not all(_is_strong_token(token) for token in tokens):
            raise ValueError("weak or colliding tokens")
    except ValueError:
        raise HTTPException(
            503,
            "enforced 鉴权已开启，但未正确配置独立的提交与审批 Bearer 凭据"
            "（SECLOG_RESPONSE_SUBMIT_TOKEN / SECLOG_RESPONSE_APPROVAL_TOKENS_JSON）",
        ) from None
    return submit_token, reviewers, admin_token


def verify_enforced_submit(bearer: str) -> Optional[tuple[int, str, str]]:
    """校验 enforced 模式 /tools/request_response 的 Bearer Token。"""
    amode = auth_mode()
    if amode == "off":
        return None
    if amode != "token":
        return (503, "auth_config_invalid", f"未知 SECLOG_RESPONSE_AUTH_MODE={amode!r}，仅支持 off/token")
    try:
        submit_token, _, _ = _configured_enforced_tokens()
    except HTTPException as exc:
        return (503, "auth_not_configured", str(exc.detail))
    if not bearer or not _matches(bearer, submit_token):
        return (401, "unauthorized", "缺少或无效的处置提交 Bearer 凭据")
    return None


def verify_enforced_approve(bearer: str) -> tuple[Optional[str], Optional[tuple[int, str, str]]]:
    """校验 enforced 模式 /tools/approve_response 的审批人 Bearer Token，返回绑定身份。"""
    amode = auth_mode()
    if amode == "off":
        return None, None
    if amode != "token":
        return None, (503, "auth_config_invalid", f"未知 SECLOG_RESPONSE_AUTH_MODE={amode!r}，仅支持 off/token")
    try:
        _, reviewers, _ = _configured_enforced_tokens()
    except HTTPException as exc:
        return None, (503, "auth_not_configured", str(exc.detail))
    if not bearer:
        return None, (401, "unauthorized", "缺少或无效的审批 Bearer 凭据")
    reviewer = next((name.strip() for name, token in reviewers.items() if _matches(bearer, token)), None)
    if reviewer is None:
        return None, (401, "unauthorized", "缺少或无效的审批 Bearer 凭据")
    return reviewer, None


def verify_enforced_sweep(bearer: str) -> Optional[tuple[int, str, str]]:
    """校验 enforced 模式 /tools/sweep_expired 的运维或审批人 Bearer Token。"""
    amode = auth_mode()
    if amode == "off":
        return None
    if amode != "token":
        return (503, "auth_config_invalid", f"未知 SECLOG_RESPONSE_AUTH_MODE={amode!r}，仅支持 off/token")
    try:
        _, reviewers, admin_token = _configured_enforced_tokens()
    except HTTPException as exc:
        return (503, "auth_not_configured", str(exc.detail))
    if not bearer:
        return (401, "unauthorized", "缺少或无效的运维/审批 Bearer 凭据")
    if admin_token and _matches(bearer, admin_token):
        return None
    if any(_matches(bearer, token) for token in reviewers.values()):
        return None
    return (401, "unauthorized", "缺少或无效的运维/审批 Bearer 凭据")


def _matches(candidate: str, token: str) -> bool:
    return hmac.compare_digest(candidate.encode("utf-8"), token.encode("utf-8"))


def _receipt(status: str, detail: str, **fields) -> RequestResponseResponse:
    return RequestResponseResponse(status=status, detail=detail, executed=False,
                                   mock=True, simulation=True, **fields)


def _convert(result: response_step.DispositionReceipt) -> RequestResponseResponse:
    status = "no_action" if result.status == response_step.NO_ACTION else result.status
    detail = (
        "审批状态机已写入模拟执行审计，未执行真实网络处置。"
        if status == response_step.EXECUTED else result.detail
    )
    return _receipt(status, detail, approval_id=result.approval_id,
                    deadline=result.deadline, policy_reason=result.policy_reason)


def _expire_pending() -> None:
    for receipt in response_step.settle_timeouts():
        _orders.pop(receipt.approval_id, None)


def _scan_still_active(scope, host, items, records, keys):
    """核对申请时的 404 记录和随后到达的访问。新增同类探测不替换申请中的任何证据。"""
    seen, events, checked = set(), [], set()
    subject = None
    for row in items:
        key = row["log_id"]
        if key in seen or row["asset_id"] != scope.asset or row["src_ip"] != scope.source:
            return False
        seen.add(key)
        # 连接可佐证网站活动。认证或正常访问可能来自共用出口的其他用户，停止先行限速。
        if row["log_source"] == "auth_log":
            return False
        if row["log_source"] not in {"nginx_access", "zeek_http"}:
            continue
        if (row.get("status_code") != 404 or row.get("action_or_method") not in {"GET", "HEAD"}
                or row.get("dest_ip") != host):
            return False
        if row["log_source"] == "zeek_http":
            continue
        event = rate_evidence.event(row)
        if not event or event.category != "Scan":
            return False
        client = event.port, event.identity
        if subject is not None and subject != client:
            return False
        subject = client
        if key not in keys:
            continue
        if event != records[key].rate_event:
            return False
        if event.timestamp not in checked:
            context = asset_context.get_asset_context(scope.asset, at_time=event.timestamp)
            if not context or context.get("in_maintenance_window") is not False:
                return False
            checked.add(event.timestamp)
        events.append(event)
    matched = rate_evidence.select(events, now=datetime.now(UTC), max_age=30, category="Scan")
    return bool(matched) and set(matched) == keys


def _early_limit_allowed(req, asset, records, target_ip):
    """提交先行限速前按本地调查范围回读同源窗口，分别核实扫描和登录失败。"""
    from operations.web_evidence import early_login_ids
    from src import investigation_scope

    from . import app, datasource

    keys = set(req.evidence_log_ids)
    login = any((entry := records.get(key)) and entry.rate_event and entry.rate_event.category == "Brute_Force"
                for key in keys)
    if ((login and os.getenv("SECLOG_EARLY_LOGIN_LIMIT") != "1") or mode() != "enforced" or auth_mode() != "token"
            or not req.request_ref or len(keys) != len(req.evidence_log_ids) or len(keys) > 100
            or target_ip in asset.get("whitelisted_ips", [])):
        return False
    now = datetime.now(UTC)
    start = now - timedelta(seconds=30)
    try:
        current = asset_context.get_asset_context(asset["asset_id"], at_time=now.isoformat())
        if not current or current.get("in_maintenance_window") is not False:
            return False
        scope = investigation_scope.lookup(req.case_id)
        if (not scope or not scope.subject_only or scope.asset != asset["asset_id"] or scope.source != target_ip
                or scope.start > start or scope.end <= now or not keys.issubset(scope.trigger_ids)
                or (login and set(scope.trigger_ids) != keys)):
            return False
        for key in keys:
            record = records.get(key)
            if (not record or not record.stream or not record.scope_anchor or record.asset_id != scope.asset
                    or record.addresses != (target_ip, asset["ip"])
                    or record.query_params.get("data_source") != "clickhouse"):
                return False
        source = app._log_source()
        if not isinstance(source, datasource.ClickHouseLogSource):
            return False
        # 查询时不按客户端给出的编号过滤。核验期间出现的其他访问也应进入判断。
        result = source.query(datasource.LogQuery(
            case_id=req.case_id, scope_asset=scope.asset, scope_source=target_ip, src_ip=target_ip,
            subject_only=True, scope_host=asset["ip"], scope_end=scope.end, start_time=start, limit=100,
        ))
        if result.data_source != "clickhouse" or result.total != len(result.items) or result.total > 100:
            return False
        if not login:
            return _scan_still_active(scope, asset["ip"], result.items, records, keys)
        seed = {"asset_id": scope.asset, "src_ip": target_ip, "evidence_log_ids": req.evidence_log_ids}
        if early_login_ids(seed, result.items, now=datetime.now(UTC)) != keys:
            return False
        checked = set()
        for row in result.items:
            if row.get("log_id") not in keys:
                continue
            record = records[row["log_id"]]
            if (row.get("dest_ip") != asset["ip"] or row["log_source"] != record.log_source
                    or record.user != row.get("user") or row.get("src_ip") != target_ip):
                return False
            if row["log_source"] == "auth_log":
                if not record.failure_tag or record.failure_tag != investigation_scope.failure_tag(row):
                    return False
                point = asset_context.get_asset_context(scope.asset, at_time=row["timestamp"])
                if not point or point.get("in_maintenance_window") is not False:
                    return False
                checked.add(row["log_id"])
        return len(checked) * 2 == len(keys) and early_login_ids(seed, result.items, now=datetime.now(UTC)) == keys
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, datasource.BackendUnavailable,
            asset_context.AssetContextUnavailable):
        return False


def _stream_rate_allowed(req, asset, records, target_ip):
    """写入时按已登记的同源入站记录重算。先行限速额外核对演练范围和维护时段。"""
    if not target_ip or asset["asset_id"] != os.getenv("SECLOG_STREAM_RESPONSE_ASSET"):
        return False
    if req.provisional and (
        os.getenv("SECLOG_EARLY_RATE_LIMIT") != "1" or req.action != "rate_limit"
        or not req.case_id.startswith("INV-STREAM-") or not ip_address(target_ip).is_loopback
        or asset.get("role") != "web" or asset.get("whitelisted") is not False
    ):
        return False
    if req.provisional:
        return _early_limit_allowed(req, asset, records, target_ip)
    events = []
    for log_id in req.evidence_log_ids:
        entry = records.get(log_id)
        if (not entry or not entry.rate_event or entry.scope_anchor is False
                or entry.addresses != (target_ip, asset.get("ip")) or entry.asset_id != asset["asset_id"]):
            return False
        events.append(entry.rate_event)
    matched = rate_evidence.select(events, now=datetime.now(UTC), max_age=300)
    return bool(matched) and len(matched) == len(req.evidence_log_ids) and set(matched) == set(req.evidence_log_ids)


def dns_peers(rows):
    """工具提示和执行端采用相同的地址角色，日志文本中的域名或关键字不改变角色。"""
    return {r.log_id: peer for r in rows if (peer := dns_policy.peer(r.log_source, r.dest_port, r.dest_ip))}


def dns_restriction(records, asset_id, target, ids):
    return dns_policy.restriction(records, asset_id, target, ids)


def block_basis(req, asset_id, target_ip):
    """用本案实际引用的同源触发编号核对重复封禁，保留全部引用供审批人查阅。"""
    if req.action not in {"block_ip", "block_ip_short_term"} or not req.case_id.startswith("INV-STREAM-"):
        return None
    from src import investigation_scope

    try:
        scope = investigation_scope.lookup(req.case_id)
    except (sqlite3.Error, OSError, ValueError, TypeError):
        return []
    if not scope:
        # 旧版未绑定触发范围的调用沿用整组已登记证据。有登记却无法读回的范围不能降级放行。
        if any(r.scope_anchor is not None for r in registry.snapshot(case_id=req.case_id)):
            return []
        return None
    if scope.asset != asset_id or scope.source != target_ip:
        return []
    if not scope.trigger_ids:
        return None
    eligible = set(scope.trigger_ids).intersection(req.evidence_log_ids)
    return sorted(r.log_id for r in registry.snapshot(case_id=req.case_id)
                  if r.log_id in eligible and r.scope_anchor and r.addresses and r.addresses[0] == target_ip)


def bound_target(req: RequestResponseRequest):
    """核对请求与本次查回的事实，排除猜测的主机、脱敏网段、受保护资产自身及跨资产引用。"""
    records = {r.log_id: r for r in registry.snapshot(case_id=req.case_id)}
    if not req.asset_id or not req.evidence_log_ids:
        return None
    try:
        asset = asset_context.get_asset_context(req.asset_id.strip())
    except asset_context.AssetContextUnavailable:
        return None
    if not asset:
        return None
    stream = req.case_id.startswith("INV-STREAM-") or any(
        records[key].stream for key in req.evidence_log_ids if key in records
    )
    target_ip = ""
    target_user = (req.target_user or "").strip()
    if req.target_ip:
        address = rate_evidence.address(req.target_ip)
        if not address or address.is_unspecified or address.is_multicast or getattr(address, "scope_id", None):
            return None
        target_ip = str(address)
        if stream and rate_evidence.protected_source(target_ip):
            return None
        if dns_restriction(records.values(), asset["asset_id"], target_ip, req.evidence_log_ids):
            return None
        if address == rate_evidence.address(asset.get("ip")):
            return None
        network = ip_network((address, 24 if address.version == 4 else 64), strict=False)
        if address.is_global and network.network_address == address:
            return None
    elif not target_user:
        return None
    if (req.provisional or (stream and req.action == "rate_limit")) and not _stream_rate_allowed(req, asset, records, target_ip):
        return None
    matched = False
    for log_id in req.evidence_log_ids:
        record = records.get(log_id)
        if (
            not record or record.query_params.get("data_source") not in {"clickhouse", "dataset_replay"}
            or record.asset_id != asset["asset_id"]
        ):
            return None
        if target_ip:
            for ip in record.addresses:
                try:
                    if ip_address(ip) == address:
                        matched = True
                except ValueError:
                    continue
        elif record.user == target_user:
            matched = True
    if not matched:
        return None
    return asset, target_ip, target_user


def submit(req: RequestResponseRequest, bearer: str) -> RequestResponseResponse:
    submit_token, _ = _configured_tokens()
    if not _matches(bearer, submit_token):
        raise HTTPException(401, "处置提交凭据无效")
    if req.action == "none":
        return _receipt("no_action", "无需提交处置申请")

    records = {item.log_id: item for item in registry.snapshot(case_id=req.case_id)}
    rejected = [log_id for log_id in req.evidence_log_ids
                if log_id not in records or records[log_id].query_params.get("data_source") == "mock"]
    if rejected:
        return _receipt("BLOCKED_BY_POLICY", "证据不属于当前调查或来自 Mock",
                        policy_reason="unverified_evidence", rejected_evidence_ids=rejected)
    binding = bound_target(req)
    if not binding:
        return _receipt("BLOCKED_BY_POLICY", "目标与资产未同时出现在本案证据中",
                        policy_reason="unverified_asset_or_target")
    asset, target_ip, target_user = binding
    order = response_step.DispositionRequest(
        case_id=req.case_id, action=req.action, target_ip=target_ip, target_user=target_user,
        asset_id=asset["asset_id"], target_type=asset["role"] or "", evidence_log_ids=list(dict.fromkeys(req.evidence_log_ids)),
        reason=req.reason,
    )
    with _lock:
        _expire_pending()
        result = response_step.submit(order)
        if result.needs_human and result.approval_id:
            _orders[result.approval_id] = order
    return _convert(result)


def settle(req: ApproveResponseRequest, bearer: str) -> RequestResponseResponse:
    if mode() != "simulation":
        raise HTTPException(404, "审批状态机未启用")
    _, reviewers = _configured_tokens()
    reviewer = next((name for name, token in reviewers.items() if _matches(bearer, token)), None)
    if reviewer is None:
        raise HTTPException(401, "审批凭据无效")
    with _lock:
        order = _orders.get(req.approval_id)
        if order is None or order.case_id != req.case_id:
            raise HTTPException(404, "当前案件没有此待审工单")
        for expired in response_step.settle_timeouts():
            _orders.pop(expired.approval_id, None)
        if req.approval_id not in _orders:
            return _receipt("APPROVAL_TIMEOUT", "工单已超时拒批", approval_id=req.approval_id)
        if req.decision == "approve" and (not req.expected_effect.strip() or not req.rollback_plan.strip()):
            raise HTTPException(422, "批准时须提供预期效果及回滚方案")
        reviewed = replace(order, expected_effect=req.expected_effect.strip(), rollback_plan=req.rollback_plan.strip())
        approval_order = reviewed.approval_order(reviewer)
        approval_order["reason"] = req.reason
        result = response_step.resolve_approval(
            req.approval_id, decision=req.decision, reviewed_by=reviewer, order=approval_order,
        )
        if result.status in {response_step.EXECUTED, response_step.REJECTED}:
            _orders.pop(req.approval_id, None)
    return _convert(result)
