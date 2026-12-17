"""V3 审批准备与结算。phase 为画布固定输入，处置仅接入带鉴权的 HTTPS 演练服务。"""

from datetime import datetime, timedelta
from ipaddress import ip_address
import json
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from runtime import Args


_SUBMITTABLE_ACTIONS = {"block_ip", "block_ip_short_term"}


def handler(args: Args) -> dict:
    inputs = args.input
    if inputs.phase == "prepare":
        return {"result_key": _prepare(inputs)}
    if inputs.phase == "resolve":
        return {"result_key": _resolve(inputs)}
    raise ValueError("未经配置的处置节点阶段")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _post(service, path, token, body):
    request = Request(
        service + path,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
    )
    with build_opener(_NoRedirect()).open(request, timeout=20) as response:
        return json.load(response)


def _object(value):
    return json.loads(value) if isinstance(value, str) else value


def _credentials(inputs, token_name):
    service = getattr(inputs, "demo_service", "") or ""
    token = getattr(inputs, token_name, "") or ""
    if not isinstance(service, str):
        raise ValueError("演练服务地址必须是字符串")
    parsed = urlsplit(service)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.path not in {"", "/"}
        or "?" in service
        or "#" in service
        or not isinstance(token, str)
        or len(token) < 24
        or not token.isascii()
        or any(char.isspace() for char in token)
    ):
        raise ValueError("需要 HTTPS 演练服务与专用凭据")
    return service.rstrip("/"), token


def _call_response_api(inputs, token_name, path, body):
    service, token = _credentials(inputs, token_name)
    payload = _post(service, path, token, body)
    if not isinstance(payload, dict) or payload.get("mock") is not True:
        raise ValueError("服务未返回明确的模拟回执")
    return payload


def _norm_status(raw):
    if not isinstance(raw, str):
        return None
    return {
        "approval_required": "approval_required",
        "blocked_by_policy": "BLOCKED_BY_POLICY",
        "executed": "EXECUTED",
        "rejected": "REJECTED",
        "approval_timeout": "APPROVAL_TIMEOUT",
        "no_action": "no_action",
    }.get(raw.lower())


def _valid_deadline(value):
    if not isinstance(value, str):
        return False
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).utcoffset() == timedelta(0)
    except ValueError:
        return False


def _output(triage, status, detail, *, pending=None, response=None):
    persisted = response or pending or {}
    approval = pending or persisted
    return {
        "results": triage,
        "show_approval": status == "approval_required" and response is not None,
        "receipt": {
            "status": status,
            "detail": detail,
            "case_id": triage["case_id"],
            "action": triage["recommended_action"],
            "target": triage["attacker_ip"],
            "evidence_log_ids": triage["evidence_log_ids"],
            "approval_id": approval.get("approval_id"),
            "deadline": approval.get("deadline"),
            "action_id": persisted.get("action_id"),
            "expires_at": persisted.get("expires_at"),
            "policy_reason": persisted.get("policy_reason"),
            "simulation": persisted.get("simulation") is True,
            "mock": persisted.get("mock") is True,
            "executed": False,  # 此字段表示对真实网络设备的执行。
        },
    }


def _prepare(inputs):
    seed, triage = _object(inputs.seed), _object(inputs.triage)
    if not triage["case_id"] or triage["case_id"] != seed["case_id"]:
        raise ValueError("处置输入的 case_id 与已校验结论不一致")
    action = triage["recommended_action"]
    if action == "none":
        if triage["requires_human_approval"] is True:
            return _output(triage, "manual_review", "需要复核证据，无处置申请。")
        return _output(triage, "no_action", "本案无需处置。")
    if seed.get("run_mode") != "approval_demo":
        return _output(triage, "evaluation_only", "只读评估，保留调查建议。")
    if not (
        triage["is_malicious"] is True
        and action in _SUBMITTABLE_ACTIONS
        and triage["requires_human_approval"] is True
        and triage["evidence_log_ids"]
    ):
        return _output(triage, "manual_review", "须人工复核动作、账号或证据，未提交申请。")
    try:
        target = str(ip_address(triage["attacker_ip"]))
    except ValueError:
        return _output(triage, "manual_review", "缺少有效处置目标，未提交申请。")
    try:
        response = _call_response_api(inputs, "submit_token", "/tools/request_response", {
            "case_id": triage["case_id"],
            "action": action,
            "asset_id": triage["victim_asset"],
            "target_ip": target,
            "evidence_log_ids": triage["evidence_log_ids"],
            "reason": triage["attack_chain_summary"][:500],
        })
        status = _norm_status(response.get("status"))
        if response.get("executed") is False:
            if status in {"BLOCKED_BY_POLICY", "REJECTED"}:
                detail = response.get("detail") or "策略网关拒绝申请。"
                return _output(triage, "BLOCKED_BY_POLICY", detail, response=response)
            if (
                status == "approval_required"
                and response.get("approval_id")
                and _valid_deadline(response.get("deadline"))
            ):
                return _output(triage, status, "已登记模拟审批单，请核对工单与截止时间。", response=response)
    except (OSError, ValueError):
        pass
    return _output(triage, "response_unavailable", "申请回执未确认，请核对演练台账。")


def _resolve(inputs):
    staged = _object(inputs.staged)
    triage, pending = staged["results"], staged["receipt"]
    if staged["show_approval"] is not True or pending["status"] != "approval_required":
        return staged
    answer = getattr(inputs, "answer", None)
    if isinstance(answer, dict) and len(answer) == 1:
        choice, value = next(iter(answer.items()))
        answer = choice if choice == value else None
    if not isinstance(answer, str) or answer.strip() not in {"A", "B"}:
        return _output(triage, "approval_required", "未取得明确选择，等待台账超时。", pending=pending)
    if not getattr(inputs, "approval_token", None):
        return _output(triage, "approval_required", "缺少已认证审批人，工单仍待审。", pending=pending)
    approve = answer.strip() == "A"
    body = {
        "case_id": triage["case_id"],
        "approval_id": pending["approval_id"],
        "decision": "approve" if approve else "reject",
    }
    if approve:
        body["expected_effect"] = getattr(inputs, "expected_effect", "") or ""
        body["rollback_plan"] = getattr(inputs, "rollback_plan", "") or ""
        if not body["expected_effect"].strip() or not body["rollback_plan"].strip():
            return _output(triage, "approval_required", "请补充预期效果及回滚计划。", pending=pending)
    try:
        response = _call_response_api(inputs, "approval_token", "/tools/approve_response", body)
        status = _norm_status(response.get("status"))
        accepted = {"EXECUTED" if approve else "REJECTED", "APPROVAL_TIMEOUT"}
        executed = response.get("executed")
        valid_execution = executed is False
        if status == "EXECUTED":
            valid_execution = executed is True or (executed is False and response.get("simulation") is True)
        if status in accepted and valid_execution and response.get("approval_id") == pending["approval_id"]:
            detail = response.get("detail") or "演练审批已结算。"
            return _output(triage, status, detail, pending=pending, response=response)
    except (OSError, ValueError):
        pass
    return _output(triage, "response_unavailable", "结算回执未确认，请按工单号核对演练台账。", pending=pending)
