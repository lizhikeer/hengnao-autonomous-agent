"""业务端生成脱敏访问回执，采集端校验签名和资产后再写入网站日志。"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
from datetime import UTC, datetime


def _json(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False)


def _tag(key, purpose, value):
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("对象审计密钥须为 32 字节")
    return hmac.digest(key, _json([purpose, value]).encode(), "sha256").hex()


def encode_web_visit(key, *, asset, at, source, port, actor, session, method, path, status, bytes_out, object_id=None):
    """账号、会话取自业务端。成功读取单个对象时可附上业务主键，签名日志只写摘要。"""
    if (not at.tzinfo or not all(isinstance(s, str) and s.strip() for s in (actor, session))
            or method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}
            or not re.fullmatch(r"/[^?#\s]*", path) or not re.fullmatch("[a-zA-Z0-9_-]{1,64}", asset)
            or type(status) is not int or not 100 <= status < 600
            or type(bytes_out) is not int or bytes_out < 0 or type(port) is not int or not 1 <= port <= 65535):
        raise ValueError("访问回执缺少有效的服务端身份或响应信息")
    stamp = at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    data = {
        "time_iso8601": stamp, "remote_addr": str(ipaddress.ip_address(source)), "server_port": port,
        "request": f"{method} {path} HTTP/1.1", "status": status, "body_bytes_sent": bytes_out,
        "actor_ref": _tag(key, "actor", [asset, actor])[:32],
        "session_ref": _tag(key, "web-session-v1", [asset, stamp[:10], actor, session])[:32],
    }
    if object_id is not None:
        from src.web_signals import summarize

        # 与普通网站日志使用同一套资产、接口和编号归一规则，重复采集同一对象只能计一次。
        if (method != "GET" or status != 200 or not re.fullmatch(r"/api/[a-zA-Z0-9_/-]+", path)
                or not isinstance(object_id, (str, int)) or not re.fullmatch(r"[0-9]{1,32}", str(object_id))):
            raise ValueError("对象引用需要读取成功的接口和单一数字主键")
        summary = summarize(asset, path, f"id={object_id}", "", link_objects=True)
        data["object_ref"] = json.loads(summary)["web_v1"]["对象摘要"]
    return _json({**data, "web_visit_v1": _tag(key, "web-visit-v1", [asset, data])})


def verified_visit(key, asset, message):
    """只接受服务端生成的完整回执。修改时间、来源、路径或响应后，身份不再有效。"""
    data = json.loads(message)
    if not isinstance(data, dict) or _json(data) != message:
        return None
    mac = data.pop("web_visit_v1", None)
    if (not isinstance(mac, str) or not re.fullmatch("[0-9a-f]{64}", mac)
            or not hmac.compare_digest(mac, _tag(key, "web-visit-v1", [asset, data]))
            or not all(re.fullmatch("[0-9a-f]{32}", str(data.get(k))) for k in ("actor_ref", "session_ref"))):
        return None
    if "object_ref" in data and (
            not isinstance(data["object_ref"], str) or not re.fullmatch("[0-9a-f]{32}", data["object_ref"])
            or data.get("status") != 200
            or not re.fullmatch(r"GET /api/[a-zA-Z0-9_/-]+ HTTP/1\.1", str(data.get("request") or ""))):
        return None
    return data["actor_ref"], data["session_ref"], data.get("object_ref")


def verified_session(key, asset, message):
    """保留仅查询账号和会话的原有接口。"""
    visit = verified_visit(key, asset, message)
    return visit[:2] if visit else None


def _validate(data, asset):
    if (set(data) != {"asset", "at", "source", "resource", "method", "status", "actor", "object", "request",
                      "permission", "ownership", "outcome", "exercise"}
            or type(data["exercise"]) is not bool
            or data["asset"] != asset or not re.fullmatch("[a-zA-Z0-9_-]{1,64}", asset)
            or not re.fullmatch("[a-z][a-z0-9_]{0,31}", data["resource"])
            or data["method"] not in {"GET", "POST", "PUT", "PATCH", "DELETE"}
            or data["permission"] not in {"allow", "deny", "unknown"}
            or data["ownership"] not in {"self", "other", "unknown"}
            or data["outcome"] not in {"completed", "blocked", "failed"}
            or type(data["status"]) is not int or not 100 <= data["status"] < 600
            or any(not re.fullmatch("[a-f0-9]{32}", data[k]) for k in ("actor", "object", "request"))):
        raise ValueError("对象审计字段不匹配")
    datetime.strptime(data["at"], "%Y-%m-%dT%H:%M:%SZ")
    ipaddress.ip_address(data["source"])


def encode_access(key, *, asset, at, source, resource, method, status, actor, owner, object_id,
                  request_id, permission, outcome, exercise=False):
    """只从服务端会话、授权策略及事务结果取值。每次操作使用独立请求号，重投复用原行。"""
    if not at.tzinfo or not all(isinstance(v, str) and v.strip() for v in (actor, object_id, request_id)):
        raise ValueError("缺少带时区的时间或请求身份")
    if owner is not None and (not isinstance(owner, str) or not owner.strip()):
        raise ValueError("对象归属缺失时使用 None")
    address = ipaddress.ip_address(source)
    if address.is_global:
        address = ipaddress.ip_network((address, 24 if address.version == 4 else 64), strict=False).network_address
    data = {
        "asset": asset, "at": at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "resource": resource, "method": method, "status": status, "source": str(address),
        "actor": _tag(key, "actor", [asset, actor])[:32],
        "object": _tag(key, "object", [asset, resource, object_id])[:32],
        "request": _tag(key, "request", [asset, request_id])[:32],
        "ownership": "unknown" if owner is None else ("self" if actor == owner else "other"),
        "permission": permission, "outcome": outcome, "exercise": exercise,
    }
    _validate(data, asset)
    return _json({"access": data, "mac": _tag(key, "object-audit-v1", data)})


def guarded_write(key, *, permission, write, journal, **context):
    """在业务方事务内执行一次写入。授权结果由服务端提供，写入和回执在同一事务提交。

    write 接收已核对的对象编号，恰好更新一条记录时返回 True。journal 在本事务保存签名回执，
    提交后由业务端投递。任一回调失败时异常上抛，由事务管理器整体回滚。
    """
    if context.get("method") not in {"POST", "PUT", "PATCH", "DELETE"}:
        raise ValueError("仅支持写操作")
    # 先检查审计字段与签名配置。授权服务没有给出明确许可时不调用写入函数。
    allowed = permission == "allow"
    status = 200 if allowed else 403 if permission == "deny" else 503
    receipt = encode_access(key, permission=permission, status=status,
                            outcome="completed" if allowed else "blocked", **context)
    if allowed and write(context["object_id"]) is not True:
        raise RuntimeError("业务写入未确认，回滚本次操作")
    journal(receipt)
    return status


def decode_access(key, message, asset):
    if len(message) > 2048:
        raise ValueError("对象审计记录过长")
    event = json.loads(message)
    data = event["access"]
    if (not isinstance(data, dict) or _json(event) != message or set(event) != {"access", "mac"}
            or not hmac.compare_digest(_tag(key, "object-audit-v1", data), event["mac"])):
        raise ValueError("对象审计签名校验失败")
    _validate(data, asset)
    # 文件轮转或重投不能产生新证据。同一请求号出现矛盾内容时沿用写入端冲突检查。
    identity = hashlib.sha256(_json(["object-audit-v1", asset, data["request"]]).encode()).hexdigest()
    summary = {k: data[k] for k in ("request", "actor", "object", "permission", "ownership", "outcome", "exercise")}
    return identity, {
        "timestamp": data["at"], "src_ip": data["source"], "log_source": "nginx_access",
        "asset_id": asset, "action_or_method": data["method"], "status_code": data["status"],
        "uri_or_target": "/api/" + data["resource"], "payload_summary": _json({"object_audit_v1": summary}),
        "trace_id": "STREAM-" + identity[:24], "attack_stage_hint": "unknown",
    }
