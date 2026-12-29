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


def _request_link(key, asset, stamp, source, port, actor, session, method, path, object_id, request_id, status):
    """双方使用业务请求发生时间和服务端请求号。先核对完整来源，公网地址截断后仍可区分不同访客。"""
    if (not isinstance(request_id, str) or not request_id.strip() or not isinstance(session, str)
            or not session.strip() or type(port) is not int or not 1 <= port <= 65535):
        raise ValueError("关联回执需要请求号、会话和服务端口")
    return _tag(key, "object-request-link-v1", [
        asset, stamp, str(ipaddress.ip_address(source)), port, actor, session, method, path,
        str(object_id), request_id, status,
    ])[:32]


def encode_web_visit(key, *, asset, at, source, port, actor, session, method, path, status, bytes_out,
                     object_id=None, request_id=None, related=None):
    """签名访问回执。单对象操作可带服务端请求号及关联对象 (资源名, 数字主键)。"""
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
    if object_id is not None or request_id is not None or related is not None:
        from src.web_signals import OBJECT_FIELDS, summarize

        if (status != 200 or not re.fullmatch(r"/api/[a-zA-Z0-9_/-]+", path)
                or not isinstance(object_id, (str, int)) or not re.fullmatch(r"[0-9]{1,32}", str(object_id))):
            raise ValueError("对象引用需要成功响应和单一数字主键")
        if method == "GET" and related is None:
            summary = summarize(asset, path, f"id={object_id}", "", link_objects=True)
            data["object_ref"] = json.loads(summary)["web_v1"]["对象摘要"]
        elif method != "GET" and request_id is not None and re.fullmatch(r"/api/[a-z][a-z0-9_]{0,31}/[a-z_]+", path):
            # 与普通网站访问共用对象摘要规则，禁止把订单编号当成优惠券编号。
            resource = path.split("/")[2]
            if resource + "_id" not in OBJECT_FIELDS:
                raise ValueError("操作对象类型未登记")
            body = f"id={object_id}"
            if related is not None:
                if (not isinstance(related, tuple) or len(related) != 2 or not isinstance(related[0], str)
                        or related[0] == resource or related[0] + "_id" not in OBJECT_FIELDS
                        or not isinstance(related[1], (str, int)) or not re.fullmatch("[0-9]{1,32}", str(related[1]))):
                    raise ValueError("关联对象需要另一种已登记资源和单一数字主键")
                body += f"&{related[0]}_id={related[1]}"
            summary = json.loads(summarize(asset, path, "", body, link_objects=True))["web_v1"]
            data["operation_ref"] = summary["操作对象摘要"]
            if related is not None:
                data["related_ref"] = summary["关联对象摘要"]
        else:
            raise ValueError("读取只接受单一对象，写操作还需要请求号和操作路径")
        if request_id is not None:
            if method == "GET" and not re.fullmatch(r"/api/[a-z][a-z0-9_]{0,31}", path):
                raise ValueError("关联读取需要单一资源路径")
            data["request_link"] = _request_link(key, asset, stamp, source, port, actor, session, method,
                                                 path, object_id, request_id, status)
    return _json({**data, "web_visit_v1": _tag(key, "web-visit-v1", [asset, data])})


def visit_fields(key, asset, message):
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
    if any(k in data and (not isinstance(data[k], str) or not re.fullmatch("[0-9a-f]{32}", data[k]))
           for k in ("operation_ref", "related_ref", "request_link")):
        return None
    if "operation_ref" in data and (
            "request_link" not in data or "object_ref" in data or data.get("status") != 200
            or not re.fullmatch(r"(POST|PUT|PATCH|DELETE) /api/[a-z][a-z0-9_]{0,31}/[a-z_]+ HTTP/1\.1",
                                str(data.get("request") or ""))):
        return None
    if "related_ref" in data and "operation_ref" not in data:
        return None
    return data


def verified_visit(key, asset, message):
    data = visit_fields(key, asset, message)
    return (data["actor_ref"], data["session_ref"], data.get("object_ref")) if data else None


def verified_session(key, asset, message):
    """保留仅查询账号和会话的原有接口。"""
    visit = verified_visit(key, asset, message)
    return visit[:2] if visit else None


def _validate(data, asset):
    required = {"asset", "at", "source", "resource", "method", "status", "actor", "object",
                "request", "permission", "ownership", "outcome", "exercise"}
    if (set(data) - {"request_link", "read_scope"} != required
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
    if "request_link" in data and (not isinstance(data["request_link"], str)
                                   or not re.fullmatch("[a-f0-9]{32}", data["request_link"])):
        raise ValueError("请求关联标记无效")
    if "read_scope" in data and (
            data["method"] != "GET" or data["permission"] != "deny" or data["outcome"] != "blocked"
            or data["status"] != 403 or "request_link" not in data or not isinstance(data["read_scope"], str)
            or not re.fullmatch("[a-f0-9]{32}", data["read_scope"])):
        raise ValueError("读取范围与拒绝回执不一致")
    datetime.strptime(data["at"], "%Y-%m-%dT%H:%M:%SZ")
    ipaddress.ip_address(data["source"])


def encode_access(key, *, asset, at, source, resource, method, status, actor, owner, object_id,
                  request_id, permission, outcome, exercise=False, port=None, session=None, path=None):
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
    if port is not None or session is not None or path is not None:
        suffix = "" if method == "GET" else "/[a-z_]+"
        if not isinstance(path, str) or not re.fullmatch(f"/api/{resource}{suffix}", path):
            raise ValueError("请求路径与审计资源不符")
        data["request_link"] = _request_link(key, asset, data["at"], source, port, actor, session, method,
                                             path, object_id, request_id, status)
        if method == "GET" and permission == "deny" and outcome == "blocked" and status == 403:
            # 脱敏网段内可能有多个访客。用原地址、服务和登录会话区分连续读取，不输出原身份。
            data["read_scope"] = _tag(key, "blocked-read-v1", [
                asset, str(ipaddress.ip_address(source)), port, actor, session, path,
            ])[:32]
    return _json({"access": data, "mac": _tag(key, "object-audit-v1", data)})


def guarded_read(key, *, permission, read, journal, **context):
    """在业务方的一致性快照中核对单个对象，审计保存成功后才能返回正文。

    read 按已授权主键读取并序列化，返回 bytes 或 None（对象不存在）。journal 失败时须抛出异常。
    调用方从服务端会话和授权策略取得身份与决定，提交事务后才向客户端发送返回值。
    """
    if context.get("method") != "GET" or not all(context.get(k) for k in ("port", "session", "path")):
        raise ValueError("对象读取需要 GET、服务端口、会话和资源路径")
    status = 200 if permission == "allow" else 403 if permission == "deny" else 503
    # 在访问数据前校验服务端上下文。拒绝与未决都不调用读取函数。
    receipt = encode_access(key, permission=permission, status=status,
                            outcome="completed" if status == 200 else "blocked", **context)
    body = None
    if status == 200:
        body = read(context["object_id"])
        if body is None:
            status = 404
            receipt = encode_access(key, permission=permission, status=status, outcome="failed", **context)
        elif not isinstance(body, bytes):
            raise TypeError("对象读取结果须为 bytes 或 None")
    if journal(receipt) is False:
        raise RuntimeError("读取回执未保存")
    return status, body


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
    if "request_link" in data:
        summary["request_link"] = data["request_link"]
    if "read_scope" in data:
        summary["read_scope"] = data["read_scope"]
    return identity, {
        "timestamp": data["at"], "src_ip": data["source"], "log_source": "nginx_access",
        "asset_id": asset, "action_or_method": data["method"], "status_code": data["status"],
        "uri_or_target": "/api/" + data["resource"], "payload_summary": _json({"object_audit_v1": summary}),
        "trace_id": "STREAM-" + identity[:24], "attack_stage_hint": "unknown",
    }
