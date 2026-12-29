"""恒脑 V3 登录复核节点。输入 triage 接证据复核结果，输出 result_key 接只读报告。"""

import json
import urllib.request

URL = "https://seclog.91666.icu:18443/tools/verify_results"


def _verify(triage):
    payload = {"case_id": triage["case_id"], "results": triage}
    request = urllib.request.Request(
        URL, data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.load(response)


def review(triage, *, verify=None):
    """只采信服务端本案回执。原始引用、资产和来源保持不变，关联判断不授予处置权限。"""
    if triage["attack_type"] not in {"insufficient_evidence", "Brute_Force", "Brute_Force_After_Scan"}:
        return triage
    if not triage.get("evidence_log_ids"):
        return triage
    verify = verify or _verify
    reply = verify(triage)
    if reply.get("verified") is not True or reply.get("triage") != triage:
        raise ValueError("原始回执未通过本案校验")
    facts = reply.get("login_review")
    if not facts:
        return triage
    updated = login_conclusion(triage, facts)
    final = verify(updated)
    if (final.get("verified") is not True or final.get("triage") != updated
            or final.get("login_review") != facts):
        raise ValueError("登录结论或旁证在复核期间发生变化")
    return updated


def login_conclusion(triage, facts):
    """仅根据服务端配对回执生成只读结论，原判及原有日志编号不变。"""
    if triage["attack_type"] not in {"insufficient_evidence", "Brute_Force", "Brute_Force_After_Scan"}:
        raise ValueError("仅支持登录复核")
    if (facts.get("case_id") != triage["case_id"] or facts.get("checked") is not True
            or facts.get("read_only") is not True):
        raise ValueError("登录复核回执不属于本案")
    users, total = facts["accounts"], facts["paired"]
    probes, seconds = facts["probed_ports"], facts["elapsed_seconds"]
    port = facts["service_port"]
    if (any(type(n) is not int for n in (users, total, probes, seconds, port))
            or not 1 <= port <= 65535 or not 0 <= seconds <= 86400 or probes not in (0, 4)
            or not (3 if probes else 6) <= users <= total <= len(set(triage["evidence_log_ids"]))
            or (probes and seconds > 300)):
        raise ValueError("登录复核计数或时间范围异常")
    first = f"同源先探测 {probes} 个端口，" if probes else ""
    return {
        **triage,
        "is_malicious": True,
        "attack_type": "Brute_Force_After_Scan" if probes else "Brute_Force",
        "risk_level": "MEDIUM" if triage["risk_level"] == "LOW" else triage["risk_level"],
        "attack_chain_summary": (
            f"{first}{seconds} 秒内在端口 {port} 对 {users} 个账号发起口令尝试。"
            f"服务端独立回读确认 {total} 条失败记录逐条匹配网络连接。"
        ),
        "recommended_action": "none",
        "requires_human_approval": True,
        "unknown_items": "需核对访问授权及后续会话。失败记录不能证明账号失陷，跨采集点关联仅供复核。",
    }


def handler(args):
    original = args.input.triage
    triage = json.loads(original) if isinstance(original, str) else dict(original)
    return {"result_key": review(triage)}
