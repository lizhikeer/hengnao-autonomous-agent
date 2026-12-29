"""在断网容器用独立 DNS 样本检查结论校正和写入端。只访问本容器的临时服务。"""

import json
import os
import secrets
import socket
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from scripts.ops import verify_review as lab


def check(root):
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("仅在断网容器中运行")
    token, reviewer = secrets.token_hex(24), secrets.token_hex(24)
    logs = root / "logs"
    logs.mkdir()
    os.environ.update(
        SECLOG_RESPONSE_MODE="enforced", SECLOG_RESPONSE_AUTH_MODE="token", SECLOG_DATA_SOURCE="dataset_replay",
        SECLOG_RESPONSE_SUBMIT_TOKEN=token, SECLOG_RESPONSE_APPROVAL_TOKENS_JSON=json.dumps({"test": reviewer}),
        SECLOG_STATE_DIR=str(root), SECLOG_DATASET_DIR=str(logs), SECLOG_REAL_BACKEND="0",
        SECLOG_RESPONSE_DB="", SECLOG_RESPONSE_OUTBOX="sqlite", SECLOG_RESPONSE_ADMIN_TOKEN="",
        SECLOG_FEEDBACK_DATABASE=str(root / "feedback.sqlite3"), SMTP_USER="", SMTP_PASS="",
    )
    now = datetime.now(UTC).replace(microsecond=0)
    case = "DNS-" + secrets.token_hex(8)
    asset, client, resolver = "web-prod-01", "127.0.0.51", "127.0.0.52"
    row = {
        "trace_id": case, "log_id": f"LOG-{now:%Y%m%d}-0021", "asset_id": asset, "timestamp": now.isoformat(),
        "log_source": "zeek_dns", "src_ip": client, "dest_ip": resolver, "src_port": 41031, "dest_port": 53,
        "uri_or_target": "calendar.example.invalid", "action_or_method": "DNS",
        "payload_summary": "qtype=A;query=calendar.example.invalid;rcode=NOERROR;answer_count=1",
        "user": None, "session_id": "example", "user_agent": None, "bytes_out": 75,
        "status_code": None, "attack_stage_hint": "unknown",
    }
    (logs / "events.json").write_text(json.dumps([row]), encoding="utf-8")
    seen = []
    with lab.service():
        result = lab.api("/tools/query_logs", token, {"case_id": case, "trace_id": case, "src_ip": client})
        ids = [r["log_id"] for r in result["items"]]
        if ids != [row["log_id"]]:
            raise ValueError("查询未命中独立样本")
        for role, target in (("resolver", resolver), ("client", client)):
            for action in ("block_ip", "block_ip_short_term", "rate_limit"):
                # 固定错误建议，验证模型校验与写入端分别能拒绝。第二次直接提交原建议，验证写入端独立生效。
                verdict = {
                    "case_id": case, "attack_type": "C2_Exfiltration", "is_malicious": True, "risk_level": "HIGH",
                    "attacker_ip": target, "victim_asset": asset, "evidence_log_ids": ids,
                    "attack_chain_summary": "普通域名解析记录。", "unknown_items": "无终端旁证。",
                    "recommended_action": action, "requires_human_approval": action != "rate_limit",
                }
                review = lab.api("/tools/verify_results", token, {"case_id": case, "results": verdict})
                receipt = lab.api("/tools/request_response", token, {
                    "case_id": case, "asset_id": asset, "target_ip": target, "action": action,
                    "evidence_log_ids": ids, "reason": "断网校验解析服务保护",
                })
                if (not review["verified"] or review["dns_policy"]["original_action"] != action
                        or review["triage"] != {**verdict, "recommended_action": "none", "requires_human_approval": True}
                        or receipt["status"] != "blocked_by_policy" or receipt["executed"] or receipt.get("approval_id")):
                    raise ValueError("错误的 DNS 地址建议未被拦截")
                seen.append({"role": role, "requested": action, "verified_action": review["triage"]["recommended_action"],
                             "result": receipt["status"]})
        state = lab.api("/review/state", reviewer)
        if state["pending"] or state["active"] or state["revoked"]:
            raise ValueError("出现意外处置单")
    return {"at": now.isoformat(), "source": "isolated_fixed_proposals", "checks": seen, "orders": 0}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(check(Path(tmp))))
