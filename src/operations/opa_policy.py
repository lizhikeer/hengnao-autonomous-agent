"""在内置权限检查通过后用 OPA 二次授权。仅传递策略属性，原始日志和身份凭据不离开服务。"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

POLICY = Path(__file__).resolve().parents[2] / "config/response.rego"


def permit(context, rule, decision, *, authenticated, approval_bound=False):
    binary = os.environ.get("SECLOG_OPA_BINARY")
    if binary is None:
        return True
    if not Path(binary).is_absolute() or not POLICY.is_file() or not authenticated:
        return False
    payload = {
        "action": context["action"],
        "actor": "reviewer" if decision == "approve" else "agent",
        "decision": decision,
        "authenticated": authenticated,
        "abac": context.get("policy_reason") == "ALLOWED",
        "asset_type": context["target_type"],
        "target_kind": "account" if context["action"] == "isolate_account" else "ip",
        "duration_minutes": context.get("duration_minutes", rule["max_duration_minutes"]),
        "evidence_count": len(context["evidence_log_ids"]),
        "approval_bound": approval_bound,
        "rule": rule,
    }
    try:
        checked = subprocess.run(
            [binary, "eval", "--fail", "--format=raw", "--stdin-input", "--data", str(POLICY),
             "data.seclog.response.allow"],
            capture_output=True, input=json.dumps(payload).encode(), env={"HOME": "/tmp"},
            timeout=2, check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return checked.stdout.strip() == b"true"
