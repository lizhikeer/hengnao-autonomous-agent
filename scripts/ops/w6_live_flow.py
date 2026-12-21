#!/usr/bin/env python3
"""W6 靶机实机闭环演示辅助 CLI（在 NAS 上运行，复用现有受控处置 API）。

子命令与录屏步骤一一对应：
    prepare   查询靶机日志（登记证据）→ 提交 block_ip_short_term 申请，返回 approval_id
    approve   用审批人 Bearer 凭据批准工单（统一 reviewer=lizhikeer），返回 action_id
    post-check 在靶机容器内执行后置核验，输出“攻击停止 + 正常业务无 5xx 误伤”回执
    sweep     调用 /tools/sweep_expired；--fast-forward-hours 为演示快进到期（经 docker exec）
    status    查看当前生效/待审/已解除台账摘要

典型用法（NAS 上，仓库目录 ~/seclog）：
    python3 scripts/ops/w6_live_flow.py prepare \
        --env-file .env --case-id W6-LIVE-01 --target-ip <attacker-ip>
    python3 scripts/ops/w6_live_flow.py approve \
        --env-file .env --approval-id APR-... --reviewer lizhikeer
    python3 scripts/ops/w6_live_flow.py post-check --action-id ACT-...
    python3 scripts/ops/w6_live_flow.py sweep --env-file .env --fast-forward-hours 6

凭据只从 --env-file / 环境变量读取，不在命令行或输出中出现。
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_BASE_URL = "http://127.0.0.1:18000"
DEFAULT_DOCKER_TARGET = "seclog-lab-target"
DEFAULT_DOCKER_API = "seclog-api"
SUSPICIOUS_PATHS = (".env", "/search", "passwd", "/comment", "cmd=", "union", "script")


def load_env_file(path: str | None) -> dict[str, str]:
    env = dict(os.environ)
    if not path:
        return env
    file_path = Path(path)
    for raw in file_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        env[key.strip()] = value
    return env


def api_call(
    base_url: str,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    *,
    token: str | None = None,
    timeout: float = 20.0,
) -> tuple[int, dict[str, Any]]:
    url = base_url.rstrip("/") + path
    data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    if body is not None:
        request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        payload = exc.read().decode("utf-8", "replace")
        try:
            return exc.code, json.loads(payload)
        except json.JSONDecodeError:
            return exc.code, {"detail": payload}


def masked_prefix_match(stored_ip: str, target_ip: str) -> bool:
    """入库日志外部 IP 已按 /24（IPv4）或 /64（IPv6）脱敏，这里按网段前缀匹配。"""
    if not stored_ip or not target_ip:
        return False
    if stored_ip == target_ip:
        return True
    if ":" in target_ip:
        parts = target_ip.split(":")
        return stored_ip.rstrip(":") == ":".join(parts[:4]).rstrip(":")
    if "." in target_ip:
        parts = target_ip.split(".")
        return stored_ip == ".".join(parts[:3] + ["0"])
    return False


def select_evidence(items: list[dict[str, Any]], target_ip: str) -> list[str]:
    matched = [item for item in items if masked_prefix_match(str(item.get("src_ip") or ""), target_ip)]
    suspicious: list[str] = []
    for item in matched:
        haystack = " ".join(
            str(item.get(key) or "") for key in ("uri_or_target", "payload_summary")
        ).lower()
        status_code = int(item.get("status_code") or 0)
        if status_code in {403, 429} or any(marker in haystack for marker in SUSPICIOUS_PATHS):
            log_id = str(item.get("log_id") or "")
            if log_id:
                suspicious.append(log_id)
    if suspicious:
        return suspicious[:6]
    return [str(item.get("log_id")) for item in matched[:3] if item.get("log_id")]


def cmd_prepare(args, env: dict[str, str]) -> int:
    status, query = api_call(
        args.base_url,
        "POST",
        "/tools/query_logs",
        {
            "case_id": args.case_id,
            "trace_id": args.trace_id,
            "time_window": args.time_window,
            "limit": 100,
        },
    )
    if status != 200:
        print(json.dumps({"error": "query_logs_failed", "status": status, "body": query}, ensure_ascii=False))
        return 1
    items = query.get("items") or []
    # 探索时可以按网段找线索。提交处置只能引用同时命中具体来源和本资产的日志。
    exact = [r for r in items if r.get("asset_id") == args.asset_id and r.get("src_ip") == args.target_ip]
    evidence = select_evidence(exact, args.target_ip)
    print(f"[query_logs] total={query.get('meta', {}).get('total')} matched_evidence={evidence}")
    if not evidence:
        print(json.dumps({"error": "no_evidence_for_target", "target_ip": args.target_ip}, ensure_ascii=False))
        return 2
    submit_token = env.get("SECLOG_RESPONSE_SUBMIT_TOKEN", "")
    status, result = api_call(
        args.base_url,
        "POST",
        "/tools/request_response",
        {
            "case_id": args.case_id,
            "action": args.action,
            "target_ip": args.target_ip,
            "evidence_log_ids": evidence,
            "reason": args.reason,
            "asset_id": args.asset_id,
        },
        token=submit_token,
    )
    print(json.dumps({"step": "request_response", "status": status, "body": result}, ensure_ascii=False, indent=2))
    if status == 200 and result.get("approval_id"):
        print(f"APPROVAL_ID={result['approval_id']}")
    return 0 if status == 200 else 1


def cmd_approve(args, env: dict[str, str]) -> int:
    try:
        reviewers = json.loads(env.get("SECLOG_RESPONSE_APPROVAL_TOKENS_JSON", "{}"))
    except json.JSONDecodeError:
        reviewers = {}
    token = reviewers.get(args.reviewer, "")
    if not token:
        print(json.dumps({"error": "reviewer_token_missing", "reviewer": args.reviewer}))
        return 2
    status, result = api_call(
        args.base_url,
        "POST",
        "/tools/approve_response",
        {
            "approval_id": args.approval_id,
            "decision": "approve",
            "reviewer": args.reviewer,
            "reason": args.reason,
            "expected_effect": args.expected_effect,
            "rollback_plan": args.rollback_plan,
        },
        token=token,
    )
    print(json.dumps({"step": "approve_response", "status": status, "body": result}, ensure_ascii=False, indent=2))
    if status == 200 and result.get("action_id"):
        print(f"ACTION_ID={result['action_id']}")
    return 0 if status == 200 else 1


def cmd_post_check(args) -> int:
    command = [
        "docker",
        "exec",
        args.container,
        "python",
        "scripts/ops/lab_target_post_check.py",
        "--action-id",
        args.action_id,
        "--json",
    ]
    if args.log_file:
        command += ["--log-file", args.log_file]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    print(completed.stdout.strip())
    if completed.stderr.strip():
        sys.stderr.write(completed.stderr.strip() + "\n")
    return completed.returncode


def cmd_sweep(args, env: dict[str, str]) -> int:
    if args.fast_forward_hours and args.fast_forward_hours > 0:
        code = (
            "import json\n"
            "from datetime import datetime, timezone, timedelta\n"
            "from operations import response_executor as rx\n"
            f"future = datetime.now(timezone.utc) + timedelta(hours={float(args.fast_forward_hours)!r})\n"
            "swept = rx.sweep_expired_actions(now=future)\n"
            "settled = rx.expire_pending(now=future)\n"
            "print(json.dumps({'fast_forward_hours': %r, 'swept_at': future.isoformat(timespec='seconds'), "
            "'revoked': [{'action_id': x.get('action_id'), 'target': x.get('target'), 'lifecycle': x.get('lifecycle'), "
            "'revoked_at': x.get('revoked_at')} for x in swept], 'pending_expired': len(settled)}, ensure_ascii=False))\n"
            % float(args.fast_forward_hours)
        )
        completed = subprocess.run(
            ["docker", "exec", args.api_container, "python", "-c", code],
            capture_output=True,
            text=True,
            check=False,
        )
        print(completed.stdout.strip())
        if completed.stderr.strip():
            sys.stderr.write(completed.stderr.strip() + "\n")
        return completed.returncode
    token = env.get("SECLOG_RESPONSE_ADMIN_TOKEN") or env.get("SECLOG_RESPONSE_SUBMIT_TOKEN", "")
    status, result = api_call(args.base_url, "POST", "/tools/sweep_expired", {}, token=token)
    print(json.dumps({"step": "sweep_expired", "status": status, "body": result}, ensure_ascii=False, indent=2))
    return 0 if status == 200 else 1


def cmd_status(args) -> int:
    status, result = api_call(args.base_url, "GET", "/tools/response_status")
    if status != 200:
        print(json.dumps({"error": "status_failed", "status": status, "body": result}, ensure_ascii=False))
        return 1
    summary = {
        "mode": result.get("mode"),
        "pending": [p.get("approval_id") for p in result.get("pending", [])],
        "active": [
            {"action_id": a.get("action_id"), "action": a.get("action"), "target": a.get("target"),
             "expires_at": a.get("expires_at")}
            for a in result.get("active", [])
        ],
        "revoked_tail": [
            {"action_id": a.get("action_id"), "target": a.get("target"), "revoked_at": a.get("revoked_at")}
            for a in result.get("revoked", [])[-5:]
        ],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def _add_common_options(target: argparse.ArgumentParser, *, suppress_default: bool = False) -> None:
    """让 --base-url / --env-file 既可写在子命令前，也可写在子命令后。"""
    target.add_argument(
        "--base-url",
        default=argparse.SUPPRESS if suppress_default else DEFAULT_BASE_URL,
    )
    target.add_argument(
        "--env-file",
        default=argparse.SUPPRESS if suppress_default else None,
        help="NAS 的 .env 路径，用于读取 Bearer 凭据",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="W6 靶机实机闭环演示辅助 CLI")
    _add_common_options(parser)
    sub = parser.add_subparsers(dest="command", required=True)

    p_prepare = sub.add_parser("prepare")
    _add_common_options(p_prepare, suppress_default=True)
    p_prepare.add_argument("--case-id", required=True)
    p_prepare.add_argument("--target-ip", required=True)
    p_prepare.add_argument("--trace-id", default="LAB-TARGET")
    p_prepare.add_argument("--time-window", default="24h")
    p_prepare.add_argument("--action", default="block_ip_short_term", choices=("block_ip_short_term", "block_ip", "rate_limit"))
    p_prepare.add_argument("--asset-id", default="web-prod-01")
    p_prepare.add_argument("--reason", default="实时监听初筛发现高频可疑探测，申请受控封禁攻击源")
    p_prepare.set_defaults(func=lambda a, e: cmd_prepare(a, e))

    p_approve = sub.add_parser("approve")
    _add_common_options(p_approve, suppress_default=True)
    p_approve.add_argument("--approval-id", required=True)
    p_approve.add_argument("--reviewer", default="lizhikeer")
    p_approve.add_argument("--reason", default="确认探测成立，批准短时封禁")
    p_approve.add_argument("--expected-effect", default="攻击源请求返回 403；正常访客保持 200")
    p_approve.add_argument("--rollback-plan", default="到期自动解除；演示可用 sweep 快进验证恢复 200")
    p_approve.set_defaults(func=lambda a, e: cmd_approve(a, e))

    p_check = sub.add_parser("post-check")
    _add_common_options(p_check, suppress_default=True)
    p_check.add_argument("--action-id", required=True)
    p_check.add_argument("--container", default=DEFAULT_DOCKER_TARGET)
    p_check.add_argument("--log-file", default=None)
    p_check.set_defaults(func=lambda a, e: cmd_post_check(a))

    p_sweep = sub.add_parser("sweep")
    _add_common_options(p_sweep, suppress_default=True)
    p_sweep.add_argument("--fast-forward-hours", type=float, default=0.0)
    p_sweep.add_argument("--api-container", default=DEFAULT_DOCKER_API)
    p_sweep.set_defaults(func=lambda a, e: cmd_sweep(a, e))

    p_status = sub.add_parser("status")
    _add_common_options(p_status, suppress_default=True)
    p_status.set_defaults(func=lambda a, e: cmd_status(a))

    args = parser.parse_args(argv)
    env = load_env_file(args.env_file)
    return args.func(args, env)


if __name__ == "__main__":
    sys.exit(main())
