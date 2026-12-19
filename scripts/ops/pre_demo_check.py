#!/usr/bin/env python3
"""答辩演前一键健康巡检与演练台账复原脚本（Week 5）。

功能（默认纯只读，写操作必须显式传参）：
1. **公网 / 本地服务健康巡检**：
   - ``GET /health``：确认 ``status == "ok"`` 且 ``mock_mode is False``；
   - ``POST /tools/query_logs``：校验黄金演示样本 ``CHAIN-CASE-03``（良性运维）与
     ``CHAIN-CASE-21``（五步复合攻击）在 ClickHouse 真实精确 UTC 时间窗内可查；
   - ``POST /tools/search_knowledge``：验证线上真实混合检索（``hybrid_search``、``degraded=False``）
     与同案排除；
   - ``GET /tools/response_status``：检查 ``mode == "enforced"`` 及台账干净度
     （提示残留待审批/已过期未撤销/生效中条数）；
   - ``POST /mcp/`` 与 ``POST /investigation/``：验证 MCP ``initialize`` 握手畅通。
2. **到期自动回滚（``--sweep-expired``）**：
   - 触发 ``POST /tools/sweep_expired`` 结算已到期处置与超时待审单；
   - 若服务端开启 ``SECLOG_RESPONSE_AUTH_MODE=token``，可通过 ``--bearer-token`` 或环境变量
     ``SECLOG_RESPONSE_ADMIN_TOKEN`` 传入凭据。
3. **演练台账安全复原（``--reset-state-dir <DIR>``）**：
   - 清空前自动将 ``executed_enforcements.jsonl`` 与 ``notification_outbox.jsonl``
     备份到 ``<DIR>/backups/<UTC_TS>/``，随后置空台账，确保答辩 Tab 3 页面干净可复现。

示例：
    # 演前只读巡检公网服务
    python scripts/ops/pre_demo_check.py --url https://seclog.91666.icu:18443

    # 巡检并触发到期结算
    python scripts/ops/pre_demo_check.py --url https://seclog.91666.icu:18443 --sweep-expired

    # NAS 演前清空演练台账（先自动备份）
    python scripts/ops/pre_demo_check.py --skip-http --reset-state-dir /vol4/seclog/state
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from uuid import uuid4

DEFAULT_URL = "https://seclog.91666.icu:18443"
STATE_FILES = ("executed_enforcements.jsonl", "notification_outbox.jsonl")

GOLDEN_SAMPLES = (
    {
        "name": "benign_ops_case03",
        "trace_id": "CHAIN-CASE-03",
        "time_start": "2026-10-29T18:00:00Z",
        "time_end": "2026-10-29T19:05:00Z",
    },
    {
        "name": "composite_attack_case21",
        "trace_id": "CHAIN-CASE-21",
        "time_start": "2026-11-25T09:00:00Z",
        "time_end": "2026-11-25T09:25:00Z",
    },
)


def _http_json(
    method: str,
    url: str,
    payload: Optional[dict[str, Any]] = None,
    *,
    headers: Optional[dict[str, str]] = None,
    timeout: int = 30,
) -> tuple[int, Any]:
    req_headers = {"Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    data = None
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            try:
                return resp.status, json.loads(raw)
            except json.JSONDecodeError:
                return resp.status, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, raw


def _mcp_handshake(base_url: str, path: str, timeout: int = 20) -> dict[str, Any]:
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "pre-demo-check", "version": "1.0"},
        },
    }
    try:
        status_code, body = _http_json(
            "POST",
            f"{base_url.rstrip('/')}{path}",
            payload,
            headers={"Accept": "application/json, text/event-stream"},
            timeout=timeout,
        )
    except Exception as exc:
        return {"name": f"mcp:{path}", "ok": False, "detail": f"{type(exc).__name__}: {exc}"}
    ok = status_code == 200 and (
        (isinstance(body, dict) and "result" in body)
        or (isinstance(body, str) and "protocolVersion" in body)
    )
    return {
        "name": f"mcp:{path}",
        "ok": ok,
        "status": status_code,
        "detail": "handshake ok" if ok else f"unexpected status={status_code}",
    }


def run_http_checks(base_url: str, *, check_mcp: bool = True, timeout: int = 30) -> dict[str, Any]:
    """执行只读健康巡检并返回结构化检查报告。"""
    base = base_url.rstrip("/")
    checks: list[dict[str, Any]] = []
    warnings: list[str] = []

    # 1. /health
    try:
        code, body = _http_json("GET", f"{base}/health", timeout=timeout)
        ok = (
            code == 200
            and isinstance(body, dict)
            and body.get("status") == "ok"
            and body.get("mock_mode") is False
        )
        checks.append(
            {
                "name": "health",
                "ok": ok,
                "detail": (
                    f"status={body.get('status')} version={body.get('version')} mock_mode={body.get('mock_mode')}"
                    if isinstance(body, dict)
                    else f"http={code}"
                ),
            }
        )
    except Exception as exc:
        checks.append({"name": "health", "ok": False, "detail": f"{type(exc).__name__}: {exc}"})

    # 2. 黄金演示样本 ClickHouse 实查
    for sample in GOLDEN_SAMPLES:
        case_id = f"PRE-DEMO-{uuid4().hex[:8]}"
        try:
            code, body = _http_json(
                "POST",
                f"{base}/tools/query_logs",
                {
                    "case_id": case_id,
                    "trace_id": sample["trace_id"],
                    "time_start": sample["time_start"],
                    "time_end": sample["time_end"],
                    "limit": 50,
                },
                timeout=timeout,
            )
            meta = body.get("meta", {}) if isinstance(body, dict) else {}
            items = body.get("items", []) if isinstance(body, dict) else []
            ok = (
                code == 200
                and meta.get("data_source") == "clickhouse"
                and meta.get("mock") is False
                and len(items) > 0
            )
            checks.append(
                {
                    "name": f"query_logs:{sample['trace_id']}",
                    "ok": ok,
                    "detail": f"source={meta.get('data_source')} total={meta.get('total')} returned={len(items)}",
                }
            )
        except Exception as exc:
            checks.append(
                {
                    "name": f"query_logs:{sample['trace_id']}",
                    "ok": False,
                    "detail": f"{type(exc).__name__}: {exc}",
                }
            )

    # 3. 混合检索 + 防同案泄漏探针
    try:
        probe_case = f"PRE-DEMO-KB-{uuid4().hex[:8]}"
        _http_json(
            "POST",
            f"{base}/tools/query_logs",
            {
                "case_id": probe_case,
                "trace_id": "CHAIN-CASE-08",
                "time_start": "2026-10-01T00:00:00Z",
                "time_end": "2026-12-31T23:59:59Z",
                "limit": 1,
            },
            timeout=timeout,
        )
        code, body = _http_json(
            "POST",
            f"{base}/tools/search_knowledge",
            {
                "case_id": probe_case,
                "query": "内网主机向境外可疑地址持续外连、周期心跳与数据外传如何研判与处置",
                "attack_category": "C2_Exfiltration",
                "limit": 5,
            },
            timeout=timeout,
        )
        meta = body.get("meta", {}) if isinstance(body, dict) else {}
        items = body.get("items", []) if isinstance(body, dict) else []
        card_ids = [item.get("card_id") for item in items if isinstance(item, dict)]
        ok = (
            code == 200
            and meta.get("data_source") == "hybrid_search"
            and meta.get("mock") is False
            and meta.get("degraded") is False
            and len(card_ids) > 0
            and "MEM-DEV-008" not in card_ids
        )
        detail = (
            f"http={code} source={meta.get('data_source')} degraded={meta.get('degraded')} "
            f"mode={meta.get('retrieval_mode')} top5={card_ids}"
        )
        if code != 200 and isinstance(body, dict):
            # 同时识别旧容器的 Transformers 异常和新版挂载检查，不打印整段异常或凭据。
            error = str((body.get("details") or {}).get("error", ""))
            if "Unrecognized model" in error or "ModelMountError" in error:
                detail = f"http={code} BGE 模型加载失败，请检查 BGE_HOST_PATH 和 knowledge.compose.yml"
        checks.append({"name": "search_knowledge:hybrid", "ok": ok, "detail": detail})
    except Exception as exc:
        checks.append(
            {"name": "search_knowledge:hybrid", "ok": False, "detail": f"{type(exc).__name__}: {exc}"}
        )

    # 4. 受控处置台账状态
    try:
        code, body = _http_json("GET", f"{base}/tools/response_status", timeout=timeout)
        if code == 200 and isinstance(body, dict):
            pending = body.get("pending") or []
            active = body.get("active") or []
            revoked = body.get("revoked") or []
            expired_unswept = [item for item in active if item.get("expired")]
            ok = body.get("mode") == "enforced"
            if pending:
                warnings.append(f"当前台账有 {len(pending)} 条待审批单（演前建议清理）")
            if expired_unswept:
                warnings.append(
                    f"当前台账有 {len(expired_unswept)} 条已到期未结算记录（可运行 --sweep-expired 或 --reset-state-dir）"
                )
            elif active:
                warnings.append(f"当前台账有 {len(active)} 条生效中记录（演前如要干净页面可备份重置）")
            checks.append(
                {
                    "name": "response_status",
                    "ok": ok,
                    "detail": (
                        f"mode={body.get('mode')} pending={len(pending)} "
                        f"active={len(active)} (expired={len(expired_unswept)}) revoked={len(revoked)}"
                    ),
                }
            )
        else:
            checks.append({"name": "response_status", "ok": False, "detail": f"http={code}"})
    except Exception as exc:
        checks.append({"name": "response_status", "ok": False, "detail": f"{type(exc).__name__}: {exc}"})

    # 5. MCP 端点握手
    if check_mcp:
        for path in ("/mcp/", "/investigation/"):
            checks.append(_mcp_handshake(base, path, timeout=timeout))

    return {
        "url": base,
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "ok": all(item["ok"] for item in checks),
        "checks": checks,
        "warnings": warnings,
    }


def trigger_sweep_expired(
    base_url: str,
    *,
    bearer_token: str = "",
    timeout: int = 30,
) -> dict[str, Any]:
    """调用 POST /tools/sweep_expired 结算到期动作与超时审批单。"""
    headers = {}
    if bearer_token.strip():
        headers["Authorization"] = f"Bearer {bearer_token.strip()}"
    code, body = _http_json(
        "POST",
        f"{base_url.rstrip('/')}/tools/sweep_expired",
        headers=headers,
        timeout=timeout,
    )
    ok = code == 200 and isinstance(body, dict)
    return {"ok": ok, "status": code, "body": body}


def reset_state_dir(state_dir: Path, *, now: Optional[datetime] = None) -> dict[str, Any]:
    """备份并清空演练台账（executed_enforcements.jsonl / notification_outbox.jsonl）。

    清空前必定先写入 ``<state_dir>/backups/<YYYYMMDDTHHMMSSZ>/`` 备份目录，绝不静默丢弃历史。
    """
    target = Path(state_dir)
    target.mkdir(parents=True, exist_ok=True)
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    backup_dir = target / "backups" / stamp

    backed_up: list[dict[str, Any]] = []
    cleared: list[str] = []
    for filename in STATE_FILES:
        file_path = target / filename
        if file_path.exists() and file_path.stat().st_size > 0:
            backup_dir.mkdir(parents=True, exist_ok=True)
            dst = backup_dir / filename
            shutil.copy2(file_path, dst)
            backed_up.append({"file": filename, "bytes": file_path.stat().st_size, "backup": str(dst)})
        file_path.write_text("", encoding="utf-8")
        cleared.append(str(file_path))

    return {
        "state_dir": str(target),
        "backup_dir": str(backup_dir) if backed_up else None,
        "backed_up": backed_up,
        "cleared": cleared,
    }


def _print_report(result: dict[str, Any]) -> None:
    http = result.get("http")
    if http:
        print(f"=== SecLog 演前健康巡检 ({http['url']}) @ {http['checked_at']} ===")
        for item in http["checks"]:
            mark = "PASS" if item["ok"] else "FAIL"
            print(f"  [{mark}] {item['name']:<28} {item['detail']}")
        for warn in http.get("warnings") or []:
            print(f"  [WARN] {warn}")
    if "sweep" in result:
        sw = result["sweep"]
        mark = "PASS" if sw["ok"] else "FAIL"
        count = sw["body"].get("count") if isinstance(sw.get("body"), dict) else None
        print(f"  [{mark}] sweep_expired                status={sw['status']} revoked_count={count}")
    if "reset_state" in result:
        rs = result["reset_state"]
        print(f"=== 台账复原 ({rs['state_dir']}) ===")
        if rs["backup_dir"]:
            print(f"  [BACKUP] 已备份 {len(rs['backed_up'])} 个非空文件至：{rs['backup_dir']}")
        else:
            print("  [BACKUP] 原台账为空，无需备份")
        print(f"  [CLEAN]  已重置：{', '.join(STATE_FILES)}")


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SecLog-Agent 演前一键健康巡检与演练台账复原")
    parser.add_argument("--url", default=DEFAULT_URL, help=f"目标服务基地址（默认 {DEFAULT_URL}）")
    parser.add_argument("--skip-http", action="store_true", help="跳过 HTTP 巡检（仅执行本地台账复原）")
    parser.add_argument("--skip-mcp", action="store_true", help="跳过 MCP 握手检查")
    parser.add_argument("--timeout", type=int, default=30, help="单次 HTTP 请求超时秒数")
    parser.add_argument("--sweep-expired", action="store_true", help="巡检前先调用 POST /tools/sweep_expired")
    parser.add_argument(
        "--bearer-token",
        default="",
        help="配合 --sweep-expired 使用的 Bearer 凭据（留空时回退读 SECLOG_RESPONSE_ADMIN_TOKEN）",
    )
    parser.add_argument(
        "--reset-state-dir",
        type=Path,
        default=None,
        help="显式指定要备份并清空演练台账的目录（例如 /vol4/seclog/state 或 data/state）",
    )
    parser.add_argument("--strict", action="store_true", help="存在台账告警时也返回非零退出码")
    parser.add_argument("--json", action="store_true", dest="as_json", help="以 JSON 格式输出完整报告")
    args = parser.parse_args(argv)

    result: dict[str, Any] = {}
    ok = True

    if args.reset_state_dir is not None:
        result["reset_state"] = reset_state_dir(args.reset_state_dir)

    if args.sweep_expired and not args.skip_http:
        token = args.bearer_token or os.getenv("SECLOG_RESPONSE_ADMIN_TOKEN", "")
        sweep = trigger_sweep_expired(args.url, bearer_token=token, timeout=args.timeout)
        result["sweep"] = sweep
        if not sweep["ok"]:
            ok = False

    if not args.skip_http:
        http = run_http_checks(args.url, check_mcp=not args.skip_mcp, timeout=args.timeout)
        result["http"] = http
        if not http["ok"]:
            ok = False
        if args.strict and http["warnings"]:
            ok = False

    result["ok"] = ok
    if args.as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        _print_report(result)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
