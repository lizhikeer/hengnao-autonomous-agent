#!/usr/bin/env python3
"""靶机处置后置核验：读取靶机访问日志并调用 response_executor.run_post_check。

用法：
    python scripts/ops/lab_target_post_check.py --action-id ACT-20261217-0001
    python scripts/ops/lab_target_post_check.py --action-id ... --json

输出包含：
    * ``effect_verification``：处置目标是否仍未被封锁地拿到响应（攻击是否停止）；
    * ``business_impact``：非目标正常访客是否出现 5xx（是否误伤）；
    * ``blocked_retries``：观测窗口内目标被靶机防线直接 403/429 拒绝的重试次数。

说明：``blocked_retries`` 是防线正常工作的证据，不视为"攻击仍在成功"；
只有目标拿到未被阻断的响应或出现异常状态时，后置核验才会失败。
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parents[2]
for _path in (str(ROOT), str(ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from operations import lab_target, response_executor  # noqa: E402
from scripts.log_cleaners import normalize_logs  # noqa: E402


def _parse_ts(value: Any) -> Optional[datetime]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def load_target_logs(
    log_path: Path,
    *,
    asset_id: str = "web-prod-01",
    dest_ip: str = "10.0.0.15",
    trace_id: str = "LAB-TARGET",
) -> list[dict[str, Any]]:
    path = Path(log_path)
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        record = normalize_logs.parse_nginx_line(
            line, trace_id, asset_id, dest_ip=dest_ip, dest_port=80
        )
        if record is not None:
            records.append(record)
    return records


def run_target_post_check(
    action_id: str,
    *,
    log_path: Optional[Path] = None,
    asset_id: str = "web-prod-01",
    dest_ip: str = "10.0.0.15",
    now: Optional[datetime] = None,
) -> dict[str, Any]:
    """读取靶机日志，按动作执行时刻切片后调用 ``run_post_check``。"""
    moment = now or datetime.now(timezone.utc)
    actions = response_executor.list_actions(now=moment)
    record = next(
        (item for item in actions if str(item.get("action_id") or "") == str(action_id)),
        None,
    )
    if record is None:
        raise ValueError(f"找不到处置动作：{action_id}")

    target = str(record.get("target") or "").strip()
    executed_at = _parse_ts(record.get("executed_at") or record.get("ts"))
    records = load_target_logs(
        Path(log_path) if log_path is not None else lab_target.log_path(),
        asset_id=asset_id,
        dest_ip=dest_ip,
    )
    recent: list[dict[str, Any]] = []
    for row in records:
        stamp = _parse_ts(row.get("timestamp"))
        if executed_at is not None and (stamp is None or stamp <= executed_at):
            continue
        recent.append(row)

    blocked_status = {lab_target.BLOCKED_STATUS, lab_target.RATE_LIMITED_STATUS}
    blocked_retries = [
        row
        for row in recent
        if str(row.get("src_ip") or "") == target
        and row.get("status_code") in blocked_status
    ]
    bypassed = [
        row
        for row in recent
        if str(row.get("src_ip") or "") == target
        and row.get("status_code") not in blocked_status
    ]
    observation = [
        row
        for row in recent
        if not (
            str(row.get("src_ip") or "") == target
            and row.get("status_code") in blocked_status
        )
    ]
    check = response_executor.run_post_check(action_id, observation, now=moment)

    effect = dict(check["effect_verification"])
    if bypassed:
        effect.update(
            passed=False,
            bypassed_requests=len(bypassed),
            detail=(
                f"目标 {target} 在观测窗口内仍有 {len(bypassed)} 条未被靶机防线阻断的响应，"
                "处置未完全生效"
            ),
        )
    else:
        effect["blocked_retries"] = len(blocked_retries)
        effect.setdefault(
            "detail",
            f"目标 {target or '<未指定>'} 的攻击请求已归零或被 403/429 拒绝，攻击已停止",
        )
    business = dict(check["business_impact"])
    passed = bool(effect.get("passed") and business.get("passed"))
    return {
        **check,
        "effect_verification": effect,
        "business_impact": business,
        "blocked_retries": len(blocked_retries),
        "observed_logs": len(recent),
        "summary": (
            "攻击停止 + 正常业务无 5xx 误伤"
            if passed
            else "后置核验未通过，请检查阻断范围或正常业务响应"
        ),
        "passed": passed,
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="靶机处置后置核验（run_post_check）")
    parser.add_argument("--action-id", required=True)
    parser.add_argument("--log-file", default=None, help="靶机访问日志路径，默认状态目录 lab_target_access.log")
    parser.add_argument("--asset-id", default="web-prod-01")
    parser.add_argument("--dest-ip", default="10.0.0.15")
    parser.add_argument("--json", action="store_true", dest="as_json", default=False)
    args = parser.parse_args(argv)
    try:
        result = run_target_post_check(
            args.action_id,
            log_path=Path(args.log_file) if args.log_file else None,
            asset_id=args.asset_id,
            dest_ip=args.dest_ip,
        )
    except (ValueError, OSError) as exc:
        print(json.dumps({"error": type(exc).__name__, "message": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        effect = result["effect_verification"]
        business = result["business_impact"]
        print(f"[POST-CHECK] action={result['action_id']} target={result['target']} — {result['summary']}")
        print(f"  effect_verification: passed={effect.get('passed')} {effect.get('detail')}")
        print(f"  business_impact:     passed={business.get('passed')} {business.get('detail')}")
        print(f"  blocked_retries={result['blocked_retries']} observed_logs={result['observed_logs']}")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
