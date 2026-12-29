#!/usr/bin/env python3
"""靶机处置后置核验：读取靶机访问日志并调用 response_executor.run_post_check。

用法：
    python scripts/ops/lab_target_post_check.py --action-id ACT-20261217-0001
    python scripts/ops/lab_target_post_check.py --action-id ... --json

输出包含：
    * ``effect_verification``：处置目标是否仍未被封锁地拿到响应（攻击是否停止）；
    * ``business_impact``：非目标正常访客是否出现 5xx（是否误伤）；
    * ``blocked_retries``：观测窗口内目标被靶机防线直接 403/429 拒绝的重试次数。

绑定资产的处置要求目标命中本单拒绝码，同一接口的对照访客收到 200，且未观察到业务异常。
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
for _path in (str(ROOT), str(ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from operations import lab_target, response_executor
from scripts.log_cleaners import normalize_logs


def _parse_ts(value: Any) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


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
            if line.lstrip().startswith("{"):
                metadata = json.loads(line)
                if metadata.get("asset_id") and metadata["asset_id"] != asset_id:
                    continue
                record["action_id"] = metadata.get("action_id") or ""
                record["guard_id"] = metadata.get("guard_id") or ""
                # 缺少监听端口的历史日志只能和同样缺少端口的记录配对。
                port = metadata.get("server_port")
                if port is not None:
                    valid = re.fullmatch(r"[1-9][0-9]{0,4}", str(port)) and int(port) <= 65535
                    record["server_port"] = int(port) if valid else 0
            records.append(record)
    return records


def _interface(row):
    method, path = row.get("action_or_method"), row.get("uri_or_target")
    if not method or not path or row.get("server_port") == 0:
        return None
    return row.get("server_port"), method, path


def _guard_rejection(row):
    # 请求级规则独立于本次地址处置。仅排除有靶机回执的拒绝，保留无归属的 403 和业务错误。
    return (row.get("status_code") == 403 and not row.get("action_id")
            and re.fullmatch(r"GUARD-[a-f0-9]{18}", str(row.get("guard_id"))) is not None)


def _recovery(records, blocked, controls, target, end, now, controlled):
    """解除后的首组同路径对照。靶机日志精度为秒，跳过解除当秒，最多等五分钟。"""
    deadline = end + timedelta(minutes=5)
    result = {"ended_at": end.isoformat(), "deadline": deadline.isoformat()}
    if now < end:
        return {**result, "state": "active"}

    def key(row):
        return row["src_ip"], _interface(row)

    # 限制期间和解除后的四次访问必须指向同一个接口。其他页面正常不能证明该接口恢复。
    probes = {key(r) for r in blocked}
    probes.update(key(r) for r in controls if r.get("status_code") == 200
                  and not r.get("action_id") and not r.get("guard_id"))
    revisits = []
    for row in records:
        stamp = _parse_ts(row["timestamp"])
        if not stamp or not end < stamp <= min(now, deadline) or key(row) not in probes:
            continue
        if controlled(row["src_ip"], stamp) or _guard_rejection(row):
            continue
        revisits.append((stamp, row))
    pairs = {}
    # 同秒的拒绝或服务错误优先于成功记录，避免文件行序决定核验结果。
    for stamp, row in sorted(revisits, key=lambda pair: (pair[0], pair[1].get("status_code") == 200)):
        role = "target" if row["src_ip"] == target else "control"
        status = row.get("status_code")
        if status in (403, 429) or (status is not None and status >= 500):
            result[role] = {"status": status, "at": stamp.isoformat()}
            return {**result, "state": "denied" if role == "target" and status in (403, 429) else "impact"}
        if status != 200 or row.get("action_id") or row.get("guard_id"):
            continue
        interface = _interface(row)
        if not interface:
            continue
        pair = pairs.setdefault(interface, {})
        pair.setdefault(role, {"status": status, "at": stamp.isoformat()})
        if "control" in pair and "target" in pair:
            return {**result, **pair, "state": "restored", "paired": True}
    return {**result, "state": "waiting" if now < deadline else "insufficient"}


def run_target_post_check(
    action_id: str,
    *,
    log_path: Path | None = None,
    asset_id: str = "web-prod-01",
    dest_ip: str = "10.0.0.15",
    now: datetime | None = None,
) -> dict[str, Any]:
    """读取靶机日志，按动作执行时刻切片后调用 ``run_post_check``。"""
    moment = now or datetime.now(UTC)
    actions = response_executor.list_actions(now=moment)
    record = next(
        (item for item in actions if str(item.get("action_id") or "") == str(action_id)),
        None,
    )
    if record is None:
        raise ValueError(f"找不到处置动作：{action_id}")
    if record.get("asset_id") and record["asset_id"] != asset_id:
        raise ValueError("处置记录与被核验的资产不一致")

    target = str(record.get("target") or "").strip()
    executed_at = _parse_ts(record.get("executed_at") or record.get("ts"))
    expires_at = _parse_ts(record.get("expires_at"))
    revoked_at = _parse_ts(record.get("revoked_at"))
    if not target or not executed_at or not expires_at or expires_at <= executed_at:
        raise ValueError("缺少有效的处置目标或起止时间")
    if record.get("action") not in {*lab_target.BLOCK_ACTIONS, lab_target.RATE_LIMIT_ACTION}:
        raise ValueError("仅支持靶机 IP 限速和封禁的效果核验")
    end = min(expires_at, revoked_at) if revoked_at else expires_at
    records = load_target_logs(
        Path(log_path) if log_path is not None else lab_target.log_path(),
        asset_id=asset_id,
        dest_ip=dest_ip,
    )
    recent: list[dict[str, Any]] = []
    for row in records:
        stamp = _parse_ts(row.get("timestamp"))
        # 到期后的 200 属于恢复证据，不能算作处置期间绕过。
        if stamp is None or stamp < executed_at or stamp >= end or stamp > moment:
            continue
        # 同秒的其他访问可能早于执行。仅接纳靶机为本次动作写入的同源回执。
        if stamp == executed_at and (row.get("action_id") != action_id or row.get("src_ip") != target
                                     or row.get("guard_id")):
            continue
        recent.append(row)

    expected = (
        lab_target.RATE_LIMITED_STATUS
        if record["action"] == lab_target.RATE_LIMIT_ACTION
        else lab_target.BLOCKED_STATUS
    )
    # 已绑定资产的新动作必须有同号的入口回执。其他规则或其他审批单造成的拒绝不能证明本单生效。
    def confirmed(row):
        if row.get("status_code") != expected or row.get("guard_id"):
            return False
        if record.get("asset_id") or row.get("action_id"):
            return row.get("action_id") == action_id
        return True

    blocked_retries = [
        row
        for row in recent
        if str(row.get("src_ip") or "") == target
        and confirmed(row)
    ]
    # 状态缺失或损坏时无法判断请求是否通过，保留为证据缺口。
    def unblocked(row):
        status = row.get("status_code")
        return isinstance(status, int) and 200 <= status <= 599 and status not in (403, 429)

    unmatched = [row for row in recent if row.get("src_ip") == target and not confirmed(row) and not unblocked(row)]
    bypassed = [
        row
        for row in recent
        if str(row.get("src_ip") or "") == target
        and unblocked(row)
    ]
    observation = [
        row
        for row in recent
        if not (
            str(row.get("src_ip") or "") == target
            and row.get("status_code") in (403, 429)
        )
    ]
    check = response_executor.run_post_check(action_id, observation, now=moment)

    effect = dict(check["effect_verification"])
    effect["target_requests"] = len(blocked_retries) + len(unmatched) + len(bypassed)
    if bypassed:
        effect.update(
            passed=False,
            bypassed_requests=len(bypassed),
            detail=(
                f"目标 {target} 在观测窗口内仍有 {len(bypassed)} 条未被靶机防线阻断的响应，"
                "处置未完全生效"
            ),
        )
    elif unmatched:
        effect.update(passed=False, unconfirmed=len(unmatched), detail="目标响应与本次处置单或预期状态不符")
    elif not blocked_retries:
        effect.update(passed=False, detail=f"未观察到目标请求返回 {expected}，阻断效果待核实")
    else:
        effect.update(blocked_retries=len(blocked_retries), detail=f"目标请求均返回 {expected}")
    business = dict(check["business_impact"])
    # 同时存在其他限速或封禁时，受控来源的拒绝响应不能作为普通访客的样本。
    controlled_windows = [
        (
            item["target"],
            _parse_ts(item.get("executed_at")),
            _parse_ts(item.get("revoked_at")),
            _parse_ts(item.get("expires_at")),
        )
        for item in actions
        if item.get("target") and item.get("action") in {*lab_target.BLOCK_ACTIONS, lab_target.RATE_LIMIT_ACTION}
        and (not item.get("asset_id") or item["asset_id"] == asset_id)
    ]
    def controlled(src, stamp):
        return any(
            ip == src and start and start <= stamp
            and (not revoked or stamp < revoked) and (not expiry or stamp < expiry)
            for ip, start, revoked, expiry in controlled_windows
        )

    normal = [
        row for row in recent if row.get("src_ip") and row["src_ip"] != target
        and not controlled(row["src_ip"], _parse_ts(row["timestamp"]))
    ]
    routes = {route for row in blocked_retries if (route := _interface(row))}
    successes = [row for row in normal if row.get("status_code") == 200
                 and not row.get("action_id") and not row.get("guard_id")]
    # 旧版未绑定资产的演练只统计站点可用性。新单据按实际命中的方法、路径和监听端口核验。
    if record.get("asset_id"):
        successes = [row for row in successes if _interface(row) in routes]
    business["normal_successes"] = len(successes)
    denied = sum(row.get("status_code") in (403, 429) and not _guard_rejection(row) for row in normal)
    if denied:
        business.update(passed=False, detail="未受控来源出现 403 或 429，需排查误拦")
    elif not successes and business["passed"]:
        business.update(passed=False, detail="缺少正常访客的对应接口 200 对照记录")
    # 缺少成功样本时仍须报告已经观察到的异常，避免把漏拦或误拦归为等待回访。
    reason = None
    if bypassed:
        reason = "target_unblocked"
    elif denied:
        reason = "control_denied"
    elif business["server_errors"]:
        reason = "control_server_error"
    elif unmatched:
        reason = "unmatched_rejection"
    elif not blocked_retries:
        reason = "missing_target_receipt"
    elif not successes:
        reason = "missing_control_receipt"
    passed = bool(effect.get("passed") and business.get("passed"))
    return {
        **check,
        "effect_verification": effect,
        "business_impact": business,
        "reason": reason,
        "observed_failure": bool(bypassed or denied or business["server_errors"]),
        "blocked_retries": len(blocked_retries),
        "recovery": _recovery(records, blocked_retries, normal, target, end, moment, controlled),
        "observed_logs": len(recent),
        "summary": (
            f"目标请求返回 {expected}，对照访客访问成功"
            if passed
            else "后置核验未通过，请检查阻断范围或正常业务响应"
        ),
        "passed": passed,
    }


def main(argv: list[str] | None = None) -> int:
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
