"""离线评估规则能否主动发现攻击。检测端只读去标签日志，评分端按冻结证据逐案核对。"""

from __future__ import annotations

import argparse
import inspect
import json
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

from scripts.ops import holdout_regression as gate
from scripts.ops import stream_watch


def detect(rows):
    # 以首条记录时间为起点分成半小时批次。去除人工标注和场景号，防止标签成为检测依据。
    events = sorted(rows, key=lambda row: row["timestamp"])
    batches = []
    first = None
    for row in events:
        stamp = datetime.fromisoformat(row["timestamp"])
        if first is None or stamp - first >= timedelta(minutes=30):
            batches.append([])
            first = stamp
        batches[-1].append({**row, "attack_stage_hint": None, "trace_id": "REPLAY"})
    groups = []
    prior = []
    uploads = []
    parameters = inspect.signature(stream_watch.cases).parameters
    for batch in batches:
        # 旧部署没有跨窗口认证查询。复用同一评分程序比较升级前后的真实入口。
        args = {"failures": prior} if "failures" in parameters else {}
        if "uploads" in parameters:
            args["uploads"] = uploads
        groups.extend(set(seed["evidence_log_ids"]) for seed, _ in stream_watch.cases(batch, **args))
        prior.extend(r for r in batch if r["log_source"] == "auth_log" and r["action_or_method"] == "login_failure")
        if "uploads" in parameters:
            uploads.extend(r for r in batch if stream_watch.upload_key(r))
    return groups


def score(entries):
    pending = [(entry, detect(gate.read_frozen(entry, "log"))) for entry in entries]
    summary = {}
    details = []
    for entry, jobs in pending:
        truth = gate.read_frozen(entry, "truth")
        if truth["case_id"] != entry["case_id"]:
            raise ValueError("日志与评分文件不属于同一场景")
        expected = set(truth["evidence_log_ids"])
        matching = sum(bool(expected & group) for group in jobs)
        malicious = truth["is_malicious"]
        counts = summary.setdefault(entry["split"], Counter())
        counts.update({
            "total": 1, "attacks": int(malicious), "normal": int(not malicious),
            "triggered_with_key_evidence": int(malicious and matching > 0),
            "normal_triggered": int(not malicious and bool(jobs)),
            "investigations": len(jobs),
        })
        details.append({
            "scene": entry["case_id"], "split": entry["split"], "category": truth["attack_type"],
            "investigations": len(jobs), "with_key_evidence": matching,
        })
    return {"manifest": gate.digest(gate.MANIFEST), "summary": summary, "details": details}


def action_audit(truth, result, assets):
    """仅用于离线解释失分。校验预期动作和建议动作各自的资产、目标和授权，不替换原分数。"""
    from src.operations.response_executor import check_action

    def check(item):
        action = item["recommended_action"]
        if action == "none":
            return True, None
        asset = item["victim_asset"]
        allowed, reason = check_action(action, assets.get(asset, ""), item["attacker_ip"], "",
                                       item["evidence_log_ids"], asset_id=asset)
        return allowed, None if allowed else reason.split(":", 2)[1]

    expected, cause = check(truth)
    report = {"expected": truth["recommended_action"], "expected_allowed": expected, "reference_conflict": cause}
    if not result:
        return report
    allowed, cause = check(result)
    action = result["recommended_action"]
    report.update(
        action_allowed=allowed, action_conflict=cause,
        action_match=action == truth["recommended_action"],
        asset_match=result["victim_asset"] == truth["victim_asset"],
        actor_match=result["attacker_ip"] == truth["attacker_ip"],
        approval_ok=action not in {"block_ip", "block_ip_short_term", "isolate_account"}
        or result.get("requires_human_approval") is True,
        correct_abstention=(truth["attack_type"] == result["attack_type"] == "insufficient_evidence"
                            and action == "none" and result.get("requires_human_approval") is True),
    )
    return report


def audit_guard(folder: Path):
    """核对原始回执和策略冲突，不执行处置，不将建议当成执行结果。"""
    from scripts.ops import stream_evidence
    from src.operations.response_executor import load_policy

    report = gate.score(folder)
    assets = {r["asset_id"]: r["type"] for r in load_policy()["assets_by_ip"].values()}
    versions = report["versions"]
    # 早期单组回执未写提示词名。与计分器一致，仍逐案重建原版输入并严格比对。
    name = versions.get("prompt", "baseline")
    entries = []
    sessions = set()
    for entry in gate.manifest():
        scene = entry["case_id"]
        if not (folder / (scene + ".json")).is_file():
            entries.append({"scene": scene, "verified": False, "error": "missing"})
            continue
        item, _ = gate._first(folder, scene)
        session = item["seed"]["case_id"]
        verified = gate._valid(item, gate.index_rows(entry), prompt=name) and session not in sessions
        sessions.add(session)
        result = item["receipt"].get("result") or {}
        conflict, stages = (stream_evidence.review(result, gate.read_frozen(entry, "log"), patrol=True)
                            if verified else (None, None))
        truth = gate.read_frozen(entry, "truth")
        entries.append({
            "scene": scene, "case": session, "seconds": item["seconds"], "verified": verified,
            "error": item["receipt"].get("code") or item["receipt"].get("error"),
            "diagnosis": result.get("attack_type"), "action": result.get("recommended_action"),
            "conflict": conflict, "positive": truth["is_malicious"],
            "stage_review": stages, "action_audit": action_audit(truth, result if verified else None, assets),
        })
    return {"original": report["summary"], "prompt": name, "details": entries}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guard", type=Path, help="已完成的独立评测回执目录")
    args = parser.parse_args()
    if args.guard:
        output = audit_guard(args.guard)
    else:
        manifest = json.loads(gate.MANIFEST.read_text(encoding="utf-8"))
        output = score(manifest["cases"])
    print(json.dumps(output, ensure_ascii=False))
