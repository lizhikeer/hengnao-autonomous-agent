"""离线核对恒脑回放和开发日志。保留原评测脚本口径，另列证据、动作与审批。"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from scripts import eval_runner as evaluation
from scripts.ops.patrol_replay import TRACES
from src.ai_engine.verify import verify_triage


def score(folder: Path):
    dev = evaluation.load_split_case_ids(None, "dev")
    if not all(trace.lower() in dev for trace in TRACES):
        raise ValueError("回放包含非开发集场景")
    logs = evaluation.load_real_log_ids(evaluation.DEFAULT_LOGS_DIR)
    outputs = []
    for trace in TRACES:
        item = json.loads((folder / f"{trace}.json").read_text(encoding="utf-8"))
        seed = item["seed"]
        if seed["trace_id"] != trace or seed["run_mode"] != "evaluation":
            raise ValueError("回放编号或运行模式不符")
        receipt = item["receipt"]
        result = receipt.get("result")
        detail = {
            "trace_id": trace, "case_id": seed["case_id"], "checked_at": item["checked_at"],
            "elapsed_seconds": item["seconds"], "status": receipt["status"],
        }
        outputs.append(detail)
        if not result or receipt["status"] != "sent":
            detail["error"] = receipt.get("error", "missing_result")
            continue
        ids = logs[trace.lower()]
        check = verify_triage(result, case_id=seed["case_id"], evidence_log_ids=sorted(ids))
        detail["verified_by_registry"] = item.get("verified_by_registry")
        if not check.ok or not item["ids_in_trace"] or item.get("verified_by_registry") is not True:
            detail["status"] = "invalid"
            continue
        path = evaluation.DEFAULT_TRUTH_DIR / f"chain_case_{trace[-2:]}_truth.json"
        truth = json.loads(path.read_text(encoding="utf-8"))
        if truth["case_id"] != trace:
            raise ValueError("评分文件与回放编号不符")
        metrics = evaluation.score_case(truth, result, ids)
        detail.update(
            label=metrics["label"], diagnosis_ok=metrics["diagnosis_ok"],
            type_hit=metrics["type_hit"], ip_match=metrics["ip_match"], asset_match=metrics["asset_match"],
            attack_type=result["attack_type"], recommended_action=result["recommended_action"],
            approval=result["requires_human_approval"], risk_match=metrics["risk_match"],
            action_match=metrics["action_score"] == 1 and metrics["approval_ok"] is not False,
            evidence_log_ids=result["evidence_log_ids"], key_hits=len(metrics["evidence_hit"]),
            key_total=len(set(truth["evidence_log_ids"])),
        )
    return outputs


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    print(json.dumps(score(args.folder), ensure_ascii=False, indent=2))
