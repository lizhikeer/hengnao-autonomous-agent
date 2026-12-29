"""只读回放本地调查器。先完成全部调查，再按冻结答案核对诊断、证据与处置建议。"""

from __future__ import annotations

import json
import os
from collections import Counter

from scripts.ops import holdout_regression as gate
from scripts.ops import stream_evidence
from src.ai_engine.investigation import InvestigationSession, default_tools


def investigate(entries):
    tools = default_tools()
    tools.pop("request_response")
    pending = []
    for entry in entries:
        case = entry["case_id"]
        rows = gate.read_frozen(entry, "log")
        known = {row["log_id"] for row in rows}
        if not rows or len(known) != len(rows) or any(row["trace_id"] != case for row in rows):
            raise ValueError("回放日志范围或证据编号异常")
        session = InvestigationSession(case_id=case, seed_trace_id=case, tools=tools)
        verdict = session.run().model_dump()
        if any("attack_stage_hint" in row for row in session.logs):
            raise ValueError("研判输入混入阶段标注")
        if not set(verdict["evidence_log_ids"]) <= set(session.evidence_ids) <= known:
            raise ValueError("引用了本次查询未返回的证据")
        pending.append((entry, verdict, rows))
    return pending


def score(entries):
    counts = {}
    details = []
    roles = {r["asset_id"]: r["type"] for r in gate.response_executor.load_policy()["assets_by_ip"].values()}
    for entry, verdict, rows in investigate(entries):
        truth = gate.read_frozen(entry, "truth")
        if truth["case_id"] != entry["case_id"] or verdict["case_id"] != entry["case_id"]:
            raise ValueError("调查与答案编号不一致")
        metrics = gate.eval_runner.score_case(truth, verdict, {row["log_id"] for row in rows})
        # 单一资产的实时处置还须通过独立复核，跨资产线索不能扩展处置权限。
        gap, _ = stream_evidence.review(verdict, rows)
        attack = truth["is_malicious"]
        exact = verdict["attack_type"] == truth["attack_type"] and metrics["diagnosis_ok"]
        action = verdict["recommended_action"] == truth["recommended_action"]
        reference = gate.action_conflict(truth, roles, rows)
        conflict = gate.action_conflict(verdict, roles, rows)
        summary = counts.setdefault(entry["split"], Counter())
        summary.update({
            "total": 1, "attacks": int(attack), "detected": int(metrics["label"] == "TP"),
            "false_positive": int(metrics["label"] == "FP"), "abstained": int(metrics["abstain"]),
            "diagnosed": int(attack and metrics["diagnosis_ok"]), "exact_chain": int(attack and exact),
            "action_matches": int(attack and action), "review_conflicts": int(bool(gap)),
            "reference_conflicts": int(bool(reference)), "policy_conflicts": int(bool(conflict)),
            "key_hits": len(metrics["evidence_hit"]) if attack else 0,
            "key_total": len(set(truth["evidence_log_ids"])) if attack else 0,
        })
        details.append({
            "scene": entry["case_id"], "split": entry["split"], "expected": truth["attack_type"],
            "diagnosis": verdict["attack_type"], "label": metrics["label"], "asset": metrics["asset_match"],
            "source": metrics["ip_match"], "action": verdict["recommended_action"], "action_match": action,
            "key_hits": len(metrics["evidence_hit"]), "key_total": len(set(truth["evidence_log_ids"])),
            "review_conflict": gap,
            "reference_conflict": reference, "policy_conflict": conflict,
        })
    return {"manifest": gate.digest(gate.MANIFEST), "summary": counts, "details": details}


if __name__ == "__main__":
    os.environ.update(SECLOG_DATA_SOURCE="dataset_replay", SECLOG_SEARCH_MODE="lexical_fallback",
                      SECLOG_DATASET_DIR=str(gate.MANIFEST.parent))
    cases = json.loads(gate.MANIFEST.read_text(encoding="utf-8"))["cases"]
    print(json.dumps(score(cases)))
