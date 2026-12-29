"""核对首查对象选择。只读实验只重跑首查对象不同的场景，评分单独运行，不改原始评测成绩。"""

from __future__ import annotations

import argparse
import json
import os
import re
from collections import Counter
from pathlib import Path
from uuid import uuid4

from scripts.ops import holdout_regression as gate
from scripts.ops import investigation_order, stream_watch
from scripts.ops import patrol_replay as replay
from src.ai_engine.verify import verify_triage


def select(rows):
    """使用同一时间窗，只改变起点。场景编号、告警标签、内部排序原因不交给模型。"""
    if not rows or len({r["log_id"] for r in rows}) != len(rows):
        raise ValueError("日志为空或存在重号")
    visible = [{**r, "trace_id": "REPLAY", "attack_stage_hint": None} for r in rows]
    ordered = sorted(visible, key=lambda r: (r["timestamp"], r["log_id"]))
    initial = replay.free_seed([{"ts": r["timestamp"], "log_id": r["log_id"],
                                 "src_ip": r["src_ip"], "asset_id": r["asset_id"]} for r in ordered])
    jobs = investigation_order.rank(stream_watch.cases(ordered), stream_watch.stream_ingest.asset_registry())
    if not jobs or jobs[0][2] == "activity":
        return initial, initial.copy(), "activity", len(jobs)
    seed, records, reason = jobs[0]
    # 仅在脱敏实验数据集内恢复日志索引的原有来源键，以便按真实存储值精确查询。
    origins = {r["src_ip"] for r in records if r["log_id"] in seed["evidence_log_ids"]}
    if len(origins) != 1:
        raise ValueError("同一调查存在多个来源")
    return initial, {**initial, "src_ip": origins.pop(), "asset_id": seed["asset_id"]}, reason, len(jobs)


def collect():
    config = replay.watch.openapi_config()
    if not config or config["base_url"] != "https://www.das-ai.com":
        raise ValueError("需要恒脑只读评测配置")
    if not os.getenv("SECLOG_SCOPE_DATABASE"):
        raise ValueError("未配置独立评测范围库")
    directory = gate.ROOT / "work" / ("routing-" + uuid4().hex[:12])
    directory.mkdir(mode=0o700)
    print(directory, flush=True)
    for name in ("volume", "priority"):
        (directory / name).mkdir()
    replay.write(directory / "run.json", gate.run_metadata(config, "baseline"))
    n = 0
    for entry in gate.manifest():
        rows = gate.read_frozen(entry, "log")
        first, primary, _, _ = select(rows)
        if first == primary:
            continue
        # 同一组内交替先后顺序，两次使用不同证据登记编号，不提交处置。
        pair = [("volume", first), ("priority", primary)]
        for name, seed in pair if n % 2 == 0 else reversed(pair):
            seed["case_id"] = "INV-" + uuid4().hex[:16]
            print(name, entry["case_id"], flush=True)
            replay.investigate(seed, rows, config, directory / name / (entry["case_id"] + ".json"))
        n += 1


def _review(folder, name, scene, seed, rows, truth, used):
    path = folder / name / (scene + ".json")
    if not path.exists():
        return {"valid": False, "error": "missing"}
    item = json.loads(path.read_text(encoding="utf-8"))
    request = item["seed"]
    key = request["case_id"]
    if not re.fullmatch("INV-[a-f0-9]{16}", key) or key in used or request != {**seed, "case_id": key}:
        raise ValueError("请求被改写或会话复用")
    used.add(key)
    receipt = item["receipt"]
    result = receipt.get("result") or {}
    metadata = {"session": key, "seconds": item["seconds"], "valid": False}
    if receipt.get("status") != "sent" or item.get("verified_by_registry") is not True:
        return {**metadata, "error": receipt.get("category") or receipt.get("error", "unverified")}
    gate.AgentResults.model_validate(result)
    scoped = [r for r in rows if r["asset_id"] == seed["asset_id"]]
    known = {r["log_id"] for r in scoped}
    direct = {r["log_id"] for r in scoped if r["src_ip"] == seed["src_ip"]}
    if (not verify_triage(result, case_id=key, evidence_log_ids=list(known)).ok
            or result["victim_asset"] != seed["asset_id"] or not direct.intersection(result["evidence_log_ids"])):
        return {**metadata, "error": "scope_mismatch"}
    metrics = gate.eval_runner.score_case(truth, result, known)
    reason, stages = stream_watch.stream_evidence.review(result, rows)
    return {**metadata, "valid": True, "diagnosis": result["attack_type"], "match": metrics["diagnosis_ok"],
            "action": result["recommended_action"], "key_hits": len(metrics["evidence_hit"]),
            "key_total": len(set(truth["evidence_log_ids"])), "citations": len(set(result["evidence_log_ids"])),
            "actor_matches_source": result["attacker_ip"] == seed["src_ip"], "evidence_warning": reason,
            "policy_restriction": stream_watch.stream_response.restriction(result),
            "stage_evidence": stages["stages"]}


def audit(entries, folder=None):
    # 冻结所有首查选择后，才由脱网评分端读取答案。
    prepared = []
    for entry in entries:
        rows = gate.read_frozen(entry, "log")
        prepared.append((entry, rows, select(rows)))
    if folder:
        versions = json.loads((folder / "run.json").read_text(encoding="utf-8"))
        expected = gate.run_metadata({"agent_id": ""}, "baseline")
        expected.update(agent=versions["agent"], protocol=gate.SCOPED_PROTOCOL)
        if versions != expected:
            raise ValueError("试验协议或日志版本不一致")
    results, totals, used = [], {}, set()
    for entry, rows, (first, primary, reason, count) in prepared:
        truth = gate.read_frozen(entry, "truth")
        if truth["case_id"] != entry["case_id"]:
            raise ValueError("参考答案与日志不一致")
        details = {"scene": entry["case_id"], "lead": reason, "jobs": count, "changed": first != primary}
        group = totals.setdefault(entry["split"], Counter())
        group.update({"total": 1, "changed": int(first != primary), "attacks": int(truth["is_malicious"])})
        for name, seed in (("volume", first), ("priority", primary)):
            matched = seed["asset_id"] == truth["victim_asset"] and any(
                r["asset_id"] == seed["asset_id"] and r["src_ip"] == seed["src_ip"]
                and r["log_id"] in truth["evidence_log_ids"] for r in rows
            )
            group[name] += int(truth["is_malicious"] and matched)
            details[name] = {"asset": seed["asset_id"], "key_source": matched}
            if folder and entry["split"] == "holdout_test" and first != primary:
                details[name]["run"] = _review(folder, name, entry["case_id"], seed, rows, truth, used)
        results.append(details)
    return {"summary": totals, "decisions": results}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--collect", action="store_true")
    mode.add_argument("--receipts", type=Path)
    args = cli.parse_args()
    if args.collect:
        collect()
    else:
        manifest = json.loads(gate.MANIFEST.read_text(encoding="utf-8"))
        print(json.dumps(audit(manifest["cases"], args.receipts)))
