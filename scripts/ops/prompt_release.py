"""调查提示词的版本核对、发布与回退。仅离线评分端读取评测材料，巡检端只读版本登记。"""

from __future__ import annotations

import argparse
import json
import math
import os
import sqlite3
import statistics
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from scripts.ops import holdout_regression as gate
from scripts.ops.patrol_replay import REQUEST_SUFFIXES, request_suffix

DEFAULT = "baseline"
CHALLENGER = "timeline"
STORE = Path("/app/work/prompt_versions.sqlite3")


def _read(db):
    row = db.execute("SELECT id,active,versions FROM releases ORDER BY id DESC LIMIT 1").fetchone()
    return (row[0], row[1], json.loads(row[2])) if row else (0, DEFAULT, {})


def current(config, path=None):
    """运行环境变化、登记不可用或版本不匹配时只用内置原版，不加载文件中的任意指令。"""
    filename = path or os.environ.get("SECLOG_PROMPT_STORE")
    if not filename:
        return DEFAULT
    try:
        uri = Path(filename).resolve().as_uri()
        with closing(sqlite3.connect(uri + "?mode=ro", uri=True, timeout=1)) as db:
            _, name, versions = _read(db)
        if name in REQUEST_SUFFIXES and name != DEFAULT and versions == gate.run_metadata(config, name):
            return name
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error):
        return DEFAULT
    return DEFAULT


def bind(seed, config):
    """固定本次调查输入。平台拒收后再次提交时，不随发布动作改变提示词。"""
    if "request_prompt" not in seed:
        name = current(config)
        seed["request_prompt"] = name
        if name != DEFAULT:
            seed["alert_summary"] = seed.get("alert_summary", "") + request_suffix(name, seed.get("asset_id"))


def _brief_case(entry, item, resumed):
    """只比较有完整原始回执的首查。拒收后的续跑不代表第一次调查的等待时间。"""
    seconds = item.get("seconds")
    if (resumed or type(seconds) not in (int, float) or not math.isfinite(seconds) or seconds <= 0
            or not item.get("received_at") or not item.get("checked_at")):
        return None
    try:
        received = datetime.fromisoformat(item["received_at"])
        checked = datetime.fromisoformat(item["checked_at"])
    except (TypeError, ValueError):
        return None
    if not received.tzinfo or not checked.tzinfo or received > checked:
        return None
    rows = gate.index_rows(entry)
    truth = gate.read_frozen(entry, "truth")
    proposed = gate.proposed_result(item)
    metrics = gate.eval_runner.score_case(truth, proposed, {row["log_id"] for row in rows})
    return {
        "wait": seconds, "chars": len(proposed["attack_chain_summary"]) + len(proposed["unknown_items"]),
        "hit": frozenset(metrics["evidence_hit"]), "correct": metrics["label"] in {"TP", "TN"},
        "diagnosis": metrics["diagnosis_ok"], "action": metrics["action_score"] or 0,
        "chain": metrics["diagnosis_ok"] and proposed["attack_type"] == truth["attack_type"],
    }


def _brief_comparison(pairs):
    """简报仅在多数同案更快、典型和长等待均缩短且逐案取证不退化时可发布。"""
    if not pairs or any(before is None or after is None for before, after in pairs):
        return {}, ["incomplete_timing"]

    def timing(arm):
        waits = sorted(row["wait"] for row in arm)
        return {
            "median_seconds": statistics.median(waits),
            "p95_seconds": waits[math.ceil(0.95 * len(waits)) - 1],
            "median_chars": statistics.median(row["chars"] for row in arm),
        }

    before, after = (timing(group) for group in zip(*pairs, strict=True))
    faster = sum(b["wait"] < a["wait"] for a, b in pairs)
    reasons = []
    if faster * 2 <= len(pairs) or any(after[k] >= before[k] for k in ("median_seconds", "p95_seconds")):
        reasons.append("latency")
    if any(not a["hit"] <= b["hit"] for a, b in pairs):
        reasons.append("lost_evidence")
    if any(a[k] > b[k] for a, b in pairs for k in ("correct", "diagnosis", "chain", "action")):
        reasons.append("case_regression")
    return {"baseline": before, "brief_report": after, "faster": faster, "pairs": len(pairs)}, reasons


def evaluate(folder):
    """重新读取每个分支的原始回执。拒绝直接导入手填分数或混用旧版回执。"""
    reports = {}
    timings = {}
    used = set()
    reasons = []
    meta = folder / "pair.json"
    challenger = json.loads(meta.read_text(encoding="utf-8"))["challenger"] if meta.exists() else CHALLENGER
    if challenger not in REQUEST_SUFFIXES or challenger == DEFAULT:
        raise ValueError("未登记的对照版本")
    for name in (DEFAULT, challenger):
        arm = folder / name
        report = gate.score(arm)
        versions = report["versions"]
        expected = gate.run_metadata({"agent_id": ""}, name)
        expected["agent"] = versions["agent"]
        if expected != versions:
            raise ValueError("运行时文件与评测登记不一致，不能切换版本")
        for entry in gate.manifest():
            trace = entry["case_id"]
            if not (arm / (trace + ".json")).is_file():
                continue
            item, resumed = gate._first(arm, trace)
            identifier = item["seed"]["case_id"]
            if identifier in used and "shared_session" not in reasons:
                reasons.append("shared_session")
            used.add(identifier)
            if challenger == "brief_report" and not report["summary"]["invalid"]:
                timings[name, trace] = _brief_case(entry, item, resumed)
        reports[name] = report
    status = gate.compare(reports[challenger], reports[DEFAULT])
    reasons.extend(status["reasons"])
    if challenger == "brief_report":
        pairs = [(timings.get((DEFAULT, e["case_id"])), timings.get((challenger, e["case_id"])))
                 for e in gate.manifest()]
        reports["timing"], extra = _brief_comparison(pairs)
        reasons.extend(extra)
    return {**reports, "challenger": challenger, "decision": "retain" if reasons else "eligible", "reasons": reasons}


def change(path, *, folder=None, rollback=False):
    """一次事务记录本轮决定和生效版本；拒绝发布时保留正在使用的版本。"""
    if (folder is None) != rollback:
        raise ValueError("必须选择评测发布或回退")
    report = None if rollback else evaluate(folder)
    with closing(sqlite3.connect(path, timeout=5)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS releases(
            id INTEGER PRIMARY KEY, changed TEXT NOT NULL, previous TEXT NOT NULL,
            active TEXT NOT NULL, versions TEXT NOT NULL, decision TEXT NOT NULL,
            evidence TEXT NOT NULL)""")
        last, old, versions = _read(db)
        active = old
        if rollback:
            if old == DEFAULT:
                return {"decision": "already_baseline", "active": old, "id": last}
            active, versions, decision = DEFAULT, {}, "rollback"
        elif report["decision"] == "eligible":
            active = report.get("challenger", CHALLENGER)
            versions = report[active]["versions"]
            if old != DEFAULT:
                raise ValueError("当前不是本次对照的原版，不能重复切换")
            decision = "published"
        else:
            decision = "retain"
        stamp = datetime.now(UTC).isoformat()
        row = db.execute(
            "INSERT INTO releases(changed,previous,active,versions,decision,evidence) VALUES(?,?,?,?,?,?)",
            (stamp, old, active, json.dumps(versions), decision, json.dumps(report or {})),
        )
        return {"id": row.lastrowid, "time": stamp, "previous": old, "decision": decision,
                "active": active, "comparison": report}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--compare", type=Path)
    mode.add_argument("--apply", type=Path)
    mode.add_argument("--rollback", action="store_true")
    mode.add_argument("--status", action="store_true")
    args = cli.parse_args()
    if args.status:
        if STORE.is_file():
            with closing(sqlite3.connect(STORE.as_uri() + "?mode=ro", uri=True)) as db:
                seq, active, _ = _read(db)
            output = {"id": seq, "active": active}
        else:
            output = {"id": 0, "active": DEFAULT}
    elif args.compare:
        output = evaluate(args.compare)
    else:
        output = change(STORE, folder=args.apply, rollback=args.rollback)
    print(json.dumps(output))
