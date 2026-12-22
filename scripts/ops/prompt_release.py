"""调查提示词的版本核对、发布与回退。仅离线评分端读取评测材料，巡检端只读版本登记。"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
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


def evaluate(folder):
    """重新读取每个分支的原始回执。拒绝直接导入手填分数或混用旧版回执。"""
    reports = {}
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
            item, _ = gate._first(arm, trace)
            identifier = item["seed"]["case_id"]
            if identifier in used and "shared_session" not in reasons:
                reasons.append("shared_session")
            used.add(identifier)
        reports[name] = report
    status = gate.compare(reports[challenger], reports[DEFAULT])
    reasons.extend(status["reasons"])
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
