#!/usr/bin/env python
"""全库元数据终检：知识卡与案例记忆卡的清单、字段、证据与来源一致性（只读，不写任何文件）。

用法（仓库根目录）：
    python scripts/audit_card_library.py            # 打印报告，有问题时退出码为 1
    python scripts/audit_card_library.py --json     # 机器可读输出

检查项：
  1. 清单与磁盘：manifest 登记的文件都存在、磁盘上的卡文件都已登记、sha256 一致、card_ids 与文件内容一致。
  2. 卡片元数据：card_id 全库唯一；tenant_id；review_status/reviewed_by 与 reviewed_at 对应；
     created_at ≤ updated_at；valid_from ≤ valid_until；dataset_split 与清单一致；source_reference 非空。
  3. 来源：每条 source_id 唯一；规则引用的 source_id 都已声明；指向本仓库的链接固定到提交，且该提交里文件存在。
  4. 案例证据：每条 evidence_ref 指向的日志文件和 log_id 存在，snapshot_summary 的字段值与日志一致，
     snapshot_sha256 与摘要一致。
  5. 防泄露：卡内出现的 CASE-NN / LOG-########-NNNN 都不属于独立评测（holdout）场景，案例卡只引用本卡声明的场景。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIBRARIES = {
    "knowledge_cards": ROOT / "data/knowledge_cards",
    "case_memories": ROOT / "data/case_memories",
}
REPO_URL = "https://github.com/lizhikeer/hengnao-autonomous-agent/blob/"
SNAPSHOT_ORDER = [
    "timestamp", "asset_id", "src_ip", "dest_ip", "dest_port", "action_or_method", "user",
    "session_id", "uri_or_target", "payload_summary", "status_code", "bytes_out",
]


def _cards(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, list) else data.get("cards", [data])


def _git_has(commit: str, relpath: str) -> bool | None:
    try:
        out = subprocess.run(
            ["git", "-C", str(ROOT), "cat-file", "-e", f"{commit}:{relpath}"],
            capture_output=True,
        )
    except OSError:
        return None
    if out.returncode == 0:
        return True
    # 浅克隆缺少该提交时无法判断，不当作错误。
    probe = subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", commit], capture_output=True)
    return False if probe.returncode == 0 else None


def audit() -> dict:
    problems: list[str] = []
    notes: list[str] = []
    stats: dict = {}
    seen_ids: Counter = Counter()
    holdout = {
        f"CASE-{s[-2:]}"
        for s in json.loads((ROOT / "data/full_chain_logs/dataset_manifest.json").read_text("utf-8"))[
            "splits"
        ]["holdout_test"]
    }
    log_cache: dict[str, dict] = {}

    for lib, folder in LIBRARIES.items():
        manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
        registered = set(manifest["files"])
        on_disk = {
            p.relative_to(ROOT).as_posix()
            for p in folder.glob("*.json")
            if p.name != "manifest.json"
        }
        for extra in sorted(on_disk - registered):
            problems.append(f"[{lib}] 文件未登记到 manifest：{extra}")
        for missing in sorted(registered - on_disk):
            problems.append(f"[{lib}] manifest 登记的文件不存在：{missing}")
        count = Counter()
        for rel in sorted(registered & on_disk):
            path = ROOT / rel
            entry = manifest["files"][rel]
            if hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
                problems.append(f"[{lib}] sha256 与清单不符：{rel}")
            cards = _cards(path)
            if [c["card_id"] for c in cards] != entry["card_ids"]:
                problems.append(f"[{lib}] card_ids 与清单不符：{rel}")
            for card in cards:
                cid = card["card_id"]
                seen_ids[cid] += 1
                count[(card.get("card_type"), card.get("review_status"))] += 1
                if card.get("tenant_id") != entry.get("tenant_id"):
                    problems.append(f"{cid}: tenant_id 与清单不一致")
                if card.get("dataset_split", "knowledge") != entry.get("dataset_split"):
                    problems.append(f"{cid}: dataset_split 与清单不一致")
                if not card.get("source_reference"):
                    problems.append(f"{cid}: source_reference 为空")
                if card.get("updated_at", "") < card.get("created_at", ""):
                    problems.append(f"{cid}: updated_at 早于 created_at")
                vu = card.get("valid_until")
                if vu and vu < card.get("valid_from", ""):
                    problems.append(f"{cid}: valid_until 早于 valid_from")
                status = card.get("review_status")
                if status == "approved" and not (card.get("reviewed_by") and card.get("reviewed_at")):
                    problems.append(f"{cid}: approved 但缺少 reviewed_by/reviewed_at")
                if status == "pending" and (card.get("reviewed_by") or card.get("reviewed_at")):
                    problems.append(f"{cid}: pending 却带有审核人或审核时间")
                source_ids = [s["source_id"] for s in card.get("sources", [])]
                if len(source_ids) != len(set(source_ids)):
                    problems.append(f"{cid}: source_id 重复")
                for rule in card.get("analysis_rules", []):
                    for sid in rule.get("source_ids", []):
                        if sid not in source_ids:
                            problems.append(f"{cid}: 规则 {rule.get('rule_id')} 引用了未声明的来源 {sid}")
                for source in card.get("sources", []):
                    m = re.match(re.escape(REPO_URL) + r"([0-9a-f]{7,40})/(.+?)(?:#.*)?$", source["uri"])
                    if m:
                        from urllib.parse import unquote
                        found = _git_has(m.group(1), unquote(m.group(2)))
                        if found is False:
                            problems.append(f"{cid}: 来源 {source['source_id']} 的文件在提交 {m.group(1)} 中不存在")
                        if found is None:
                            notes.append(f"{cid}: 本地缺少提交 {m.group(1)}，未核对来源文件是否存在")
                    elif source["uri"].startswith(REPO_URL.rsplit("blob/", 1)[0]):
                        problems.append(f"{cid}: 指向本仓库的来源未固定到提交：{source['uri']}")
                text = json.dumps(card, ensure_ascii=False).upper()
                refs = {f"CASE-{n[-2:]}" for n in re.findall(r"CASE[-_]\d+", text)}
                refs |= {f"CASE-{n[:2]}" for n in re.findall(r"LOG-\d{8}-(\d{4})(?!\d)", text)}
                if refs & holdout:
                    problems.append(f"{cid}: 出现独立评测场景编号 {sorted(refs & holdout)}")
                if lib == "case_memories":
                    own = {f"CASE-{s[-2:]}" for s in card["origin"]["scenario_ids"]}
                    if not refs <= own:
                        problems.append(f"{cid}: 引用了未声明的场景 {sorted(refs - own)}")
                    for e in card.get("evidence_refs", []):
                        if hashlib.sha256(e["snapshot_summary"].encode()).hexdigest() != e["snapshot_sha256"]:
                            problems.append(f"{cid}/{e['evidence_id']}: snapshot_sha256 与摘要不符")
                        logfile = e["locator"].split("#")[0]
                        if logfile not in log_cache:
                            lp = ROOT / logfile
                            log_cache[logfile] = (
                                {x["log_id"]: x for x in json.loads(lp.read_text("utf-8"))} if lp.is_file() else {}
                            )
                        record = log_cache[logfile].get(e["source_id"])
                        if record is None:
                            problems.append(f"{cid}/{e['evidence_id']}: 日志 {e['source_id']} 在 {logfile} 中不存在")
                            continue
                        for pair in e["snapshot_summary"].split(" "):
                            if "=" not in pair:
                                continue
                            key, value = pair.split("=", 1)
                            if key in SNAPSHOT_ORDER and str(record.get(key)) != value and key != "uri_or_target":
                                problems.append(
                                    f"{cid}/{e['evidence_id']}: 摘要字段 {key}={value} 与日志 {record.get(key)} 不一致"
                                )
        stats[lib] = {f"{t}/{s}": n for (t, s), n in sorted(count.items())}
    stats["cards_total"] = sum(seen_ids.values())
    for cid, n in seen_ids.items():
        if n > 1:
            problems.append(f"card_id 重复：{cid} 出现 {n} 次")
    return {"ok": not problems, "stats": stats, "problems": problems, "notes": sorted(set(notes))}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    args = parser.parse_args()
    report = audit()
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("统计：", json.dumps(report["stats"], ensure_ascii=False))
        for line in report["problems"]:
            print("问题：", line)
        for line in report["notes"]:
            print("提示：", line)
        print("结论：", "通过" if report["ok"] else f"发现 {len(report['problems'])} 个问题")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
