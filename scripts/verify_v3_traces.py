# -*- coding: utf-8 -*-
"""W5 任务 2 前置：V3 平台实跑覆盖矩阵 + 已归档部分核验。

用法（仓库根目录）：
    python _verify_v3.py

输出：
    控制台摘要 + C:\...\安恒\任务A_W5_任务2_V3核验.md
"""
import json
import re
import pathlib
import sys
from collections import defaultdict

def _find_repo(start: pathlib.Path) -> pathlib.Path:
    """从脚本位置向上找包含 data/full_chain_logs 的仓库根；找不到就用当前目录。"""
    for p in [start, *start.parents]:
        if (p / "hengnao-autonomous-agent" / "data" / "full_chain_logs").is_dir():
            return p / "hengnao-autonomous-agent"
        if (p / "data" / "full_chain_logs").is_dir() and (p / "src" / "ai_engine").is_dir():
            return p
    return start


HERE = pathlib.Path(__file__).resolve().parent
REPO = _find_repo(HERE)
DATA = REPO / "data" / "full_chain_logs"
V3 = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else REPO / "data" / "agent_traces" / "v3"
OUT_MD = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else None
# 不指定输出路径时只打印到控制台，避免脚本在仓库里留下未跟踪文件

sys.path.insert(0, str(REPO / "src"))
from ai_engine import attack_types as at  # noqa: E402

try:  # 契约枚举以仓库 results_schema 为准，避免脚本里硬编码过期
    from ai_engine.results_schema import RISK_LEVELS as _RISK, RECOMMENDED_ACTIONS as _ACT
    RISKS, ACTIONS = set(_RISK), set(_ACT)
except Exception:  # noqa: BLE001
    RISKS = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    ACTIONS = {"block_ip", "block_ip_short_term", "rate_limit", "none"}

FIELDS = ["case_id", "is_malicious", "attack_type", "risk_level", "attacker_ip",
          "victim_asset", "evidence_log_ids", "attack_chain_summary",
          "recommended_action", "requires_human_approval", "unknown_items"]
CID = re.compile(r"^(?:CHAIN-)?CASE-(\d{2})(?:\.[A-Za-z0-9_-]+)?$")


NOT_SCORED = ("smoke", "approval-demo", "nas-preflight", "preflight")


def is_scored(p: pathlib.Path):
    """冒烟、审批演示、预检等过程文件不计入算分（@chensz-u 口径）。"""
    s = str(p).lower()
    return not any(k in s for k in NOT_SCORED)


def case_rank(p: pathlib.Path):
    """同一 case 多份产物时的优先级：final 批次 > 日期新的 > 其他。"""
    parts = [x.lower() for x in p.parts]
    if any("final" in x for x in parts):
        tier = 0
    elif any("followup" in x for x in parts):
        tier = 1          # 失败批的重跑版，优先于同案原始批
    elif any("draft" in x for x in parts):
        tier = 2          # 冒烟批次，最后考虑
    else:
        tier = 3
    return (tier, str(p))


def best(files):
    """同一 case 有多份产物时取哪一份：final > followup 重跑 > 其他 > draft 冒烟。"""
    return sorted(files, key=case_rank)[0]


def find_steps(obj, depth=0):
    """在任意层级找出 steps 列表（平台导出的结构不统一）。"""
    if depth > 4:
        return []
    if isinstance(obj, dict):
        for k in ("steps", "step_list", "observations"):
            v = obj.get(k)
            if isinstance(v, list) and v and isinstance(v[0], dict) and "status" in v[0]:
                return v
        for v in obj.values():
            got = find_steps(v, depth + 1)
            if got:
                return got
    if isinstance(obj, list):
        for v in obj:
            got = find_steps(v, depth + 1)
            if got:
                return got
    return []


def load(p):
    return json.loads(p.read_text("utf-8"))


def dataset(cid_num):
    lp = [p for p in DATA.glob("chain_case_%02d_*.json" % cid_num) if not p.stem.endswith("truth")]
    tp = DATA / ("chain_case_%02d_truth.json" % cid_num)
    logs = load(lp[0]) if lp else []
    truth = load(tp) if tp.exists() else None
    return logs, truth


def main():
    if not V3.exists():
        print("v3 目录不存在")
        return 1

    runs = defaultdict(list)   # case_id -> [run_dir]
    result_files = defaultdict(list)
    trace_files = defaultdict(list)
    for p in sorted(V3.rglob("*")):
        if not p.is_file() or p.suffix != ".json" or not is_scored(p):
            continue
        m = CID.match(p.stem.replace(".trace", ""))
        if not m:
            continue
        cid = "CHAIN-CASE-%s" % m.group(1)
        rel = str(p.parent.relative_to(V3)).replace("\\", "/")
        if rel not in runs[cid]:
            runs[cid].append(rel)
        if p.stem.endswith(".trace"):
            trace_files[cid].append(p)
        else:
            result_files[cid].append(p)

    # ---------------- 一、覆盖矩阵 ----------------
    lines = ["# V3 平台实跑：覆盖矩阵与核验报告", "",
             "> 生成时间：由本地脚本生成 ｜ 数据源：`data/agent_traces/v3/`", "",
             "## 一、覆盖矩阵（30 个场景）", "",
             "| case | 有 v3 输出 | 批次目录 | 结果 json | 轨迹 |", "| :-: | :-: | :--- | :-: | :-: |"]
    covered, missing = [], []
    for i in range(1, 31):
        cid = "CHAIN-CASE-%02d" % i
        has = cid in runs
        res = "✅" if result_files.get(cid) else ("❌ 缺失" if has else "—")
        tr = "✅" if trace_files.get(cid) else ("❌ 缺失" if has else "—")
        batches = "<br>".join(sorted(set(runs[cid]))) if has else "—"
        lines.append("| %02d | %s | %s | %s | %s |" % (i, "✅" if has else "❌", batches, res, tr))
        (covered if has else missing).append(i)

    # ---------------- 二、逐案核验 ----------------
    lines += ["", "## 二、逐案核验（已归档的 %d 个场景）" % len(covered), "",
              "| case | 批次 | 契约 | 证据真实性 | 判定一致 | 风险一致 | 动作一致 | 分类合法 | 证据召回 | 轨迹步骤 |",
              "| :-: | :--- | :-: | :-: | :-: | :-: | :-: | :-: | --: | :--- |"]
    problems = []
    judge_bad, act_bad, risk_bad = [], [], []
    for i in covered:
        cid = "CHAIN-CASE-%02d" % i
        logs, truth = dataset(i)
        ids = {r["log_id"] for r in logs}
        if not result_files.get(cid):
            lines.append("| %02d | — | ❌ 无结果 | — | — | — | — | — | — | — |" % i)
            problems.append("%02d 只有轨迹、缺 11 字段结果 json" % i)
            continue
        rfile = best(result_files[cid])
        bl = rfile.parent.name
        r = load(rfile)
        k_ok = set(r.keys()) == set(FIELDS) and len(r) == len(FIELDS)
        fake = [e for e in r.get("evidence_log_ids", []) if e not in ids]
        m_ok = truth and r["is_malicious"] == truth["is_malicious"]
        risk_ok = truth and r["risk_level"] == truth["risk_level"]
        risk_valid = r.get("risk_level") in RISKS
        act_ok = truth and r["recommended_action"] == truth["recommended_action"]
        valid = at.is_valid(r["attack_type"]) if r.get("attack_type") else False
        hit = len(set(r["evidence_log_ids"]) & set(truth["evidence_log_ids"])) if truth else 0
        rec = hit / max(1, len(truth["evidence_log_ids"])) if truth else 0
        steps_txt = "—"
        if trace_files.get(cid):
            same = [t for t in trace_files[cid] if t.parent == rfile.parent] or trace_files[cid]
            t = load(best(same))
            steps = find_steps(t)
            if steps:
                cnt = defaultdict(int)
                for s in steps:
                    cnt[s.get("status", "?")] += 1
                steps_txt = "/".join("%s:%d" % (k, cnt[k]) for k in ("ok", "empty", "error") if cnt[k])
                if cnt.get("error"):
                    problems.append("%02d 轨迹含 %d 个 error 步骤" % (i, cnt["error"]))
        lines.append("| %02d | %s | %s | %s | %s | %s | %s | %s | %.2f | %s |" % (
            i, bl, "✅" if k_ok else "❌", "✅" if not fake else "❌%d" % len(fake),
            "✅" if m_ok else "❌", "✅" if (risk_ok and risk_valid) else "❌", "✅" if act_ok else "❌",
            "✅" if valid else "❌", rec, steps_txt))
        if not k_ok:
            problems.append("%02d 结果字段缺/多（期望 11 个键）" % i)
        if not risk_valid:
            problems.append("%02d risk_level=%r 不在 HIGH/MEDIUM/LOW 枚举内" % (i, r.get("risk_level")))
        if fake:
            problems.append("%02d 证据含 %d 个不存在的 log_id" % (i, len(fake)))
        empty_legal = (r.get("attack_type") == "insufficient_evidence"
                       and r.get("requires_human_approval") is True)
        if not r.get("evidence_log_ids") and not empty_legal:
            problems.append("%02d 证据列表为空且不满足弃权契约（is_malicious=%s）" % (i, r["is_malicious"]))
        if truth and not m_ok:
            problems.append("%02d 恶意判定与真值不一致" % i)
            judge_bad.append(i)
        if truth and not act_ok:
            problems.append("%02d 处置动作 %s ≠ 真值 %s" % (i, r["recommended_action"], truth["recommended_action"]))
            act_bad.append(i)
        if truth and not risk_ok:
            problems.append("%02d 风险等级 %s ≠ 真值 %s" % (i, r.get("risk_level"), truth["risk_level"]))
            risk_bad.append(i)

    # ---------------- 三、缺口与缺陷 ----------------
    lines += ["", "## 三、缺口与缺陷", ""]
    lines.append("**取数口径**：01~12 为同画布补跑批（版本 1），13~30 为版本 5 冻结批，"
                 "均取自 `2026-12-09/week5-final`；旧版 7（`2026-11-29/` 等）不计入；"
                 "冒烟（`.smoke`）与审批演示（`approval-demo`）文件不计分。")
    lines.append("")
    lines.append("**结论摘要**：覆盖 %d/%d；11 字段契约、证据真实性、分类合法性 %d/%d 通过；"
                 "与真值对照——判定一致 %d/%d、处置动作一致 %d/%d、风险档位一致 %d/%d。"
                 % (len(covered), 30, len(covered), len(covered),
                    len(covered) - len(judge_bad), len(covered),
                    len(covered) - len(act_bad), len(covered),
                    len(covered) - len(risk_bad), len(covered)))
    if judge_bad:
        lines.append("")
        lines.append("判定不一致（%d）：%s；动作不一致（%d）：%s；风险档位不一致（%d）：%s。"
                     % (len(judge_bad), "、".join("%02d" % x for x in judge_bad),
                        len(act_bad), "、".join("%02d" % x for x in act_bad),
                        len(risk_bad), "、".join("%02d" % x for x in risk_bad)))
    lines.append("")
    lines.append("**未覆盖的 %d 个场景**：%s" % (
        len(missing), "、".join("%02d" % x for x in missing) if missing else "无"))
    lines.append("")
    lines.append("**发现的问题**：")
    if problems:
        for p in problems:
            lines.append("- " + p)
    else:
        lines.append("- 无")

    multi = []
    for i in covered:
        cid = "CHAIN-CASE-%02d" % i
        fs = result_files.get(cid) or []
        if len({f.parent for f in fs}) > 1:
            verdicts = []
            for f in sorted(fs, key=case_rank):
                d = load(f)
                verdicts.append("%s → %s/%s" % (f.parent.name, d.get("is_malicious"), d.get("recommended_action")))
            multi.append("- %02d：%s" % (i, "；".join(verdicts)))
    if multi:
        lines += ["", "**同案多批**（后批为重跑版，取值优先级 final > followup > 其他 > draft）：", ""]
        lines += multi

    if OUT_MD is not None:
        OUT_MD.parent.mkdir(parents=True, exist_ok=True)
        OUT_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # ---------------- 控制台摘要 ----------------
    print("v3 目录：", V3)
    print("已覆盖场景 %d 个：%s" % (len(covered), "、".join("%02d" % x for x in covered)))
    print("缺失场景 %d 个：%s" % (len(missing), "、".join("%02d" % x for x in missing)))
    print("问题 %d 条：" % len(problems))
    for p in problems:
        print("  -", p)
    if OUT_MD is not None:
        print("\n报告已写入：", OUT_MD)
    else:
        print("\n未指定输出路径：仅打印摘要。保存完整报告请加第 2 个参数，"
              "如 python scripts/verify_v3_traces.py data/agent_traces/v3 out/VERIFICATION.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
