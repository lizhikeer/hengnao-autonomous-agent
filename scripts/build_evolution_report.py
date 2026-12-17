#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""三轮演进汇总：从 eval_runner 生成的真实报告 md 解析指标，产出演进表与图表。

读取 docs/iterations 下 w4_reports 的本地报告及 w5_reports 的平台报告。
- 报告文件缺失 -> 硬失败（不补默认值，不画模板曲线），符合"图表与真实数据一一对应"。
- 无配对样本或无执行回执的指标保留 N/A。
- 仅用标准库，系统 Python 3.7 与 .venv 3.13 均可运行。

复现：
    python scripts/build_evolution_report.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]
REPORT_DIR = PROJECT_ROOT / "docs" / "iterations" / "w4_reports"
OUT_MD = REPORT_DIR / "evolution_three_rounds.md"
OUT_HTML = REPORT_DIR / "evolution_three_rounds.html"

VERSIONS = ("v1", "v2", "v3")
SPLITS = ("all", "dev", "holdout")
SPLIT_LABEL = {"all": "全量", "dev": "dev", "holdout": "holdout_test"}

# (展示名, 报告指标列匹配子串, 是否百分比类)
METRICS = [
    ("攻击检出率 Recall", "Recall", True),
    ("正常业务误报率 FPR", "FPR", True),
    ("弃权率", "弃权率", True),
    ("四项诊断（单列）", "诊断准确率（判定", True),
    ("证据支持率 Evidence Recall", "Evidence Recall", True),
    ("处置正确率", "处置正确率", False),
]
STRICT_METRICS = [
    ("全样本四项诊断准确率（弃权记错）", "全样本四项诊断准确率"),
    ("全样本攻击判定准确率（弃权记错）", "全样本攻击判定准确率"),
]
RESPONSE_METRICS = [
    ("只读错误处置建议数", "只读错误处置建议数"),
    ("已执行模拟误封数", "已执行模拟误封数"),
]
EXTRA_METRICS = [
    ("恶意场景弃权数", "abstain_but_should_detect"),
    ("风险等级一致率", "风险等级一致率"),
    ("伪造/无效证据计数", "伪造/无效证据"),
    ("非法输出计数", "非法输出"),
    *RESPONSE_METRICS,
    ("审批合规率", "审批合规率"),
    ("恶意场景全口径召回（弃权记漏报）", "弃权记漏报"),
    *STRICT_METRICS,
    ("正常场景弃权数", "正常场景弃权数"),
]


def parse_value(raw: str) -> Optional[float]:
    """把报告单元格转成数值；N/A 返回 None。"""
    s = raw.strip()
    if s == "N/A":
        return None
    if s.endswith("%"):
        return float(s[:-1])
    return float(s)


def parse_report(path: Path) -> Dict[str, object]:
    """解析单份报告，返回 {metric_key: 原始字符串, ...} 与 total。"""
    if not path.exists():
        raise SystemExit("[硬失败] 报告文件缺失（上游未产出），拒绝编造：{}".format(path))
    text = path.read_text(encoding="utf-8")
    total = None
    m = re.search(r"评测案例总数[:：]\s*(\d+)", text)
    if m:
        total = int(m.group(1))
    data: Dict[str, str] = {}
    in_summary = False
    for line in text.splitlines():
        if line.startswith("## 一、单轮评测指标汇总"):
            in_summary = True
            continue
        if in_summary and line.startswith("## "):
            break
        if not in_summary or not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.split("|")]
        # | 维度 | 指标 | 数值 |  -> cells = ['', 维度, 指标, 数值, '']
        if len(cells) < 4 or cells[1] in ("维度", "---") or cells[1].startswith(":"):
            continue
        label, value = cells[2], cells[3]
        data[label] = value
    # 至少要能找到汇总表表头后的若干行；若一行指标都没匹配到，视为格式漂移 -> 失败
    if not data:
        raise SystemExit("[硬失败] 未能在 {} 解析到指标汇总表，格式可能已漂移".format(path.name))
    # 旧表把 (TP+TN)/N 写作诊断率。四项命中数只能从逐案明细恢复，
    # 不能用已四舍五入的百分比反推，也不能把缺行当成未命中。
    legacy = next((k for k in data if k.startswith("全样本诊断准确率（弃权记错） ((TP+TN)/")), None)
    if legacy:
        details = text.partition("## 二、逐案例得分明细")[2].partition("\n## ")[0]
        cases = re.findall(r"^\| *([^|\n]+?) *\| *(TP|TN|FP|FN|ABSTAIN) *\| *(是|否) *\|", details, re.M)
        if len(cases) != total or len({cid for cid, _, _ in cases}) != total:
            raise SystemExit("旧报告 {} 的逐案明细与总数不符，请重新算分".format(path.name))
        hits = sum(label != "ABSTAIN" and diagnosis == "是" for _, label, diagnosis in cases)
        data["全样本四项诊断准确率（弃权记错）"] = "{:.1f}%".format(hits / total * 100) if total else "N/A"
        data["全样本攻击判定准确率（弃权记错）"] = data.pop(legacy)
    if "正常业务受损（误封）案例数" in data:
        data["只读错误处置建议数"] = data.pop("正常业务受损（误封）案例数")
        data.setdefault("已执行模拟误封数", "N/A")
    return {"total": total, "raw": data}


def pick(raw: Dict[str, str], needle: str) -> str:
    for label, value in raw.items():
        if needle in label:
            return value
    raise SystemExit("[硬失败] 报告中找不到指标行（含 {!r}）".format(needle))


def _plat_cell(raw: Dict[str, str], needle: str) -> str:
    """平台表单元格：处置正确率原为长浮点，统一保留 3 位小数便于入 PPT。"""
    value = pick(raw, needle)
    if needle == "处置正确率":
        try:
            return "{:.3f}".format(float(value))
        except ValueError:
            return value
    return value


def load_grid() -> Dict[str, Dict[str, Dict[str, object]]]:
    grid: Dict[str, Dict[str, Dict[str, object]]] = {}
    for v in VERSIONS:
        grid[v] = {}
        for s in SPLITS:
            grid[v][s] = parse_report(REPORT_DIR / "{}_{}.md".format(v, s))
    return grid


# 恒脑平台 V3 终版（画布版本 5）补充核验：真实平台链路，覆盖 30 案，
# 报告与本地回放分开存放，避免把两种运行来源混成一条曲线。
PLATFORM_DIR = PROJECT_ROOT / "docs" / "iterations" / "w5_reports"
PLATFORM_FILES = (
    ("all30", "v3_platform_v5_all30.md", "平台全量"),
    ("dev", "v3_platform_v5_dev22.md", "平台 dev"),
    ("holdout", "v3_platform_v5_holdout8.md", "平台 holdout"),
    ("batch18", "v3_platform_v5_batch18_all.md", "平台首批 13～30"),
)


def load_platform() -> Dict[str, Dict[str, object]]:
    """解析平台 V5 三份分集报告 + 首批 18 案批次报告。"""
    return {key: parse_report(PLATFORM_DIR / name) for key, name, _ in PLATFORM_FILES}


# --------------------------------------------------------------------------
# Markdown
# --------------------------------------------------------------------------
def build_markdown(grid: Dict[str, Dict[str, Dict[str, object]]],
                   platform: Dict[str, Dict[str, object]]) -> str:
    lines: List[str] = []
    lines.append("# V1 → V2 → V3 三轮演进取值汇总（数据全部来自 eval_runner 真实报告）")
    lines.append("")
    lines.append("> 生成脚本：`scripts/build_evolution_report.py`；源文件：`docs/iterations/w4_reports/v{1,2,3}_{all,dev,holdout}.md`。")
    lines.append("> 无配对样本或指标分母为零时显示 N/A。无执行台账时，模拟误封数也显示 N/A。")
    lines.append("")

    # 宽表
    lines.append("## 一、全指标 × 版本 × 分集")
    lines.append("")
    header = "| 指标 | " + " | ".join(
        "{}-{}".format(v.upper(), SPLIT_LABEL[s]) for v in VERSIONS for s in SPLITS
    ) + " |"
    sep = "| --- | " + " | ".join("---:" for _ in range(len(VERSIONS) * len(SPLITS))) + " |"
    lines.append(header)
    lines.append(sep)
    all_rows = METRICS + [(name, needle, None) for name, needle in EXTRA_METRICS]
    for name, needle, _is_pct in all_rows:
        row = [name]
        for v in VERSIONS:
            for s in SPLITS:
                row.append(pick(grid[v][s]["raw"], needle))
        lines.append("| " + " | ".join(row) + " |")
    lines.append("")
    lines.append("| 评测案例总数 | " + " | ".join(
        str(grid[v][s]["total"]) for v in VERSIONS for s in SPLITS
    ) + " |")
    lines.append("")

    # V3 dev vs holdout
    lines.append("## 二、V3：dev vs 独立盲测集（holdout_test）差异检查")
    lines.append("")
    lines.append("| 指标 | V3 dev | V3 holdout_test | 差异判定 |")
    lines.append("| --- | ---: | ---: | --- |")
    dev = grid["v3"]["dev"]["raw"]
    hol = grid["v3"]["holdout"]["raw"]
    checks = []
    for name, needle, is_pct in METRICS:
        a, b = pick(dev, needle), pick(hol, needle)
        note = ""
        if needle == "FPR":
            note = "误报（>0 即异常）" if b not in ("N/A", "0", "0.0", "0.0%") else "无新增误报"
        elif needle == "Recall":
            note = "漏检（<100%）" if b not in ("N/A",) and parse_value(b) is not None and parse_value(b) < 100 else "召回保持"
        elif "弃权" in needle:
            note = "出现弃权" if b not in ("N/A", "0", "0.0", "0.0%") else "无弃权"
        elif "诊断" in needle:
            note = "诊断下降" if (parse_value(b) is not None and parse_value(a) is not None and parse_value(b) < parse_value(a)) else "持平/提升"
        elif "Evidence" in needle:
            note = "证据下降" if (parse_value(b) is not None and parse_value(a) is not None and parse_value(b) < parse_value(a)) else "持平/提升"
        elif "处置" in needle:
            note = "处置分下降" if (parse_value(b) is not None and parse_value(a) is not None and parse_value(b) < parse_value(a)) else "持平"
        checks.append((name, a, b, note))
        lines.append("| {} | {} | {} | {} |".format(name, a, b, note))
    forged = pick(hol, "伪造/无效证据")
    bad_advice = pick(hol, "只读错误处置建议数")
    lines.append("")
    lines.append("- **伪造证据检查**（holdout）：伪造/无效证据计数 = {}；{}".format(forged, "未发现伪造证据 ✅" if forged in ("0", "0.0") else "存在伪造证据 ⚠️"))
    lines.append("- holdout 中有 {} 个正常案例收到错误处置建议。".format(bad_advice))
    lines.append("- **过拟合检查**：逐项对比上表「差异判定」；若 holdout 多项显著低于 dev 则提示泛化风险。")
    lines.append("")

    # mermaid 图：dev 分集 V1→V2→V3（三者均有数据的唯一可比集）
    lines.append("## 三、dev 分集 V1 → V2 → V3 演进（mermaid，GitHub 可渲染）")
    lines.append("")
    lines.append("```mermaid")
    lines.append("xychart-beta")
    lines.append('    title "dev 分集：V1 → V2 → V3 关键指标演进（处置正确率按 0~1 映射到 0~100 显示）"')
    labels = [m[0].split(" ")[0] for m in METRICS]  # Recall/FPR/弃权率/诊断准确率/证据支持率/处置正确率
    lines.append('    x-axis [{}]'.format(", ".join('"{}"'.format(l) for l in labels)))
    lines.append("    y-axis \"指标值（%）\" 0 --> 100")
    for v in VERSIONS:
        vals = []
        for name, needle, is_pct in METRICS:
            raw = pick(grid[v]["dev"]["raw"], needle)
            num = parse_value(raw)
            if num is None:
                vals.append("0")  # dev 三者均有数据，不会出现 N/A；留 0 仅为语法完整
            elif is_pct:
                vals.append(str(num))
            else:
                vals.append(str(num * 100.0))
        lines.append('    bar "{}" [{}]'.format(v.upper(), ", ".join(vals)))
    lines.append("```")
    lines.append("")
    lines.append("> 注：dev 分集 V1 为 10 个配对案例（11、12 未提交），V2/V3 均为 12 个配对案例；V2 全量（20 案）与 V3 本地回放在全部聚合指标上逐项持平，V2→V3 的增量体现在 case_rev 可追溯性与平台结构化校验，而非本地回放分数。")
    lines.append("")

    # 弃权口径对照：同一份报告内的两种口径并列，避免"弃权多 → 指标虚高"
    lines.append("## 四、弃权口径对照（单列 vs 记漏报，防止 100% 假象）")
    lines.append("")
    lines.append("| 版本-分集 | Recall（弃权单列） | Recall（弃权记漏报） | 四项诊断（单列） | 四项诊断（弃权记错） | 攻击判定（弃权记错） | 弃权率 |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for v in VERSIONS:
        for s in SPLITS:
            raw = grid[v][s]["raw"]
            lines.append("| {}-{} | {} | {} | {} | {} | {} | {} |".format(
                v.upper(), SPLIT_LABEL[s],
                pick(raw, "Recall"),
                pick(raw, "弃权记漏报"),
                pick(raw, "诊断准确率（判定"),
                pick(raw, "全样本四项诊断准确率"),
                pick(raw, "全样本攻击判定准确率"),
                pick(raw, "弃权率"),
            ))
    lines.append("")
    lines.append("> 「弃权单列」把弃权从混淆矩阵剔除，弃权多时 Recall / 诊断准确率会虚高；"
                 "「弃权记漏报」把恶意弃权按漏报计、「弃权记错」把任何弃权按诊断未通过计。"
                 "答辩引用任何 Recall / 诊断准确率时，必须同时给出对应保守口径与弃权率。")
    lines.append("")

    # 平台 V3 终版：真实平台链路，30 案全量；与上面本地回放分开列，禁止混算
    lines.append("## 五、恒脑平台 V3 终版（画布版本 5，全量 30 案）补充核验")
    lines.append("")
    lines.append("> 来源：`data/agent_traces/v3/platform/2026-12-09/week5-final/`（13～30 首批 + 01～12 补跑）；"
                 "报告：`docs/iterations/w5_reports/v3_platform_v5_*.md`，全部由 `eval_runner.py` 对真实平台输出算分。")
    lines.append("> 与第一～四节**不可直接横比**：平台覆盖 30 案（dev 22 / holdout 8），本地回放为 20 案（dev 12 / holdout 8），"
                 "运行来源、检索后端与样本量均不同，答辩引用须标注来源。")
    lines.append("")
    lines.append("| 指标 | " + " | ".join("{}（{} 案）".format(label, platform[key]["total"]) for key, _n, label in PLATFORM_FILES) + " |")
    lines.append("| --- | " + " | ".join("---:" for _ in PLATFORM_FILES) + " |")
    for name, needle in (
        ("攻击检出率 Recall（弃权单列）", "Recall"),
        ("恶意场景全口径召回（弃权记漏报）", "弃权记漏报"),
        ("正常业务误报率 FPR", "FPR"),
        ("弃权率", "弃权率"),
        ("恶意场景弃权数", "abstain_but_should_detect"),
        ("诊断准确率（四项全对，弃权单列）", "诊断准确率（判定"),
        *STRICT_METRICS,
        ("风险等级一致率", "风险等级一致率"),
        ("证据支持率 Evidence Recall", "Evidence Recall"),
        ("伪造/无效证据计数", "伪造/无效证据"),
        ("非法输出计数", "非法输出"),
        ("处置正确率", "处置正确率"),
        *RESPONSE_METRICS,
        ("审批合规率", "审批合规率"),
    ):
        lines.append("| {} | {} |".format(
            name, " | ".join(_plat_cell(platform[key]["raw"], needle) for key, _n, _l in PLATFORM_FILES)))
    lines.append("")
    lines.append("- 平台批次为**只读评估**。错误处置建议按正常案例统计，不能据此认定已执行封禁。")
    lines.append("- 攻击判定只看恶意或正常。四项诊断还要求攻击源 IP、受害资产和攻击类型均正确。两项全样本指标均将弃权记错。")
    lines.append("")
    lines.append("答辩可直接截图的高清版本见同目录 `evolution_three_rounds.html`（内联 SVG，无外部依赖）。")
    lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# HTML（内联 SVG）
# --------------------------------------------------------------------------
def _svg_bar_chart(title: str, groups: List[str], series: List[tuple], width: int = 880, height: int = 380) -> str:
    """series: [(name, color, [float|None,...])]; None 不画柱并在该组下方标 N/A。"""
    pad_l, pad_r, pad_t, pad_b = 60, 20, 44, 70
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b
    n_groups = len(groups)
    n_series = len(series)
    group_w = plot_w / n_groups
    bar_w = min(26, group_w / (n_series + 1))
    svg = ['<svg viewBox="0 0 {} {}" width="{}" height="{}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="{}">'.format(width, height, width, height, title)]
    svg.append('<rect x="0" y="0" width="{}" height="{}" fill="white"/>'.format(width, height))
    svg.append('<text x="{}" y="26" font-size="16" font-family="Segoe UI, sans-serif" font-weight="bold" text-anchor="middle">{}</text>'.format(width // 2, title))
    # y grid 0..100
    for tick in (0, 25, 50, 75, 100):
        y = pad_t + plot_h - (tick / 100.0) * plot_h
        svg.append('<line x1="{}" y1="{:.1f}" x2="{}" y2="{:.1f}" stroke="#ddd"/>'.format(pad_l, y, pad_l + plot_w, y))
        svg.append('<text x="{}" y="{:.1f}" font-size="11" fill="#666" text-anchor="end" dominant-baseline="middle">{}</text>'.format(pad_l - 6, y, tick))
    # bars
    for gi, g in enumerate(groups):
        cx = pad_l + group_w * gi + group_w / 2
        for si, (name, color, vals) in enumerate(series):
            val = vals[gi] if gi < len(vals) else None
            if val is None:
                continue
            h = (val / 100.0) * plot_h
            x = cx - bar_w * n_series / 2 + si * bar_w
            y = pad_t + plot_h - h
            svg.append('<rect x="{:.1f}" y="{:.1f}" width="{:.1f}" height="{:.1f}" fill="{}" data-series="{}" data-group="{}" data-value="{:.2f}"><title>{} / {} = {:.1f}</title></rect>'.format(
                x, y, bar_w - 2, h, color, name, g, val, name, g, val))
            if val > 0:
                svg.append('<text x="{:.1f}" y="{:.1f}" font-size="9" fill="#333" text-anchor="middle">{:.0f}</text>'.format(x + (bar_w - 2) / 2, y - 2, val))
        # x label
        svg.append('<text x="{:.1f}" y="{}" font-size="11" fill="#333" text-anchor="middle">{}</text>'.format(cx, pad_t + plot_h + 18, g))
    # legend
    lx = pad_l
    ly = height - 22
    for name, color, _ in series:
        svg.append('<rect x="{}" y="{}" width="12" height="12" fill="{}"/>'.format(lx, ly - 10, color))
        svg.append('<text x="{}" y="{}" font-size="11" fill="#333" dominant-baseline="middle">{}</text>'.format(lx + 16, ly - 4, name))
        lx += 70
    svg.append("</svg>")
    return "".join(svg)


def build_html(grid: Dict[str, Dict[str, Dict[str, object]]],
               platform: Dict[str, Dict[str, object]]) -> str:
    groups = [m[0].split(" ")[0] for m in METRICS]

    def series_for(v):
        vals = []
        for name, needle, is_pct in METRICS:
            num = parse_value(pick(grid[v]["dev"]["raw"], needle))
            vals.append(None if num is None else (num if is_pct else num * 100.0))
        return (v.upper(), {"v1": "#9ca3af", "v2": "#60a5fa", "v3": "#10b981"}[v], vals)

    chart1 = _svg_bar_chart("dev 分集：V1 → V2 → V3 关键指标演进", groups, [series_for("v1"), series_for("v2"), series_for("v3")])

    # 图2：V3 dev vs holdout
    def v3_series(split):
        vals = []
        for name, needle, is_pct in METRICS:
            num = parse_value(pick(grid["v3"][split]["raw"], needle))
            vals.append(None if num is None else (num if is_pct else num * 100.0))
        return (SPLIT_LABEL[split], "#10b981" if split == "dev" else "#f59e0b", vals)

    chart2 = _svg_bar_chart("V3：dev vs 独立盲测集 holdout_test", groups, [v3_series("dev"), v3_series("holdout")])

    # 图3：弃权口径对照（同一份报告的单列口径 vs 保守口径）
    dual_groups = ["Recall(单列)", "Recall(记漏报)", "四项诊断(单列)", "四项诊断(记错)", "攻击判定(记错)"]
    dual_needles = ["Recall", "弃权记漏报", "诊断准确率（判定", "全样本四项诊断准确率", "全样本攻击判定准确率"]

    def dual_series(split):
        vals = []
        for needle in dual_needles:
            num = parse_value(pick(grid["v3"][split]["raw"], needle))
            vals.append(num)
        return (SPLIT_LABEL[split], {"dev": "#10b981", "holdout": "#f59e0b", "all": "#6366f1"}[split], vals)

    chart3 = _svg_bar_chart(
        "V3：弃权单列口径 vs 弃权记漏报/记错口径（同一报告，防止 100% 假象）",
        dual_groups,
        [dual_series("dev"), dual_series("holdout"), dual_series("all")],
    )

    # 图4：平台 V3 终版（画布版本 5）30 案，dev vs holdout vs 全量
    plat_groups = ["Recall(单列)", "Recall(保守)", "FPR", "弃权率", *dual_groups[2:], "证据召回"]
    plat_needles = ["Recall", "弃权记漏报", "FPR", "弃权率", *dual_needles[2:], "Evidence Recall"]

    def plat_series(entry):
        key, _name, label = entry
        raw = platform[key]["raw"]
        vals = [parse_value(pick(raw, needle)) for needle in plat_needles]
        color = {"all30": "#6366f1", "dev": "#10b981", "holdout": "#f59e0b", "batch18": "#9ca3af"}[key]
        return (label, color, vals)

    chart4 = _svg_bar_chart(
        "恒脑平台 V3 终版（画布版本 5）：30 案 / dev 22 / holdout 8 对比",
        plat_groups,
        [plat_series(e) for e in PLATFORM_FILES],
        width=1100,
    )

    # 数据表
    rows_html = []
    rows_html.append("<tr><th>指标</th>" + "".join("<th>{}-{}</th>".format(v.upper(), SPLIT_LABEL[s]) for v in VERSIONS for s in SPLITS) + "</tr>")
    for name, needle, _ in METRICS + [(n, k, None) for n, k in EXTRA_METRICS]:
        cells = "".join("<td>{}</td>".format(pick(grid[v][s]["raw"], needle)) for v in VERSIONS for s in SPLITS)
        rows_html.append("<tr><td>{}</td>{}</tr>".format(name, cells))

    # 平台 V3 终版数据表
    plat_rows = []
    plat_rows.append("<tr><th>指标</th>" + "".join(
        "<th>{}（{}）</th>".format(label, platform[key]["total"]) for key, _n, label in PLATFORM_FILES) + "</tr>")
    for name, needle in (
        ("攻击检出率 Recall（弃权单列）", "Recall"),
        ("恶意场景全口径召回（弃权记漏报）", "弃权记漏报"),
        ("正常业务误报率 FPR", "FPR"),
        ("弃权率", "弃权率"),
        ("诊断准确率（四项全对，弃权单列）", "诊断准确率（判定"),
        *STRICT_METRICS,
        ("证据支持率 Evidence Recall", "Evidence Recall"),
        ("处置正确率", "处置正确率"),
        *RESPONSE_METRICS,
        ("审批合规率", "审批合规率"),
    ):
        plat_rows.append("<tr><td>{}</td>{}</tr>".format(
            name, "".join("<td>{}</td>".format(_plat_cell(platform[key]["raw"], needle)) for key, _n, _l in PLATFORM_FILES)))

    html = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>V1→V2→V3 三轮演进</title>
<style>
body{font-family:"Segoe UI",Microsoft YaHei,sans-serif;margin:24px;color:#111}
h1{font-size:20px} h2{font-size:16px;margin-top:24px}
table{border-collapse:collapse;margin-top:8px;font-size:12px}
th,td{border:1px solid #ccc;padding:4px 8px;text-align:right}
th:first-child,td:first-child{text-align:left}
.note{color:#555;font-size:12px}
svg{border:1px solid #eee;margin-top:8px}
</style></head><body>
<h1>V1 → V2 → V3 三轮演进取值汇总（数据全部来自 eval_runner 真实报告）</h1>
<p class="note">无配对样本或指标分母为零时显示 N/A。无执行台账时，模拟误封数也显示 N/A。只读建议无法证明已执行封禁。</p>
<h2>全指标 × 版本 × 分集</h2>
<table>{table}</table>
<h2>图表 1：dev 分集 V1→V2→V3</h2>
{chart1}
<h2>图表 2：V3 dev vs 独立盲测集 holdout_test</h2>
{chart2}
<h2>图表 3：弃权单列口径 vs 弃权记漏报/记错口径（V3）</h2>
{chart3}
<p class="note">处置正确率为 0~1 分值，图中按 ×100 映射到 0~100 轴展示；原始分值见上表。</p>
<p class="note">攻击判定只看恶意或正常。四项诊断还要求攻击源 IP、受害资产和攻击类型均正确。单列时剔除弃权，记错时以全部配对样本为分母。</p>
<h2>恒脑平台 V3 终版（画布版本 5，全量 30 案）补充核验</h2>
<p class="note">来源 data/agent_traces/v3/platform/2026-12-09/week5-final/；与本地回放不可直接横比（平台 30 案 / 本地 20 案，运行来源不同）。平台为只读评估，回执 executed=false，处置正确率反映建议动作是否符合真值。</p>
<table>{plat_table}</table>
<h2>图表 4：平台 V3 终版 30 案 vs dev vs holdout</h2>
{chart4}
</body></html>
"""
    # 用 replace 注入占位符，避免 CSS 中的 {} 被 str.format 误解析
    return (
        html.replace("{table}", "\n".join(rows_html))
        .replace("{chart1}", chart1)
        .replace("{chart2}", chart2)
        .replace("{chart3}", chart3)
        .replace("{plat_table}", "\n".join(plat_rows))
        .replace("{chart4}", chart4)
    )


def main() -> int:
    grid = load_grid()
    platform = load_platform()
    OUT_MD.write_text(build_markdown(grid, platform), encoding="utf-8")
    OUT_HTML.write_text(build_html(grid, platform), encoding="utf-8")
    print("[已保存] {}".format(OUT_MD))
    print("[已保存] {}".format(OUT_HTML))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
