# V3 平台实跑轨迹：归档约定与当前状态

> 数据源：`data/agent_traces/v3/platform/`，全部为恒脑平台真实运行输出，脚本不生成、不改写调查结论。
> 口径已与 `@chensz-u` 确认（PR #70，提交 `423d397`）：30 案齐、分两批标注、旧版 7 不计入、命名统一。

## 一、目录结构

```
data/agent_traces/v3/platform/
├── 2026-11-29/           # 早期批次（版本 7）：历史留档，不计入最终得分
├── 2026-12-03/
├── 2026-12-06/
│   ├── week5-draft/      # 冒烟批次（CASE-03），不计分
│   ├── holdout/          # 13~20 首轮
│   └── holdout-followup/ # 13/18/19/20 重跑
└── 2026-12-09/
    └── week5-final/      # ★ 最终归档批：30 案全覆盖
```

最终批每个场景两份文件，缺一不可：

| 文件 | 内容 |
| --- | --- |
| `CHAIN-CASE-XX.json` | 平台判定结果，11 字段契约 |
| `CHAIN-CASE-XX.trace.json` | 逐节点轨迹：步骤状态、证据编号、UTC 窗口、耗时、只读回执 |

## 二、两批口径（最重要）

`week5-final` 内按场景编号分两批，**只在这两批内取数**：

| 分组 | 场景 | 版本 | 来源 |
| :-: | :--- | :--- | :--- |
| 同画布补跑批 | **01~12** | 重开画布后的**版本 1** | 历史面板显示为版本 1，属同画布补跑 |
| 冻结批 | **13~30** | **版本 5** | Week5 冻结画布，与 holdout 真值配套 |

- **旧版 7 不计入**：`2026-11-29/` 等早期目录（含其 `version-7`、`structured-revision` 变体）只作历史留档；
- 两批在 README、SUMMARY、核验报告里**分列呈现**，不合并成一个数字对外；
- `holdout` 首轮里 13、18 为 `status: "failed"`，19、20 判成恶意（误报），**一律以 `holdout-followup` / `week5-final` 为准**。

## 三、命名与不计分文件

- 正式产物统一为 `CHAIN-CASE-XX.json` / `CHAIN-CASE-XX.trace.json`；
- 以下文件**不计入算分**，仅作过程留痕，脚本读取时需排除：
  `CASE-03.smoke.json`、`CASE-03.smoke.trace.json`、`CASE-21.approval-demo.trace.json`、`NAS-PREFLIGHT.json` 等；
- **03 已正式补跑**：以 `week5-final/CHAIN-CASE-03.json` 为准，冒烟批不再代表 03。

## 四、结果契约（11 字段）

```json
{
  "case_id": "CHAIN-CASE-13",
  "is_malicious": true,
  "attack_type": "SQL_Injection",
  "risk_level": "HIGH",
  "attacker_ip": "203.0.113.45",
  "victim_asset": "web-01",
  "evidence_log_ids": ["LOG-20261118-1301"],
  "attack_chain_summary": "...",
  "recommended_action": "block_ip",
  "requires_human_approval": false,
  "unknown_items": []
}
```

- `risk_level` 只能是 `HIGH` / `MEDIUM` / `LOW`；
- `recommended_action` 只能是 `none` / `rate_limit` / `block_ip_short_term` / `block_ip` / `isolate_account`；
- `attack_type` 须过 `src/ai_engine/attack_types.py::is_valid()`；负样本用 `none`，证据不足用 `insufficient_evidence`；
- `evidence_log_ids` 必须能在对应 `data/full_chain_logs/chain_case_XX_*.json` 里逐条命中。

## 五、轨迹结构差异（消费方注意）

| 版本 | 步骤容器 | 状态字段 | 工具名 |
| --- | --- | --- | --- |
| v1 / v2 回放 | `steps[]` 平铺 | `ok` / `empty` / `error` | `tool` |
| v3 平台导出 | `steps[]`，可能嵌在 `run` / `result` 下层 | `status: "success"` 等 | `node_id` |

核验脚本递归探测 `steps`，两种结构都能读。

## 六、核验

仓库根目录：

```
python _verify_v3.py                              # 用仓库内数据
python _verify_v3.py <另一份 v3 目录>              # 用指定目录（如对比 PR 分支）
```

输出 30 行覆盖矩阵、逐案核验（契约 / 证据真实性 / 判定·风险·动作与真值对照 / 分类合法 / 证据召回 / 轨迹步骤），
以及「同案多批」对照表。取数优先级：`week5-final` > `holdout-followup` > 其他 > `week5-draft` 冒烟。

**当前核验结果（`423d397` 的 week5-final）**：覆盖 **30/30**；11 字段契约、证据真实性、分类合法性 30/30 通过；
与真值对照有差异：判定 5 处（09/10/20/30 判恶意、29 漏判）、处置动作 12 处、风险档位 12 处。
其中风险差异多数源于**口径未对齐**——真值卡用三档（LOW/MEDIUM/HIGH），平台契约已扩为四档（含 CRITICAL），
需先统一档位再谈一致率。逐案明细见同目录 `VERIFICATION.md`。

## 七、变更记录

| 日期 | 变更 |
| --- | --- |
| 2026-12-12 | 按 `@chensz-u` 口径定稿：30 案齐、01~12 补跑批（版本 1）/ 13~30 冻结批（版本 5）、旧版 7 不计、命名统一、冒烟与审批演示不计分 |
