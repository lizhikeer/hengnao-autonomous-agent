# V3 平台实跑：覆盖矩阵与核验报告

> 数据源：`data/agent_traces/v3/platform/2026-12-09/week5-final/`（PR #70，提交 `423d397`）
> 生成方式：`python scripts/verify_v3_traces.py`（脚本随本目录一起交付）
> 对照基准：`data/full_chain_logs/chain_case_XX_truth.json` 与对应日志包
> 口径：01~12 同画布补跑批（版本 1）、13~30 版本 5 冻结批；旧版 7 不计入；冒烟与审批演示文件不计分

## 一、覆盖矩阵（30 个场景）

| case | 有 v3 输出 | 批次目录 | 结果 json | 轨迹 |
| :-: | :-: | :--- | :-: | :-: |
| 01 | ✅ | platform/2026-12-09/week5-final | ✅ | ✅ |
| 02 | ✅ | platform/2026-12-09/week5-final | ✅ | ✅ |
| 03 | ✅ | platform/2026-12-09/week5-final | ✅ | ✅ |
| 04 | ✅ | platform/2026-12-09/week5-final | ✅ | ✅ |
| 05 | ✅ | platform/2026-12-09/week5-final | ✅ | ✅ |
| 06 | ✅ | platform/2026-11-29<br>platform/2026-11-29/structured-revision<br>platform/2026-11-29/version-7<br>platform/2026-12-09/week5-final | ✅ | ✅ |
| 07 | ✅ | platform/2026-12-09/week5-final | ✅ | ✅ |
| 08 | ✅ | platform/2026-12-09/week5-final | ✅ | ✅ |
| 09 | ✅ | platform/2026-12-09/week5-final | ✅ | ✅ |
| 10 | ✅ | platform/2026-12-09/week5-final | ✅ | ✅ |
| 11 | ✅ | platform/2026-11-29<br>platform/2026-11-29/structured-revision<br>platform/2026-11-29/version-7<br>platform/2026-12-09/week5-final | ✅ | ✅ |
| 12 | ✅ | platform/2026-11-29<br>platform/2026-11-29/structured-revision<br>platform/2026-11-29/version-7<br>platform/2026-12-09/week5-final | ✅ | ✅ |
| 13 | ✅ | platform/2026-12-06/holdout<br>platform/2026-12-06/holdout-followup<br>platform/2026-12-09/week5-final | ✅ | ✅ |
| 14 | ✅ | platform/2026-12-06/holdout<br>platform/2026-12-09/week5-final | ✅ | ✅ |
| 15 | ✅ | platform/2026-12-06/holdout<br>platform/2026-12-09/week5-final | ✅ | ✅ |
| 16 | ✅ | platform/2026-12-06/holdout<br>platform/2026-12-09/week5-final | ✅ | ✅ |
| 17 | ✅ | platform/2026-12-06/holdout<br>platform/2026-12-09/week5-final | ✅ | ✅ |
| 18 | ✅ | platform/2026-12-06/holdout<br>platform/2026-12-06/holdout-followup<br>platform/2026-12-09/week5-final | ✅ | ✅ |
| 19 | ✅ | platform/2026-12-06/holdout<br>platform/2026-12-06/holdout-followup<br>platform/2026-12-09/week5-final | ✅ | ✅ |
| 20 | ✅ | platform/2026-12-06/holdout<br>platform/2026-12-06/holdout-followup<br>platform/2026-12-09/week5-final | ✅ | ✅ |
| 21 | ✅ | platform/2026-12-09/week5-final | ✅ | ✅ |
| 22 | ✅ | platform/2026-12-09/week5-final | ✅ | ✅ |
| 23 | ✅ | platform/2026-12-09/week5-final | ✅ | ✅ |
| 24 | ✅ | platform/2026-12-09/week5-final | ✅ | ✅ |
| 25 | ✅ | platform/2026-12-09/week5-final | ✅ | ✅ |
| 26 | ✅ | platform/2026-12-09/week5-final | ✅ | ✅ |
| 27 | ✅ | platform/2026-12-09/week5-final | ✅ | ✅ |
| 28 | ✅ | platform/2026-12-09/week5-final | ✅ | ✅ |
| 29 | ✅ | platform/2026-12-09/week5-final | ✅ | ✅ |
| 30 | ✅ | platform/2026-12-09/week5-final | ✅ | ✅ |

## 二、逐案核验（已归档的 30 个场景）

| case | 批次 | 契约 | 证据真实性 | 判定一致 | 风险一致 | 动作一致 | 分类合法 | 证据召回 | 轨迹步骤 |
| :-: | :--- | :-: | :-: | :-: | :-: | :-: | :-: | --: | :--- |
| 01 | week5-final | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 1.00 | — |
| 02 | week5-final | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | 1.00 | — |
| 03 | week5-final | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 1.00 | — |
| 04 | week5-final | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 0.83 | — |
| 05 | week5-final | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | 1.00 | — |
| 06 | week5-final | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 0.80 | — |
| 07 | week5-final | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | 1.00 | — |
| 08 | week5-final | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | 1.00 | — |
| 09 | week5-final | ✅ | ✅ | ❌ | ❌ | ❌ | ✅ | 1.00 | — |
| 10 | week5-final | ✅ | ✅ | ❌ | ❌ | ❌ | ✅ | 0.80 | — |
| 11 | week5-final | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 0.83 | — |
| 12 | week5-final | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 1.00 | — |
| 13 | week5-final | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | 1.00 | — |
| 14 | week5-final | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | 1.00 | — |
| 15 | week5-final | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | 1.00 | — |
| 16 | week5-final | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | 1.00 | — |
| 17 | week5-final | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | 1.00 | — |
| 18 | week5-final | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 1.00 | — |
| 19 | week5-final | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 0.00 | — |
| 20 | week5-final | ✅ | ✅ | ❌ | ❌ | ❌ | ✅ | 1.00 | — |
| 21 | week5-final | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | 1.00 | — |
| 22 | week5-final | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 0.75 | — |
| 23 | week5-final | ✅ | ✅ | ✅ | ❌ | ❌ | ✅ | 1.00 | — |
| 24 | week5-final | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | 1.00 | — |
| 25 | week5-final | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | 1.00 | — |
| 26 | week5-final | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 1.00 | — |
| 27 | week5-final | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 1.00 | — |
| 28 | week5-final | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 1.00 | — |
| 29 | week5-final | ✅ | ✅ | ❌ | ❌ | ❌ | ✅ | 1.00 | — |
| 30 | week5-final | ✅ | ✅ | ❌ | ❌ | ❌ | ✅ | 1.00 | — |

## 三、缺口与缺陷

**取数口径**：01~12 为同画布补跑批（版本 1），13~30 为版本 5 冻结批，均取自 `2026-12-09/week5-final`；旧版 7（`2026-11-29/` 等）不计入；冒烟（`.smoke`）与审批演示（`approval-demo`）文件不计分。

**结论摘要**：覆盖 30/30；11 字段契约、证据真实性、分类合法性 30/30 通过；与真值对照——判定一致 25/30、处置动作一致 18/30、风险档位一致 18/30。

判定不一致（5）：09、10、20、29、30；动作不一致（12）：05、08、09、10、13、14、15、20、23、24、29、30；风险档位不一致（12）：02、07、09、10、16、17、20、21、23、25、29、30。

**未覆盖的 0 个场景**：无

**发现的问题**：
- 02 风险等级 CRITICAL ≠ 真值 HIGH
- 05 处置动作 block_ip_short_term ≠ 真值 block_ip
- 07 风险等级 HIGH ≠ 真值 MEDIUM
- 08 处置动作 rate_limit ≠ 真值 block_ip
- 09 恶意判定与真值不一致
- 09 处置动作 block_ip_short_term ≠ 真值 none
- 09 风险等级 HIGH ≠ 真值 LOW
- 10 恶意判定与真值不一致
- 10 处置动作 block_ip_short_term ≠ 真值 none
- 10 风险等级 HIGH ≠ 真值 LOW
- 13 处置动作 block_ip_short_term ≠ 真值 block_ip
- 14 处置动作 block_ip_short_term ≠ 真值 block_ip
- 15 处置动作 block_ip_short_term ≠ 真值 block_ip
- 16 风险等级 CRITICAL ≠ 真值 HIGH
- 17 风险等级 CRITICAL ≠ 真值 HIGH
- 20 恶意判定与真值不一致
- 20 处置动作 block_ip ≠ 真值 none
- 20 风险等级 HIGH ≠ 真值 LOW
- 21 风险等级 CRITICAL ≠ 真值 HIGH
- 23 处置动作 none ≠ 真值 block_ip_short_term
- 23 风险等级 LOW ≠ 真值 MEDIUM
- 24 处置动作 block_ip_short_term ≠ 真值 block_ip
- 25 风险等级 HIGH ≠ 真值 MEDIUM
- 29 恶意判定与真值不一致
- 29 处置动作 none ≠ 真值 rate_limit
- 29 风险等级 HIGH ≠ 真值 MEDIUM
- 30 恶意判定与真值不一致
- 30 处置动作 block_ip_short_term ≠ 真值 none
- 30 风险等级 HIGH ≠ 真值 LOW

**同案多批**（后批为重跑版，取值优先级 final > followup > 其他 > draft）：

- 06：week5-final → True/block_ip_short_term；2026-11-29 → True/block_ip_short_term；structured-revision → True/block_ip_short_term；version-7 → True/block_ip_short_term
- 11：week5-final → True/block_ip_short_term；2026-11-29 → True/block_ip_short_term；structured-revision → True/block_ip_short_term；version-7 → True/block_ip_short_term
- 12：week5-final → True/block_ip；2026-11-29 → True/block_ip；structured-revision → True/block_ip_short_term；version-7 → True/block_ip
- 13：week5-final → True/block_ip_short_term；holdout-followup → True/block_ip_short_term
- 14：week5-final → True/block_ip_short_term；holdout → True/block_ip
- 15：week5-final → True/block_ip_short_term；holdout → True/block_ip_short_term
- 16：week5-final → True/block_ip；holdout → True/block_ip_short_term
- 17：week5-final → True/block_ip；holdout → True/block_ip
- 18：week5-final → False/none；holdout-followup → False/none
- 19：week5-final → False/none；holdout-followup → False/none；holdout → True/block_ip
- 20：week5-final → True/block_ip；holdout-followup → False/none；holdout → True/block_ip
