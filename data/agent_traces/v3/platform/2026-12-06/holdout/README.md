# 恒脑 V3 独立盲测首跑

2026-12-06 在恒脑 V3 只读工作流上顺序执行 CASE-13～20。平台在批次前后均显示当前历史版本 **1**、保存时间 **2026-12-06 01:38:30**。提交参数仅包含案例编号、轨迹编号和 UTC 绝对时间窗。每案仅提交一次，批次中未调整工作流、提示词或输入条件。

NAS 的 8 个绝对时间窗共核对到 142 行 ClickHouse 日志。6 个有效报告通过本地 `AgentResults` 契约验证，60 条引用全部与同案、同窗的仓库日志索引匹配。平台仅提供节点状态与最终报告，逐条 MCP 回执未提供。归档中的自由文本省略了原始载荷和命令细节。

[批次记录](RUN.json) · [Issue #47](https://github.com/lizhikeer/hengnao-autonomous-agent/issues/47) · [已合并的开发集 PR #56](https://github.com/lizhikeer/hengnao-autonomous-agent/pull/56)

| 案例 | 平台状态 | 分类、风险、建议或错误 | 引用数 |
| --- | --- | --- | ---: |
| CASE-13 [轨迹](CHAIN-CASE-13.trace.json) | 失败 | 自规划输出无法解析为唯一、完整的 11 字段结果 | — |
| CASE-14 [轨迹](CHAIN-CASE-14.trace.json) · [结果](CHAIN-CASE-14.json) | 成功 | `Malicious_Upload` · `HIGH` · `block_ip` | 12 |
| CASE-15 [轨迹](CHAIN-CASE-15.trace.json) · [结果](CHAIN-CASE-15.json) | 成功 | `C2_Exfiltration` · `HIGH` · `block_ip_short_term` | 17 |
| CASE-16 [轨迹](CHAIN-CASE-16.trace.json) · [结果](CHAIN-CASE-16.json) | 成功 | `SQL_Injection_After_Scan` · `HIGH` · `block_ip_short_term` | 8 |
| CASE-17 [轨迹](CHAIN-CASE-17.trace.json) · [结果](CHAIN-CASE-17.json) | 成功 | `Malicious_Upload_After_Scan` · `CRITICAL` · `block_ip` | 14 |
| CASE-18 [轨迹](CHAIN-CASE-18.trace.json) | 失败 | `attacker_ip` 为空，服务端拒绝结果 | — |
| CASE-19 [轨迹](CHAIN-CASE-19.trace.json) · [结果](CHAIN-CASE-19.json) | 成功 | `SQL_Injection` · `HIGH` · `block_ip` | 4 |
| CASE-20 [轨迹](CHAIN-CASE-20.trace.json) · [结果](CHAIN-CASE-20.json) | 成功 | `SQL_Injection_After_Scan` · `HIGH` · `block_ip` | 5 |

## 验收状态

8 案均已执行，6 案生成有效报告。CASE-13、18 的失败作为首跑结果保留。评分脚本本地核对了 6 份报告，两案因无输出未配对。CASE-19、20 均被评分脚本识别为误报，平台报告建议封禁。工作流只读，未提交处置。

#47 还需解决两类输出契约失败、复核误报，再完成平台校验和正式算分归档。后续复验需采用独立批次，以上记录保留作为首跑基线。
