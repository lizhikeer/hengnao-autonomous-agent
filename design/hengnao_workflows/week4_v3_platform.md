# Week 4 恒脑 V3 只读开发草稿

恒脑 V3 私有草稿（私有） · [Issue #47](https://github.com/lizhikeer/hengnao-autonomous-agent/issues/47) · [开发集回归归档](../../data/agent_traces/v3/platform/2026-11-29/SUMMARY.md)

以恒脑 V2 私有草稿为来源创建 V3 副本。工作流使用输入清洗、自规划、结构化输出、证据核验、报告和结束节点。自规划仍绑定 `/investigation/` 的只读工具，核验使用 `/tools/verify_results`。处置字段只用于报告。

| 节点 | V3 配置 |
| --- | --- |
| 自规划 `node1` | 使用 [V3 调查提示词](platform_nodes/v3_investigation_prompt.txt)。首查与补查沿用同案 UTC 绝对窗，核查跨源证据、风险和维护窗口。 |
| 结构化 `node6` | 使用 [V3 格式化提示词](platform_nodes/v3_format_prompt.txt)，保持 11 字段。沿用攻击类型模式和处置枚举；`victim_asset` 约束为 `^[A-Za-z0-9_.:-]+$`，`attack_chain_summary` 要保留上游调查正文。 |
| 核验 `node2` | 沿用 V2 的同案证据核验和空证据弃权。 |
| 报告 `node5` | 沿用 V2 输出映射，报告标题更新为 `SecLog V3 只读调查报告`。 |

开发集回归只使用 CASE-11、12、06。输入 JSON 包含同案的 `case_id`、`trace_id`、`time_start`、`time_end`，日期用 ISO8601 UTC。归档保留平台结果、已读取的节点轨迹和独立证据对照。

## Issue #47 进度

- V2 只读实库基线已归档。V3 开发集三案均已完成平台验证，Web 与主机修订的版本差异已写入轨迹。
- 恒脑历史版本 7 已完成三案同版回归，见 [版本 7 归档](../../data/agent_traces/v3/platform/2026-11-29/version-7/SUMMARY.md)。已查到结构化节点的顺序反转、重复阶段和漏引证据问题。知识快照仍待已审发布与线上绑定核验。
- 结构化修订在独立私有草稿中完成。自规划 `node1` 直接进入 [结构化与核验代码 `node2`](platform_nodes/v3_code_normalize_verify.py)，随后输出报告。修订草稿历史版本 3 已用同一配置试跑 CASE-11、12、06。CASE-12 顺序正确，CASE-06 阶段去重且标准证据完整。CASE-12 的处置建议差异和知识库发布缺口已记录。 [修订版结果与轨迹](../../data/agent_traces/v3/platform/2026-11-29/structured-revision/SUMMARY.md)
- 2026-12-03 复查线上检索，同一开发探针返回 `hybrid`（`degraded=false`）和 8 张卡。接口仍未返回快照 ID 或条目审核状态，已审核快照与恒脑绑定继续待 #46 提供发布记录。
- CASE-13～20 的平台首跑与修订后的定向复验已在下方归档，评测复核仍待完成。

## CASE-12 处置建议复核

CASE-12 的平台归档出现过 `block_ip` 和 `block_ip_short_term`，结构化核验和报告节点均沿用自规划输出的动作。线上资产上下文确认目标为 Web，且该时点不在维护窗口。现有本地调查器回放 CASE-12 得到 `HIGH`、`block_ip`、需审批，CASE-06 主机对照仍为 `block_ip_short_term`、需审批。相关本地测试 23 项通过。

自规划提示词已明确 Web 封禁建议的证据和授权条件，并把是否发生实际泄露留在待核实项。仓库内的历史平台结果仍对应当时使用的草稿版本。

更新提示词后，恒脑历史记录显示当前版本为 2，保存时间为 2026-12-03 23:43:17。两案依次按原 UTC 绝对时间窗复跑，所有节点均成功。CASE-12 保持 `SQL_Injection_After_Scan`、`HIGH`，建议 `block_ip`，覆盖 4/4 标准证据。CASE-06 保持 `Brute_Force`、`HIGH`、`block_ip_short_term` 和 `never_exempt`，覆盖 5/5 标准证据。两案仍要求人工审批，24 条引用与同案同窗的 ClickHouse 独立索引对齐。 [复跑记录](../../data/agent_traces/v3/platform/2026-12-03/response-recommendation-check.json)

正式盲测前仍需 #46 提供线上已审核快照的发布记录，以及恒脑使用该快照的核对信息。

## 平台盲测首跑与复验

CASE-13～20 的 [首跑记录](../../data/agent_traces/v3/platform/2026-12-06/holdout/README.md) 使用同一冻结配置。复验单独使用恒脑历史版本 3，集中处理输出契约和两例误报。 [复验结果与评分](../../data/agent_traces/v3/platform/2026-12-06/holdout-followup/README.md)
