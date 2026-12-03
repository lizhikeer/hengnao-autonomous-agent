# 恒脑 V3 结构化修订开发回归

从原 V3 版本 7 复制私有草稿。新草稿三案统一使用历史版本 **3**，三案结束后仍显示该版本为当前版本。自规划结果直接进入代码核验节点，解析 11 个报告字段，保留原阶段顺序并去除相邻重复阶段。摘要中遗漏的证据编号须经同案 UTC 绝对窗口查库确认，再提交 `verify_results`。

恒脑修订草稿（私有） · [工作流快照](WORKFLOW_SNAPSHOT.json) · [原版本 7 归档](../version-7/SUMMARY.md)

| 案例 | UTC 窗口 | 引用日志 | 标准证据 | 平台结果 |
| --- | --- | ---: | ---: | --- |
| CASE-11 [结果](CHAIN-CASE-11.json) · [轨迹](CHAIN-CASE-11.trace.json) | 11-17 18:00 至 11-18 00:15 | 16 | 6/6 | `Brute_Force`，`HIGH`，短时封禁建议。 |
| CASE-12 [结果](CHAIN-CASE-12.json) · [轨迹](CHAIN-CASE-12.trace.json) | 11-17 09:00 至 09:30 | 9 | 4/4 | `SQL_Injection_After_Scan`，`HIGH`。查库对照显示 09:00:35 扫描早于 09:01:40 注入。建议为 `block_ip_short_term`，真值为 `block_ip`。 |
| CASE-06 [结果](CHAIN-CASE-06.json) · [轨迹](CHAIN-CASE-06.trace.json) | 11-04 02:10 至 02:35 | 12 | 5/5 | 单一 `Brute_Force`，`HIGH`，维护窗口内按 `never_exempt` 保留告警。旧版漏引的 `LOG-20261104-0615` 本轮自规划已列出，核验与报告均保留。 |

三案各 6 个节点均成功。37 条引用全部与已归档的独立 ClickHouse 同案、同时间窗索引匹配。CASE-06 的核验节点另外补入摘要引用的 `LOG-20261104-0601` 和 `LOG-20261104-0616`。项目分类使用 `Brute_Force`，与 CASE-06 真值的原始细分标签 `SSH_Brute_Force_Then_Compromise` 有字面差异，报告仍保留其成功登录和后续会话证据。

轨迹保留可见节点状态、证据核验结果和独立查库对照。平台试跑界面未提供逐条 MCP 回执。CASE-12 的摘要载荷已脱敏。所有处置字段仅供报告。

## 正式冻结条件

开发回归结束后，公开检索入口仍返回 `lexical_fallback`，并召回仓库审计中标为 `pending` 的同版条目，响应未提供快照 ID。正式冻结待 #46 提供已审核版本的线上发布记录、快照 ID 或清单 SHA-256，以及恒脑应绑定的入口。CASE-13～20 暂停。 [线上核对](KNOWLEDGE_CHECK.json) · [Issue #46](https://github.com/lizhikeer/hengnao-autonomous-agent/issues/46) · [Issue #47](https://github.com/lizhikeer/hengnao-autonomous-agent/issues/47)
