# 恒脑 V3 版本 7 同版开发回归

恒脑历史记录在三次试跑前后均显示 **版本 7**，保存时间显示为 2026-11-29 06:30:23。以同一私有草稿依次运行 CASE-11、12、06，三案使用 UTC 绝对窗。工作流快照保存了模型、工具绑定、提示词与结构化 Schema 的哈希。

恒脑 V3 草稿（私有） · [工作流快照](WORKFLOW_SNAPSHOT.json) · [知识核对](KNOWLEDGE_AUDIT.json) · [Issue #47](https://github.com/lizhikeer/hengnao-autonomous-agent/issues/47)

| 案例 | UTC 窗口 | ClickHouse 日志 | 引用／标准证据 | 平台结果 |
| --- | --- | ---: | --- | --- |
| [CASE-11](CHAIN-CASE-11.trace.json) | 11-17 18:00–11-18 00:15 | 20 | 16 条／6/6 | `Brute_Force`、`HIGH`、`block_ip_short_term`，与真值一致。 |
| [CASE-12](CHAIN-CASE-12.trace.json) | 11-17 09:00–09:30 | 18 | 11 条／4/4 | 自规划正确输出 `SQL_Injection_After_Scan`，结束节点翻成 `Scan_After_SQL_Injection`。风险与建议正确。独立查库确认 09:00:35 UTC 的侦察早于 09:01:40 UTC 的注入活动。 |
| [CASE-06](CHAIN-CASE-06.trace.json) | 11-04 02:10–02:35 | 21 | 9 条／4/5 | 维护窗口内仍告警，保留 `never_exempt`、`HIGH` 和短时封禁建议。自规划为 `Brute_Force`，结束节点重复为 `Brute_Force_After_Brute_Force`，漏引 `LOG-20261104-0615`。 |

## 已核验和待解决

- 三次运行的 7 个节点均成功，包含证据核验。独立 ClickHouse 查询确认 36/36 条引用在本案、同一时间窗内，覆盖 14/15 条标准证据。平台未显示逐条 MCP 回执，轨迹和独立查库结果分别记录。CASE-12 摘要中的请求载荷做了脱敏。
- 主干两份清单的文件和卡片编号均能验证，但源文件中 55 张安全知识卡和 15 张案例卡均标为 `pending`。线上使用 `lexical_fallback`，对照探针在试跑前后均返回 `KB-W3-BF-001` v1 等待审条目。公开接口未提供快照 ID 或审核回执，本批只能作同版开发回归。正式冻结还需 #46 提供已发布的可核验知识快照以及线上绑定证据。
- 独立查库时，两条并发请求返回 ClickHouse 同会话并发错误，顺序重试成功。这是部署可靠性问题，记录于 [后端探针](BACKEND_CHECK.json)。本轮恒脑试跑顺序执行。
- 冻结前还需让结构化节点保留已经验证的原始分类、时序和证据，补 CASE-12 顺序反转与 CASE-06 重复阶段、漏引的回归。CASE-13～20 未进入本批试跑。盲测完成并归档后才能提交 #47 的验收 PR。
