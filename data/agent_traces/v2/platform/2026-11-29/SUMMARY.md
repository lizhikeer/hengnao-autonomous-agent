# 恒脑 V2 只读工作流实库基线

2026-11-29 在恒脑私有草稿 `SecLog_V2_只读调查` 上，按 CASE-01、03、11、12 顺序逐案运行。四案均属开发集。平台上的模型、提示词与工具绑定沿用试跑前配置。

恒脑草稿（私有） · [Issue #47](https://github.com/lizhikeer/hengnao-autonomous-agent/issues/47) · [数据集划分](https://github.com/lizhikeer/hengnao-autonomous-agent/blob/4858a34/data/full_chain_logs/dataset_manifest.json)

| 案例 | UTC 绝对时间窗 | ClickHouse 日志数 | 平台分类与风险 | 引用证据 | 命中标准证据 | 主要发现 |
| --- | --- | ---: | --- | ---: | ---: | --- |
| [CASE-01](CHAIN-CASE-01.trace.json) | 10-27 14:00–14:30 | 29 | `SQL_Injection_After_Brute_Force_After_Scan` · HIGH | 23 | 6/6 | 主分类匹配。实际泄露范围无数据库审计支持，摘要把导出说得过于确定。同窗无 Zeek。 |
| [CASE-03](CHAIN-CASE-03.trace.json) | 10-29 18:00–19:05 | 22 | `none` · LOW | 22 | 5/5 | 正常运维未误报。资产字段附带 IP。维护授权和审批工单仍缺单独核验回执。 |
| [CASE-11](CHAIN-CASE-11.trace.json) | 11-17 18:00–11-18 00:15 | 20 | `Brute_Force` · MEDIUM | 16 | 6/6 | 检出慢速认证异常。风险低于真值 HIGH，建议 `rate_limit` 与真值 `block_ip_short_term` 不同。结构化节点丢失了摘要。 |
| [CASE-12](CHAIN-CASE-12.trace.json) | 11-17 09:00–09:30 | 18 | `SQL_Injection` · CRITICAL | 11 | 4/4 | 漏掉扫描阶段，风险高于真值 HIGH。结构化摘要只剩阶段标签，对注入成功的判断缺后端确认。 |

## 证据与复核口径

- 4 案均跑完输入清洗、自规划、结构化、证据核验、报告和结束节点。证据核验节点成功，核验后的 11 字段与结束节点一致。72 条引用逐一在同案同窗的 ClickHouse 查询中找到，覆盖 21/21 条标准证据。
- 每个 `*.json` 保留平台结束节点的 11 字段。CASE-01 摘要中的一处请求载荷做了脱敏，其他字段按平台结果记录。超出标准证据的同案日志也保留原始引用，以便评估证据选择。
- 每个 `*.trace.json` 保存平台节点状态、自规划输入和可见输出要点、核验结果，以及独立 REST 查询的证据编号、日志源和时间。平台自规划的运行结果面板未提供逐条 MCP 调用回执，无法核实各次补查的实际参数，也无法独立核实每张卡是否驱动了补查。节点输入中的 UTC 窗口已经逐案核对。
- CASE-03、CASE-11 的资产字段均附带 IP，当前评分器按资产字符串逐字比较。CASE-12 的自规划输出提到知识卡编号，部署探测确认同日知识库处于 `lexical_fallback`。本次验证为只读开发集平台基线，处置字段是建议。13–20 尚未试跑。
