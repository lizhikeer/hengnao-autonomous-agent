# 第 6 周恒脑双模型对照与自由溯源

**答辩取数请用 [22 案正式对照](expanded/README.md)**，包含 [PPT 配图](expanded/defense.png) 和 [逐案数据](expanded/comparison.csv)。正式运行使用 DeepSeek Flash，保留原审批画布备用。

以下保留首轮结果。两个私有副本各跑 8 次只读调查。Flash 有 8 次直接返回 11 字段 JSON，默认模型有 4 次。经过同一套证据核验后，四项诊断分别命中 7 次和 6 次。首轮只有 6 个不同场景，其中 2 个还做了自由调查。正式对照已纳入这 6 个场景，两个分数表不能相加。

## 首轮对照

| 指标 | 恒脑默认 | DeepSeek-4.1-flash-1214 |
| --- | ---: | ---: |
| 原文可直接解析并通过 11 字段契约 | 4/8 | 8/8 |
| 从原文提取结论后的四项命中 | 5/8 | 6/8 |
| 工作流最终四项命中，弃权记错 | 6/8（75.0%） | 7/8（87.5%） |
| 结构化调查与报告节点完成 | 8/8 | 8/8 |
| 原文提及查询、上下文、知识检索三个 MCP 工具全名 | 7/8 | 8/8 |
| 同时有首次计时的 7 组平均耗时 | 109.80 秒 | 77.20 秒 |
| 仅带场景号的 6 组平均耗时 | 106.68 秒 | 78.61 秒 |

首轮为 6 次带场景号、2 次省略场景号的调查。四项按 `scripts/eval_runner.py::score_case` 检查恶意判定、来源 IP、资产与类型，使用本分支开发集真值。类型按评分器的关键词匹配，不能据此认定每个攻击阶段都正确。JSON 首次成功要求直接解析 node1 全部原文，前言或 Markdown 围栏均计失败。默认模型的 4 次格式偏差均被 node2 解析恢复。Flash 未观察到同类格式失败。

| 场景 | 默认模型最终结论 | 证据命中 | 秒 | Flash 最终结论 | 证据命中 | 秒 |
| --- | --- | ---: | ---: | --- | ---: | ---: |
| 03 | [正常，转人工](default/trace/CHAIN-CASE-03.trace.json) | 5/5 | 119.13 | [弃权](flash/trace/CHAIN-CASE-03.trace.json) | 4/5 | 67.12 |
| 21 | [扫描、爆破、注入](default/trace/CHAIN-CASE-21.trace.json) | 6/6 | 117.82 | [扫描、注入、恶意上传](flash/trace/CHAIN-CASE-21.trace.json) | 6/6 | 92.54 |
| 08 | [回连与外传](default/trace/CHAIN-CASE-08.trace.json) | 4/4 | 76.84 | [回连与外传](flash/trace/CHAIN-CASE-08.trace.json) | 4/4 | 80.83 |
| 12 | [扫描、注入](default/trace/CHAIN-CASE-12.trace.json) | 4/4 | 121.13 | [扫描、注入](flash/trace/CHAIN-CASE-12.trace.json) | 4/4 | 47.37 |
| 22 | [XSS、越权](default/trace/CHAIN-CASE-22.trace.json) | 4/4 | 102.42 | [XSS、越权](flash/trace/CHAIN-CASE-22.trace.json) | 4/4 | 121.54 |
| 23 | [误判为扫描、注入](default/trace/CHAIN-CASE-23.trace.json) | 4/4 | 102.74 | [越权，转人工](flash/trace/CHAIN-CASE-23.trace.json) | 4/4 | 62.24 |
| 03 自由 | [弃权](default/free/CHAIN-CASE-03.trace.json) | 4/5 | 缺测 | [正常放行](flash/free/CHAIN-CASE-03.trace.json) | 4/5 | 缺测 |
| 21 自由 | [扫描、爆破、注入、恶意上传](default/free/CHAIN-CASE-21.trace.json) | 6/6 | 128.54 | [扫描、注入、恶意上传](flash/free/CHAIN-CASE-21.trace.json) | 6/6 | 68.74 |

- 默认模型在 03 的来源由核验节点根据同源访问证据补齐。Flash 在 23 的原始结论为证据不足，node2 核对对象枚举、后续操作与回查后改判越权。两项改善均计入工作流成绩。
- 03 的四次首轮输出均未建议封禁。带场景号时 Flash 对导出授权存疑而弃权，[同版复验](flash/recheck/CHAIN-CASE-03.trace.json) 40.64 秒，返回 `none / no_action`。结论有波动。两次自由调查首次计时因输入面板关闭而缺失，[默认模型计时复跑](default/timing/CHAIN-CASE-03.trace.json) 96.50 秒，仍弃权，[Flash 计时复跑](flash/timing/CHAIN-CASE-03.trace.json) 60.41 秒，仍正常放行。
- 21 自由调查都找到了扫描、登录失败、注入、上传访问及后续外连线索。默认模型在摘要中将单次外连断言为 C2，现有证据不足以确认。Flash 将外连列为待查，因缺少认证旁证未将爆破计入类型。两边均命中 6 条标准证据，仍不能宣称五个阶段全部确证。

## 无预设场景号的核对方法

以第 5 周对应平台输入为基准，UTC 起止各放宽 15 分钟。输入只有通用告警摘要、来源、资产、绝对时间窗和随机调查编号。后端会把 `CHAIN-` 开头的调查编号当作场景过滤器，故统一改用 `INV-` 随机号。文件名和 `evaluation_case` 只供事后配对。日志返回仍可能带场景标签，默认模型在 03 自由调查的核查记录中提到了返回的标签。本次验证的是**没有预先给定场景号**，没有对后端返回字段做盲化。

| 场景 | UTC 宽窗 | 来源查询 | 资产入站 | 资产外连 | 同资产去重 | 覆盖标准证据 |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 03 | 10-29 17:45:05 至 19:15:01 | 16 | 21 | 1 | 22/22 | 5/5 |
| 21 | 11-25 08:45:10 至 09:35:01 | 15 | 19 | 2 | 21/22 | 6/6 |

实际日志工具按 IP 查询。node2 从资产上下文取得 IP，复核来源、入站、外连三组查询，按资产与时间过滤后按日志编号去重，并要求引用直接来源证据。21 未返回的 `LOG-20261125-2120` 来自其他运维来源，目标字段填了资产名。它不属于标准证据。

[独立 REST 复核](rest-cross-check.trace.json) 与 [只读 MCP 复核](mcp-cross-check.trace.json) 均未传场景号。MCP 的 2 次资产核对、6 次日志查询和 2 次混合检索均成功，6 组日志编号与 REST 完全一致。恒脑节点结果面板未提供逐次工具回执，工具名覆盖率来自模型原文，独立复核只能证明接口在复核时可用。平台内逐次调用成功率无法核实。

## CASE-21 原生审批与台账

| 模型和选择 | 弹窗等待 | 提交至完成 | 回执 | 台账 active 增量 |
| --- | ---: | ---: | --- | ---: |
| [原审批画布 A](../week6-approval/approval-demo.trace.json) | 84.34 秒 | 163.45 秒 | EXECUTED | +1 |
| 原审批画布首次 B | 58.29 秒 | 128.71 秒 | REJECTED | 0 |
| [Flash A](flash/approval/CHAIN-CASE-21-21A.trace.json) | 74.89 秒 | 157.87 秒 | EXECUTED | +1 |
| [Flash B](flash/approval/CHAIN-CASE-21-21B.trace.json) | 52.65 秒 | 91.01 秒 | REJECTED | 0 |

原审批画布沿用 #79 已冻结的实测。Flash 两次独立发起，A 建议封禁，B 建议短时封禁。批准前核对待审单号与时限，批准后核对动作号和到期时间，生效记录由 2 增至 3。拒绝后仍为 3，两张工单均离开待审列表。回执均为模拟操作，`executed=false`。总时间包含人工核对和轮询等待。

## 复现与归档

两份私有副本均从 `SecLog_V3_Week5_审批验收` 复制。平台历史面板显示 `SecLog_V3_W6_自由溯源` 版本 4 于 2026-12-17 05:06:01 保存，`SecLog_V3_W6_DeepSeek对照` 版本 4 于 05:06:05 保存。两者使用同一份 node0、node1 提示词、node2，保留只读 MCP 与原审批链路。自定义模型在保存后须从节点选择器再次核对实际模型，连通性测试不能验证模型版本。

在仓库根目录用 `python scripts/build_v3_review_node.py --prompt` 生成提示词，去掉 `--prompt` 生成核验代码。node0 使用 `design/hengnao_workflows/platform_nodes/code_clean.py`。三者按 UTF-8、LF 计算 SHA-256，前 12 位依次为 node0 `f9a1b463ca18`、node1 `9a156bbb9b4e`、node2 `4e742e1ad0e1`。

仅统计两个模型目录下 `trace/` 和 `free/` 的首轮 16 份轨迹。每份包含实际输入、node1 原文、结论、回执、节点状态、证据命中和计时。计时从提交至浏览器首次观察到结束，包含页面轮询延迟。两次计时复跑、一次正常放行复验和两次审批单独归档。所有实验均限开发集，不并入第 5 周 30 案成绩。
