# 恒脑 V3 答辩对照 · 22 个开发场景

**正式运行使用 DeepSeek Flash，恒脑默认模型作为对照。** 在相同的 22 个开发场景中，DeepSeek 的 JSON 一次通过 22 案，默认模型通过 7 案。核验后，DeepSeek 工作流四项诊断命中 19 案，默认模型命中 16 案，平均耗时分别为 67.8 和 96.3 秒。

[答辩配图](defense.png) · [逐案数据 CSV](comparison.csv) · [首轮记录和模拟审批](../README.md#case-21-原生审批与台账) · [独立实库核对](dev-mcp.trace.json)

![恒脑 V3 开发集上两个模型的 JSON 一次成功、核验前后四项命中及平均耗时](defense.png)

## 正式对照

2026 年 12 月 17 日在恒脑平台运行。按开发集清单选取 CASE-01～12 和 21～30，含 15 个恶意、6 个正常和 1 个要求保留疑问的场景。沿用 [#83 的 6 对带场景号首跑](../README.md)，补跑其余 16 对。每个模型每案只计第一次，共 44 次，含 1 次校验失败。自由溯源、复验、模拟审批及第 5 周成绩均不计入。未运行盲测。

| 指标 | DeepSeek Flash | 恒脑默认 |
| --- | ---: | ---: |
| 11 字段 JSON 一次成功 | 22/22（100.0%） | 7/22（31.8%） |
| 通过核验并生成回执 | 22/22（100.0%） | 21/22（95.5%） |
| 原始结论四项命中，允许提取 JSON | 17/22（77.3%） | 13/22（59.1%） |
| 工作流四项命中，失败和弃权计错 | 19/22（86.4%） | 16/22（72.7%） |
| 工作流四项命中，仅计有明确结论的场景 | 19/20（95.0%） | 16/19（84.2%） |
| 攻击判定正确，失败和弃权计错 | 20/22（90.9%） | 19/22（86.4%） |
| 恶意检出，失败和弃权计漏报 | 15/15（100.0%） | 14/15（93.3%） |
| 恶意检出，仅计有明确结论的场景 | 15/15（100.0%） | 14/14（100.0%） |
| 误报率，剔除弃权 | 0/5（0.0%） | 0/5（0.0%） |
| 弃权 | 2/22（9.1%） | 2/22（9.1%） |
| 命中标准证据，按日志条数汇总 | 96/100（96.0%） | 96/100（96.0%） |
| 最终引用能在对应实库查询中找到 | 270/270（100.0%） | 286/286（100.0%） |
| 高风险建议中标明需人工审批 | 13/13（100.0%） | 12/12（100.0%） |
| 非恶意标签中的限制性处置建议 | 0 条 | 0 条 |
| 原文列出三种 MCP 工具全名 | 22/22（100.0%） | 20/22（90.9%） |
| 平均耗时 / 中位耗时（秒） | 67.84 / 66.45 | 96.34 / 97.75 |

每案的输入只包含随机调查编号、场景号和相同的 UTC 绝对时间窗。两个副本均为[版本 4](../README.md#复现与归档)，提示词、日志查询和证据核验逻辑一致。耗时从提交到浏览器首次观察到结束，包含平台排队、工具响应和轮询等待。失败首跑计至报错。同案比较，DeepSeek 在 17 案更快，平均耗时缩短 29.6%。只比较两边都生成回执的 21 对，平均为 67.80 和 97.76 秒。服务负载可能随批次变化。

## 差异出在哪里

- 两边各命中 96/100 条标准证据，有 **15 案四项均正确**。仅 DeepSeek 命中的有 02、23、24、26，仅默认模型命中的有 03。26 的批量访问中，双方都找到了 3 条标准证据。DeepSeek 结合账号权限和来源网段判正常，默认模型转人工。
- **核验能纠错**。10 的两路登录失败日志有重复，两个模型原本都判爆破，工作流去重并核查后续正常会话后改判正常。23 的 DeepSeek 原文弃权，核验节点根据连续访问不同对象和后续操作改判越权。最终四项成绩包括了这些纠正。
- **结构合规仍可能失败**。默认模型有 15 次原文未直接通过 JSON 校验，均经解析后得到回执。另有 [24 的首跑](default/trace/CHAIN-CASE-24.trace.json)直接通过了 11 字段契约，类型关键词也命中，但 `Scan_And_Exploitation` 超出允许枚举，节点拒绝输出。该次最终诊断和证据命中计零，耗时记至失败，未生成处置回执。[同版复跑](default/recheck/CHAIN-CASE-24.trace.json)用时 95.07 秒，四项命中，标准证据 3/3，单独归档。
- 6 个正常案例中，两边各判对 5 个、弃权 1 个。另有 30 只有单侧登录失败记录，双方最终均按标准答案弃权。统一全样本口径仍把该次弃权记未命中。误报率分母只含有明确结论的 5 个非恶意案例。诊断与回执分开统计，默认模型在 03 判正常但仍转人工。
- **标签影响**。主表沿用 #83 所在分支的真值。只把标签替换为 [#72](https://github.com/lizhikeer/hengnao-autonomous-agent/pull/72) 的 `cc166f4` 版本重算，两边都因 04 的复合标签简化为 XSS 而多命中 1 案，变为 20/22 与 17/22。未修改真值或主表，也没有再次调用模型。

## 逐案结果与轨迹

点击结果可查输入、原始回答、节点状态、最终证据和回执。“类型”“来源”等表示未通过的项目。证据栏按命中条数 / 标准条数显示。

| 案例 | DeepSeek | 证据 | 秒 | 恒脑默认 | 证据 | 秒 |
| --- | --- | ---: | ---: | --- | ---: | ---: |
| 01 | [命中](flash/trace/CHAIN-CASE-01.trace.json) | 6/6 | 57.66 | [命中](default/trace/CHAIN-CASE-01.trace.json) | 6/6 | 112.59 |
| 02 | [命中](flash/trace/CHAIN-CASE-02.trace.json) | 6/6 | 50.50 | [类型](default/trace/CHAIN-CASE-02.trace.json) | 6/6 | 93.09 |
| 03 | [弃权](../flash/trace/CHAIN-CASE-03.trace.json) | 4/5 | 67.12 | [命中](../default/trace/CHAIN-CASE-03.trace.json) | 5/5 | 119.13 |
| 04 | [类型](flash/trace/CHAIN-CASE-04.trace.json) | 5/6 | 61.10 | [类型](default/trace/CHAIN-CASE-04.trace.json) | 5/6 | 115.28 |
| 05 | [命中](flash/trace/CHAIN-CASE-05.trace.json) | 5/5 | 67.49 | [命中](default/trace/CHAIN-CASE-05.trace.json) | 5/5 | 106.97 |
| 06 | [命中](flash/trace/CHAIN-CASE-06.trace.json) | 5/5 | 56.18 | [命中](default/trace/CHAIN-CASE-06.trace.json) | 5/5 | 74.28 |
| 07 | [命中](flash/trace/CHAIN-CASE-07.trace.json) | 5/5 | 56.08 | [命中](default/trace/CHAIN-CASE-07.trace.json) | 5/5 | 140.89 |
| 08 | [命中](../flash/trace/CHAIN-CASE-08.trace.json) | 4/4 | 80.83 | [命中](../default/trace/CHAIN-CASE-08.trace.json) | 4/4 | 76.84 |
| 09 | [命中](flash/trace/CHAIN-CASE-09.trace.json) | 5/5 | 89.74 | [命中](default/trace/CHAIN-CASE-09.trace.json) | 5/5 | 163.00 |
| 10 | [命中](flash/trace/CHAIN-CASE-10.trace.json) | 5/5 | 65.78 | [命中](default/trace/CHAIN-CASE-10.trace.json) | 5/5 | 84.93 |
| 11 | [命中](flash/trace/CHAIN-CASE-11.trace.json) | 6/6 | 67.21 | [命中](default/trace/CHAIN-CASE-11.trace.json) | 6/6 | 119.55 |
| 12 | [命中](../flash/trace/CHAIN-CASE-12.trace.json) | 4/4 | 47.37 | [命中](../default/trace/CHAIN-CASE-12.trace.json) | 4/4 | 121.13 |
| 21 | [命中](../flash/trace/CHAIN-CASE-21.trace.json) | 6/6 | 92.54 | [命中](../default/trace/CHAIN-CASE-21.trace.json) | 6/6 | 117.82 |
| 22 | [命中](../flash/trace/CHAIN-CASE-22.trace.json) | 4/4 | 121.54 | [命中](../default/trace/CHAIN-CASE-22.trace.json) | 4/4 | 102.42 |
| 23 | [命中](../flash/trace/CHAIN-CASE-23.trace.json) | 4/4 | 62.24 | [类型](../default/trace/CHAIN-CASE-23.trace.json) | 4/4 | 102.74 |
| 24 | [命中](flash/trace/CHAIN-CASE-24.trace.json) | 3/3 | 68.60 | [校验失败](default/trace/CHAIN-CASE-24.trace.json) | 0/3 | 66.54 |
| 25 | [命中](flash/trace/CHAIN-CASE-25.trace.json) | 4/4 | 52.55 | [命中](default/trace/CHAIN-CASE-25.trace.json) | 4/4 | 57.16 |
| 26 | [命中](flash/trace/CHAIN-CASE-26.trace.json) | 3/3 | 78.00 | [弃权](default/trace/CHAIN-CASE-26.trace.json) | 3/3 | 90.54 |
| 27 | [命中](flash/trace/CHAIN-CASE-27.trace.json) | 2/3 | 54.67 | [命中](default/trace/CHAIN-CASE-27.trace.json) | 3/3 | 70.08 |
| 28 | [命中](flash/trace/CHAIN-CASE-28.trace.json) | 3/4 | 79.29 | [命中](default/trace/CHAIN-CASE-28.trace.json) | 4/4 | 70.31 |
| 29 | [命中](flash/trace/CHAIN-CASE-29.trace.json) | 4/4 | 70.11 | [命中](default/trace/CHAIN-CASE-29.trace.json) | 4/4 | 50.85 |
| 30 | [弃权](flash/trace/CHAIN-CASE-30.trace.json) | 3/3 | 45.83 | [弃权](default/trace/CHAIN-CASE-30.trace.json) | 3/3 | 63.37 |

## 不预设场景号的独立复核

仅提供通用告警、来源 IP、资产、两端各放宽 15 分钟的时间窗和随机调查编号。两个模型各跑 3 案，各命中 14/15 条标准证据。DeepSeek 四项命中 3 案，默认模型命中 2 案。每格为标准证据命中数和耗时（秒）。这三案均出自上表，单独列示。

| 场景 | DeepSeek 带编号 | DeepSeek 自由 | 默认带编号 | 默认自由 |
| --- | ---: | ---: | ---: | ---: |
| 03 | [4/5](../flash/trace/CHAIN-CASE-03.trace.json)，67.12 | [4/5](../flash/free/CHAIN-CASE-03.trace.json)，缺测 | [5/5](../default/trace/CHAIN-CASE-03.trace.json)，119.13 | [4/5](../default/free/CHAIN-CASE-03.trace.json)，缺测 |
| 12 | [4/4](../flash/trace/CHAIN-CASE-12.trace.json)，47.37 | [4/4](flash/free/CHAIN-CASE-12.trace.json)，80.53 | [4/4](../default/trace/CHAIN-CASE-12.trace.json)，121.13 | [4/4](default/free/CHAIN-CASE-12.trace.json)，93.73 |
| 21 | [6/6](../flash/trace/CHAIN-CASE-21.trace.json)，92.54 | [6/6](../flash/free/CHAIN-CASE-21.trace.json)，68.74 | [6/6](../default/trace/CHAIN-CASE-21.trace.json)，117.82 | [6/6](../default/free/CHAIN-CASE-21.trace.json)，128.54 |

- **03 正常运维**。自由调查中 DeepSeek 放行，默认模型转人工，两边均未建议封禁。两边都漏引了同一条标准证据 `LOG-20261029-0315`。首跑计时缺失，[DeepSeek](../flash/timing/CHAIN-CASE-03.trace.json) 和 [默认模型](../default/timing/CHAIN-CASE-03.trace.json) 的独立计时复跑分别用时 60.41 和 96.50 秒。
- **12 时间盲注**。两边都识别出扫描后的 SQL 注入，引用同样的 11 条日志。宽窗按来源、资产入站和外连分别查到 11、16 和 1 条，按资产去重后找回 17/18 条。遗漏的 1215 来自其他来源，目标字段为资产名，未列入标准证据。
- **21 复合攻击**。两边都找到了扫描、登录失败、注入、上传及外连的日志。DeepSeek 保留了对爆破和外连的疑问，默认模型把一次外连写成已确认的 C2。6/6 只说明标准证据全部命中，五个阶段尚未全部证实。

[新增 MCP 记录](mcp-cross-check.trace.json)、[新增 REST 记录](rest-cross-check.trace.json) 和[前两案独立核对](../mcp-cross-check.trace.json)共覆盖 15 次只读 MCP 调用。3 次资产核验、9 次日志查询、3 次混合检索均成功，9 组日志编号与 REST 一致。两边的自由调查引用均在对应查询结果内。日志返回仍可包含场景标签，这项实验仅验证输入没有预设编号。

## 算分和复核

- **模型与工作流分开计分**。JSON 一次成功要求原文直接解析、调查编号一致并通过 11 字段契约。原始四项允许用同版解析器提取 JSON，最终四项取证据核验后的结论。按 `scripts/eval_runner.py` 的 `score_case` 同时检查恶意判定、来源 IP、资产和类型。类型按关键词匹配。全样本四项分子只计通过校验、未弃权且四项全对的场景，攻击判定单独统计。
- **证据可复查**。带编号场景使用相同 UTC 窗口独立调用只读 MCP，22 次均从 ClickHouse 查到完整结果，416 条日志编号与开发集逐案相符。表中工具名指日志、上下文和知识检索三个全名。恒脑没有导出逐次工具回执，原文提及工具和独立调用记录都无法给出平台内调用成功率。
- **审批另表**。这里所有调查均未生成审批单或动作单。错误建议与已执行误封分开，主表不统计实际误封。此前的 [CASE-21 模拟批准和拒绝](../README.md#case-21-原生审批与台账)已与台账核对。正式跑使用 DeepSeek 私有副本，原画布及历史数据未变。

[CSV](comparison.csv) 每行对应一个模型的单次首跑。按“样本组”筛选“正式对照”后，每个模型应有 22 行，标志列中 1 为通过、0 为未通过。耗时空白表示缺测。样本来自已用于开发的案例，结果只描述本轮表现。
