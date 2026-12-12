# Week 5 V3 审批合一封版

恒脑画布 `SecLog_V3_Week5_审批验收` 冻结于平台历史版本 **5**，保存时间为 2026-12-09 23:29:14（平台显示）。同一画布完成调查、交互审批和结算，CASE-13～30 评估全部省略 `run_mode`。本次集成对应 Issue #62 和 PR #70。

12 月 12 日补跑 CASE-01～12 后，共归档 30 案。重新打开同一画布时历史面板只显示初始版本 1，无法从平台独立确认与版本 5 的配置完全相同。两批分别记录版本，详见 [30 案总表与分集评分](../../data/agent_traces/v3/platform/2026-12-09/week5-final/ALL_CASES.md)。

## 画布与鉴权

| 节点 | 配置 |
| --- | --- |
| 开始、node0、node1、node2 | 开始输入是调查 JSON，包含 `case_id`、`trace_id` 和 UTC 时间窗。node1 使用 `https://seclog.91666.icu:18443/investigation/` 绑定只读调查。node2 核验结论和证据。 |
| node7 审批准备 | `phase=prepare`、`triage=$.node2.triage`、`seed=$.kv_user.input`。`$.result_key` 输出为 `staged`，`$.result_key.show_approval` 输出为 `show_approval`。 |
| node6 原生交互 | 仅 `show_approval=true` 时进入。`confirm_block` 单选 A 批准或 B 拒绝，等待 600 秒，节点超时 620 秒。 |
| node8 结算 | `phase=resolve`、`staged=$.node7.staged`、`answer=$.node6.confirm_block._answer`。单选对象和原有字符串格式均受支持。`$.result_key.results`、`$.result_key.receipt` 分别输出调查结果和回执。 |
| node5、结束 | node5 绑定 `$.node8.results` 和 `$.node8.receipt`。结束节点展示 `$.node5.payload.report`，并保留 11 个结构化调查字段。 |

node7 和 node8 使用同一份 [审批节点代码](platform_nodes/v3_code_response.py)，node5 使用[报告节点代码](platform_nodes/code_report.py)。

公网演练入口为 `https://seclog.91666.icu:18443`，后端使用 `enforced + token`。node7 固定配置提交凭据，node8 固定配置独立的值班员审批凭据。后端按审批凭据绑定值班员身份。恒脑交互只回传 A/B 选择，画布使用预先配置的值班员凭据。

高危 IP 处置只有在 `run_mode=approval_demo`、证据核验通过且策略允许时才登记审批。`isolate_account` 保留在 `manual_review` 路径，由值班员核对账号归属。评估输入省略 `run_mode` 时，流程保留调查建议，处置节点不发写请求。

## 审批演示

1. 在 Tab 1 预跑 CASE-03，核对 `no_action` 且无交互弹窗。
2. 在 Tab 2 用下方输入运行 CASE-21。弹窗出现后，先在 [Tab 3 台账](https://seclog.91666.icu:18443/tools/response_status) 的 `pending` 核对审批单号和截止时间。
3. 选 A 并发送。中文报告展示 `EXECUTED`、`approval_id`、`deadline`、`action_id` 和 `expires_at`。刷新 Tab 3，在 `active` 核对相同动作单号和到期时间。`mock=true` 表示模拟台账，平台回执的 `executed=false` 表示实际网络设备未被操作。
4. 用独立 `case_id` 再试 CASE-21，选 B 并发送。报告显示 `REJECTED`，Tab 3 的生效记录不新增。已归档本批次实际 [A/B 脱敏回执](../../data/agent_traces/v3/platform/2026-12-09/week5-final/approval-demo/CASE-21.approval-demo.trace.json)。

~~~json
{"case_id":"DEMO-W5-APPROVE-21","trace_id":"CHAIN-CASE-21","src_ip":"198.51.100.210","asset_id":"web-prod-01","time_start":"2026-11-25T09:00:00Z","time_end":"2026-11-25T09:25:00Z","run_mode":"approval_demo","service_url":"https://seclog.91666.icu:18443"}
~~~

本次 A 从提交输入到发送批准约 140 秒，B 到发送拒绝约 131 秒。排练时先启动 Tab 2，再切 Tab 1 展示预跑结果，可把部分等待时间放进第 1 幕。

## 冻结批次与验证

- 18/18 案已归档，其中盲测 8 案、开发集 10 案。核对了 11 字段、UTC 窗口和同案日志编号，证据不足 2 案均保留原始输出。只读评估未新增任何审批或动作记录。 [逐案结果与轨迹](../../data/agent_traces/v3/platform/2026-12-09/week5-final/SUMMARY.md)
- CASE-14 的客户端计时从观察到运行中开始，记录为下限。其余 17 案从提交到观察到完成，平均 **140.1 秒**。按全部可用记录计算的均值下限为 141.5 秒。
- 线上同步记录为 55 张知识卡、22 张错题卡。批次期间独立查询确认 `hybrid`、`degraded=false`。历史画布版本 16 的 CASE-03 首次验收及 18 案 320 条日志预检保留。 [历史试跑](../../data/agent_traces/v3/platform/2026-12-06/week5-draft/CASE-03.smoke.json) [日志预检](../../data/agent_traces/v3/platform/2026-12-06/week5-draft/NAS-PREFLIGHT.json)
- 本分支全量回归 551 项通过、1 项跳过，评分器自测 23 项断言通过。
