# Week 5 V3 审批集成与验收

此页记录 Issue #62 的草稿配置和验收进度。Week 4 的 V3 历史版本与盲测归档已保留。Week 5 的改动已同步包含 #68 和 #69 的 `main`。

## 画布与输入

| 节点 | 配置 |
| --- | --- |
| 开始、node0、node1、node2 | 沿用 V3 结构化修订的模型、只读工具和核验代码。告警输入含 `case_id`、`trace_id`、UTC `time_start` 和 `time_end`。调查只绑定 `/investigation/`。 |
| node7 审批准备 | 使用 [v3_code_response.py](platform_nodes/v3_code_response.py)。`phase=prepare`、`triage=$.node2.triage`、`seed=$.kv_user.input`。以 JSONPath `$.result_key` 提取 Object `staged`，以 `$.result_key.show_approval` 提取 Boolean `show_approval`。 |
| node6 原生交互 | `confirm_block` 单选，值 `A` 批准、`B` 拒绝。回答等待 600 秒，节点超时 620 秒。仅 `node7.show_approval == true` 进入节点。 |
| node8 结算 | 同一代码快照，`phase=resolve`、`staged=$.node7.staged`、`answer=$.node6.confirm_block._answer`。`node7.show_approval == false` 时直达 node8。输出 Object `results` 和 `receipt` 的 JSONPath 分别为 `$.result_key.results`、`$.result_key.receipt`。 |
| node5、结束 | [code_report.py](platform_nodes/code_report.py) 读取 `$.node8.results` 和 `$.node8.receipt`。报告记录回执、工单号及 UTC 截止。结束节点继续返回 11 项标准结论。 |

两条路由汇入同一结算节点。省略 `run_mode` 时只做评估，保留建议、证据和风险字段，正常运维输出 `no_action`。只有 `run_mode=approval_demo` 且策略允许的高危 IP 申请返回带工单号及 UTC 截止的模拟回执时，才弹出审批。

## 演练服务

由平台受信配置绑定隔离 HTTPS 演练地址和提交凭据。结算只接收本次审批人认证注入的独立凭据。A 批准需要预期效果和回滚方案，B 拒绝会调用同一工单的拒批入口。无明确答案时等待服务端超时，回执未确认时按工单号核对台账。模拟回执保留 `mock=true`、`simulation=true`、`executed=false`。

[#69](https://github.com/lizhikeer/hengnao-autonomous-agent/pull/69) 已在 `enforced` 写接口加入 Bearer 鉴权。按[组长的部署记录](https://github.com/lizhikeer/hengnao-autonomous-agent/issues/61#issuecomment-7459683700)，NAS 已部署 `v0.5.0-rc1`，鉴权开关暂为 `off`，等恒脑绑定提交凭据后切换为 `token`。

此草稿接入的是现有的隔离模拟接口，公网 `enforced` 处置仍待联调。联调需确认演练入口、恒脑提交凭据和审批人凭据的绑定方式。验收时核对工单号、持久化的 UTC 截止时间以及超时后的状态。当前隔离模拟接口的待审批记录保存在服务进程内存中。

## 预检和归档

- 恒脑草稿版本 16 已通过 CASE-03 正常运维试跑。判定 `none`，引用 22 条证据，跳过交互节点并返回 `no_action`。首次运行器兼容问题和第二次输出封装问题均已修正。[试跑归档](../../data/agent_traces/v3/platform/2026-12-06/week5-draft/CASE-03.smoke.json)
- 18 组 CASE-13～30 的 UTC 绝对时间窗已通过公网只读查询预检。ClickHouse 共返回 320 条，逐案日志条数和编号均与清单一致。[预检回执](../../data/agent_traces/v3/platform/2026-12-06/week5-draft/NAS-PREFLIGHT.json)
- 一次线上知识搜索回执为 `retrieval_mode=hybrid`、`degraded=false`。组长已记录候选封版同步 55 张知识卡和 22 张案例记忆卡。正式跑批时记录实际绑定的索引快照。
- 同步 #69 后，本地全量检查 532 项通过，1 项跳过。隔离测试验证了待审截止、A 批准、B 拒绝和模拟执行审计。
- 正式跑批逐案记录同一画布版本、知识索引、UTC 窗口、平台结论、证据编号、工具轨迹和耗时。交给 @ribbonfish-jun 归档、@zyh060911 算分。
