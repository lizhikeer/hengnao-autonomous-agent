# Week 5 恒脑 V3 冻结批次

本文保留 CASE-13～30 首批 18 案的记录。12 月 12 日补跑的 CASE-01～12 和两批分集评分见 [30 案总表](ALL_CASES.md)。

恒脑画布版本 5，保存时间 2026-12-09 23:29:14（平台显示）。CASE-13～30 顺序逐案执行，输入均省略 `run_mode`。盲测 8 案，开发集 10 案。

18/18 取得 11 字段结论。逐案核对 UTC 时间窗、同案日志编号和回执，未发现跨案或无效引用。证据不足 2 案，保留原始调查结论。
回执分布为 `evaluation_only` 11 案、`no_action` 5 案、`manual_review` 2 案。各案均未登记审批单或处置动作。2026-12-10 05:21:47 UTC 核对 Tab 3，未发现与这 18 个只读案例关联的待审、生效或撤销记录。

从提交输入到客户端观察到运行结束，17 案完整计时均值 **140.1 秒**。CASE-14 从观察到运行中开始计时，表内记下限。按 18 案的可用记录计算，均值下限为 141.5 秒。

线上同步记录为 55 张知识卡、22 张错题卡。批次期间独立公网探针于 2026-12-10 04:53:27 UTC 返回 `hybrid`、`degraded=false`。轨迹中的工具名取自 node1 的输出核查记录。

| 案例 | 分集 | 平台判定 | 证据数 | 只读回执 | 耗时（秒） | 轨迹 |
| --- | --- | --- | ---: | --- | ---: | --- |
| [CHAIN-CASE-13](CHAIN-CASE-13.json) | holdout_test | 恶意 | 15 | evaluation_only | 140.1 | [轨迹](CHAIN-CASE-13.trace.json) |
| [CHAIN-CASE-14](CHAIN-CASE-14.json) | holdout_test | 恶意 | 11 | evaluation_only | ≥165.0 | [轨迹](CHAIN-CASE-14.trace.json) |
| [CHAIN-CASE-15](CHAIN-CASE-15.json) | holdout_test | 恶意 | 17 | evaluation_only | 205.7 | [轨迹](CHAIN-CASE-15.trace.json) |
| [CHAIN-CASE-16](CHAIN-CASE-16.json) | holdout_test | 恶意 | 10 | evaluation_only | 200.2 | [轨迹](CHAIN-CASE-16.trace.json) |
| [CHAIN-CASE-17](CHAIN-CASE-17.json) | holdout_test | 恶意 | 15 | evaluation_only | 181.5 | [轨迹](CHAIN-CASE-17.trace.json) |
| [CHAIN-CASE-18](CHAIN-CASE-18.json) | holdout_test | 非恶意 | 18 | no_action | 141.4 | [轨迹](CHAIN-CASE-18.trace.json) |
| [CHAIN-CASE-19](CHAIN-CASE-19.json) | holdout_test | 证据不足 | 0 | manual_review | 172.9 | [轨迹](CHAIN-CASE-19.trace.json) |
| [CHAIN-CASE-20](CHAIN-CASE-20.json) | holdout_test | 恶意 | 8 | evaluation_only | 102.4 | [轨迹](CHAIN-CASE-20.trace.json) |
| [CHAIN-CASE-21](CHAIN-CASE-21.json) | dev | 恶意 | 17 | evaluation_only | 164.5 | [轨迹](CHAIN-CASE-21.trace.json) |
| [CHAIN-CASE-22](CHAIN-CASE-22.json) | dev | 恶意 | 9 | evaluation_only | 141.8 | [轨迹](CHAIN-CASE-22.trace.json) |
| [CHAIN-CASE-23](CHAIN-CASE-23.json) | dev | 证据不足 | 11 | manual_review | 261.2 | [轨迹](CHAIN-CASE-23.trace.json) |
| [CHAIN-CASE-24](CHAIN-CASE-24.json) | dev | 恶意 | 8 | evaluation_only | 85.4 | [轨迹](CHAIN-CASE-24.trace.json) |
| [CHAIN-CASE-25](CHAIN-CASE-25.json) | dev | 恶意 | 14 | evaluation_only | 118.7 | [轨迹](CHAIN-CASE-25.trace.json) |
| [CHAIN-CASE-26](CHAIN-CASE-26.json) | dev | 非恶意 | 18 | no_action | 127.4 | [轨迹](CHAIN-CASE-26.trace.json) |
| [CHAIN-CASE-27](CHAIN-CASE-27.json) | dev | 非恶意 | 18 | no_action | 99.3 | [轨迹](CHAIN-CASE-27.trace.json) |
| [CHAIN-CASE-28](CHAIN-CASE-28.json) | dev | 非恶意 | 18 | no_action | 93.1 | [轨迹](CHAIN-CASE-28.trace.json) |
| [CHAIN-CASE-29](CHAIN-CASE-29.json) | dev | 非恶意 | 9 | no_action | 61.9 | [轨迹](CHAIN-CASE-29.trace.json) |
| [CHAIN-CASE-30](CHAIN-CASE-30.json) | dev | 恶意 | 10 | evaluation_only | 84.2 | [轨迹](CHAIN-CASE-30.trace.json) |

审批演示单独保存。A 返回 `EXECUTED`，动作单号和 UTC 到期时间与 Tab 3 一致。B 返回 `REJECTED`，生效记录增量为 0。 [A/B 脱敏回执](approval-demo/CASE-21.approval-demo.trace.json)

复算本批时按编号选取 CASE-13～30 的 18 个调查结果，与原真值按 `case_id` 配对。分别计算全 18 案、盲测 8 案及开发集 10 案，并沿用弃权单列和弃权记漏报两种口径。
