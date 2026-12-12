# V3 开发集复核结果

恒脑候选画布重新调查 22 案，误报从 3 案减到 0 案，四项诊断正确数从 11 案增到 15 案。15 个恶意场景仍只检出 13 个。弃权从 1 案增到 4 案，其中 3 案因模型输出无法解析。**候选版保留在私有只读画布，冻结版继续用于演示。**

## 同一开发集的三组结果

数据取自 `dataset_manifest.json` 的 dev 分集，共 22 案、416 条日志。使用原 `eval_runner.score_case` 和 `aggregate`，未改评分器、日志、真值或盲测集。规则已参考这些开发案例，分数不能代表独立盲测效果。

| 指标 | [冻结基线](../../platform/2026-12-09/week5-final/ALL_CASES.md) | [固定原输出，重查实库](paired/) | [恒脑重新调查](native/) |
| --- | ---: | ---: | ---: |
| 误报率（弃权单列） | 3/7（42.9%） | 0/6（0%） | 0/5（0%） |
| 四项诊断准确率（弃权单列） | 11/21（52.4%） | 21/21（100%） | 15/18（83.3%） |
| 四项诊断准确率（弃权计错） | 11/22（50.0%） | 21/22（95.5%） | 15/22（68.2%） |
| 检出 / 漏报 / 恶意弃权 | 13 / 1 / 1 | 15 / 0 / 0 | 13 / 0 / 2 |
| 召回率（弃权单列） | 92.9% | 100% | 100% |
| 恶意弃权计漏报 | 86.7% | 100% | 86.7% |
| 正常判对 / 误报 / 其余弃权 | 4 / 3 / 0 | 6 / 0 / 1 | 5 / 0 / 2 |
| 证据平均召回率（弃权单列） | 95.3% | 100% | 95.9% |
| 无效编号数（最终结果） | 0 | 0 | 0 |
| 处置建议得分 | 0.7143 | 0.8571 | 0.8333 |

四项诊断要求恶意判定、来源 IP、资产和类型同时命中。弃权计错时直接用四项命中数除以 22。评分器的 `diagnosis_accuracy_strict` 只比较二分类，未用于这一行。处置建议得分评价建议与真值的匹配程度，不代表执行效果。所有复验仅限只读。

## 首次运行与重试

恒脑画布 `SecLog_V3_开发集复核_1212` 在首案和末案的历史面板均显示版本 3，保存时间 2026-12-12 03:34:35。使用原始 UTC 窗口，串行调查，不发送 `run_mode`。20 案首次完成，另外两案保留失败记录，各用原输入、原配置重试一次，共发起 24 次。**首次四项命中 13/22（59.1%），两案失败和四案弃权均计错。** 上表恒脑列采用重试后完整的 22 案，无重试替换已完成的判定或弃权。

- [CASE-24](native/CHAIN-CASE-24.trace.json) 首次输出未定义的攻击类型，[CASE-27](native/CHAIN-CASE-27.trace.json) 首次引用无效编号。两次都被原有校验拒绝。
- 09 的授权扫描和 10 的正常登录重试改判正常。29 的同源扫描发生在窗口外，已检出。30 只有认证失败记录支持异常，保留告警并交人工复核。
- 08、11、26 未解析出唯一完整的调查结果。11 的模型输出漏填摘要。三个案例均保留零证据弃权，08 和 11 为恶意样本。
- 04、07、23 均检出了恶意活动，但类型未命中。04 和 07 多报阶段，23 将对象访问异常归为注入。

固定输出组用冻结的 11 字段结论作为输入，重新查询 ClickHouse 和资产配置、提交证据校验，在本地运行原审批节点的只读分支。该组隔离复核规则的影响，未重跑模型。恒脑组从自规划开始重新调查，输出取自 node2，使用独立只读副本，不含审批或处置节点。轨迹中工具名称取自模型报告，空列表表示未提取到名称。两组结果和轨迹各按 22 案独立归档。

## 逐案对照

点击案例查看恒脑结果，点击各组评分查看相应轨迹。“字段偏差”表示检出或正常判定正确，但 IP、资产或类型至少一项未命中。

| 案例 | 冻结基线 | 固定输出复核 | 恒脑重新调查 | 恒脑最终类型 |
| --- | --- | --- | --- | --- |
| [CHAIN-CASE-01](native/CHAIN-CASE-01.json) | [四项正确](../../platform/2026-12-09/week5-final/CHAIN-CASE-01.json) | [四项正确](paired/CHAIN-CASE-01.trace.json) | [四项正确](native/CHAIN-CASE-01.trace.json) | `SQL_Injection_After_Brute_Force_After_Scan` |
| [CHAIN-CASE-02](native/CHAIN-CASE-02.json) | [四项正确](../../platform/2026-12-09/week5-final/CHAIN-CASE-02.json) | [四项正确](paired/CHAIN-CASE-02.trace.json) | [四项正确](native/CHAIN-CASE-02.trace.json) | `C2_Exfiltration_After_Malicious_Upload` |
| [CHAIN-CASE-03](native/CHAIN-CASE-03.json) | [四项正确](../../platform/2026-12-09/week5-final/CHAIN-CASE-03.json) | [四项正确](paired/CHAIN-CASE-03.trace.json) | [四项正确](native/CHAIN-CASE-03.trace.json) | `none` |
| [CHAIN-CASE-04](native/CHAIN-CASE-04.json) | [字段偏差](../../platform/2026-12-09/week5-final/CHAIN-CASE-04.json) | [四项正确](paired/CHAIN-CASE-04.trace.json) | [字段偏差](native/CHAIN-CASE-04.trace.json) | `Path_Traversal_Privilege_After_XSS` |
| [CHAIN-CASE-05](native/CHAIN-CASE-05.json) | [四项正确](../../platform/2026-12-09/week5-final/CHAIN-CASE-05.json) | [四项正确](paired/CHAIN-CASE-05.trace.json) | [四项正确](native/CHAIN-CASE-05.trace.json) | `Path_Traversal_Privilege` |
| [CHAIN-CASE-06](native/CHAIN-CASE-06.json) | [四项正确](../../platform/2026-12-09/week5-final/CHAIN-CASE-06.json) | [四项正确](paired/CHAIN-CASE-06.trace.json) | [四项正确](native/CHAIN-CASE-06.trace.json) | `Brute_Force` |
| [CHAIN-CASE-07](native/CHAIN-CASE-07.json) | [四项正确](../../platform/2026-12-09/week5-final/CHAIN-CASE-07.json) | [四项正确](paired/CHAIN-CASE-07.trace.json) | [字段偏差](native/CHAIN-CASE-07.trace.json) | `SQL_Injection_After_Scan` |
| [CHAIN-CASE-08](native/CHAIN-CASE-08.json) | [字段偏差](../../platform/2026-12-09/week5-final/CHAIN-CASE-08.json) | [四项正确](paired/CHAIN-CASE-08.trace.json) | [弃权](native/CHAIN-CASE-08.trace.json) | `insufficient_evidence` |
| [CHAIN-CASE-09](native/CHAIN-CASE-09.json) | [误报](../../platform/2026-12-09/week5-final/CHAIN-CASE-09.json) | [四项正确](paired/CHAIN-CASE-09.trace.json) | [四项正确](native/CHAIN-CASE-09.trace.json) | `none` |
| [CHAIN-CASE-10](native/CHAIN-CASE-10.json) | [误报](../../platform/2026-12-09/week5-final/CHAIN-CASE-10.json) | [四项正确](paired/CHAIN-CASE-10.trace.json) | [四项正确](native/CHAIN-CASE-10.trace.json) | `none` |
| [CHAIN-CASE-11](native/CHAIN-CASE-11.json) | [四项正确](../../platform/2026-12-09/week5-final/CHAIN-CASE-11.json) | [四项正确](paired/CHAIN-CASE-11.trace.json) | [弃权](native/CHAIN-CASE-11.trace.json) | `insufficient_evidence` |
| [CHAIN-CASE-12](native/CHAIN-CASE-12.json) | [四项正确](../../platform/2026-12-09/week5-final/CHAIN-CASE-12.json) | [四项正确](paired/CHAIN-CASE-12.trace.json) | [四项正确](native/CHAIN-CASE-12.trace.json) | `SQL_Injection_After_Scan` |
| [CHAIN-CASE-21](native/CHAIN-CASE-21.json) | [四项正确](../../platform/2026-12-09/week5-final/CHAIN-CASE-21.json) | [四项正确](paired/CHAIN-CASE-21.trace.json) | [四项正确](native/CHAIN-CASE-21.trace.json) | `Malicious_Upload_After_SQL_Injection_After_Brute_Force_After_Scan` |
| [CHAIN-CASE-22](native/CHAIN-CASE-22.json) | [字段偏差](../../platform/2026-12-09/week5-final/CHAIN-CASE-22.json) | [四项正确](paired/CHAIN-CASE-22.trace.json) | [四项正确](native/CHAIN-CASE-22.trace.json) | `Path_Traversal_Privilege_After_XSS` |
| [CHAIN-CASE-23](native/CHAIN-CASE-23.json) | [弃权](../../platform/2026-12-09/week5-final/CHAIN-CASE-23.json) | [四项正确](paired/CHAIN-CASE-23.trace.json) | [字段偏差](native/CHAIN-CASE-23.trace.json) | `SQL_Injection_After_Scan` |
| [CHAIN-CASE-24](native/CHAIN-CASE-24.json) | [四项正确](../../platform/2026-12-09/week5-final/CHAIN-CASE-24.json) | [四项正确](paired/CHAIN-CASE-24.trace.json) | [四项正确](native/CHAIN-CASE-24.trace.json) | `Path_Traversal_Privilege_After_Scan` |
| [CHAIN-CASE-25](native/CHAIN-CASE-25.json) | [四项正确](../../platform/2026-12-09/week5-final/CHAIN-CASE-25.json) | [四项正确](paired/CHAIN-CASE-25.trace.json) | [四项正确](native/CHAIN-CASE-25.trace.json) | `Brute_Force` |
| [CHAIN-CASE-26](native/CHAIN-CASE-26.json) | [字段偏差](../../platform/2026-12-09/week5-final/CHAIN-CASE-26.json) | [四项正确](paired/CHAIN-CASE-26.trace.json) | [弃权](native/CHAIN-CASE-26.trace.json) | `insufficient_evidence` |
| [CHAIN-CASE-27](native/CHAIN-CASE-27.json) | [字段偏差](../../platform/2026-12-09/week5-final/CHAIN-CASE-27.json) | [四项正确](paired/CHAIN-CASE-27.trace.json) | [四项正确](native/CHAIN-CASE-27.trace.json) | `none` |
| [CHAIN-CASE-28](native/CHAIN-CASE-28.json) | [字段偏差](../../platform/2026-12-09/week5-final/CHAIN-CASE-28.json) | [四项正确](paired/CHAIN-CASE-28.trace.json) | [四项正确](native/CHAIN-CASE-28.trace.json) | `none` |
| [CHAIN-CASE-29](native/CHAIN-CASE-29.json) | [漏报](../../platform/2026-12-09/week5-final/CHAIN-CASE-29.json) | [四项正确](paired/CHAIN-CASE-29.trace.json) | [四项正确](native/CHAIN-CASE-29.trace.json) | `Scan` |
| [CHAIN-CASE-30](native/CHAIN-CASE-30.json) | [误报](../../platform/2026-12-09/week5-final/CHAIN-CASE-30.json) | [弃权](paired/CHAIN-CASE-30.trace.json) | [弃权](native/CHAIN-CASE-30.trace.json) | `insufficient_evidence` |

## 复现

从仓库根目录运行。前两条只对现有归档算分，不调用服务。第三条对开发集执行实库复核，需使用尚不存在的输出目录。

```sh
python scripts/replay_v3_dev_review.py --score-only data/agent_traces/v3/dev-review/2026-12-12/native
python scripts/replay_v3_dev_review.py --score-only data/agent_traces/v3/dev-review/2026-12-12/paired
python scripts/replay_v3_dev_review.py work/v3-dev-new
```

在恒脑中复验时，从 V3 私有只读草稿复制独立画布。将 `design/hengnao_workflows/platform_nodes/v3_review_prompt.txt` 插在同目录 `v3_investigation_prompt.txt` 的“交付契约”之前。用 `python scripts/build_v3_review_node.py` 生成完整的 node2 Python 代码，输入仍为自规划节点的 `input` 和开始节点的 `seed`，按 `$.result_key` 解析为 `triage`。保持 node5 报告输出，只绑定只读调查工具。按本目录 native 轨迹的 input 逐案提交。
