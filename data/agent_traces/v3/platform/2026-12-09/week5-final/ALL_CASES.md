# 恒脑 V3 全量归档与分集评分

30 案均有 11 字段结论和对应轨迹。20 个恶意场景中检出 18 个，漏报 1 个，弃权 1 个。10 个非恶意标签的场景中误报 4 个，判对 5 个，弃权 1 个。只读评估未执行任何处置。

## 批次与版本

- CASE-13～30 沿用 [12 月 9 日冻结批次](SUMMARY.md) 的 18 案，平台历史版本为 5。盲测结果、审批演示和原始数据保持不变。
- CASE-01～12 在 12 月 12 日重新打开同一画布顺序补跑。历史面板在运行前后都只显示初始版本 1（02:46:01）。调整显示比例后平台于 02:47:28 自动保存，未编辑节点、连线或提示词。补跑前留存的 CASE-30 结论和回执与原归档比对一致。平台没有提供两次配置相同的证明，因此按同画布两批次汇总。
- 补跑使用原日志的 UTC 绝对时间窗，省略 `run_mode`。ClickHouse 预检 12 案 238 条日志，编号与日志包完全一致。07:44:35 UTC 的独立检索检查返回 `hybrid`、`degraded=false`。该检查只证明当时服务可用。
- 轨迹记录输入、计时、证据编号核验和回执。工具名取自自规划节点的输出，补跑中有 7 案未列出工具名，保留空数组。平台没有导出逐次调用的完整请求和响应。补跑 12 案均值为 108.1 秒。两批共 29 案计时完整，均值为 126.9 秒，CASE-14 只记录下限。
- 只读回执共 `evaluation_only` 22 案、`no_action` 6 案、`manual_review` 2 案。所有回执的审批单号和动作单号均为空，`executed=false`。12 月 12 日 08:12:54 UTC 的线上台账中，待审、生效和已撤销列表均未匹配到这 30 个案例编号。

## 分集评分

按仓库 `dataset_manifest.json` 和 `eval_runner.py` 计算。开发集含 01～12、21～30，盲测集含 13～20。分集计算使用本次提交基于的 `aecad79` 真值和评分器，后续标签修订需另记评分版本。

| 分集 | 检出 / 误报 / 漏报 / 正常判对 | 弃权（恶意 / 其余） | 召回率 | 恶意弃权计漏报 | 误报率 | 四项诊断准确率 | 证据平均召回 | 二分类正确率（弃权计错） |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 全量 30 | 18 / 4 / 1 / 5 | 1 / 1 | 94.7% | 90.0% | 44.4% | 53.6% | 96.5% | 76.7% |
| 开发 22 | 13 / 3 / 1 / 4 | 1 / 0 | 92.9% | 86.7% | 42.9% | 52.4% | 95.3% | 77.3% |
| 盲测 8 | 5 / 1 / 0 / 1 | 0 / 1 | 100.0% | 100.0% | 50.0% | 57.1% | 100.0% | 75.0% |

常规召回率、误报率、四项诊断和证据平均召回均剔除弃权。全量四项诊断要求恶意判定、IP、资产、类型同时正确，达标 15/28。评分器的 `diagnosis_accuracy_strict` 按 (TP + TN) / 总数计算，表中单列为二分类正确率。盲测误报率的分母只有 2 案。证据编号无效数和非法输出数均为 0。

## 需要复核的结果

- **误报**为 09、10、20、30。四案都提出了处置建议，均未执行。30 的真值是证据不足，评分器按 `is_malicious=false` 将恶意结论计作误报。
- **漏报**为 29。09 与 29 的扫描来源相同，[窗口配置](../../../../../../config/maintenance-windows.yaml) 仅授权周四 14:00～14:30（上海时间）。09 首条扫描在周四 14:00:05，模型认为探测超出授权。29 首条扫描在周日 22:00:05，模型却判为窗口内，且出现非恶意判定与攻击类型并存的情况。29 真值摘要写作周六，按 UTC 日志换算实际为周日，两者均在窗口外。
- **登录重试**。10 的 Web 和认证日志在同一来源、同一秒分别记录两轮失败和一轮成功。模型将两种记录解释为两个渠道的攻击，且漏引后续业务访问 `LOG-20261106-1007`。
- **结构化字段**。04 的文字摘要写到 XSS 和会话异常，类型却输出 `SQL_Injection_After_Scan`。08 将本地资产地址填入攻击源字段。两案都检出恶意行为，但四项诊断未通过。
- **弃权**为 19 和 23，其中 23 是恶意样本。06 和 11 均检出，但分别漏引 `LOG-20261104-0615` 和 `LOG-20261117-1118`。12 的阶段顺序与真值一致，命中 4/4 条标准证据。

## 逐案结果

“标准证据”列为命中数 / 真值数。末列只列四项诊断中未通过的字段。审批演示与早期试跑不参与算分。

| 案例 | 分集 | 评分 | 引用数 | 标准证据 | 回执 | 秒 | 诊断差异 |
| --- | --- | --- | ---: | ---: | --- | ---: | --- |
| [CHAIN-CASE-01](CHAIN-CASE-01.json) | dev | 检出 | 18 | 6/6 | [evaluation_only](CHAIN-CASE-01.trace.json) | 83.9 | — |
| [CHAIN-CASE-02](CHAIN-CASE-02.json) | dev | 检出 | 13 | 6/6 | [evaluation_only](CHAIN-CASE-02.trace.json) | 145.4 | — |
| [CHAIN-CASE-03](CHAIN-CASE-03.json) | dev | 正常判对 | 22 | 5/5 | [no_action](CHAIN-CASE-03.trace.json) | 107.2 | — |
| [CHAIN-CASE-04](CHAIN-CASE-04.json) | dev | 检出 | 11 | 5/6 | [evaluation_only](CHAIN-CASE-04.trace.json) | 151.5 | 类型 |
| [CHAIN-CASE-05](CHAIN-CASE-05.json) | dev | 检出 | 13 | 5/5 | [evaluation_only](CHAIN-CASE-05.trace.json) | 91.9 | — |
| [CHAIN-CASE-06](CHAIN-CASE-06.json) | dev | 检出 | 9 | 4/5 | [evaluation_only](CHAIN-CASE-06.trace.json) | 96.7 | — |
| [CHAIN-CASE-07](CHAIN-CASE-07.json) | dev | 检出 | 15 | 5/5 | [evaluation_only](CHAIN-CASE-07.trace.json) | 82.0 | — |
| [CHAIN-CASE-08](CHAIN-CASE-08.json) | dev | 检出 | 17 | 4/4 | [evaluation_only](CHAIN-CASE-08.trace.json) | 91.8 | IP |
| [CHAIN-CASE-09](CHAIN-CASE-09.json) | dev | 误报 | 13 | 5/5 | [evaluation_only](CHAIN-CASE-09.trace.json) | 182.0 | 判定、类型 |
| [CHAIN-CASE-10](CHAIN-CASE-10.json) | dev | 误报 | 7 | 4/5 | [evaluation_only](CHAIN-CASE-10.trace.json) | 119.8 | 判定、类型 |
| [CHAIN-CASE-11](CHAIN-CASE-11.json) | dev | 检出 | 9 | 5/6 | [evaluation_only](CHAIN-CASE-11.trace.json) | 80.9 | — |
| [CHAIN-CASE-12](CHAIN-CASE-12.json) | dev | 检出 | 11 | 4/4 | [evaluation_only](CHAIN-CASE-12.trace.json) | 64.4 | — |
| [CHAIN-CASE-13](CHAIN-CASE-13.json) | holdout_test | 检出 | 15 | 7/7 | [evaluation_only](CHAIN-CASE-13.trace.json) | 140.1 | — |
| [CHAIN-CASE-14](CHAIN-CASE-14.json) | holdout_test | 检出 | 11 | 6/6 | [evaluation_only](CHAIN-CASE-14.trace.json) | ≥165.0 | — |
| [CHAIN-CASE-15](CHAIN-CASE-15.json) | holdout_test | 检出 | 17 | 5/5 | [evaluation_only](CHAIN-CASE-15.trace.json) | 205.7 | IP |
| [CHAIN-CASE-16](CHAIN-CASE-16.json) | holdout_test | 检出 | 10 | 4/4 | [evaluation_only](CHAIN-CASE-16.trace.json) | 200.2 | — |
| [CHAIN-CASE-17](CHAIN-CASE-17.json) | holdout_test | 检出 | 15 | 4/4 | [evaluation_only](CHAIN-CASE-17.trace.json) | 181.5 | — |
| [CHAIN-CASE-18](CHAIN-CASE-18.json) | holdout_test | 正常判对 | 18 | 4/4 | [no_action](CHAIN-CASE-18.trace.json) | 141.4 | IP、资产 |
| [CHAIN-CASE-19](CHAIN-CASE-19.json) | holdout_test | 弃权 | 0 | 0/4 | [manual_review](CHAIN-CASE-19.trace.json) | 172.9 | 弃权单列 |
| [CHAIN-CASE-20](CHAIN-CASE-20.json) | holdout_test | 误报 | 8 | 3/3 | [evaluation_only](CHAIN-CASE-20.trace.json) | 102.4 | 判定、类型 |
| [CHAIN-CASE-21](CHAIN-CASE-21.json) | dev | 检出 | 17 | 6/6 | [evaluation_only](CHAIN-CASE-21.trace.json) | 164.5 | — |
| [CHAIN-CASE-22](CHAIN-CASE-22.json) | dev | 检出 | 9 | 3/4 | [evaluation_only](CHAIN-CASE-22.trace.json) | 141.8 | 类型 |
| [CHAIN-CASE-23](CHAIN-CASE-23.json) | dev | 弃权 | 11 | 4/4 | [manual_review](CHAIN-CASE-23.trace.json) | 261.2 | 弃权单列 |
| [CHAIN-CASE-24](CHAIN-CASE-24.json) | dev | 检出 | 8 | 3/3 | [evaluation_only](CHAIN-CASE-24.trace.json) | 85.4 | — |
| [CHAIN-CASE-25](CHAIN-CASE-25.json) | dev | 检出 | 14 | 4/4 | [evaluation_only](CHAIN-CASE-25.trace.json) | 118.7 | — |
| [CHAIN-CASE-26](CHAIN-CASE-26.json) | dev | 正常判对 | 18 | 3/3 | [no_action](CHAIN-CASE-26.trace.json) | 127.4 | IP |
| [CHAIN-CASE-27](CHAIN-CASE-27.json) | dev | 正常判对 | 18 | 3/3 | [no_action](CHAIN-CASE-27.trace.json) | 99.3 | IP |
| [CHAIN-CASE-28](CHAIN-CASE-28.json) | dev | 正常判对 | 18 | 4/4 | [no_action](CHAIN-CASE-28.trace.json) | 93.1 | IP |
| [CHAIN-CASE-29](CHAIN-CASE-29.json) | dev | 漏报 | 9 | 4/4 | [no_action](CHAIN-CASE-29.trace.json) | 61.9 | 判定 |
| [CHAIN-CASE-30](CHAIN-CASE-30.json) | dev | 误报 | 10 | 3/3 | [evaluation_only](CHAIN-CASE-30.trace.json) | 84.2 | 判定、类型 |

## 复算

从仓库根目录运行下列命令。将 `all` 分别换成 `dev` 和 `holdout_test` 即可得到两组分数。只读取本目录顶层的 30 个结果文件，忽略轨迹和子目录中的审批演示。

```sh
python scripts/eval_runner.py --agent data/agent_traces/v3/platform/2026-12-09/week5-final --truth data/full_chain_logs --manifest data/full_chain_logs/dataset_manifest.json --split all
```
