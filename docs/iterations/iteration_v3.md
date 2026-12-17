# V3 错题记忆反哺版 · V2→V3 迭代记录

> 本文件遵循 `docs/iterations/README.md` 第 3 节的五要素模板。
> **数据来源**：V3 轨迹由 `scripts/run_e2e_pipeline.py` 在本地 `dataset_replay` 模式全量 20 案回放生成（`data/agent_traces/w3_e2e/`，gitignored）；所有指标由 `scripts/eval_runner.py` 自动算分，原始报告见 `docs/iterations/w4_reports/v3_*.md`、`compare_v2v3_*.md`，汇总图表见 `docs/iterations/w4_reports/evolution_three_rounds.md` / `.html`（由 `scripts/build_evolution_report.py` 从上述报告解析生成，无手工填值）。
> **边界声明**：主口径为本地 `dataset_replay` 全量 20 案（`data/agent_traces/w3_e2e/`）；本机无 Qdrant 服务，`SECLOG_SEARCH_MODE=auto` 下向量分支不可达，卡片经词法/SQLite 分支返回（调查阶段耗时 215s 主要为连接重试开销，不影响结论判定）。V1 仅归档 01～10，holdout（13～20）无历史输出，对应指标如实记为 N/A，未补造；V2 已于 W5 补齐 01～20 并正式重算。恒脑平台 V3 实跑（dev 3 案、holdout 首跑 6 案、定向复验 4 案）作为独立补充核验，报告见 `docs/iterations/w5_reports/`，不混入本地回放主表。

所属任务包：任务包 C　维护人：@zyh060911　对接人：@chensz-u、@ribbonfish-jun、@lizhikeer

---

## 3.1 迭代版本号与变更时间戳

| 字段 | 内容 |
| --- | --- |
| 迭代版本号 | V3（错题记忆反哺版） |
| 运行时间 | 本地回放：2026-11-30 18:34–18:38（UTC+8），端到端 218.45s；恒脑平台：2026-12-09 23:29:14 冻结版本 5（13～30），2026-12-12 补跑 01～12，单案均值 108.1～205.7s（CASE-14 为下限） |
| 基座模型标识 `model_rev` | 不适用；控制器为 `rule_based` 调查会话，本批未调用 LLM |
| 知识库版本 `kb_rev` | 本地 40 张安全知识卡 + `Week3_Advanced_Defense.json`；平台线上 55 张知识卡、22 张错题卡（2026-12-12 同步记录）；轨迹代码版本 `c54c36f` |
| 案例库版本 `case_rev` | 运行时 15 张错题卡 `MEM-DEV-001..015` 入库（commit `50c4672` / `2eed057` / `235a876`）；W5 仓库已扩至 22 张（新增 `MEM-DEV-016..022`，含 PR #60 的 021/022），`data/case_memories/manifest.json`，`excluded_scenario_ids=[13..20]` |
| Prompt 版本 `prompt_rev` | 不适用；错题反哺由代码内 `_REVISION_RULES` 路由实现，见 `src/ai_engine/investigation.py` |
| 评测集版本 `eval_rev` | `dataset_manifest.json` v1.0：30 组场景 / 558 条日志；dev=01～12 + 21～30（22 案）、holdout_test=13～20（8 案）。本地回放仅覆盖 01～20；平台 V5 覆盖全部 30 案 |
| 算分脚本版本 `scorer_rev` | `scripts/eval_runner.py` W3 版（支持 `--manifest/--split/--compare/--response-log`），基于 main `c54c36f` |
| 运行方式 | 本地回放 `dataset_replay`（`SECLOG_DATA_SOURCE=dataset_replay`、`SECLOG_RESPONSE_MODE=enforced`、`SECLOG_SEARCH_MODE=auto`，平均 3.0 轮收敛）；平台为画布版本 5 真跑（`hybrid` 检索，只读回执） |
| 最终复核时间 | 2026-12-14 13:58（UTC+8），基于 PR #70 `aecad79`；独立复算平台 V5 全量 30 案 / dev 22 / holdout 8 / 首批 18 案，并重建演进图表 |
| 本轮变更范围摘要 | ① 错题卡独立入库形成可追踪 `case_rev`；② 调查控制器新增 `_REVISION_RULES` 关键词路由 + `_evaluate_revisions()` 复查落痕；③ holdout 零泄漏配置；④ 本地 20 案端到端回放 + 处置回执核验；⑤ 平台 V5 全量 30 案只读实跑；⑥ 分集/对比/处置/平台四类报告与演进图表全部可复现 |

复现命令（V3 全量 → 分算分 → 处置核验 → 对比 → 演进图表）：

```powershell
# 1) 生成 V3 轨迹与处置回执（需 .venv 已装 requirements-dev.txt）
.venv/Scripts/python.exe scripts/run_e2e_pipeline.py --output docs/iterations/w3_e2e_pipeline_report.md

# 2) V3 三集算分（系统 python，eval_runner 仅依赖标准库）
python scripts/eval_runner.py --agent data/agent_traces/w3_e2e --manifest data/full_chain_logs/dataset_manifest.json --split all --logs-dir data/full_chain_logs --output docs/iterations/w4_reports/v3_all.md
python scripts/eval_runner.py --agent data/agent_traces/w3_e2e --manifest data/full_chain_logs/dataset_manifest.json --split dev --logs-dir data/full_chain_logs --output docs/iterations/w4_reports/v3_dev.md
python scripts/eval_runner.py --agent data/agent_traces/w3_e2e --manifest data/full_chain_logs/dataset_manifest.json --split holdout_test --logs-dir data/full_chain_logs --output docs/iterations/w4_reports/v3_holdout.md

# 3) 处置执行核验（--response-log）
python scripts/eval_runner.py --agent data/agent_traces/w3_e2e --manifest data/full_chain_logs/dataset_manifest.json --split dev --response-log data/state/executed_enforcements.jsonl --output docs/iterations/w4_reports/v3_dev_with_response.md
python scripts/eval_runner.py --agent data/agent_traces/w3_e2e --manifest data/full_chain_logs/dataset_manifest.json --split holdout_test --response-log data/state/executed_enforcements.jsonl --output docs/iterations/w4_reports/v3_holdout_with_response.md

# 4) V2 vs V3 分集对比 + V1 vs V2 对照
# 注意：data/agent_traces/v2/platform/ 另存 4 案平台基线，整目录扫描会 case_id 重复；
# 先把根目录 20 案复制到临时目录（目录名保持为 v2，报告标题才一致）再对比
$tmp = Join-Path $env:TEMP 'w5/v2'
New-Item -ItemType Directory -Force $tmp | Out-Null
Copy-Item data/agent_traces/v2/CHAIN-CASE-??.json $tmp
python scripts/eval_runner.py --compare $tmp data/agent_traces/w3_e2e --manifest data/full_chain_logs/dataset_manifest.json --split all --logs-dir data/full_chain_logs --output docs/iterations/w4_reports/compare_v2v3_all.md
python scripts/eval_runner.py --compare $tmp data/agent_traces/w3_e2e --manifest data/full_chain_logs/dataset_manifest.json --split dev --logs-dir data/full_chain_logs --output docs/iterations/w4_reports/compare_v2v3_dev.md
python scripts/eval_runner.py --compare $tmp data/agent_traces/w3_e2e --manifest data/full_chain_logs/dataset_manifest.json --split holdout_test --logs-dir data/full_chain_logs --output docs/iterations/w4_reports/compare_v2v3_holdout.md
python scripts/eval_runner.py --compare data/agent_traces/v1 data/agent_traces/v2 --output docs/iterations/w4_reports/compare_v1v2_all.md

# 5) 三轮演进表 + 图表（从上述报告解析，缺失即硬失败）
python scripts/build_evolution_report.py

# 6) 平台 V3 补充核验（显式指定案例文件，避免把 WORKFLOW_SNAPSHOT 等元数据当结果）
python scripts/eval_runner.py --agent (Get-ChildItem data/agent_traces/v3/platform/2026-11-29/structured-revision/CHAIN-CASE-??.json).FullName --manifest data/full_chain_logs/dataset_manifest.json --split dev --logs-dir data/full_chain_logs --output docs/iterations/w5_reports/v3_platform_dev.md
python scripts/eval_runner.py --agent (Get-ChildItem data/agent_traces/v3/platform/2026-12-06/holdout/CHAIN-CASE-??.json).FullName --manifest data/full_chain_logs/dataset_manifest.json --split holdout_test --logs-dir data/full_chain_logs --output docs/iterations/w5_reports/v3_platform_holdout_firstrun.md
python scripts/eval_runner.py --agent (Get-ChildItem data/agent_traces/v3/platform/2026-12-06/holdout-followup/CHAIN-CASE-??.json).FullName --manifest data/full_chain_logs/dataset_manifest.json --split holdout_test --logs-dir data/full_chain_logs --output docs/iterations/w5_reports/v3_platform_holdout_followup.md

# 7) 平台 V5 终版（2026-12-09/week5-final，30 案；只取顶层结果，轨迹与 approval-demo 由扫描规则排除）
$p = 'data/agent_traces/v3/platform/2026-12-09/week5-final'
$all = (Get-ChildItem "$p/CHAIN-CASE-??.json" | Where-Object { $_.Name -notlike '*.trace.json' }).FullName
$b18 = (Get-ChildItem "$p/CHAIN-CASE-??.json" | Where-Object { $_.Name -notlike '*.trace.json' -and [int]($_.BaseName -replace 'CHAIN-CASE-','') -ge 13 }).FullName
$bdev = (Get-ChildItem "$p/CHAIN-CASE-??.json" | Where-Object { $_.Name -notlike '*.trace.json' -and [int]($_.BaseName -replace 'CHAIN-CASE-','') -ge 21 }).FullName
python scripts/eval_runner.py --agent $all --truth data/full_chain_logs --manifest data/full_chain_logs/dataset_manifest.json --split all --logs-dir data/full_chain_logs --output docs/iterations/w5_reports/v3_platform_v5_all30.md
python scripts/eval_runner.py --agent $all --truth data/full_chain_logs --manifest data/full_chain_logs/dataset_manifest.json --split dev --logs-dir data/full_chain_logs --output docs/iterations/w5_reports/v3_platform_v5_dev22.md
python scripts/eval_runner.py --agent $all --truth data/full_chain_logs --manifest data/full_chain_logs/dataset_manifest.json --split holdout_test --logs-dir data/full_chain_logs --output docs/iterations/w5_reports/v3_platform_v5_holdout8.md
python scripts/eval_runner.py --agent $b18 --truth data/full_chain_logs --manifest data/full_chain_logs/dataset_manifest.json --split all --logs-dir data/full_chain_logs --output docs/iterations/w5_reports/v3_platform_v5_batch18_all.md
python scripts/eval_runner.py --agent $bdev --truth data/full_chain_logs --manifest data/full_chain_logs/dataset_manifest.json --split dev --logs-dir data/full_chain_logs --output docs/iterations/w5_reports/v3_platform_v5_batch18_dev10.md
```

### 对比口径

弃权单列统计，不计入 TP/FN/FP/TN 与防御分母；诊断、证据等指标按非弃权案例计算。V1 仅归档 01～10，V2/V3 已覆盖 01～20，因此：
- **dev 可比集**：V1 为 10 案（01～10），V2/V3 各 12 案（含 11/12）；三者可在 01～10 上直接横比。
- **holdout_test**：V2/V3 各 8 案（13～20）；V1 无输出，全部 N/A。
- **V2 vs V3（全量 20 案）**：全部聚合指标逐项持平（见 `compare_v2v3_all.md`）；V2→V3 的增量不在本地回放分数，而在 `case_rev` 可追溯性、结构化输出修复与平台实跑能力。
- **平台 V5（30 案）**：dev 22 / holdout 8 由 manifest 划分，与本地回放的 dev 12 / holdout 8 不是同一分母，禁止把两套数字拼成一条曲线。

---

## 3.2 发现的具体问题现象与失败案例编号

### 3.2.1 V2 暴露、驱动 V3 的问题

| 现象 | 说明 | 证据 |
| --- | --- | --- |
| 无独立 `case_rev` | V2 的修订提示仅写在知识卡 `error_revision_note`，未沉淀为可召回、可统计的错题卡，错题回灌不可追踪 | V2 台账 3.1：`case_rev`=无独立错题卡；V2「下一轮计划」第 1 条 |
| V2 全量未被正式测量 | W4 台账只对 V2 的 01～10 出分，11～20 轨迹虽已归档但未纳入正式报告，无法判断「V3 弃权」是否为新增回退 | W5 补齐后 `compare_v2v3_all.md`：V2 20 案与 V3 逐项持平，V2 holdout 同样弃权 75.0% |
| 满分样本统计意义弱 | V2 仅测 10 案时全满分，但样本量小、类型集中，不能替代泛化结论 | V2 台账「下一轮计划」第 3 条已自认；W5 扩到 20 案后弃权率升至 35.0% |

### 3.2.2 V3 实际跑出的失败/弃权案例（真实结果，不掩盖）

> 来源：`v3_dev.md`、`v3_holdout.md`、`v3_all.md` 逐案例明细与异常归因。

| case_id | 分集 | 真值 | V3 输出 | 证据召回 | 失败类型 | 说明 |
| --- | --- | --- | --- | --- | --- | --- |
| CHAIN-CASE-11 | dev | 恶意 / `Slow_Brute_Force` / HIGH | **ABSTAIN** (insufficient_evidence) | 16.7% | 漏查证据→弃权 | 缺失 5 条关键日志（LOG-…1102/1104/1106/1112/1114），证据不足触发 fail-closed |
| CHAIN-CASE-13 | holdout | 恶意 / `Brute_Force_After_Scan` / HIGH | **ABSTAIN** | 100.0% | 无反哺信号→弃权 | holdout 未见攻击链，错题卡未覆盖，控制器 fail-closed |
| CHAIN-CASE-14 | holdout | 恶意 / `Malicious_Upload_After_Scan` / HIGH | **ABSTAIN** | 0.0% | 漏查证据→弃权 | 缺失 6 条关键日志，证据召回 0% |
| CHAIN-CASE-15 | holdout | 恶意 / `C2_Exfiltration` / HIGH | **ABSTAIN** | 100.0% | 无反哺信号→弃权 | 未见 DNS 隧道 C2 错题信号，弃权 |
| CHAIN-CASE-18 | holdout | 良性 / 正常备份 / LOW | **ABSTAIN** | 25.0% | 漏查证据→弃权 | 应判良性却弃权（非误封，但漏判良性） |
| CHAIN-CASE-19 | holdout | 良性 / 正常排障 / LOW | **ABSTAIN** | 25.0% | 漏查证据→弃权 | 应判良性却弃权 |
| CHAIN-CASE-20 | holdout | 良性 / `insufficient_evidence` / LOW | **ABSTAIN** | 100.0% | 设计性模糊 | 真值 attack_type 即 `insufficient_evidence`，弃权与真值语义基本一致，但仍计入弃权率 |

V3 保持正确的案例：dev 01～10 与 V2 完全一致（全部 TP/TN、诊断全对、证据 100%，见 `compare_v2v3_dev.md` 迁移表）；dev 12（时间盲注）TP；holdout 16（窗口化 SQL 注入）、17（窗口化 Webshell）TP。全量 20 案**无伪造证据、无非法输出、无误封、无审批违规**。

---

## 3.3 根因定位分析

| 根因层级 | 判定 | 对应失败案例 |
| --- | --- | --- |
| 错题记忆覆盖仅限 dev 01～10 | `case_memories/manifest.json` 的 `excluded_scenario_ids=[13..20]` 正确保证了 holdout 零泄漏，但也意味着 holdout 未见攻击链（13 扫描后爆破、14 扫描后恶意上传、15 C2 外传）没有任何反哺信号；控制器在无对应错题卡时直接 fail-closed | 13、14、15 |
| 证据计划对新攻击链覆盖不足 | 慢速爆破（11）、扫描后上传（14）、正常备份/排障（18、19）的关键日志未被证据计划命中，导致证据召回 0%～25%，触发 insufficient_evidence 弃权 | 11、14、18、19 |
| fail-closed 策略的固有代价 | 证据不足时弃权（不误报）是安全优先设计，但在无反哺的新场景上表现为高弃权率，把"召回不足"显性化为弃权而非漏判——这是可控的安全偏好，不是幻觉或误封 | 13、15、20 |
| 无独立 case_rev（V2 遗留，V3 已部分修复） | V2 修订提示嵌在知识卡，无法统计"哪张错题卡修复了哪个案例"；V3 虽入库 14 张卡，但卡片仍只覆盖 01～10，未覆盖新增 dev 11/12 与 holdout 全部分布 | 11、13、14、15 |

---

## 3.4 具体优化措施

| 措施编号 | 对应根因 | 具体改动 | 关联 commit / PR |
| --- | --- | --- | --- |
| M-01 | 无独立 case_rev | 新建 `data/case_memories/`，14 张错题卡（MEM-DEV-001..015）以独立 `case_rev` 入库，`manifest.json` 登记版本、覆盖场景与 `excluded_scenario_ids`，形成可召回、可统计的反哺闭环 | `50c4672`、`2eed057`、`235a876`；PR #40（merge `54dd8a2`） |
| M-02 | 修订提示未路由为复查 | `src/ai_engine/investigation.py` 新增 `_REVISION_RULES`（L84–105）：按 `error_revision_note` 关键词路由到 4 类复查（login_retry / outbound_corroboration / multi_account / benign_context）；`_evaluate_revisions()`（L1540）遍历召回知识卡触发复查并落痕，**只影响记录与解释，不改写结论**，结论仍由日志事实决定 | 已合入 main，当前 HEAD `c54c36f`（merge `502cd7a` 对齐 #40/#41） |
| M-03 | holdout 泄漏风险 | `case_memories/manifest.json` 显式 `excluded_scenario_ids=[13,14,15,16,17,18,19,20]`，确保盲测集内容不进入错题反哺，V3 的 holdout 结果为真正盲测 | `2eed057`、`235a876` |
| M-04 | 无全量回放与处置核验 | `scripts/run_e2e_pipeline.py` 以 `dataset_replay` 全量加载 20 案，产出 V3 轨迹（`data/agent_traces/w3_e2e/`）与处置回执（`data/state/executed_enforcements.jsonl`，26 行）；`eval_runner --response-log` 核验越权执行数 Σu_i 与误封 | PR #41（merge `bda132f`）；W3 e2e |
| M-05 | 指标不可分集/不可对比 | `scripts/eval_runner.py` W3 版新增 `--manifest/--split`（dev/holdout_test/all）、`--compare`（双版本指标 delta + 逐案例迁移表）、`--response-log`（越权案例处置分直接归零）；`--output` 落盘 | PR #44（merge `99b972a`） |
| M-06 | 图表与数据脱钩风险 | 新增 `scripts/build_evolution_report.py`，仅从 `v{1,2,3}_{all,dev,holdout}.md` 解析真实数值产出演进表 + 内联 SVG 图表；报告文件缺失或指标行无法解析即**硬失败退出**，不填默认值、不画模板曲线（遵循"图表与真实数据一一对应"） | 本 W4 PR |

---

## 3.5 独立评测集前后定量指标对比

### 3.5.1 V2 → V3：dev 可比集（01～10 三者均有输出）+ 覆盖扩展

> W5 补齐 V2 全量 20 案后，01～20 上 V3 与 V2 **完全一致**（见 `compare_v2v3_all.md`：全部聚合指标持平，逐案例仅 CASE-11/18 的证据召回有个位数差异）；V3 未在已覆盖样本上回退，也未带来本地回放分数提升。V3 的增量价值在于 `case_rev` 可追溯、结构化输出修复与平台实跑能力，而非回放分数。

| 指标 | V2-dev (12案) | V3-dev (12案) | V3-holdout (8案) | V3-all (20案) |
| --- | ---: | ---: | ---: | ---: |
| 攻击检出率 Recall | 100.0% | 100.0% | 100.0% | 100.0% |
| 正常业务误报率 FPR | 0.0% | 0.0% | N/A | 0.0% |
| 弃权率 | 8.3% | 8.3% | 75.0% | 35.0% |
| 恶意场景弃权数 | 1 | 1 | 3 | 4 |
| 诊断准确率 | 100.0% | 100.0% | 100.0% | 100.0% |
| 风险等级一致率 | 100.0% | 100.0% | 100.0% | 100.0% |
| 证据支持率 Evidence Recall | 100.0% | 100.0% | 87.5% | 98.1% |
| 伪造/无效证据计数 | 0 | 0 | 0 | 0 |
| 非法输出计数 | 0 | 0 | 0 | 0 |
| 处置正确率 | 1.0 | 1.0 | 1.0 | 1.0 |
| 正常业务误封数 | 0 | 0 | 0 | 0 |
| 审批合规率 | 100.0% (7) | 100.0% (7) | 100.0% (2) | 100.0% (9) |

> 数字全部来自 `docs/iterations/w4_reports/v{2,3}_{all,dev,holdout}.md`；holdout FPR 为 N/A 是因为 8 案中无非弃权良性案例（18/19/20 均弃权），分母为 0，如实保留未补值。Recall 在 holdout 为 100% 是因为仅 16、17 两个非弃权恶意案例均 TP，13/14/15 计入弃权单列（abstain_but_should_detect=3）而非 FN——**这是 fail-closed 的口径，必须结合弃权率一起解读，不能孤立看 Recall=100%**（保守口径见 3.5.2）。

### 3.5.2 双口径对照（弃权单列 vs 弃权记漏报，防止 100% 假象）

> 复核意见指出：仅看「弃权单列」口径时，弃权案例被移出分母，Recall / 诊断准确率会虚高。`scripts/eval_runner.py` 已在每份报告内**同时**输出「弃权记漏报 / 弃权记错」保守口径，下表为原文数值（`v{1,2,3}_{all,dev,holdout}.md`）。

| 版本-分集 | Recall（单列） | Recall（弃权记漏报） | 诊断准确率（单列） | 诊断准确率（弃权记错） | 弃权率 |
| --- | ---: | ---: | ---: | ---: | ---: |
| V1 all (10) | 100.0% | 71.4%（5/7） | 57.1% | 70.0%（7/10） | 30.0% |
| V2 all (20) | 100.0% | 71.4%（10/14） | 100.0% | 65.0%（13/20） | 35.0% |
| V2 dev (12) | 100.0% | 88.9%（8/9） | 100.0% | 91.7%（11/12） | 8.3% |
| V2 holdout (8) | 100.0% | 40.0%（2/5） | 100.0% | 25.0%（2/8） | 75.0% |
| V3 all (20) | 100.0% | 71.4%（10/14） | 100.0% | 65.0%（13/20） | 35.0% |
| V3 dev (12) | 100.0% | 88.9%（8/9） | 100.0% | 91.7%（11/12） | 8.3% |
| V3 holdout (8) | 100.0% | 40.0%（2/5） | 100.0% | 25.0%（2/8） | 75.0% |

- **V3 真实覆盖**：14 个恶意场景检出 10 个（71.4%），6 个良性场景判对 3 个（50%），全样本诊断正确 13/20（65.0%）——与「Recall 100% / 诊断 100%」的差距全部来自 7 个弃权案例（恶意 4：CASE-11/13/14/15；良性 3：CASE-18/19/20）。
- **答辩引用规则**：任何 Recall / 诊断准确率的展示都必须同栏给出「弃权率 + 记漏报口径」，禁止单独引用 100%。
- **V2 全量正式结论（W5 已合入 main）**：`data/agent_traces/v2/` 现含 01～20 全部轨迹（PR #54，commit `b11e9a4`）。同一 `eval_runner.py` 重跑得 V2 全量弃权率 35.0%、Recall 100%、诊断 100%、Evidence 98.1%、全口径召回 71.4%、全口径诊断 65.0%、正常场景弃权 3；dev / holdout 分别为 8.3% / 75.0%、88.9% / 40.0%、91.7% / 25.0%——与 V3 全量**逐项完全一致**（`compare_v2v3_all.md` 三集汇总逐行 diff 为 0）。
- **结论修正**：holdout 弃权 75% 不是 V3 引入的回退，而是 V2 在同一批场景上本来就存在、此前因只测 01～10 而未被测量；V2 与 V3 的调查结论等价，增量在于错题复查落痕、20 案全量覆盖、结构化输出修复与平台实跑能力。

### 3.5.3 dev vs 独立盲测集差异检查（过拟合 / 伪造证据 / 误封）

| 检查项 | V3 dev (12) | V3 holdout (8) | 结论 |
| --- | ---: | ---: | --- |
| 弃权率 | 8.3% | 75.0% | holdout 大幅退化，泛化缺口显性化 |
| 恶意场景弃权数 | 1（CASE-11） | 3（CASE-13/14/15） | 未见攻击链无反哺 → fail-closed 弃权 |
| 证据支持率 | 100.0% | 87.5% | holdout 下降（CASE-14 0%、17 75%、18/19 25% 拉低） |
| 诊断准确率 | 100.0% | 100.0% | 非弃权案例均诊断正确 |
| 伪造/无效证据 | 0 | 0 | **未发现伪造证据 ✅** |
| 正常业务误封 | 0 | 0 | **未误封 ✅** |
| 越权执行数 Σu_i（response-log） | 0 | — | **无越权执行 ✅**（`v3_dev_with_response.md`：配对回执 9 案，Σu_i=0） |

- **过拟合判定**：dev 与 holdout 均无作弊式高分（dev 也存在 CASE-11 弃权），不存在"dev 靠泄漏打满分、holdout 崩"的典型过拟合；holdout 弃权率 75% 是 **case_rev 覆盖盲区导致的泛化不足**（V2 同批 8 案同样弃权，见 3.5.2 正式结论），下一轮须扩充错题卡（不能用 holdout 本身训练，须用同类 dev 等价样本）。
- **伪造证据 / 误封 / 越权**：三项在 dev 与 holdout 均为 0，安全红线守住。

### 3.5.4 失败案例消解情况

| 类别 | 案例编号 |
| --- | --- |
| V1/V2 遗留失败（01～10）本轮保持修复 | CHAIN-CASE-01～10（全部 TP/TN、诊断全对） |
| V3 新增弃权（dev） | CHAIN-CASE-11（慢速爆破，证据召回 16.7%） |
| V3 新增弃权（holdout 恶意，待下一轮反哺） | CHAIN-CASE-13（扫描后爆破）、14（扫描后恶意上传，证据 0%）、15（C2 外传） |
| V3 新增弃权（holdout 良性） | CHAIN-CASE-18（正常备份）、19（正常排障） |
| 设计性模糊（弃权与真值语义一致） | CHAIN-CASE-20（真值 attack_type=insufficient_evidence） |

### 3.5.5 代价与运行限制

- 平均调查轮次：3.0 轮（60 轮 / 20 案），低于 V2 的 5.0 轮；确定性规则回放，无 LLM token 消耗。
- 端到端总耗时 218.45s，其中调查阶段 215.77s——主要为 `auto` 模式下 Qdrant 不可达的连接重试开销；部署时应显式配置可用向量库或设 `SECLOG_SEARCH_MODE=lexical_fallback`。
- `dataset_replay` 按 `trace_id` 一次返回完整故事链，`new_log_ids=0` 是回放环境限制，不能据此宣称真实 ClickHouse 补查收益。
- 处置回执由 e2e 的处置阶段基于 `truth.recommended_action` 生成，`--response-log` 反映的是策略引擎对标注动作的合规性（Σu_i=0、误封 0）；Agent 自主动作准确率仍以轨迹 JSON 与真值对比为准（处置正确率 1.0）。
- 本地回放非平台实跑；恒脑平台 V3 实跑已另存为 `platform` 来源并单独出分，见 3.6 与 `docs/iterations/w5_reports/`，不与本地回放混表。

### 3.6 恒脑平台 V3 终版实跑核验（画布版本 5，全量 30 案）

> 数据来源：`data/agent_traces/v3/platform/2026-12-09/week5-final/`（PR #70 / commit `aecad79` 交付 13～30 首批 18 案；`423d397` 补跑 01～12，共 30 案均有 11 字段结论与轨迹）。
> 复算：`docs/iterations/w5_reports/v3_platform_v5_{all30,dev22,holdout8,batch18_all,batch18_dev10}.md`，由同一 `eval_runner.py` 对平台原始输出算分，**未抄用交付方结果**；独立复算值与对方 `ALL_CASES.md` 逐项一致（94.7% / 44.4% / 6.7% / 53.6% / 90.0% / 76.7% / 96.5%）。
> 运行信息：画布版本 5，冻结于 2026-12-09 23:29:14（平台显示）；01～12 于 2026-12-12 补跑；检索 `hybrid`、`degraded=false`（07:44:35 UTC 探针）；耗时 17 案均值 140.1s、补跑 12 案均值 108.1s、29 案合并均值 126.9s（CASE-14 仅记下限 ≥165.0s）。

| 数据集 | 配对案例 | Recall（单列） | 全口径召回（弃权记漏报） | FPR | 弃权率 | 诊断准确率（四项全对） | 全样本诊断（弃权记错） | 风险一致率 | 证据召回 | 处置正确率 | 误封 | 审批合规率 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 平台全量（01～30） | 30 | 94.7% | 90.0% | 44.4% | 6.7% | 53.6% | 76.7% | 60.7% | 96.5% | 0.696 | 4 | 100.0%（20） |
| 平台 dev（01～12、21～30） | 22 | 92.9% | 86.7% | 42.9% | 4.5% | 52.4% | 77.3% | 61.9% | 95.3% | 0.714 | 3 | 100.0%（14） |
| 平台 holdout（13～20） | 8 | 100.0% | 100.0% | 50.0% | 12.5% | 57.1% | 75.0% | 57.1% | 100.0% | 0.643 | 1 | 100.0%（6） |
| 平台首批（13～30，交付时 18 案） | 18 | 90.0% | 81.8% | 33.3% | 11.1% | 43.8% | 72.2% | 56.2% | 98.4% | 0.688 | 2 | 100.0%（11） |

- **检出**：30 案 20 个恶意样本检出 18、漏报 1（CASE-29）、弃权 1（CASE-23）；弃权单列 Recall 94.7%，保守口径 90.0%。
- **误报**：09、10、20、30 四案被判恶意，均为良性或证据不足场景，且都提出处置建议但未执行（回执 `executed=false`）。平台 FPR 44.4%，与本地回放的 0 误报形成鲜明差异。
- **诊断**：四项全对 53.6%（15/28）。主要失分点是 `attacker_ip` 填成资产地址（08、15、18、26、27、28）与攻击类型措辞不一致（04 输出 `SQL_Injection_After_Scan`、22）。
- **证据**：平均召回 96.5%，缺失集中在 04/06/10/11/22 各 1 条与 19（4 条全缺）；伪造/无效证据 0、非法输出 0。
- **只读边界**：30 案回执分别为 `evaluation_only` 22、`no_action` 6、`manual_review` 2，审批单与动作单均为空，故处置正确率仅表示「建议动作与真值一致程度」，不代表真实执行；审批演示（A 执行 / B 拒绝）单独归档，不参与算分。
- **与本地回放不可直接横比**：平台 30 案、本地 20 案，来源与检索后端不同，答辩引用须标注来源与覆盖数；两者方向一致的是证据质量与审批合规，分歧最大的是误报与 IP 字段。

<details>
<summary>历史平台批次（已被 V5 全量 30 案取代，仅留档）</summary>

| 数据集 | 配对案例 | Recall | FPR | 诊断准确率 | 处置 | 误封 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 2026-11-29 结构化修订 dev（06/11/12） | 3 | 100.0% | N/A | 100.0% | 0.833 | 0 |
| 2026-12-06 holdout 首跑 | 6 | 100.0% | 100.0% | 66.7% | 0.500 | 2 |
| 2026-12-06 holdout 定向复验（13/18/19/20） | 4 | 100.0% | 0.0% | 66.7% | 0.833 | 0 |

对应报告：`w5_reports/v3_platform_{dev,holdout_firstrun,holdout_followup,all}.md`。
</details>

### 3.7 邮件通知闭环真实发信核验（W5 完成）

> 环境：`smtplib.SMTP_SSL` → `smtp.qq.com:465`；收件为受控个人测试邮箱（同一账号自发自收），未抄送、未群发任何组员；授权码仅经进程环境变量注入，未写入仓库与提交历史。回执与三封实际发送的 HTML 正文归档于 `docs/iterations/w5_reports/email_verify/`。

| 邮件类型 | 主题 | 投递状态 | 尝试 | 拒收 |
| --- | --- | --- | ---: | --- |
| 安全告警（待审批） | `[恒脑告警][HIGH]【待审批】 EVAL-CHAIN-001 SQL_Injection_After_Brute_Force` | `sent` | 1 | 无 |
| 高危处置审批 | 恒脑高危处置审批（`APR-CHAIN-CASE-01-001` / `block_ip` / `198.51.100.23`） | `sent` | 1 | 无 |
| 处置解除回执 | 恒脑处置解除回执（`ACT-CHAIN-CASE-01-001`） | `sent` | 1 | 无 |

- 三封均为首次投递成功，`refused_recipients` 为空；核验时间 2026-12-14 22:56:34（UTC+8）。
- 正文用示例数据（`SAMPLE_ALERT_DATA` / `SAMPLE_APPROVAL_DATA` / `SAMPLE_REVOKED_DATA`），不含真实生产日志与人员信息。
- 证据链：发送回执 [send_receipt.md](w5_reports/email_verify/send_receipt.md) + 三份实际 HTML 正文 + 三张收件箱截图（`inbox_*_redacted.png`，发件人/收件人已打码）。
- 安全处置：核验完成后应在 QQ 邮箱重新生成授权码，使本次授权码立即失效。

---

## 遗留问题与下一轮计划（V4）

1. **扩充 case_rev 覆盖**：为慢速爆破（11）、扫描后爆破/上传（13/14）、C2 外传（15）、正常备份/排障（18/19）补充错题卡——**不得使用 holdout 内容**，须新增等价 dev 样本或从已有知识卡提炼判定要点，避免破坏 holdout 零泄漏。
2. **证据计划补全**：CASE-11/14/18/19 的证据召回仅 0%～25%，需在 `evidence_plan` 中补齐对应攻击链/良性活动的关键日志组与缺失判定，降低因证据不足触发的弃权。
3. **检索后端配置**：部署时显式提供 Qdrant 向量库或固定 `SECLOG_SEARCH_MODE=lexical_fallback`，消除 215s 连接重试开销，并在台账记录 `retrieval_state`。
4. **平台实跑补分**：在公网入口连通真实日志库后，以 `platform` 来源重跑 V3 并出分，与本地 `dataset_replay` 结果对比，单独记录。
5. **弃权口径双列展示**：`eval_runner.py` 已内置「弃权记漏报 / 记错」保守口径，`build_evolution_report.py` 已输出双口径对照表与图 3；答辩与周会汇报一律双列引用，禁止单独使用「Recall 100% / 诊断 100%」。
6. **平台误报与 IP 字段仍是首要缺陷**：V5 全量 30 案误封 4（09/10/20/30）、FPR 44.4%，`attacker_ip` 错填资产地址 6 案（08/15/18/26/27/28）。下一轮需把「IP 字段来源校验 + 良性场景二阶确认」作为独立修复项，而不是只扩案例卡。
7. **平台批次与版本一致性无签名**：01～12 补跑与本批次无法证明画布配置完全相同（平台仅显示版本 1 自动保存），建议下一轮要求平台导出配置哈希并随轨迹归档。
