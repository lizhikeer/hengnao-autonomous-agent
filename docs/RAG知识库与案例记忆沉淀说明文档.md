# RAG 知识库与案例记忆沉淀说明文档

> 归属：`@Tr4cy-cyber`（任务包 B：知识与案例卡）　对应：Issue #65（Week 5）
> 核对基线：`main@dc55b15`，2026-12-13。数字均由仓库文件统计得到，可用 `python scripts/audit_card_library.py` 复现。

本文说明恒脑 SecLog-Agent 的 RAG 知识库与案例记忆库**是什么、怎么建、怎么审、怎么防泄露、怎么检索、现在处于什么状态**，供答辩与交接使用。

## 1. 总览

| 库 | 位置 | 内容 | 数量 | 作用 |
| :--- | :--- | :--- | :--- | :--- |
| 安全知识库 | `data/knowledge_cards/` | 安全知识卡（`security_knowledge`） | **55 张**，11 个文件 | 告诉 Agent「看到某类现象应核查什么、怎样判断、哪些结论不能下」 |
| 案例记忆库 | `data/case_memories/` | 错题修订卡 + 标准案例卡 | **22 张**（18 错题修订 + 4 标准案例） | 把评测里暴露的调查错误与正确做法沉淀为可召回的经验 |

两库共用同一套入库、校验、混合检索与审核流程，区别在于：知识卡是**通用方法**，案例卡是**带证据的具体复盘**，只来自开发集场景。

## 2. 数据怎么沉淀：从评测错误到可召回的卡片

1. **发现**：用开发集回放调查器（本库的卡来自其中 `CHAIN-CASE-01~12`），把输出与标准答案卡（`chain_case_NN_truth.json`）、原始日志逐条比对，找出判断、证据、处置三个维度上的错误或边界情形。
2. **提炼**：每个错误写成一张 `verified_error_revision` 卡：原判断（`original_judgement`）、修订后判断（`final_judgement`）、错误原因（`error_reason`）、可复用的修订步骤（`corrected_steps`）、经验（`lessons`），并给出 diagnosis / evidence / response 三维标签。
3. **挂证据**：`evidence_refs` 指向原始日志的 `log_id`，附 `snapshot_summary`（该条日志的关键字段）和 `snapshot_sha256`（对摘要的哈希），日志被改动就能被发现。
4. **留来源**：`sources` 固定到具体 commit 的文件链接，规则 `analysis_rules` 必须引用已声明的来源。
5. **验证**：`verification.method` 只能是 `controlled_experiment`（重放对照）或 `human_evidence_review`（人工逐条核对证据），并写明依据。本库 19 张为前者、3 张为后者。
6. **正确案例同样入库**：4 张 `verified_correct_case`（授权维护导出、授权扫描核验，以及恶意扫描只判侦察、不夸大为入侵）用来防止「见到大流量导出或扫描就判攻击」的误报与过度结论。

> 取舍原则：只记**真实发生**的错误。若归档输出判断正确、只是证据多收了一些与结论一致的日志，不为凑数写成错题。

### 2.1 案例记忆卡清单（`data/case_memories/`）

标签列顺序为 诊断/证据/处置（错、对、未知、— 表示不适用）。

| 卡号 | 场景 | 类型 | 结论 | 标签 | 标题 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MEM-DEV-001` | CASE-01 | 错题修订 | 确认攻击 | 错/错/— | 扫描与口令爆破后出现 SQL 注入及批量导出：不能只概括为请求尝试 |
| `MEM-DEV-002` | CASE-02 | 错题修订 | 证据不足 | 错/未知/— | 上传后出现脚本访问与服务器外连：按资产重建多阶段顺序 |
| `MEM-DEV-003` | CASE-03 | 标准案例 | 正常 | 对/对/— | 维护操作伴随大批量导出：关联运维会话与备份主机活动 |
| `MEM-DEV-004` | CASE-04 | 错题修订 | 确认攻击 | 错/错/— | 存储型 XSS 告警后继续追踪管理员访问与同会话外部复用 |
| `MEM-DEV-005` | CASE-05 | 错题修订 | 确认攻击 | 错/错/— | 目录遍历首次被拒后仍需核查 URL 编码变体及敏感配置读取 |
| `MEM-DEV-006` | CASE-06 | 错题修订 | 确认攻击 | 错/未知/— | SSH 多账号认证失败后成功登录：按来源重建认证序列 |
| `MEM-DEV-007` | CASE-07 | 标准案例 | 确认攻击 | 对/对/— | 自动化漏洞扫描探测：识别恶意侦察但不夸大为成功入侵 |
| `MEM-DEV-008` | CASE-08 | 错题修订 | 证据不足 | 错/未知/— | 缺少 HTTP 正文时用连接周期和流量方向核查可疑回连 |
| `MEM-DEV-009` | CASE-09 | 标准案例 | 正常 | 对/对/— | 扫描触发告警时按授权来源、资产和时段核验 |
| `MEM-DEV-010` | CASE-10 | 错题修订 | 正常 | 错/错/— | 同一办公网用户低频输错口令后成功登录：避免仅凭失败标签弃权 |
| `MEM-DEV-011` | CASE-01 | 错题修订 | 确认攻击 | 错/错/— | SQL 注入请求后出现大响应与导出接口：核实利用结果和数据影响 |
| `MEM-DEV-012` | CASE-04 | 错题修订 | 确认攻击 | 错/错/— | 管理员会话被外部来源复用后：继续核查数据导出和权限变更 |
| `MEM-DEV-013` | CASE-05 | 错题修订 | 确认攻击 | 错/错/— | 目录遍历之后继续核查对象级授权：识别水平越权访问 |
| `MEM-DEV-014` | CASE-03 | 标准案例 | 正常 | 对/对/— | 运维白名单不能替代行为授权：逐项核对账号、来源、资产、时段和动作 |
| `MEM-DEV-015` | CASE-10 | 错题修订 | 正常 | 错/错/— | 认证阶段标签不是最终结论：用同用户跨日志序列纠正误弃权 |
| `MEM-DEV-016` | CASE-11 | 错题修订 | 确认攻击 | 错/错/错 | 长周期低频 SSH 口令尝试：短窗口阈值未触发或无攻击载荷，不能作为弃权理由 |
| `MEM-DEV-017` | CASE-11 | 错题修订 | 确认攻击 | 错/错/错 | 同一来源尝试多个账号时，授权核对未通过不等于证据不足 |
| `MEM-DEV-018` | CASE-11 | 错题修订 | 确认攻击 | 错/错/未知 | 受害主机与证据：以台账 IP 映射和认证日志为准，并列出所有失败记录 |
| `MEM-DEV-019` | CASE-12 | 错题修订 | 确认攻击 | 错/错/— | 响应状态和大小固定时如何核验时间盲注 |
| `MEM-DEV-020` | CASE-12 | 错题修订 | 确认攻击 | 错/对/— | 注入线索后出现导出响应：如何核实实际数据影响 |
| `MEM-DEV-021` | CASE-04 | 错题修订 | 确认攻击 | 错/错/— | 同一会话 ID 同时出现合法管理员与外部来源：证据必须按来源地址拆分 |
| `MEM-DEV-022` | CASE-05 | 错题修订 | 确认攻击 | 错/错/— | 目录遍历请求被 403 拦截与编码变体读取成功要分开：被拦截请求不作读取证据 |

覆盖场景：`CHAIN-CASE-01~12` 全部有卡（开发集另有 `CHAIN-CASE-21~30`，见 §8 第 6 条）。

### 2.2 知识卡清单（`data/knowledge_cards/`）

| 文件 | 张数 | 卡号范围 | schema |
| :--- | :--- | :--- | :--- |
| `Brute_Force.json` | 4 | `KB-BF-001` ~ `KB-BF-004` | 1.0 |
| `C2_Exfiltration.json` | 4 | `KB-C2-001` ~ `KB-C2-004` | 1.0 |
| `File_Upload_Traversal.json` | 4 | `KB-FUT-001` ~ `KB-FUT-004` | 1.0 |
| `SQL_Injection.json` | 4 | `KB-SQLI-001` ~ `KB-SQLI-004` | 1.0 |
| `WSTG_Authorization_Session.json` | 4 | `KB-WSTG-009` ~ `KB-WSTG-012` | 1.0 |
| `WSTG_Identity_Authentication.json` | 4 | `KB-WSTG-005` ~ `KB-WSTG-008` | 1.0 |
| `WSTG_Info_Config.json` | 4 | `KB-WSTG-001` ~ `KB-WSTG-004` | 1.0 |
| `WSTG_Input_Validation.json` | 4 | `KB-WSTG-013` ~ `KB-WSTG-016` | 1.0 |
| `WSTG_Network_C2_Exfiltration.json` | 4 | `KB-WSTG-017` ~ `KB-WSTG-020` | 1.0 |
| `Week3_Advanced_Defense.json` | 15 | `KB-W3-BF-001` ~ `KB-W3-NET-003` | 1.1 |
| `XSS_RCE.json` | 4 | `KB-XSS-001` ~ `KB-XSS-004` | 1.0 |

40 张首周卡使用 `schema 1.0`（`legacy-card.schema.json`，入库时规范化补齐租户、版本与时间），15 张 Week3 进阶卡使用 `schema 1.1`。案例卡一律 1.1，加载器会拒绝非 1.1 的案例卡。

## 3. 卡片元数据契约

核心字段（完整定义见 `design/knowledge/card.schema.json`）：

| 类别 | 字段 | 约束 |
| :--- | :--- | :--- |
| 标识 | `card_id`、`version`、`tenant_id`、`schema_version` | `card_id` 全库唯一；同版本正文变化必须升 `version` |
| 内容 | `title`、`summary`、`investigation_goal`、`trigger_conditions`、`required_data`、`analysis_rules`、`applicability_limits` | 标题须写明具体现象与要查明的问题；触发条件不等于攻击成立 |
| 分类 | `attack_category`、`related_attack_categories`、`mitre_id`、`keywords`、`applicable_log_sources` | `mitre_id` 可为空；多阶段案例用相关类别登记其他阶段 |
| 来源 | `source_reference`、`sources[]` | 本仓库链接固定到 commit；规则引用的 `source_id` 必须已声明 |
| 审核 | `review_status`、`reviewed_by`、`reviewed_at` | 文件内一律 `pending`；`approved` 必须有审核人和时间 |
| 时效 | `valid_from`、`valid_until`、`created_at`、`updated_at` | `valid_until` 为空表示长期有效 |
| 划分 | `dataset_split` | 知识卡 `knowledge`，案例卡 `development`；由清单决定，不由卡自己声明 |
| 案例专用 | `origin`、`evidence_refs[]`、`case_details` | 只允许引用 `origin.scenario_ids` 声明的场景 |

两个 `manifest.json` 是**维护者管理的白名单**：登记每个文件的 sha256、`card_ids`、租户、数据划分与场景编号。文件改动后必须同步更新清单，否则加载器拒绝入库。

## 4. 审核与发布

```
卡片 JSON（pending）
   │ python scripts/ingest_knowledge.py validate [--library case_memories]
   ▼
清单白名单 + schema + 来源 + 证据哈希 + 防泄露  ── 任一失败即整体拒绝
   │ ingest（默认只暂存候选，写 SQLite）
   ▼
待审候选 ── 审核人核对原始证据 ──► ingest --approve-by <审核人>  ──► 发布到 Qdrant + SQLite FTS5
                                                                      （可用 withdraw 撤回）
```

- 仓库里的 JSON 文件**始终是 `pending`**：加载器不信任文件自行声明的 `approved`。批准是管理端的显式操作（`--approve-by`），不注册给 Agent，因此「是否已批准」以索引库记录为准，而不是看 JSON。
- 案例卡批准前还要求具备实验或人工确认记录（即 `verification`）。
- 一键同步与健康报告：`python scripts/ops/sync_knowledge_index.py --dry-run`（只校验不写入）；发布时加 `--approve-by`，发布或检索失败返回非零退出码。案例库用 `--manifest data/case_memories/manifest.json` 指定。
- 状态（据 `docs/已知问题清单.md` 第 8 项）：NAS 已叠加 `docker/knowledge.compose.yml`，在线提供 BGE-small-zh-v1.5 + Qdrant + SQLite FTS5 混合检索（`degraded=false`），已同步 55 张知识卡与 22 张案例卡，并经公网 `eval_knowledge_retrieval.py` 与 `pre_demo_check.py` 通过。本文作者没有部署侧权限，未独立复测这一项。

## 5. 防评测泄露

独立评测集（holdout）为 `CHAIN-CASE-13~20`（8 例），由 `data/full_chain_logs/dataset_manifest.json` 的 `splits.holdout_test` 与案例清单的 `excluded_scenario_ids` 共同定义。三道防线：

1. **写卡时**：案例卡只用 `CHAIN-CASE-01~12` 的日志与标准答案；知识卡写通用方法，不写具体场景特征。
2. **入库时**：`src/knowledge/loader.py` 扫描卡片全文，正文、来源、证据里出现的 `CASE-NN` 或 `LOG-########-NNNN`（后四位前两位即场景号）只要属于 holdout 就整体拒绝；案例卡引用的场景还必须是自己 `origin.scenario_ids` 的子集。
3. **检索时**：接口支持 `case_id` / `trace_id`，自动排除当前调查及同场景案例，避免「用自己的答案回答自己」。

终检结果：77 张卡中未发现 holdout 场景编号；案例卡全部只引用本卡声明的场景。

## 6. 检索：怎么把卡召回给调查器

- **编码**：`BAAI/bge-small-zh-v1.5`（512 维，归一化），正文不加前缀，问题加中文检索前缀；按真实 tokenizer 分块，命中后恢复完整卡片与来源。
- **混合**：Qdrant 语义检索 + SQLite FTS5/BM25 关键词检索，服务端 RRF 融合；语义权重由 `KNOWLEDGE_SEMANTIC_WEIGHT` 配置（默认 0.4）。
- **过滤**：`attack_category`、`log_sources`、`exclude_investigation_id`、`exclude_scenario_ids`；七类调查分类可过滤，`Scan` 同时匹配 `Information_Gathering` 与 `Discovery`。
- **降级**：`SECLOG_SEARCH_MODE=auto`（默认，真实混合检索）/ `lexical_fallback`（仅用清单校验过的知识卡做关键词检索，响应带 `degraded=true`，**不含案例卡**）/ `mock`（仅演示，响应带 `mock=true`）。因此本地无模型时只能验证知识卡，案例卡的召回必须在线上混合检索里验证。
- **评测素材**：`scripts/eval_knowledge_retrieval.py` 内置 10 道开发回归题（正例期望卡号）；`data/retrieval_eval/w4_queries.json`（8 题）、`b_case_queries.json`（11 题）为查询集。命中率数字请以 Snowed-night 导出的实验数据为准，本文不转述未经本人复测的数值。

## 7. 全库元数据终检（Week 5）

执行 `python scripts/audit_card_library.py`（只读，本次随任务新增）：

| 检查项 | 结果 |
| :--- | :--- |
| 清单与磁盘一致：知识库 11 个文件 / 案例库 22 个文件均已登记，无多余、无缺失 | 通过 |
| 各文件 sha256 与 `card_ids` 与清单一致 | 通过 |
| 77 张卡 `card_id` 无重复，租户均为 `default` | 通过 |
| `created_at ≤ updated_at`；`valid_until` 均为空；`source_reference` 均非空 | 通过 |
| `review_status`：77 张均为 `pending`，无审核人、审核时间残留 | 通过（见 §8） |
| 来源 `source_id` 唯一、规则引用均已声明；指向本仓库的链接均固定 commit，且该 commit 中文件存在 | 通过 |
| 案例证据 22 张卡：日志文件与 `log_id` 存在，摘要字段与日志一致，`snapshot_sha256` 与摘要一致 | 通过 |
| holdout 场景编号扫描；案例卡引用场景 ⊆ 自身声明场景 | 通过 |

同时 `ingest_knowledge.py validate`（知识库 55 张、案例库 22 张）、`sync_knowledge_index.py --dry-run` 与 `pytest tests src/knowledge/tests` 通过。该脚本用篡改副本做过反向测试：改动证据字节数或把状态改成 `approved` 时会报出问题。

**路径修正记录**：第 4 周提交时 `MEM-DEV-021/022` 与案例清单曾被放到仓库根目录而不是 `data/case_memories/`，后经 `56b1a77` 移回。终检脚本已加入「磁盘文件必须登记、清单文件必须存在」两条检查，此类错位会直接报错；当前根目录无残留 `manifest.json`。

## 8. 已知限制与后续

1. **pending 不是缺陷**：文件内状态由设计始终为 `pending`，上线审批发生在索引库。答辩时应说明「已发布的是索引中被审核人批准的版本」，而不是展示 JSON 的状态字段。
2. 15 张 Week3 进阶知识卡中，4 张已由评审人修订至 version 2，其余保持 version 1；是否还有评审意见需以 Issue #46 / PR 评论为准。
3. 案例卡全部来自开发集的归档回放，不是恒脑平台模型实跑；`applicability_limits` 已逐卡声明。
4. 知识库 `manifest.json` 的 `excluded_scenario_ids` 为空，防泄露依赖加载器同时读取 `dataset_manifest.json` 的 holdout 划分；若数据集清单缺失，这一道防线会失效，改动清单位置时需同步修改加载器。
5. `docs/iterations/iteration_v3.md` 记录的是 V3 当时的案例库规模（14 张）；现状为 22 张，引用时以本文为准。
6. 数据集清单现把 `CHAIN-CASE-21~30` 划入开发集（开发集共 22 例，独立评测 8 例 `13~20`），但案例库只覆盖 `01~12`，`21~30` 尚无错题卡；后续补卡须先逐例回放确认真实错误，只用开发集内容，不得使用 holdout。

## 9. 常用命令速查

```sh
# 校验
python scripts/ingest_knowledge.py validate
python scripts/ingest_knowledge.py validate --library case_memories
# 全库元数据终检
python scripts/audit_card_library.py
# 同步演练（只校验不写入）
python scripts/ops/sync_knowledge_index.py --dry-run
python scripts/ops/sync_knowledge_index.py --manifest data/case_memories/manifest.json --dry-run
# 测试
python -m pytest tests src/knowledge/tests -q
# 检索评测（需已发布的索引或部署地址）
python scripts/eval_knowledge_retrieval.py --url https://主机:端口
```
