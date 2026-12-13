# 知识库与案例记忆实验记录

线上候选版 `v0.5.0-rc1` 包含 **55 张知识卡、4 张正确案例卡和 18 张纠错卡**。2026-12-12（美东时间）通过公网逐类检索，77 张卡的编号、类型和版本均与候选版清单一致。维护者记录的 Qdrant 向量点为知识库 67 个、案例库 47 个，一张卡可按规则拆成多个向量点。[线上版本清单](nas_rc1.json) · [公网跨案核验](public_check.json) · [NAS 发布记录](https://github.com/lizhikeer/hengnao-autonomous-agent/issues/61#issuecomment-7459683700)

## 检索与隔离

BGE small 将问题编码为 512 维向量，在 Qdrant 按语义召回。SQLite FTS5 用 BM25 补充日志字段和术语匹配。同一张卡的同一版本在每路只计一次，按 $0.4/(60+r_s)+0.6/(60+r_k)$ 排序。$r_s$ 和 $r_k$ 分别为语义和关键词排名，从 1 开始，缺席的一路记 0 分。接口返回命中规则、调查步骤、纠错提示及出处。

候选案例先存 SQLite，清单哈希、证据和来源通过核验后，由审核人显式批准发布。检索排除当前调查和已查询日志链关联的全部案例。缺少案件或日志链关联时只返回知识卡。

## 检索实验

两张修订卡更新至版本 2。021 按来源和客户端区分管理员日常浏览与异常会话复用。022 区分拒绝响应、成功响应和实际文件读取证据。两卡共 10 条引用，全库 85 条日志引用的场景、编号和时间均已核对。公网核验时这两张卡仍为版本 1。[源文件与证据核验](source_review.json)

| 项目 | 结果 |
| --- | --- |
| 线上候选版 Top-3 | 28/33（84.8%），同版本本地复跑的 33 题前三名顺序均与公网一致 |
| 本地修订版 Top-3 | 同一索引下，等权分块基线 28/33（84.8%），按卡加权并扩展术语后 33/33（100%） |
| 同案排除 | 27 次查询共检查 411 条结果，命中被排除案例 0 条 |
| 独立盲测回放 | 8 个场景，8 次检索，39 条返回，检出盲测来源或编号 0 条 |

Top-3 按开发题指定的目标卡是否进入前三条计分。33 道题包含原有 29 题，以及会话来源、文件读取和对象授权相关的 4 道新题。正例检索与同案排除分别测试。开发题用于调优，独立回放只核验返回内容隔离。诊断准确率由调查输出另行计算。[公网逐题排名](public_check.json) · [本地排名与隔离结果](retrieval.json)

## 复现

在仓库根目录按[知识库运行说明](../../../src/knowledge/README.md)配置 BGE、Qdrant 和 SQLite，使用独立测试库。以下审核标识仅用于本地复现。

```sh
python scripts/ops/sync_knowledge_index.py --approve-by local-release-review
python scripts/ops/sync_knowledge_index.py --manifest data/case_memories/manifest.json --approve-by local-release-review
python scripts/ops/verify_knowledge_release.py --output work/source_review.json
SECLOG_DATA_SOURCE=dataset_replay SECLOG_SEARCH_MODE=auto python scripts/eval_knowledge_retrieval.py --extra-queries data/retrieval_eval/b_case_queries.json --extra-queries data/retrieval_eval/w4_queries.json --extra-queries data/retrieval_eval/w5_queries.json --check-holdout --output work/retrieval.json
python scripts/eval_knowledge_retrieval.py --url https://seclog.91666.icu:18443 --extra-queries data/retrieval_eval/b_case_queries.json --extra-queries data/retrieval_eval/w4_queries.json --extra-queries data/retrieval_eval/w5_queries.json --output work/public_check.json
```

核对历史候选版时，将 `v0.5.0-rc1` 的 `data/` 目录导出到 `work/rc1/data/`，再运行下列命令。核对上线后的新版本时省略 `--source-root work/rc1`。

```sh
python scripts/ops/verify_knowledge_release.py --source-root work/rc1 --url https://seclog.91666.icu:18443 --output work/nas.json
```
