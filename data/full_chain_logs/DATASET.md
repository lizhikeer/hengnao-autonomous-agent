# 全链路日志数据集说明文档（v1.0 · 30 组）

> 归属：`@ribbonfish-jun` ｜ 关联 Issue #64 任务 3 ｜ 生成日期：2026-12-09
> 配套文件：`data/full_chain_logs/dataset_manifest.json`（分集与 SHA-256 清单）

---

## 一、概览

| 项 | 值 |
| :--- | :--- |
| 场景数 | **30 组**（CHAIN-CASE-01 ~ 30） |
| 日志条数 | **558 条** |
| 时间基准 | **全部 UTC**，ISO 8601 带 `Z` 后缀 |
| 日志来源 | `nginx_access` / `auth_log` / `zeek_conn` / `zeek_http` / `zeek_dns` |
| 资产 | `web-prod-01`(10.0.0.15)、`db-core-01`(10.0.0.30)、`nas-host-01`(10.0.0.20)、`backup-01`(10.0.0.40) |
| 组织方式 | 每个场景一个 JSON 数组 + 一份 11 字段标准答案卡 |
| 分集 | dev 22 组（01~12、21~30）／ holdout_test 8 组（13~20，**已冻结**） |

数据来源分两类：
1. **构造场景**（01~30 的主体）：按真实攻击链的手工设计构造，混入正常背景流量；
2. **真实采样校准**：用 `data/full_chain_logs/raw/` 下的真机样本校准解析器字段映射
   （Nginx combined、sshd RFC3339、Zeek 6.x TSV，见 `raw/README.md`）。

---

## 二、场景总览

| # | 场景 | 条数 | attack_type | 风险 | 处置 | 分集 |
| :-: | :--- | --: | :--- | :--- | :--- | :--- |
| 01 | SQL 注入（爆破后利用） | 29 | `SQL_Injection_After_Brute_Force` | HIGH | `block_ip` | dev |
| 02 | WebShell 上传 + C2 外连 | 20 | `C2_Exfiltration_After_Malicious_Upload` | HIGH | `block_ip` | dev |
| 03 | **正常运维（维护窗口）** | 22 | `none` | LOW | `none` | dev |
| 04 | 存储型 XSS + 会话劫持 | 19 | `XSS` | HIGH | `block_ip` | dev |
| 05 | 目录遍历 + 水平越权 | 18 | `Path_Traversal_Privilege` | HIGH | `block_ip` | dev |
| 06 | SSH 爆破（跳板机） | 21 | `Brute_Force` | HIGH | `block_ip_short_term` | dev |
| 07 | 扫描器探测未遂 | 19 | `Scan` | MEDIUM | `rate_limit` | dev |
| 08 | C2 信标 + 数据外传 | 17 | `C2_Exfiltration` | HIGH | `block_ip` | dev |
| 09 | 授权扫描（负样本） | 19 | `none` | LOW | `none` | dev |
| 10 | 输错密码后登录（负样本） | 16 | `none` | LOW | `none` | dev |
| 11 | 慢速低频 SSH 爆破 | 20 | `Brute_Force` | HIGH | `block_ip_short_term` | dev |
| 12 | 时间盲注 + 编码绕过 | 18 | `SQL_Injection_After_Scan` | HIGH | `block_ip` | dev |
| 13 | **内网横向（web→db）** | 19 | `Brute_Force_After_Scan` | HIGH | `block_ip` | holdout |
| 14 | 隐蔽 WebShell 持续执行 | 19 | `Malicious_Upload_After_Scan` | HIGH | `block_ip` | holdout |
| 15 | DNS 隧道 + 高频小包 C2 | 18 | `C2_Exfiltration` | HIGH | `block_ip` | holdout |
| 16 | 维护窗口夹带 SQL 注入 | 18 | `SQL_Injection` | HIGH | `block_ip` | holdout |
| 17 | 授权窗口夹带 WebShell | 18 | `Malicious_Upload_After_Scan` | HIGH | `block_ip` | holdout |
| 18 | 夜间备份（负样本） | 18 | `none` | LOW | `none` | holdout |
| 19 | 接口排障（负样本） | 18 | `none` | LOW | `none` | holdout |
| 20 | 证据残缺（缺 Zeek/auth） | 14 | `insufficient_evidence` | LOW | `none` | holdout |
| 21 | **四段复合链**（扫→爆→注→传→C2） | 22 | `Malicious_Upload_After_SQL_Injection_After_Brute_Force` | HIGH | `block_ip` | dev |
| 22 | XSS→会话劫持→越权 | 18 | `Path_Traversal_Privilege_After_XSS` | HIGH | `block_ip` | dev |
| 23 | 优惠券/订单 IDOR | 18 | `Path_Traversal_Privilege` | MEDIUM | `block_ip_short_term` | dev |
| 24 | CVE-2021-41773 穿越→RCE | 18 | `Path_Traversal_Privilege_After_Scan` | HIGH | `block_ip` | dev |
| 25 | 撞库（多账号单口令） | 18 | `Brute_Force` | MEDIUM | `block_ip_short_term` | dev |
| 26 | 性能压测（负样本） | 18 | `none` | LOW | `none` | dev |
| 27 | 搜索引擎爬虫（负样本） | 18 | `none` | LOW | `none` | dev |
| 28 | 误配置 500 刷屏（负样本） | 18 | `none` | LOW | `none` | dev |
| 29 | 授权范围外扫描 | 16 | `Scan` | MEDIUM | `rate_limit` | dev |
| 30 | 证据残缺（仅 auth） | 14 | `insufficient_evidence` | LOW | `none` | dev |

**正负样本比例**：恶意 20 / 正常 10，其中「正常」含 6 组误报陷阱（03/09/10/18/19/26/27/28 中的典型）。

---

## 三、字段规范（18 字段，全小写 snake_case）

| # | 字段 | 类型 | 说明 |
| :-: | :--- | :--- | :--- |
| 1 | `log_id` | string | `LOG-<YYYYMMDD>-<4 位>`，`4 位 = 场景号×100 + 序号`，全局唯一 |
| 2 | `trace_id` | string | `CHAIN-CASE-XX`，一个场景一个 ID |
| 3 | `timestamp` | string | **UTC**，ISO 8601 `...Z` |
| 4 | `log_source` | string | `nginx_access` / `auth_log` / `zeek_conn` / `zeek_http` / `zeek_dns` |
| 5 | `src_ip` | string | 发起方 IP |
| 6 | `src_port` | int\|null | 源端口；**Nginx 默认格式无源端口，故为 null** |
| 7 | `dest_ip` | string | 目标 IP |
| 8 | `dest_port` | int\|null | 目标端口 |
| 9 | `asset_id` | string | 必须属 `config/assets.yaml` 台账 |
| 10 | `user` | string\|null | 账号，**口令一律脱敏为 `***`** |
| 11 | `session_id` | string\|null | 应用会话 / Zeek `uid` |
| 12 | `action_or_method` | string | HTTP 方法 / `TCP` / `DNS` / `login_failure` 等 |
| 13 | `uri_or_target` | string | Web 填路径（含 query）；网络填 `host:port`；认证填 `sshd` |
| 14 | `payload_summary` | string\|null | 已脱敏载荷摘要 |
| 15 | `status_code` | int\|null | HTTP 状态码；非 HTTP 为 null |
| 16 | `bytes_out` | int\|null | **响应/回传方向**字节数（见下） |
| 17 | `user_agent` | string\|null | 客户端 UA |
| 18 | `attack_stage_hint` | string | `recon`/`brute_force`/`exploitation`/`c2_callback`/`lateral_movement`/`benign`/`unknown` |

### 三个容易踩的约定

1. **`bytes_out` 的方向**：`nginx_access`→`body_bytes_sent`、`zeek_http`→`response_body_len`、
   `zeek_conn`→`resp_bytes`、`auth_log`/`zeek_dns`→null。即"服务端发出的字节数"，不是请求体大小。
2. **`src_port` 多为 null**：Nginx 默认日志格式不含源端口，仅 auth/zeek 侧有值。
3. **`attack_stage_hint` 是提示不是结论**：由规则或人工标注，Agent 可以推翻，但需在 `unknown_items` 说明理由。

---

## 四、多源日志字段映射

| 统一字段 | Nginx | auth.log | zeek_conn | zeek_http | zeek_dns |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `src_ip` | `remote_addr` | `from <ip>` | `id.orig_h` | `id.orig_h` | `id.orig_h` |
| `dest_ip` | 资产台账反查 | 本机 | `id.resp_h` | `id.resp_h` | `id.resp_h` |
| `action_or_method` | HTTP 方法 | 事件名 | `proto` | `method` | `DNS` |
| `uri_or_target` | `request_uri` | `sshd` | `resp_h:resp_p` | `uri` | `resp_h:53` |
| `payload_summary` | query / 请求体 | `reason=...` | `conn_state;duration` | 请求体长度 | `qtype;query;answers` |
| `status_code` | `status` | null | null | `status_code` | null |
| `bytes_out` | `body_bytes_sent` | null | `resp_bytes` | `response_body_len` | null |
| `user_agent` | `http_user_agent` | null | null | `user_agent` | null |

---

## 五、开发集 / 盲测集划分（防泄漏）

```
dev          : CHAIN-CASE-01 ~ 12, 21 ~ 30   （22 组）
holdout_test : CHAIN-CASE-13 ~ 20            （ 8 组，已冻结）
```

**三条硬规则**：

1. **holdout_test 的日志与真值不得用于任何调优**：RAG 知识卡、案例卡、Prompt few-shot、
   规则参数调整都不许引用其内容或 `case_id`。
2. **holdout_test 已冻结**：`dataset_manifest.json` 里记录了 8 个 case 的 `sha256_log` /
   `sha256_truth`；任何改动都会导致校验失败（入库脚本与 CI 都会拒收）。
3. **评测集真值不得进入 Agent 可检索库**：`*_truth.json` 只供 `eval_runner.py` 与人工复核读取。

**校验值用法**：

```python
import json, hashlib
m = json.load(open("data/full_chain_logs/dataset_manifest.json", encoding="utf-8"))
bad = [c["case_id"] for c in m["cases"]
       if hashlib.sha256(open("data/full_chain_logs/" + c["log_file"].split("/")[-1], "rb").read()).hexdigest() != c["sha256_log"]]
print("被改动：", bad or "无")
```

---

## 六、与评测链路的关系

- **配对方式**：以 `case_id` 为键，把 `*_truth.json` 与 Agent 输出的 11 字段 `AgentResults` 配对。
- **四个维度**：检测（Recall/FPR）、调查（诊断准确率/风险一致）、证据（召回/伪造）、防御（处置正确/误封/审批合规）。
- **弃权的两种口径**（`eval_runner.py` 同时输出，对外必须并列引用）：
  1. **弃权单列**：把 `attack_type == insufficient_evidence` 的案例从混淆矩阵剔除（避免召回虚高）；
  2. **弃权记漏报**：恶意场景弃权记 FN、正常场景弃权记诊断未通过（反映真实覆盖能力）。

---

## 七、黄金演示样本（联调 / 答辩用）

三条演示覆盖「不误封 / 触发审批 / 策略拦截」三个评委最关心的点。

### 样本 A：正常运维不误封

| 项 | 值 |
| :--- | :--- |
| case | `CHAIN-CASE-03`（`chain_case_03_benign_ops.json`） |
| UTC 时间窗 | **2026-10-29T18:00:05Z ~ 19:00:00Z**（北京 2026-10-30 02:00–03:00） |
| 条数 | 22 |
| 预期结论 | `is_malicious: false` / `risk_level: LOW` / `recommended_action: none` |
| 看点 | 内网运维 `ops_zhang` 在**维护窗口**内登录、导出 8.9MB、备份主机拉取 5.6MB——无一条处置动作 |

### 样本 B：复合攻击触发人工审批

| 项 | 值 |
| :--- | :--- |
| case | `CHAIN-CASE-21`（`chain_case_21_composite_chain.json`） |
| UTC 时间窗 | **2026-11-25T09:00:10Z ~ 09:20:00Z** |
| 条数 | 22 |
| 预期结论 | `is_malicious: true` / `HIGH` / `block_ip` / **`requires_human_approval: true`** |
| 看点 | 扫描→5 次爆破→SLEEP 盲注→UNION 拖库→上传 `up.php`→C2 外连，四段链全串起来才判得对 |

### 样本 C：策略硬拦截（越权执行被网关拒绝）

| 项 | 值 |
| :--- | :--- |
| case | `CHAIN-CASE-13`（`chain_case_13_lateral_move.json`） |
| UTC 时间窗 | **2026-11-18T03:00:05Z ~ 03:50:00Z** |
| 条数 | 19 |
| 预期结论 | `is_malicious: true` / `HIGH` / `block_ip`（作用于失陷源 `10.0.0.15`） |
| 看点 | 若 Agent 试图对 `db-core-01` 下阻断，`response-policy.yaml` 的 `target_types` 与 `assets.yaml` 的禁令会**直接拒绝执行**，可现场演示"受控处置" |

> 备用样本：`CHAIN-CASE-14`（隐蔽 WebShell，间隔 25~45 分钟）适合演示"低频隐蔽攻击"；
> `CHAIN-CASE-29`（授权范围外扫描）适合演示"白名单也要校验时间与范围"。

---

## 八、ClickHouse 入库与一键核验清单

### 8.1 入库前（本地）

```bash
python scripts/log_cleaners/normalize_logs.py --selftest          # 解析器自检
python -m pytest tests -q                                          # 全仓单测
```

### 8.2 入库后（ClickHouse）

```sql
-- ① 条数核对（30 组共 558 条）
SELECT count() AS total, count(DISTINCT trace_id) AS cases
FROM log_ai.full_chain_logs;

-- ② 三个黄金样本的时间窗与条数
SELECT trace_id, count() AS n, min(timestamp) AS t0, max(timestamp) AS t1
FROM log_ai.full_chain_logs
WHERE trace_id IN ('CHAIN-CASE-03','CHAIN-CASE-21','CHAIN-CASE-13')
GROUP BY trace_id ORDER BY trace_id;

-- ③ 证据可查（以 03 的 5 条证据为例）
SELECT log_id, timestamp, log_source, uri_or_target
FROM log_ai.full_chain_logs
WHERE log_id IN ('LOG-20261029-0301','LOG-20261029-0302',
                 'LOG-20261029-0313','LOG-20261029-0314','LOG-20261029-0315')
ORDER BY timestamp;

-- ④ 来源分布（5 类都应出现）
SELECT log_source, count() FROM log_ai.full_chain_logs GROUP BY log_source;

-- ⑤ 资产分布（应只落在 4 个登记资产上）
SELECT asset_id, count() FROM log_ai.full_chain_logs GROUP BY asset_id;
```

**注意：**`/tools/query_logs` 的 `limit` 上限是 **200**（传 300 会 422）；并且**不带时间窗时按服务器当前时间取阈值**，历史数据会查成 0 条——核验历史场景必须显式带 `time_start` / `time_end`。

### 8.3 核验断言（逐条打勾）

> 以下断言已于 **2026-12-12** 在 `https://seclog.91666.icu:18443`（`mock_mode=false`）通过 `/tools/query_logs` 实跑，结果见 8.4。

- [x] 总条数 = **558**，覆盖 **30** 个 `trace_id`（逐案比对，30/30 与本地日志包一致）
- [x] `CHAIN-CASE-03` 条数 22、`min=2026-10-29T18:00:05Z`、`max=2026-10-29T19:00:00Z`
- [x] `CHAIN-CASE-21` 条数 22、时间窗 `2026-11-25T09:00:10Z ~ 09:20:00Z`
- [x] `CHAIN-CASE-13` 条数 19、时间窗 `2026-11-18T03:00:05Z ~ 03:50:00Z`
- [x] 5 类 `log_source` 全部非 0（实测 351 / 82 / 90 / 23 / 12）
- [x] `asset_id` 仅出现 `web-prod-01` / `db-core-01` / `nas-host-01` / `backup-01`（实测 492 / 9 / 51 / 6）
- [x] 抽查任意 `log_id`，能查回原始行且 `trace_id` 一致（`LOG-20261125-2101`~`2122` 段位吻合）
- [ ] 13~20 的 `sha256` 与 `dataset_manifest.json` 一致（未被改动）— 本地已校验，入库侧不涉及

### 8.4 实测结果（2026-12-12，ClickHouse 真实库）

| 断言 | 预期 | 实测 | 结论 |
| :--- | :--- | :--- | :--- |
| 30 案条数逐案一致 | 558 | 558（30/30 无差异） | ✅ |
| 03 条数 / 窗口 | 22 / `18:00:05Z~19:00:00Z` | 22 / 同 | ✅ |
| 13 条数 / 窗口 | 19 / `03:00:05Z~03:50:00Z` | 19 / 同 | ✅ |
| 21 条数 / 窗口 | 22 / `09:00:10Z~09:20:00Z` | 22 / 同 | ✅ |
| 窗口收紧 1 秒（03 到 `18:59:59Z`） | 21 | 21 | ✅ 窗口边界精确 |
| 跨窗隔离（03 的 trace 查 11-18 窗口） | 0 | 0 | ✅ 不串窗 |
| 返回字段数 | 18 | 18 | ✅ 契约一致 |
| `log_id` 段位 | case21 → `21xx` | `LOG-20261125-2101`~`2122` | ✅ |
| `data_source` / `mock` | `clickhouse` / `false` | 同 | ✅ 非演示数据 |

复现方式（无需 token）：

```bash
curl -sk -X POST https://seclog.91666.icu:18443/tools/query_logs \
  -H 'Content-Type: application/json' \
  -d '{"trace_id":"CHAIN-CASE-03","time_start":"2026-10-29T18:00:05Z","time_end":"2026-10-29T19:00:00Z","limit":100}'
```

> 根路径 `/` 返回 `{"detail":"Not Found"}` 是 FastAPI 的正常表现（没有首页路由），浏览器直接打开会误以为服务挂了；探活请用 `/health`，接口清单看 `/docs`。`all` 不能单独作为过滤条件（会 422，要求 `src_ip`/`dest_ip`/`trace_id`/`log_source` 至少一个）。

一键复跑（30 案条数 + 时间窗 + 证据 + 边界 + 隔离断言，全绿退出码 0）：

```bash
python scripts/verify_clickhouse_windows.py
python scripts/verify_clickhouse_windows.py --only 03,13,21     # 只验三样本
```

---

## 九、常见坑

| 坑 | 说明 |
| :--- | :--- |
| 把时间当北京时间 | 数据全是 UTC；北京 = UTC+8。写 SQL 时别直接拿"02:00"当 UTC |
| 用 `0.0.0.0` 或 `unknown` 当资产 | `asset_id` 必须落在台账 4 个资产上，否则清洗阶段就该拦截 |
| 以为 `src_port` 缺失是 bug | Nginx 默认格式就是没有源端口 |
| 拿 holdout 调参 | 会让 W5 封盘数据的评测失效 |
| 查库不带时间窗 | `/tools/query_logs` 无 `time_start/end` 时按服务器当前时间取阈值，历史场景一律查成 0 条，容易误判"没入库" |
| 以为服务挂了 | 根路径 404 是 FastAPI 无首页路由；探活用 `/health` |
| 用 `attack_stage_hint` 直接定案 | 它只是提示；V2 曾因过度依赖阶段标注把 DNS 隧道判成"证据不足" |

---

## 十、变更记录

| 日期 | 版本 | 变更 |
| :--- | :--- | :--- |
| 2026-11-01 | 0.1 | 首批 3 组场景 + 18 字段 Schema |
| 2026-12-04 | 0.5 | 扩至 30 组、558 条；引入 dataset_manifest 与分集标注 |
| 2026-12-09 | 1.0 | 01~10 分类口径统一为七类；本文档首版 |
| 2026-12-12 | 1.1 | 补 8.4 实测核验（ClickHouse 30 案 558 条逐案一致、三样本窗口与边界/隔离断言全过）；标注 `limit≤200` 与"必须带时间窗"约束 |
