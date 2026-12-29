# SecLog-Agent 部署手册（W1 基础设施）

## 恒脑私有模型的 IPv4 入口

当恒脑无法直连仅有 IPv6 的中转站时，在 NAS 启动 [模型转发服务](model-relay.compose.yml)。恒脑按 OpenAI 协议配置，地址填写现有 HTTPS 站点下的 `/model/v1`，可见范围选用户私有。

| 独立环境文件 | 值 |
| --- | --- |
| `SECLOG_RELAY_ORIGIN` | 上游 HTTPS 地址，路径为 `/v1` |
| `SECLOG_RELAY_MODEL` | 唯一允许的模型标识，须与恒脑一致 |
| `SECLOG_RELAY_DIGEST_FILE` | NAS 上的摘要文件绝对路径，仅含令牌的 SHA-256 小写十六进制值，容器用户 10001 可读 |
| `SECLOG_RELAY_THINKING` | `disabled` 使用普通模式，`inherit` 沿用请求设置 |
| `SECLOG_RELAY_FIRST_QUERY` | 首轮优先使用已声明的只读日志查询工具 |
| `SECLOG_RELAY_FINAL_NOTE` | 查回日志编号后，提示模型只输出一个完整对象，缩短摘要和待查说明 |
| `SECLOG_RELAY_CASE_BINDING` | 单案调查的只读工具沿用告警编号 |
| `SECLOG_RELAY_MAX_TOOL_ROUNDS` | 每案最多取证 16 轮，设为 0 关闭轮数和时间限制 |

三个模式开关默认 `on`，`evaluation` 仅用于冻结回放，`off` 关闭。首轮选用查询工具须满足单案、有时间窗、查询工具唯一且调用方未指定其他选择。

自动首查和结果提示同时启用时，并行查询计一轮。达到轮数上限或取证满 180 秒，下一次模型请求只允许返回结论。正在执行的调用沿用原超时。回放报告中 `finalization_reason` 标明触发原因，`generated_queries`、`log_attempts`、`log_calls` 分别统计模型生成、服务收到和成功处理的本案查询。

单次模型调用等待首段内容最多 90 秒，总时长最多 120 秒。一次恒脑调查可能包含多次模型调用。中转日志 `MODEL_CALL` 中的 `headers_ms`、`first_byte_ms` 和 `ms` 分别记录从发出请求到收到响应头、首段内容和调用结束的毫秒数。流式响应中断时，按 `outcome` 核对结果。

NAS 使用 `seclog.91666.icu:18443` 时，在流式巡检的环境文件设置 `SECLOG_STREAM_INGRESS_CHECK=1`。其他部署默认关闭。调查容器每轮检查完成后间隔 20 秒，通过 IPv4 访问公网 `/health`，首次失败后 5 秒复查。审核台“实时调查”显示检查结果，超过 90 秒未更新则标记过期。

公网入口不可用时，新调查保留在队列中，本地取证和已授权的先行限速继续运行。恢复后先放行一案，核验通过再恢复双并发。已在途请求沿用原时限。排队期间触发日志移出采集窗口的案件保留本地结论，转人工复核。

冻结回放可将中转和 API 的 `docker logs --timestamps` 一并送入 `python -m scripts.ops.tool_usage <回执目录>`。按案件摘要关联 `MODEL_OUTPUT` 和工具计时。`first_query_requested` 表示指定了首轮查询，`first_tool_result` 是最先返回的工具，`last_round_guided` 表示最后一轮已追加格式提示。模型返回重复字段时标记 `duplicate_key`。服务端拒绝引用时，查看 `INVESTIGATION_TOOL` 中的 `verification_issue`。

在仓库根目录运行 `docker compose --env-file <环境文件> -p seclog-model -f docker/model-relay.compose.yml up -d`。将以下配置加入现有 Caddy 站点，保留原有 API 转发规则。

~~~caddyfile
log_skip /model/v1/chat/completions
reverse_proxy /model/v1/chat/completions 127.0.0.1:18187 {
    flush_interval -1
}
~~~

核对副本对攻击和正常样本的判断及证据引用后，更新 `PATROL_HENGNAO_ENV` 中的 `HENGNAO_AGENT_ID`，重建 `investigate` 和 `hengnao` 两个服务。回退时恢复原编号并重建这两个服务。

> 目标机器：`kekeshenla`（Debian 12 x86_64，7.7G 内存，数据盘 `/vol4` 余量 75G）
> 部署目录：代码 `~/seclog`，数据 `/vol4/seclog`
> 对外入口：`https://seclog.91666.icu`（natfrp HTTP 隧道 → 本机 `127.0.0.1:18000`）

---

## 一、架构

```
                    恒脑 SaaS 云端（仅 IPv4）
                              │ HTTPS
                              ▼
              natfrp HTTP 隧道  seclog.91666.icu
                 （节点 frp-fly.com）
                              │
                              ▼  frpc 容器（--net=host）
┌──────────────────────── 部署机 kekeshenla ────────────────────────┐
│                                                                    │
│   127.0.0.1:18000 ──► seclog-api（FastAPI / MCP）                 │
│                              │                                     │
│              ┌───────────────┼───────────────┐                     │
│              ▼               ▼               ▼                     │
│        ClickHouse        Qdrant          （后续 SQLite）           │
│        127.0.0.1:8123    127.0.0.1:6333                            │
│        数据 /vol4/seclog/clickhouse                                │
└────────────────────────────────────────────────────────────────────┘
```

**所有容器端口只绑 `127.0.0.1`**，外网唯一入口是 natfrp 隧道。数据库不直接暴露公网。

---

## 二、首次部署

```bash
# 1. 同步代码（本地执行）
tar czf - --exclude=.git --exclude=.venv --exclude=__pycache__ . | ssh nas "tar xzf - -C ~/seclog"

# 2. 生成环境变量（服务器执行，一次即可）
cd ~/seclog
CH=$(openssl rand -hex 16); API=$(openssl rand -hex 16)
sed -e "s|^CLICKHOUSE_PASSWORD=.*|CLICKHOUSE_PASSWORD=${CH}|" \
    -e "s|^API_INTERNAL_TOKEN=.*|API_INTERNAL_TOKEN=${API}|" .env.example > .env
chmod 600 .env

# 3. 建数据目录
mkdir -p /vol4/seclog/{clickhouse,qdrant}

# 4. 起容器
cd docker && docker compose --env-file ../.env up -d

# 5. 建表（首次必做，见下方「为什么不能只靠 initdb」）
cd .. && ./scripts/apply_clickhouse_sql.sh
```

---

## 三、为什么不能只靠 initdb

ClickHouse 官方镜像只会在 `/var/lib/clickhouse` **为空**时执行 `/docker-entrypoint-initdb.d` 里的脚本。
本项目第一次启动曾因配置错误反复重启，数据目录被写入了一半，之后即使配置修好也不会再执行建表。
因此：

- 新增或修改 `sql/clickhouse/*.sql` 后，**显式执行** `./scripts/apply_clickhouse_sql.sh`；
- 脚本本身幂等（全部 `IF NOT EXISTS` / 可重复 ALTER），重复执行安全；
- 脚本会为 `03`、`05` 这类不带库名的 SQL 自动补 `--database log_ai`，否则会报 `UNKNOWN_TABLE`。

---

## 四、公网隧道（natfrp）

| 项 | 值 |
| :--- | :--- |
| 隧道 ID | `29740457` |
| 隧道名 | `seclog_api`（HTTP 类型） |
| 节点 | `72`（日本1，`frp-fly.com`，免费节点） |
| 本地端口 | `127.0.0.1:18000` |
| 绑定域名 | `seclog.91666.icu` |
| 客户端 | 容器 `seclog-frpc`，二进制 `/vol4/seclog/bin/frpc`（0.51.0-sakura-15.1） |

**为什么不用国内节点**：国内节点强制备案校验（`下列域名未通过备案检查`），
`91666.icu` 未在 natfrp 侧完成备案验证；海外免费节点不校验备案。

**为什么单独跑 frpc 容器**：机器上原有的 `natfrp-service` 是「远程管理」模式的启动器，
隧道要在网页上手动点启动。这里用独立容器托管 SecLog 这一条隧道，与用户既有面板隧道解耦，
互不影响，重启后自动恢复（`--restart unless-stopped`）。

常用命令：

```bash
docker logs -f seclog-frpc          # 看隧道状态
docker restart seclog-frpc          # 隧道重连
```

### DNS 要求

需要在 DNSPod 为 `91666.icu` 增加：

```
seclog    CNAME    frp-fly.com
```

**注意**：`91666.icu` 当前只有 AAAA 记录（IPv6），而恒脑云端无 IPv6 路由，
所以这条 CNAME 是链路成立的前提。改完后用 `dig +short A seclog.91666.icu` 应能拿到 `202.182.125.24`。

---

## 五、踩过的坑（配置变更前请先读）

| 现象 | 原因 | 处理 |
| :--- | :--- | :--- |
| 容器无限重启，日志 `users.d/default-user.xml: Read-only file system` | 把 `users.d` 只读挂载了，而 entrypoint 需要写入该文件来创建 `CLICKHOUSE_USER` | **不要挂载 `users.d`**，只挂 `config.d` |
| 启动即退出，`number_of_free_entries_in_pool_to_execute_mutation` | `background_pool_size × 默认 ratio(2)` 小于 20 | 见 `config.d/limits.xml`：pool 设 8，并显式把两个阈值降到 4 |
| `COMMENT ON TABLE ...` 语法错误 | 那是 PostgreSQL 语法 | ClickHouse 用 `ALTER TABLE ... MODIFY COMMENT` / `COMMENT COLUMN` |
| `finished_at cannot be used as version column` | 版本列不能是 `Nullable` | `ingest_batches` 改用 `started_at` 作版本列 |
| 宿主机 tcpdump 放进容器报 `stack smashing` / `libdbus` 缺失 | 定制 NAS 的 glibc 与 Debian 容器不兼容 | 用 `scripts/sample_env/pcap_capture.py`（标准库 AF_PACKET）替代 |
| `docker pull` 拉 ClickHouse 极慢或超时 | 国际链路 | 用 `crane` 走国内镜像源拉成 tar 再 `docker load`，见下 |

```bash
# 镜像拉取（crane 方式，实测 171M / 1min）
cd /vol4/seclog/bin
./crane pull --platform linux/amd64 docker.m.daocloud.io/clickhouse/clickhouse-server:24.8 /vol4/seclog/ch.tar
docker load -i /vol4/seclog/ch.tar
```

镜像源可用性实测：`docker.m.daocloud.io` ✅、`docker.1ms.run` ✅（zeek 只有 `lts` 标签）、
`docker.nju.edu.cn` ⚠️ 不稳定、`dockerpull.org` ❌。

---

## 六、日常运维

```bash
cd ~/seclog/docker

docker compose --env-file ../.env ps                    # 状态
docker compose --env-file ../.env logs -f api           # API 日志
docker compose --env-file ../.env restart api           # 重启 API
docker compose --env-file ../.env up -d --build api     # 改代码后重建

# 资源占用（机器只有 7.7G 内存，务必盯着）
docker stats --no-stream seclog-clickhouse seclog-qdrant seclog-api

# 数据量
docker exec seclog-clickhouse clickhouse-client --user seclog --password "$PW" \
  --query "SELECT table, formatReadableSize(sum(bytes_on_disk)) FROM system.parts WHERE database='log_ai' AND active GROUP BY table"
```

---

## 七、端口占用

| 端口 | 用途 | 绑定 |
| :--- | :--- | :--- |
| 18000 | SecLog API（隧道入口） | 127.0.0.1 |
| 8123 / 9000 | ClickHouse HTTP / Native | 127.0.0.1 |
| 6333 / 6334 | Qdrant HTTP / gRPC | 127.0.0.1 |
| 18080 | **已被宿主机其他服务占用**，样本站点改用 18081 | — |
| 18082 | W6 独立隔离靶机（`seclog-lab-target`，仅回环；对外经 `frpc-seclog` 的 `nas-seclog-lab-target` 代理，公网 `frp.9188888.cn:18082`，PROXY protocol v2 还原真实来源 IP） | 127.0.0.1 |

---

## 八、W6 亮点服务（独立靶机 / 实时监听）

`docker-compose.yml` 额外提供两个服务，均复用 `seclog-api` 镜像，与 API 共享 `${SECLOG_DATA_ROOT}/state` 状态卷：

| 服务 | 容器 | 作用 |
| :--- | :--- | :--- |
| `lab-target` | `seclog-lab-target` | 独立隔离靶机 HTTP 入口：实时读取 `executed_enforcements.jsonl` 生效台账，对攻击源返回 403/429、正常访客 200；日志写入 `/app/data/state/lab_target_access.log` |
| `lab-watch` | `seclog-lab-watch` | 每 10 秒轮询靶机新增日志，18 字段规范化 + 外部 IP 末段脱敏入库 ClickHouse + `detect_clues` 初筛；命中后调用恒脑 OpenAPI 或回退工单/outbox/终端高亮 |

```bash
cd ~/seclog/docker
docker compose --env-file ../.env up -d --no-build --no-deps lab-target lab-watch
docker logs -f seclog-lab-watch
docker exec seclog-lab-target tail -f /app/data/state/lab_target_access.log

# 靶机处置后置核验（在容器内执行）
docker exec seclog-lab-target python scripts/ops/lab_target_post_check.py --action-id ACT-... --json
```

三个访问入口（均已实测）：

| 位置 | 入口 | 说明 |
| :--- | :--- | :--- |
| 公网 / 美国 VPS | `http://frp.9188888.cn:18082` | 经中转机 frps → NAS `frpc-seclog`（PROXY v2）→ `seclog-lab-target` |
| Linux 中转机 | `http://127.0.0.1:18082` | systemd `seclog-lab-target-tunnel.service`（`scripts/ops/lab_target_local_tunnel.py`） |
| Windows 本机 | `http://127.0.0.1:18082` | 同款隧道脚本 + 注册表登录自启 `SeLog-LabTarget-LocalTunnel` |

模拟访问与闭环演示 CLI：

```bash
python scripts/ops/lab_target_simulate.py --url http://frp.9188888.cn:18082 --mode attack --json
python3 scripts/ops/w6_live_flow.py prepare --env-file .env --case-id W6-LIVE-01 --target-ip <attacker-ip>
python3 scripts/ops/w6_live_flow.py approve --env-file .env --approval-id APR-... --reviewer lizhikeer
python3 scripts/ops/w6_live_flow.py post-check --action-id ACT-...
python3 scripts/ops/w6_live_flow.py sweep --env-file .env --fast-forward-hours 6
```

安全边界：`LAB_TARGET_BIND_IP` 保持 `127.0.0.1`，靶机容器不直接暴露宿主机端口；对外只经 frp 的独立代理端口 18082，且靶机仅作用于自身、只读取受控处置生效台账，不调用 SSH/iptables 或修改宿主机网络。compose 已挂载 `../scripts` 与 `../src` 只读进容器，更新演示脚本无需重建镜像。详细运行手册见 `docs/第6周_亮点冲刺_靶机自防御与案例自进化.md`。
