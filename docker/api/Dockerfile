# SecLog FastAPI / MCP 服务镜像
# 保持精简：只装运行时依赖，不带测试与开发工具
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# 国内构建走清华源；如需切换，构建时传 --build-arg PIP_INDEX_URL=...
ARG PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple

COPY requirements/base.txt requirements/api.txt requirements/knowledge*.txt /app/requirements/

RUN pip install -i "${PIP_INDEX_URL}" -r /app/requirements/base.txt \
 && pip install -i "${PIP_INDEX_URL}" -r /app/requirements/api.txt

COPY src/ /app/src/

# 运行时配置（资产台账 / 维护窗口 / 处置授权 / 风险打分）
# 缺了它 get_context 会因找不到 config/assets.yaml 直接 503
COPY config/ /app/config/

# 数据集回放与知识卡：未接 ClickHouse 时的回放来源，体积很小一并带上
COPY data/full_chain_logs/ /app/data/full_chain_logs/
COPY data/knowledge_cards/ /app/data/knowledge_cards/
COPY data/case_memories/ /app/data/case_memories/
COPY design/knowledge/ /app/design/knowledge/
COPY scripts/ingest_knowledge.py scripts/eval_knowledge_retrieval.py scripts/ingest_clickhouse.py scripts/detect_clues.py /app/scripts/
COPY scripts/log_cleaners/ /app/scripts/log_cleaners/
COPY scripts/ops/sync_knowledge_index.py scripts/ops/pre_demo_check.py scripts/ops/lab_target_server.py scripts/ops/lab_target_post_check.py scripts/ops/lab_target_local_tunnel.py scripts/ops/lab_target_simulate.py scripts/ops/w6_live_flow.py scripts/ops/realtime_watch_trigger.py scripts/ops/propose_case_memory.py /app/scripts/ops/

# NAS 混合检索配置启用 CPU 依赖，权重由宿主机只读挂载。
ARG WITH_KNOWLEDGE=0
RUN if [ "$WITH_KNOWLEDGE" = "1" ]; then \
      pip install --index-url https://download.pytorch.org/whl/cpu torch==2.7.1 && \
      pip install -i "${PIP_INDEX_URL}" -r /app/requirements/knowledge.txt; \
    fi

# 非 root 运行
RUN mkdir -p /app/work && useradd --create-home --uid 10001 seclog && chown -R seclog:seclog /app
USER seclog

EXPOSE 8000

HEALTHCHECK --interval=20s --timeout=5s --start-period=20s --retries=5 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).status == 200 else 1)"

# 同时挂载 REST 与 MCP：
#   /            REST（src/api/app.py，由 @chensz-u 提供）
#   /mcp/        MCP 全量工具（注意尾部斜杠，Starlette Mount + streamable_http_path="/"）
#   /investigation/  仅只读调查工具，处置工具由审批后的节点单独调用
# service.py 用 `from api.app import ...` 这种以 src/ 为根的导入，所以两个路径都要进 PYTHONPATH：
#   /app      → 供 `src.api.service` 被 uvicorn 解析
#   /app/src  → 供 service.py 内部的 `from api.app` / `from mcp_server.server` 解析
ENV PYTHONPATH=/app:/app/src

CMD ["uvicorn", "src.api.service:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
