FROM python:3.11-slim-bookworm AS common
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY scripts/ops/stream_ingest.py /app/scripts/ops/
COPY scripts/ops/object_audit.py /app/scripts/ops/
COPY scripts/log_cleaners/normalize_logs.py /app/scripts/log_cleaners/
COPY scripts/ingest_clickhouse.py /app/scripts/
COPY src/web_signals.py /app/src/
COPY config/assets.yaml /app/config/
CMD ["python", "-m", "scripts.ops.stream_ingest"]

FROM common AS writer
COPY scripts/ops/stream_wakeup.py /app/scripts/ops/
RUN pip install --no-cache-dir kafka-python==2.2.15
ENV STREAM_ROLE=writer
USER 10001:10001

FROM common AS parser
RUN apt-get update && apt-get install -y --no-install-recommends openjdk-17-jre-headless curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL --retry 4 https://repo.maven.apache.org/maven2/org/apache/flink/flink-sql-connector-kafka/3.3.0-1.20/flink-sql-connector-kafka-3.3.0-1.20.jar -o /opt/kafka.jar \
    && echo "9e7e2bb762e6cb489bcc76f2637e824fbb6f08c3  /opt/kafka.jar" | sha1sum -c - \
    && useradd --create-home --uid 10001 flink
ARG FLINK_PYPI=https://pypi.org/simple
# NAS 可预取运行库。只允许指定版本，使用 PyPI 发布摘要校验，压缩包不进入最终镜像。
RUN --mount=type=bind,target=/build --mount=type=cache,target=/root/.cache/pip \
    set -eu; export PIP_INDEX_URL="$FLINK_PYPI" PIP_DEFAULT_TIMEOUT=90; \
    lib=/build/work/stream-deps/apache-flink-libraries-1.20.2.tar.gz; \
    if [ -f "$lib" ]; then \
        echo "f89fedd29f2e4b6e94ce427c454bb1209899b34a8fd3dcb6bfba5c7b8c2755b2  $lib" | sha256sum -c -; \
        pip install --no-deps "$lib"; \
    fi; \
    pip install apache-flink==1.20.2 PyYAML==6.0.3
ENV STREAM_ROLE=parser HOME=/home/flink
USER flink
