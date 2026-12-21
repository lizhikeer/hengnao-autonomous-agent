FROM python:3.11-slim-bookworm AS common
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY scripts/ops/stream_ingest.py /app/scripts/ops/
COPY scripts/log_cleaners/normalize_logs.py /app/scripts/log_cleaners/
COPY scripts/ingest_clickhouse.py /app/scripts/
COPY src/web_signals.py /app/src/
COPY config/assets.yaml /app/config/
CMD ["python", "-m", "scripts.ops.stream_ingest"]

FROM common AS writer
RUN pip install --no-cache-dir kafka-python==2.2.15
ENV STREAM_ROLE=writer
USER 10001:10001

FROM common AS parser
RUN apt-get update && apt-get install -y --no-install-recommends openjdk-17-jre-headless curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir apache-flink==1.20.2 PyYAML==6.0.3 \
    && curl -fsSL https://repo.maven.apache.org/maven2/org/apache/flink/flink-sql-connector-kafka/3.3.0-1.20/flink-sql-connector-kafka-3.3.0-1.20.jar -o /opt/kafka.jar \
    && echo "9e7e2bb762e6cb489bcc76f2637e824fbb6f08c3  /opt/kafka.jar" | sha1sum -c - \
    && useradd --create-home --uid 10001 flink
ENV STREAM_ROLE=parser HOME=/home/flink
USER flink
