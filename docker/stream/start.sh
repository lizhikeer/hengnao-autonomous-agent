#!/usr/bin/env bash
# 在已经运行 SecLog 后端的 NAS 上启动多源日志处理。密钥仅由调查服务读取。
set -eu
root="$(cd "$(dirname "$0")/../.." && pwd)"
export PATROL_HENGNAO_ENV="${PATROL_HENGNAO_ENV:-$PWD/.env.hengnao}"
export STREAM_LOG_DIR="${STREAM_LOG_DIR:-$root/work/stream-logs}"
test -r "$PATROL_HENGNAO_ENV" || { echo "请设置 PATROL_HENGNAO_ENV"; exit 1; }
test -d "$STREAM_LOG_DIR" || { echo "请设置 STREAM_LOG_DIR"; exit 1; }
compose() {
    docker compose --env-file "${SECLOG_ENV:-$HOME/seclog/.env}" -p seclog-stream \
        -f "$root/docker/stream.compose.yml" --profile hengnao "$@"
}
compose config --quiet
if [ "${1:-}" = "--check" ]; then
    compose config --services
    exit 0
fi
if [ "${1:-}" = "--prepare" ]; then
    compose pull kafka filebeat
    compose build parser writer
    exit 0
fi
compose up -d --build
compose ps
