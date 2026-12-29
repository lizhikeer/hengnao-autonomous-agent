#!/usr/bin/env bash
# 启动多源日志处理。恒脑凭据与应用审计密钥分别挂载到调查和解析服务。
set -eu
root="$(cd "$(dirname "$0")/../.." && pwd)"
export PATROL_HENGNAO_ENV="${PATROL_HENGNAO_ENV:-$PWD/.env.hengnao}"
export STREAM_LOG_DIR="${STREAM_LOG_DIR:-$root/work/stream-logs}"
test -r "$PATROL_HENGNAO_ENV" || { echo "请设置 PATROL_HENGNAO_ENV"; exit 1; }
test -d "$STREAM_LOG_DIR" || { echo "请设置 STREAM_LOG_DIR"; exit 1; }
compose() {
    local extra=()
    if [ -n "${STREAM_LIVE_ACCESS_LOG:-}" ]; then
        test -f "$STREAM_LIVE_ACCESS_LOG" || { echo "靶机访问日志不存在"; return 1; }
        extra=(-f "$root/docker/stream.lab.yml")
    fi
    if [ -n "${SECLOG_OBJECT_KEY_FILE:-}" ]; then
        test -f "$SECLOG_OBJECT_KEY_FILE" || { echo "对象审计密钥文件不存在"; return 1; }
        extra+=(-f "$root/docker/stream.audit.yml")
    fi
    if [ -n "${SECLOG_UPLOAD_KEY_FILE:-}" ]; then
        test -f "$SECLOG_UPLOAD_KEY_FILE" || { echo "上传来源密钥文件不存在"; return 1; }
        extra+=(-f "$root/docker/stream.upload.yml")
    fi
    docker compose --env-file "${SECLOG_ENV:-$HOME/seclog/.env}" -p seclog-stream \
        -f "$root/docker/stream.compose.yml" "${extra[@]}" --profile hengnao "$@"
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
# 首次启动创建独立版本卷。评分端不连接任何网络，巡检端只读该卷。
if [ -n "${SECLOG_SCOPE_DATABASE:-}" ] || [ -n "${SECLOG_EVAL_SCOPE_DATABASE:-}" ]; then
    bash "$root/docker/stream/prepare-scopes.sh"
fi
docker compose --env-file "${SECLOG_ENV:-$HOME/seclog/.env}" -p seclog-holdout \
    -f "$root/docker/holdout.compose.yml" run --rm --no-deps -T --pull never release --status
if [ "${1:-}" = "--offline" ]; then
    compose up -d --no-build --pull never
else
    compose up -d --build
fi
compose ps
