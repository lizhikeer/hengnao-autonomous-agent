#!/usr/bin/env bash
# 为实时巡检与评测分别创建调查范围库。使用 API 镜像现有的非特权工作目录初始化文件归属。
set -eu
root="$(cd "$(dirname "$0")/../.." && pwd)"
for volume in seclog_investigation_scopes seclog_evaluation_scopes; do
    docker run --rm --pull never --network none --read-only --cap-drop ALL \
        --security-opt no-new-privileges -v "$volume:/app/work" \
        -v "$root/src/investigation_scope.py:/app/src/investigation_scope.py:ro" \
        -e SECLOG_SCOPE_DATABASE=/app/work/cases.sqlite3 \
        seclog-api:0.5.0-rc1 python -m src.investigation_scope
done
