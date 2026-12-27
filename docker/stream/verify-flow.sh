#!/usr/bin/env bash
# 隔离演练从访问记录到限速、恢复和案例召回。模型判定固定，所有写入仅存在于临时容器。
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
model="${BGE_HOST_PATH:?请将 BGE_HOST_PATH 指向本机的 bge-small-zh-v1.5 目录}"
test -d "$model"
model="$(cd "$model" && pwd)"
cd "$root"

# 检索、词法存储和向量客户端必须来自同一版本，防止与镜像内旧接口混用。
mounts=()
for file in src/knowledge/{search,qdrant_client,text}.py src/memory/knowledge_store.py \
            src/ai_engine/*.py src/api/*.py src/mcp_server/server.py src/detection/*.py src/operations/*.py \
            src/web_signals.py src/investigation_scope.py; do
    test -f "$file" || { echo "缺少模块 $file" >&2; exit 1; }
    mounts+=(-v "$root/$file:/app/$file:ro")
done

docker run --rm --pull never --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true --cpus 1.25 --memory 1650m \
    --tmpfs /tmp:rw,nosuid,nodev,size=180m \
    --tmpfs /app/work:rw,nosuid,nodev,size=240m,uid=10001,gid=10001,mode=0750 \
    -e BGE_MODEL_PATH=/app/model -e HF_HUB_OFFLINE=1 -e TRANSFORMERS_OFFLINE=1 \
    -e OMP_NUM_THREADS=1 -e MKL_NUM_THREADS=1 -e PYTHONDONTWRITEBYTECODE=1 \
    -v "$root/scripts:/app/scripts:ro" -v "$root/src/api/console:/app/src/api/console:ro" \
    -v "$model:/app/model:ro" "${mounts[@]}" \
    seclog-api:0.5.0-rc1 python -m scripts.ops.verify_stream_flow --lose-reply
