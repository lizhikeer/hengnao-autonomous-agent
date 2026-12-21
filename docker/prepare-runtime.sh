#!/usr/bin/env bash
# NAS 依赖准备。分别报告结果，不启动、替换或停止运行中的项目服务。
set -eu
root="$(cd "$(dirname "$0")/.." && pwd)"
if [ "${1:-}" = "--check" ]; then
    bash -n "$root/docker/prepare-opa.sh"
    bash "$root/docker/stream/start.sh" --check
    exit 0
fi
failed=0
if ! bash "$root/docker/prepare-opa.sh"; then echo "OPA 准备失败"; failed=1; fi
if ! docker pull "${ZEEK_IMAGE:-zeek/zeek:lts}"; then echo "Zeek 准备失败"; failed=1; fi
if ! bash "$root/docker/stream/start.sh" --prepare; then echo "流式服务准备失败"; failed=1; fi
exit "$failed"
