#!/usr/bin/env bash
# NAS 依赖准备。分别报告结果，不启动、替换或停止运行中的项目服务。
set -eu
root="$(cd "$(dirname "$0")/.." && pwd)"
if [ "${1:-}" = "--check" ]; then
    bash -n "$root/docker/prepare-opa.sh"
    bash "$root/docker/stream/start.sh" --check
    exit 0
fi
# 部分网络访问 PyPI 大文件会中断。可指定镜像的 packages 根地址，摘要不符时禁止构建。
prepare_flink() (
    directory="$root/work/stream-deps"
    mkdir -p "$directory" || exit 1
    file="apache-flink-libraries-1.20.2.tar.gz"
    expected=f89fedd29f2e4b6e94ce427c454bb1209899b34a8fd3dcb6bfba5c7b8c2755b2
    if printf '%s  %s\n' "$expected" "$directory/$file" | sha256sum -c --status 2>/dev/null; then
        exit 0
    fi
    tmp=$(mktemp "$directory/.flink.XXXXXXXX") || exit 1
    trap 'rm -f -- "$tmp"' EXIT
    url="${FLINK_PACKAGE_ROOT%/}/31/54/3704f591f70376cc4651c06fadddb1763a8e8259a916c03bbe5da087fc61/$file"
    curl --proto '=https' --proto-redir '=https' -fsSL --retry 4 --connect-timeout 15 --max-time 600 \
        "$url" -o "$tmp" || exit 1
    printf '%s  %s\n' "$expected" "$tmp" | sha256sum -c - || exit 1
    mv -- "$tmp" "$directory/$file"
)
if [ -n "${FLINK_PACKAGE_ROOT:-}" ]; then
    prepare_flink || { echo "Flink 运行库校验失败"; exit 1; }
fi
failed=0
if ! bash "$root/docker/prepare-opa.sh"; then echo "OPA 准备失败"; failed=1; fi
if ! docker pull "${ZEEK_IMAGE:-zeek/zeek:lts}"; then echo "Zeek 准备失败"; failed=1; fi
if ! bash "$root/docker/stream/start.sh" --prepare; then echo "流式服务准备失败"; failed=1; fi
exit "$failed"
