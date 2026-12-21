#!/usr/bin/env bash
# 在 x86_64 NAS 下载并核对官方静态程序，不更改运行中的服务。
set -eu
test "$(uname -m)" = x86_64
root="$(cd "$(dirname "$0")/.." && pwd)"
directory="$root/work/opa"
mkdir -p "$directory"
destination="$directory/opa-1.23.3"
expected=eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c
if ! printf '%s  %s\n' "$expected" "$destination" | sha256sum --check --status 2>/dev/null; then
    tmp=$(mktemp "$directory/opa.XXXXXXXX")
    trap 'rm -f -- "$tmp"' EXIT
    curl --proto '=https' --proto-redir '=https' -fL --retry 3 --connect-timeout 12 \
      https://github.com/open-policy-agent/opa/releases/download/v1.23.3/opa_linux_amd64_static -o "$tmp"
    printf '%s  %s\n' "$expected" "$tmp" | sha256sum -c -
    chmod 755 "$tmp"
    mv -- "$tmp" "$destination"
fi
"$destination" check --strict "$root/config/response.rego"
"$destination" version
