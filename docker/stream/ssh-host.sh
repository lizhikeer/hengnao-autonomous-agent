#!/usr/bin/env bash
# 生成仅本接口 22 端口、无应用载荷的过滤条件。单独运行，不改动 SSH 服务或防火墙。
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
: "${SSH_INTERFACE:?请指定本机网络接口}" "${SSH_ASSET_IP:?}" "${SSH_LOG_DIR:?}" "${SSH_STATE_DIR:?}"
export SSH_AUTH_FILE="${SSH_AUTH_FILE:-/var/log/auth.log}"
[[ -f "$SSH_AUTH_FILE" && ! -L "$SSH_AUTH_FILE" && "${SSH_AUTH_FILE##*/}" = auth.log ]]
[[ -d "$SSH_LOG_DIR" && -d "$SSH_STATE_DIR" && ! -L "$SSH_LOG_DIR" && ! -L "$SSH_STATE_DIR" ]]
[[ "$SSH_LOG_DIR" != "$SSH_STATE_DIR" && "$SSH_LOG_DIR" != /var/log && "$SSH_LOG_DIR" != / ]]
[[ ! -L "$SSH_LOG_DIR/auth.log" && ! -L "$SSH_LOG_DIR/conn.log" ]]
SSH_FEED_UID=$(id -u)
SSH_FEED_GID=$(id -g)
SSH_AUTH_GID=$(stat -c %g "$SSH_AUTH_FILE")
export SSH_FEED_UID SSH_FEED_GID SSH_AUTH_GID
# 只允许来往于本机 SSH 服务的无载荷 TCP 报文。IPv6 带扩展头及分片报文不参与匹配。
SSH_HEADER_FILTER=$(python3 - "$SSH_INTERFACE" "$SSH_ASSET_IP" <<'PY'
import ipaddress
import json
import subprocess
import sys

dev, host = sys.argv[1:]
data = json.loads(subprocess.check_output(["ip", "-j", "addr", "show", "dev", dev, "scope", "global"]))
addresses = [ipaddress.ip_address(a["local"]) for a in data[0]["addr_info"] if a.get("local")]
if ipaddress.ip_address(host) not in addresses:
    raise SystemExit("该接口未配置台账地址")
rules = []
for addr in addresses:
    if addr.version == 4:
        rule = (f"ip and ((dst host {addr} and tcp dst port 22) or (src host {addr} and tcp src port 22)) "
                "and ip[6:2] & 0x3fff = 0 and ip[2:2] = ((ip[0] & 15) << 2) + ((tcp[12] & 240) >> 2)")
    else:
        rule = (f"ip6 and ip6[6] = 6 and ((dst host {addr} and ip6[42:2] = 22) or "
                f"(src host {addr} and ip6[40:2] = 22)) and ip6[4:2] = ((ip6[52] & 240) >> 2)")
    rules.append("(" + rule + ")")
print(" or ".join(rules))
PY
)
export SSH_HEADER_FILTER
compose() {
    docker compose -p "seclog-ssh-local" -f "$root/docker/stream.host.yml" "$@"
}
case "${1:-}" in
    --check) compose config --quiet ;;
    --start)
        # 共享的来源密钥仅供两个本机过滤进程读取，账号密钥仍仅在认证侧。
        [[ ! -L "$SSH_STATE_DIR/origin.key" ]]
        if [[ ! -e "$SSH_STATE_DIR/origin.key" ]]; then
            (umask 077; set -C; head -c 32 /dev/urandom > "$SSH_STATE_DIR/origin.key")
        fi
        [[ -f "$SSH_STATE_DIR/origin.key" && "$(stat -c %s "$SSH_STATE_DIR/origin.key")" = 32 ]]
        chmod 440 "$SSH_STATE_DIR/origin.key"
        export SSH_LOCAL_METADATA=true
        bash "$root/docker/stream/ssh.sh" --start
        umask 077
        touch "$SSH_LOG_DIR/conn.log"
        chmod 660 "$SSH_LOG_DIR/conn.log"
        compose up --no-build --pull never -d
        ;;
    --stop) compose stop ;;
    *) echo "请使用 --check、--start 或 --stop"; exit 2 ;;
esac
