#!/usr/bin/env bash
# 仅接收已登记 SSH 主机的独立目录，沿用现有 Kafka 管道。启动前校对在线资产台账。
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
: "${SSH_ASSET_ID:?请指定 SSH 主机编号}" "${SSH_ASSET_IP:?请指定登记地址}" "${SSH_LOG_DIR:?请指定单独的主机日志目录}"
[[ "$SSH_ASSET_ID" =~ ^[a-z0-9][a-z0-9_-]{0,62}$ ]] || exit 2
[[ "$SSH_LOG_DIR" = /* && -d "$SSH_LOG_DIR" ]] || { echo "需要已存在的绝对路径"; exit 2; }
export SSH_LOG_DIR="$(cd "$SSH_LOG_DIR" && pwd -P)"
compose() {
    docker compose -p "seclog-ssh-$SSH_ASSET_ID" -f "$root/docker/stream.ssh.yml" "$@"
}
if [[ "${1:-}" = --stop ]]; then
    compose stop ssh-filebeat
    exit
fi
[[ "${1:-}" = --start || "${1:-}" = --check ]] || { echo "请使用 --check、--start 或 --stop"; exit 2; }
site="$(docker inspect seclog-stream-filebeat-1 --format '{{range .Mounts}}{{if eq .Destination "/logs"}}{{.Source}}{{end}}{{end}}')"
[[ "$SSH_LOG_DIR" != / && "$SSH_LOG_DIR" != /var/log && "$SSH_LOG_DIR" != "$site" ]] || {
    echo "请使用独立目录，避免重复采集或关联到网站资产"; exit 2;
}
for file in auth.log conn.log; do
    path="$SSH_LOG_DIR/$file"
    [[ ! -L "$path" && ( ! -e "$path" || -f "$path" ) ]] || { echo "日志必须为普通文件"; exit 2; }
done
docker exec seclog-stream-investigate-1 python -c '
import sys, yaml
from pathlib import Path
from ipaddress import ip_address
asset, host = sys.argv[1:]
items = yaml.safe_load(Path("/app/config/assets.yaml").read_text(encoding="utf-8"))["assets"]
targets = [item for item in items if item.get("asset_id") == asset or item.get("ip") == host]
if (len(targets) != 1 or targets[0].get("asset_id") != asset or targets[0].get("ip") != host
        or targets[0].get("type") != "host" or "ssh" not in targets[0].get("services", [])
        or str(ip_address(host)) != host):
    sys.exit("主机编号、地址或 SSH 服务与台账不符")
' "$SSH_ASSET_ID" "$SSH_ASSET_IP"
[[ "$(docker network inspect seclog-stream_pipeline --format '{{.Internal}}')" = true ]]
compose config --quiet
compose run --rm --no-deps -T --entrypoint sh ssh-filebeat -ec '
    test -r /ssh && test -x /ssh
    for f in /ssh/auth.log /ssh/conn.log; do
        if test -e "$f"; then test -r "$f"; else echo "等待日志 $f"; fi
    done
    filebeat test config -e --strict.perms=false -E logging.level=error
    filebeat test output -e --strict.perms=false -E logging.level=error
'
if [[ "$1" = --start ]]; then
    compose up -d --no-build --pull never ssh-filebeat
fi
