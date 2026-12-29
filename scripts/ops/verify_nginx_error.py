"""在独立断网容器生成 404 与 502 的访问和错误日志，验证采集器过滤后再用于联调。"""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

CONFIG = """
worker_processes 1;
pid /tmp/site.pid;
error_log /tmp/error.log warn;
events { worker_connections 32; }
http {
    client_body_temp_path /tmp/body;
    proxy_temp_path /tmp/proxy;
    fastcgi_temp_path /tmp/fastcgi;
    uwsgi_temp_path /tmp/uwsgi;
    scgi_temp_path /tmp/scgi;
    log_format safe '$remote_addr - - [$time_local] "$request_method $uri $server_protocol" $status $body_bytes_sent "-" "-"';
    access_log /tmp/access.log safe;
    server {
        listen 127.0.0.1:18097;
        server_name example.invalid;
        root /tmp/private-example;
        location = /service-check { proxy_pass http://127.0.0.1:18098; }
    }
}
"""


def generate(output):
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    # 服务与客户端都在同一回环网络内，第二个端口没有监听服务。
    script = """
    set -eu
    cat >/tmp/nginx.conf
    nginx -c /tmp/nginx.conf
    for path in missing-page service-check;do
        wget -T 3 -q -O /dev/null "http://127.0.0.1:18097/$path?marker=private-sample" || true
    done
    cat /tmp/access.log
    echo '<errors>'
    cat /tmp/error.log
    """
    check = subprocess.run([
        "docker", "run", "--rm", "-i", "--network", "none", "--pull", "never", "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--tmpfs", "/tmp:rw,size=32m,mode=1777",
        "--user", "101:101", "--entrypoint", "/bin/sh", "nginx:alpine", "-c", script,
    ], input=CONFIG, capture_output=True, text=True, timeout=60, check=True)
    access, errors = check.stdout.split("<errors>\n")
    if (len(access.splitlines()) != 2 or " 404 " not in access or " 502 " not in access
            or "private-sample" in access or len(errors.splitlines()) != 2
            or not all("private-sample" in line for line in errors.splitlines())
            or "private-example" not in errors or "connect() failed" not in errors):
        raise RuntimeError("Nginx 未生成预期的两组访问与错误记录")
    for name, content in [("access.log", access), ("error.log", errors)]:
        (output / name).write_text(content, encoding="utf-8")
    return {"network": "none", "access_statuses": [404, 502], "errors": len(errors.splitlines())}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    print(json.dumps(generate(cli.parse_args().output)))
