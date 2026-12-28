"""部署主机的 SSH 认证过滤器。只从文件末尾读取新增认证结果，供独立 Filebeat 采集。"""

import hmac
import ipaddress
import json
import os
import re
import time
from datetime import UTC, datetime
from pathlib import Path

# 仅接受带明确时区的 OpenSSH 登录结果。公钥指纹、主机名、进程号和附加文本不落盘。
_RESULT = re.compile(
    r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))\s+\S+\s+"
    r"sshd(?:-session)?\[\d+\]: (Accepted|Failed) (password|publickey) for (?:invalid user )?"
    r"(\S{1,128}) from ([0-9a-fA-F:.]+) port ([1-9]\d{0,4}) ssh2(?:\s|:|$)"
)


def redact(line, key):
    """账号按本机密钥生成代号，公网来源只留网段。"""
    match = _RESULT.match(line)
    if not match:
        return None
    stamp, decision, method, user, address, port = match.groups()
    if user.casefold() in {"unknown", "-"} or int(port) > 65535:
        return None
    try:
        stamp = datetime.fromisoformat(stamp).astimezone(UTC).isoformat()
        peer = ipaddress.ip_address(address)
    except ValueError:
        return None
    peer = getattr(peer, "ipv4_mapped", None) or peer
    if peer.is_global:
        peer = ipaddress.ip_network((peer, 24 if peer.version == 4 else 64), strict=False).network_address
    account = hmac.digest(key, user.casefold().encode(), "sha256").hex()[:24]
    return f"{stamp} host sshd[0]: {decision} {method} for ssh-{account} from {peer} port {port} ssh2\n"


def follow(source, output, key, cursor=None):
    """首次从末尾开始。重启后继续同一文件，轮换时由容器重新绑定日志文件。"""
    with source.open("rb") as stream:
        stat = os.fstat(stream.fileno())
        identity = [stat.st_dev, stat.st_ino]
        if cursor and cursor.exists():
            saved = json.loads(cursor.read_text(encoding="utf-8"))
            start = saved["offset"]
            if type(start) is not int or start < 0:
                raise ValueError("认证日志游标无效")
            stream.seek(start if identity == saved["file"] and start <= stat.st_size else 0)
        else:
            stream.seek(0, os.SEEK_END)

        def save():
            if cursor:
                temp = cursor.with_suffix(".tmp")
                temp.write_text(json.dumps({"file": identity, "offset": stream.tell()}), encoding="utf-8")
                temp.replace(cursor)

        save()
        committed = stream.tell()
        print("ready", flush=True)
        while True:
            offset = stream.tell()
            line = stream.readline()
            if not line.endswith(b"\n"):
                stat = os.fstat(stream.fileno())
                if not stat.st_nlink:
                    return
                stream.seek(0 if stat.st_size < offset else offset)
                # 非登录消息也推进游标，未写完的最后一行留到下轮。
                if stream.tell() != committed:
                    save()
                    committed = stream.tell()
                time.sleep(0.25)
                continue
            result = redact(line.decode("utf-8", errors="replace"), key)
            if result:
                if output.exists() and output.stat().st_size >= 8 * 1024 * 1024:
                    output.replace(output.with_suffix(".old"))
                with output.open("a", encoding="utf-8") as file:
                    file.write(result)
                save()
                committed = stream.tell()


if __name__ == "__main__":
    os.umask(0o077)
    secret = Path("/state/subject.key")
    if not secret.exists():
        with secret.open("xb") as f:
            f.write(os.urandom(32))
    key = secret.read_bytes()
    if len(key) != 32:
        raise RuntimeError("账号代号密钥无效")
    follow(Path("/source/auth.log"), Path("/out/auth.log"), key, Path("/state/auth.cursor"))
