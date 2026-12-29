"""离线解析已授权的 PCAP，按文件摘要归档原件，只向 Filebeat 发布网络日志。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

LOGS = ("conn.log", "http.log", "dns.log")


def fingerprint(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def archive_capture(source: Path, archive: Path):
    """先对副本求摘要，再原子登记；重复导入核验原件，禁止覆盖既有归档。"""
    archive.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=archive) as stage:
        staged = Path(stage) / "input.pcap"
        with source.open("rb") as src, staged.open("xb") as dest:
            shutil.copyfileobj(src, dest)
        staged.chmod(0o600)
        digest = fingerprint(staged)
        stored = archive / (digest + ".pcap")
        try:
            os.link(staged, stored)
        except FileExistsError:
            if stored.is_symlink() or fingerprint(stored) != digest:
                raise ValueError("已归档的原件校验失败") from None
        return stored


def zeek(capture, output):
    subprocess.run(
        ["zeek", "-C", "-r", str(capture.resolve()), "LogAscii::use_json=T"],
        cwd=output, check=True, timeout=600,
    )


def zeek_container(capture, output):
    """容器只挂载这一份证据和临时输出目录，不拉取镜像或连接外网。"""
    subprocess.run([
        "docker", "run", "--rm", "--pull", "never", "--network", "none", "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
        "--tmpfs", "/tmp:rw,nosuid,nodev,size=128m", "--user", f"{os.getuid()}:{os.getgid()}",
        "--mount", f"type=bind,source={capture.resolve()},target=/input.pcap,readonly",
        "--mount", f"type=bind,source={output.resolve()},target=/out",
        "--workdir", "/out", "--entrypoint", "zeek", os.getenv("ZEEK_IMAGE", "zeek/zeek:lts"),
        "-C", "-r", "/input.pcap", "LogAscii::use_json=T",
    ], check=True, timeout=600)


def publish(source, archive, log_dir, *, parser=zeek):
    if archive.resolve().is_relative_to(log_dir.resolve()):
        raise ValueError("原始抓包必须存放在日志采集目录之外")
    capture = archive_capture(source, archive)
    base = log_dir / "pcap"
    base.mkdir(mode=0o750, parents=True, exist_ok=True)
    destination = base / capture.stem
    if destination.exists():
        report = json.loads((destination / "manifest.json").read_text(encoding="utf-8"))
        if report["pcap_sha256"] != capture.stem or not report["logs"]:
            raise ValueError("抓包清单与原件不一致")
        for name, item in report["logs"].items():
            if name not in LOGS or fingerprint(destination / name) != item["sha256"]:
                raise ValueError("已发布网络日志发生变化")
        return report
    # 临时目录与采集目录位于同一个卷，完成校验后再对采集器可见。
    with tempfile.TemporaryDirectory(dir=log_dir, prefix=".zeek-") as staging:
        raw, output = Path(staging) / "raw", Path(staging) / "checked"
        raw.mkdir()
        output.mkdir(mode=0o750)
        parser(capture, raw)
        report = {"pcap_sha256": capture.stem, "parser": parser.__name__, "logs": {}}
        for name in LOGS:
            path = raw / name
            if not path.is_file() or path.is_symlink() or not path.stat().st_size:
                continue
            count = 0
            with path.open(encoding="utf-8") as src, (output / name).open("x", encoding="utf-8", newline="\n") as dest:
                for line in src:
                    event = json.loads(line)
                    if not isinstance(event, dict) or not all(
                        event.get(k) is not None for k in ("ts", "uid", "id.orig_h", "id.resp_h")
                    ):
                        raise ValueError("网络日志缺少时间、连接编号或通信端点")
                    # HTTP 解析产生的认证字段、身份票据和 Referer 不进入消息通道。
                    if name == "http.log":
                        event = {k: event[k] for k in (
                            "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                            "method", "uri", "status_code", "request_body_len", "response_body_len",
                        ) if k in event}
                    elif name == "dns.log":
                        answers = event.get("answers")
                        event = {k: event[k] for k in (
                            "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
                            "query", "qtype", "qtype_name", "rcode", "rcode_name", "resp_bytes",
                        ) if k in event}
                        event["answer_count"] = len(answers) if isinstance(answers, list) else int(bool(answers))
                    dest.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")
                    count += 1
            report["logs"][name] = {"count": count, "sha256": fingerprint(output / name)}
        if not report["logs"]:
            raise ValueError("没有可采集的连接、HTTP 或 DNS 日志")
        if fingerprint(capture) != capture.stem:
            raise ValueError("解析过程中抓包文件发生变化")
        (output / "manifest.json").write_text(json.dumps(report), encoding="utf-8")
        output.rename(destination)
        return report


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("pcap", type=Path)
    cli.add_argument("--archive", type=Path, required=True)
    cli.add_argument("--log-dir", type=Path, required=True)
    cli.add_argument("--container", action="store_true", help="使用已安装的 Zeek 容器解析")
    args = cli.parse_args()
    print(json.dumps(publish(args.pcap, args.archive, args.log_dir, parser=zeek_container if args.container else zeek)))
