#!/usr/bin/env python3
"""零依赖 PCAP 抓包器（仅用标准库 + AF_PACKET）。

为什么不用 tcpdump/netshoot：
    本项目的部署机是定制 NAS 系统，宿主 tcpdump 动态库与 Debian 容器不兼容，
    而容器内 apk/apt 装包的出口带宽又不稳定。AF_PACKET 是内核能力，标准库即可，
    对「抓一段样本流量」这个需求足够，且不会给生产机引入任何常驻进程。

用法：
    python3 pcap_capture.py --iface lo --port 18080 --output out.pcap --duration 40

限制：
    - 默认按 TCP 端口过滤；DNS 演练只允许在独立断网容器的回环接口采集 UDP 53；
    - 固定 linktype=1 (Ethernet)，回环网卡在 Linux 上同样是 Ethernet 帧，Zeek 可直接解析。
"""

from __future__ import annotations

import argparse
import socket
import struct
import sys
import time

PCAP_MAGIC = 0xA1B2C3D4
LINKTYPE_ETHERNET = 1
ETH_P_ALL = 0x0003


def _ports(frame: bytes, *, dns: bool = False) -> tuple[int, int] | None:
    """只读 IPv4 首片中的端口，排除截断帧、异常头长和其他协议。"""
    if len(frame) < 34:
        return None
    # Ethernet: 12 字节 MAC + 2 字节 EtherType
    if frame[12:14] != b"\x08\x00":
        return None
    ihl = (frame[14] & 0x0F) * 4
    if frame[14] >> 4 != 4 or ihl < 20 or int.from_bytes(frame[20:22], "big") & 0x1FFF:
        return None
    if frame[14 + 9] != (socket.IPPROTO_UDP if dns else socket.IPPROTO_TCP):
        return None
    offset = 14 + ihl
    if len(frame) < offset + (8 if dns else 20):
        return None
    return struct.unpack("!HH", frame[offset : offset + 4])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default="lo")
    ap.add_argument("--port", type=int, required=True, help="只保留指定端口的流量")
    ap.add_argument("--dns", action="store_true", help="断网回环 DNS 演练专用")
    ap.add_argument("--output", required=True)
    ap.add_argument("--duration", type=float, default=40.0)
    ap.add_argument("--snap", type=int, default=65535)
    args = ap.parse_args()
    if args.dns and (args.iface != "lo" or args.port != 53 or {name for _, name in socket.if_nameindex()} != {"lo"}):
        ap.error("DNS 演练需要独立断网容器、回环接口和 53 端口")

    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(ETH_P_ALL))
    except PermissionError:
        print("[ERR] 需要 NET_RAW 权限（容器加 --cap-add=NET_RAW）", file=sys.stderr)
        return 2

    sock.bind((args.iface, 0))
    sock.settimeout(1.0)

    deadline = time.time() + args.duration
    written = 0
    # 缓冲写，减少小 IO
    with open(args.output, "wb") as fp:
        fp.write(
            struct.pack(
                "<IHHiIII",
                PCAP_MAGIC, 2, 4, 0, 0, args.snap, LINKTYPE_ETHERNET,
            )
        )
        while time.time() < deadline:
            try:
                frame, _addr = sock.recvfrom(args.snap)
            except TimeoutError:
                continue
            # Linux 回环同时可见发送和接收副本，只计一次请求和响应。
            if args.iface == "lo" and _addr[2] == socket.PACKET_OUTGOING:
                continue
            ports = _ports(frame, dns=args.dns)
            if ports is None or args.port not in ports:
                continue
            seconds, micros = divmod(time.time_ns() // 1000, 1_000_000)
            fp.write(
                struct.pack("<IIII", seconds, micros, len(frame), len(frame))
            )
            fp.write(frame)
            written += 1

    print(f"captured {written} packets -> {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
