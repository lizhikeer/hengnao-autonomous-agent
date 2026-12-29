"""按通信方向核对 DNS 处置权限，供线上执行和离线评分共用。"""

from __future__ import annotations

from dataclasses import dataclass

from .rate_evidence import address


@dataclass(frozen=True)
class _Role:
    log_id: str
    asset_id: str
    dns_peer: str | None
    addresses: tuple


def peer(source, dest_port, destination):
    """只采信结构化日志来源和端口，域名或正文中的文字不能指定受保护目标。"""
    if source == "zeek_dns" or (source == "zeek_conn" and dest_port == 53):
        return destination or None
    return None


def restriction(records, asset_id, target, ids):
    """同案已知 DNS 对端始终受保护，客户端须有独立的非 DNS 证据。"""
    actor = address(target)
    selected = set(ids)
    dns = False
    direct = False
    for record in records:
        if record.asset_id != asset_id:
            continue
        if record.dns_peer and actor and address(record.dns_peer) == actor:
            return "dns_peer_only"
        if record.log_id not in selected:
            continue
        if record.dns_peer:
            dns = True
        elif actor and any(address(value) == actor for value in record.addresses):
            direct = True
    return "dns_source_only" if dns and not direct else None


def cited_restriction(verdict, rows):
    """离线没有完整的工具登记表，只能用该份结论自己引用的日志核对。"""
    if verdict["recommended_action"] not in {"block_ip", "block_ip_short_term", "rate_limit"}:
        return None
    selected = set(verdict["evidence_log_ids"])
    records = []
    for row in rows:
        if row.get("log_id") not in selected:
            continue
        source, dest = row.get("log_source"), row.get("dest_ip")
        excluded = source == "nginx_error" or (row.get("payload_summary") or "").startswith('{"object_audit_v1":')
        records.append(_Role(row["log_id"], row.get("asset_id"), peer(source, row.get("dest_port"), dest),
                             () if excluded else (row.get("src_ip"), dest)))
    return restriction(records, verdict["victim_asset"], verdict["attacker_ip"], selected)
