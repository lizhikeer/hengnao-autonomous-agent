"""仅核验 verify_pipeline 的断网演练。用抓包、客户端响应和处置台账交叉确认后写入独立实验索引。"""

from __future__ import annotations

import argparse
import json
import re
import socket
from datetime import UTC, datetime
from pathlib import Path

from scripts.ops import patrol_lab as lab
from scripts.ops.import_capture import fingerprint
from scripts.ops.propose_case_memory import propose_case_memory
from scripts.ops.verify_pipeline import HOST, PORT, SOURCE
from src.knowledge.loader import SourceManifest


def verify(case, record, rows, events, probes, digest):
    """只接受本次固定的五个页面、五次会话和一张完成解除的处置单。"""
    verdict = record["result"]
    action = record["disposition"]
    ids = {r["log_id"] for r in rows}
    paths = {f"/fictional/page-{i}" for i in range(5)}
    if not (
        record["case_id"] == case == verdict["case_id"] and record["registry_verified"] is True
        and verdict["is_malicious"] is True and verdict["attack_type"] == "Scan"
        and verdict["attacker_ip"] == SOURCE and verdict["victim_asset"] == lab.ASSET
        and len(rows) == len(ids) == len(verdict["evidence_log_ids"]) == 15
        and ids == set(verdict["evidence_log_ids"])
        and all(r["src_ip"] == SOURCE and r["dest_ip"] == HOST and r["asset_id"] == lab.ASSET for r in rows)
    ):
        raise ValueError("调查结论与本次访问范围不符")
    times = [datetime.fromisoformat(row["timestamp"]) for row in rows]
    if (max(times) - min(times)).total_seconds() > 30:
        raise ValueError("访问超出样本窗口")
    for source in ("nginx_access", "zeek_http"):
        matched = {r["uri_or_target"] for r in rows if r["log_source"] == source
                   and r["action_or_method"] == "GET" and r["status_code"] == 404}
        if matched != paths:
            raise ValueError("网站与抓包记录不一致")
    sessions = []
    for source in ("zeek_http", "zeek_conn"):
        sessions.append({r["session_id"] for r in rows if r["log_source"] == source and r.get("session_id")
                         and r["capture_id"] == digest and r["dest_port"] == PORT})
    if len(sessions[0]) != 5 or sessions[0] != sessions[1]:
        raise ValueError("会话或抓包摘要不符")
    if not (
        [e["event"] for e in events] == ["executed", "revoked"]
        and all(e["case_id"] == case and e["action_id"] == action["action_id"] for e in events)
        and set(events[0]["evidence_log_ids"]) == ids and events[0]["target"] == action["target"] == SOURCE
        and events[0]["action"] == verdict["recommended_action"] == action["action"] == "rate_limit"
        and action["status"] == "revoked" and action["post_check"]["passed"] is True
        and action["post_check"]["recovery"]["state"] == "restored"
    ):
        raise ValueError("执行、解除或恢复记录不完整")
    before, during, after = probes
    start, end = (datetime.fromisoformat(action[k]) for k in ("executed_at", "expires_at"))
    a, b, c = (datetime.fromisoformat(probe["time"]) for probe in probes)
    if not (
        a < min(times) <= max(times) <= start < b < end < c
        and [p["source"]["status"] for p in probes] == [200, 429, 200]
        and all(p["control"]["status"] == 200 and not p["control"]["action_id"] for p in probes)
        and not before["source"]["action_id"] and not after["source"]["action_id"]
        and during["source"]["action_id"] == action["action_id"]
    ):
        raise ValueError("客户端与台账不一致")


def exercise(root, case):
    if not re.fullmatch(r"INV-STREAM-[a-f0-9]{18}", case):
        raise ValueError("无效调查编号")
    folder = root / case
    record, rows = (lab.read(folder / name) for name in ("result.json", "evidence.json"))
    events = lab.read(folder / "audit.json")
    probes = lab.read(folder / "probes.json")
    digest = fingerprint(folder / "site.pcap")
    verify(case, record, rows, events, probes, digest)
    label = "MEM-LAB-" + case
    uri = "urn:seclog:experiment:" + case
    review = {
        "case_id": case, "attack_category": "Scan", "outcome": "confirmed_attack",
        "title": "多个失效路径连续返回 404 时，如何核实目录探测和限速效果",
        "summary": "比对网站和抓包中的路径、状态码与会话，再核对目标和对照访客在限速前后的访问结果。",
        "investigation_goal": lab.QUESTION,
        "trigger_conditions": ["同一来源在 30 秒内访问 5 个不同路径，均返回 404。"],
        "investigation_steps": [
            "核对授权与维护时段，按来源与路径去重，排除相同失效链接的重复请求。",
            "按抓包摘要和会话关联 Zeek HTTP 与连接记录，核实响应并避免重复计数。",
            "核对处置单、目标的 429、对照访客的 200 和解除后双方的 200。",
        ],
        "rule_condition": "同源短时访问不同路径，网站与网络记录相互印证。",
        "rule_next_step": "排除授权扫描，核对是否有访问成功的敏感资源。",
        "applicability_limits": ["断网演练。404 仅表示该次访问未命中，阈值需结合业务基线。"],
        "final_judgement": "已确认演练中的目录探测，未见成功读取目标资源。",
        "lessons": ["网站与抓包记录对应同一批请求，不能累加为两次访问。"],
        "keywords": ["目录扫描", "失效链接", "404", "Zeek", "限速", "429"],
        "dimension_labels": dict.fromkeys(("diagnosis", "evidence", "response"), "correct"),
        "verification": {"method": "controlled_experiment", "reference": uri, "notes": "已核对客户端、抓包及执行台账。"},
        "response_result": "effective", "response_summary": "目标限速期间收到 429，对照访客保持 200，解除后双方访问成功。",
        "disposition_receipt": {"case_id": case, "action_id": events[0]["action_id"], "executed": True},
        "source_reference": uri, "sources": [{
            "source_id": "SRC-LOGS", "title": "断网靶机访问、抓包及处置记录", "uri": uri,
            "locator": "evidence.json, site.pcap, audit.json, probes.json",
            "accessed_at": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        }],
    }
    lab.save(folder / "review.json", review)
    lab.save(folder / "trace.json", record["result"])
    bindings = {r["log_id"]: r["trace_id"] for r in rows}
    proposal = propose_case_memory(
        folder / "trace.json", folder / "review.json", root=lab.ROOT, raw_logs=folder / "evidence.json",
        output_dir=folder / "pending", stream_bindings=bindings, dataset_split="development", card_id=label,
    )
    files = [Path(proposal["card_path"])]
    manifest = SourceManifest(Path(proposal["manifest_path"]), lab.ROOT)
    kb = lab.indexed_library()
    try:
        def rank(**filters):
            hits = kb.search(lab.QUESTION, top_k=5, filters={"attack_category": "Scan", **filters})
            return [c["card_id"] for c in hits]

        pending = kb.ingest_files(files, manifest=manifest)[0]
        before = rank()
        if not proposal["ready_for_approval"] or pending["status"] != "pending" or label in before:
            raise ValueError("待审隔离未通过")
        published = kb.ingest_files(files, manifest=manifest, reviewed_by="isolated-controlled-test")[0]
        new = rank()
        same = rank(exclude_investigation_id=case)
        same_trace = rank(exclude_scenario_ids=sorted(bindings.values()))
        if published["status"] != "published" or label not in new or label in same or label in same_trace:
            raise ValueError("案例复用或同案排除未通过")
        return {"case_id": case, "card": label, "verification": "controlled_experiment",
                "index": "isolated", "model": kb.encoder.profile, "base": lab.read(lab.DATA / "base.json")["cards"],
                "evidence": len(rows), "capture_id": digest, "pending": before, "new": new,
                "same_case": same, "same_trace": same_trace, "rank": new.index(label) + 1}
    finally:
        kb.close()


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("case")
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("实验索引必须在独立断网环境中运行")
    print(json.dumps(exercise(lab.ROOT / "work", cli.parse_args().case)))
