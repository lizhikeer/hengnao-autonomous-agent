"""在隔离容器内持续巡检回环靶机。演练客户端只发普通 HTTP 请求，独立核验效果。"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from http.client import HTTPConnection
from pathlib import Path
from uuid import uuid4

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from ai_engine.investigation import InvestigationSession
from api.asset_context import get_asset_context
from operations import case_feedback, lab_target
from operations import response_executor as executor
from scripts.ops import patrol_queue as queue
from scripts.ops import realtime_watch_trigger as watch
from scripts.ops.lab_target_post_check import run_target_post_check
from scripts.ops.lab_target_server import make_server
from scripts.ops.patrol_hengnao import select_memory
from scripts.ops.propose_case_memory import propose_case_memory
from src.knowledge.config import KnowledgeConfig
from src.knowledge.loader import SourceManifest
from src.knowledge.search import KnowledgeService
from src.web_signals import probe_subject, probe_windows

DATA = ROOT / "work/patrol"
ASSET = "web-prod-01"
PORT = 18083
SUBJECTS = ("127.0.0.2", "127.0.0.4")
CONTROL = "127.0.0.3"
QUESTION = "同一来源短时访问多个不同页面均返回 404，如何判断扫描并核验限速是否误伤？"


def save(path: Path, data: dict | list) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    temp.replace(path)


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def configure() -> None:
    """实验只使用独立台账和策略副本，不继承服务端的处置、凭据或索引路径。"""
    config = DATA / "config"
    config.mkdir(parents=True, exist_ok=True)
    for name in ("assets.yaml", "maintenance-windows.yaml"):
        shutil.copyfile(ROOT / "config" / name, config / name)
    policy = yaml.safe_load((ROOT / "config/response-policy.yaml").read_text(encoding="utf-8"))
    policy["actions"]["rate_limit"]["max_duration_minutes"] = 1
    (config / "response-policy.yaml").write_text(yaml.safe_dump(policy), encoding="utf-8")
    os.environ.pop("SECLOG_RESPONSE_DB", None)
    os.environ.update(SECLOG_CONFIG_DIR=str(config), SECLOG_STATE_DIR=str(DATA / "ledger"))
    executor.reset_cache()
    queue.initialize(DATA)


def indexed_library() -> KnowledgeService:
    config = KnowledgeConfig(
        model_path=os.environ["BGE_MODEL_PATH"],
        sqlite_path=str(DATA / "cards.sqlite3"),
        qdrant_path=str(DATA / "qdrant"),
    )
    kb = KnowledgeService(config)
    marker = DATA / "base.json"
    if not marker.exists():
        count = 0
        for name in ("knowledge_cards", "case_memories"):
            manifest = SourceManifest(ROOT / "data" / name / "manifest.json", ROOT)
            results = kb.ingest_files(
                [ROOT / filename for filename in manifest.files],
                manifest=manifest,
                reviewed_by="isolated-baseline",
            )
            if not all(item["status"] == "published" for item in results):
                raise RuntimeError("实验库初始化不完整")
            count += len(results)
        save(marker, {"cards": count, "profile": kb.encoder.profile})
    if read(marker)["profile"] != kb.encoder.profile or not kb.search(QUESTION, top_k=1):
        raise RuntimeError("实验库索引与编码器不一致或查询为空")
    return kb


def distinct_misses(rows: list[dict]) -> bool:
    """按同一访客、同一服务和日志时间核对演练阈值。复核旧案例时也使用原事件时刻。"""
    events = []
    for row in rows:
        if row.get("log_source") != "nginx_access" or row.get("status_code") != 404:
            continue
        try:
            stamp = datetime.fromisoformat(row["timestamp"])
        except (KeyError, ValueError, TypeError):
            return False
        if stamp.tzinfo is None or not row.get("dest_ip") or not row.get("dest_port"):
            return False
        events.append((stamp, row["asset_id"], probe_subject(row), row.get("uri_or_target") or "", row["log_id"]))
    return bool(probe_windows(events, window=timedelta(seconds=30)))


def local_visitor(source: str) -> bool:
    try:
        return ipaddress.ip_address(source).is_loopback
    except ValueError:
        return False


class LabSession(InvestigationSession):
    """将隔离客户端视为访客，只在靶机内补充基于实际 404 分布的扫描判据。"""

    def _is_external(self, ip):
        return local_visitor(ip)

    def _is_authorized_scan_candidate(self, log):
        return log["status_code"] == 404 and distinct_misses(self.logs)

    def _knowledge_query(self, kind=None):
        if kind == "Scan":
            count = len({r["uri_or_target"].split("?")[0] for r in self.logs if r["status_code"] == 404})
            return f"同一来源访问 {count} 个不同的无效页面，如何判断是否需要限制请求频率？"
        return super()._knowledge_query(kind)


def investigate(kb, rows: list[dict], case: str) -> tuple[dict, dict]:
    source = rows[0]["src_ip"]

    def logs(args):
        kind = args.get("log_source", "all")
        return {"items": [r for r in rows if kind in ("all", r["log_source"])]}

    def search(args):
        found = kb.search(
            args["query"],
            top_k=args["limit"],
            filters={"attack_category": args.get("attack_category"), "exclude_scenario_ids": [case]},
        )
        return {"items": found, "meta": {"retrieval_mode": "hybrid", "degraded": False}}

    def context(args):
        asset = get_asset_context(ASSET, at_time=args.get("at_time"))
        return {"asset_context": asset, "meta": {"total": int(bool(asset))}}

    tools = {
        "query_logs": logs,
        "get_context": context,
        "search_knowledge": search,
    }
    agent = LabSession(case_id=case, seed_src_ip=source, seed_asset_id=ASSET, tools=tools)
    result = agent.run().model_dump()
    record = {
        "engine": "InvestigationSession + BGE small",
        "tools": [call.tool for call in agent.calls],
        "retrieval": agent.retrieval_state,
        "asset_role": (agent.findings["context"].get("asset_context") or {}).get("role"),
        "cards": [card["card_id"] for card in agent.findings.get("knowledge", [])],
        "memory": select_memory(agent.findings.get("knowledge", []), case),
    }
    return result, record


def eligible(result: dict, rows: list[dict]) -> bool:
    """只放行当前回环来源、有足够同源证据且策略允许的自动限速。"""
    ids = set(result["evidence_log_ids"])
    evidence = [r for r in rows if r["log_id"] in ids]
    return (
        local_visitor(result["attacker_ip"])
        and result["victim_asset"] == ASSET
        and result["is_malicious"]
        and result["attack_type"] == "Scan"
        and result["recommended_action"] == "rate_limit"
        and not result["requires_human_approval"]
        and len(ids) == len(result["evidence_log_ids"]) == len(evidence)
        and ids == {r["log_id"] for r in evidence}
        and all(r["src_ip"] == result["attacker_ip"] and r["asset_id"] == ASSET for r in evidence)
        and distinct_misses(evidence)
    )


def patrol(kb, state: dict, access: Path) -> None:
    for record in executor.sweep_expired_actions():
        queue.revoked(DATA, record)
    lines, offset = watch.read_new_lines(access, state.get("offset", 0))
    if not lines:
        return
    rows, skipped = watch.normalize_lines(lines, state=state, trace_id="LAB-PATROL", asset_id=ASSET)
    if skipped:
        raise ValueError("靶机日志未能完整解析")
    exchange = os.getenv("PATROL_EXCHANGE")
    if exchange:
        # 远端实验使用独立编号区间。写入端还会检查已有编号，禁止覆盖其他来源。
        for row in rows:
            prefix, seq = row["log_id"].rsplit("-", 1)
            if int(seq) > 999:
                raise ValueError("当日隔离实验编号已用完")
            row["log_id"] = f"{prefix}-{8000 + int(seq)}"
    # 处置期与到期后的对照请求需要跨越线索的 30 秒窗口，沿用首次分配的证据编号。
    cutoff = datetime.now(UTC) - timedelta(minutes=3)
    state["observations"] = [
        r for r in state.get("observations", []) + rows
        if r["uri_or_target"] == "/" and r["src_ip"] in (*SUBJECTS, CONTROL)
        and datetime.fromisoformat(r["timestamp"]) >= cutoff
    ][-200:]
    cutoff = (datetime.now(UTC) - timedelta(seconds=30)).isoformat(timespec="seconds")
    recent = [r for r in state.get("recent", []) + rows if r["timestamp"] >= cutoff]
    # 所有回环来源接受相同判断，控制组没有特别豁免。
    for source in sorted({r["src_ip"] for r in rows if r["status_code"] == 404}):
        if not local_visitor(source):
            continue
        group = [r for r in recent if r["src_ip"] == source and r["status_code"] == 404]
        if len(group) < 5:
            continue
        clues = watch.run_detection(group, ROOT)
        if not any(c["attack_type"] == "Scanning_Probe" and c["src_ip"] == source for c in clues):
            # 演练保留对照结果。仍让这些请求参与后续窗口，不发告警，也不提交恒脑。
            save(DATA / f"{source}.json", {
                "source": source, "rule": "repeated_not_found", "diagnosis": "insufficient_evidence",
                "evidence_log_ids": [r["log_id"] for r in group],
                "distinct_paths": len({r["uri_or_target"].partition("?")[0] for r in group}),
            })
            continue
        case = "PATROL-" + uuid4().hex[:12]
        folder = DATA / case
        for row in group:
            row["trace_id"] = case
        result, report = investigate(kb, group, case)
        save(folder / "evidence.json", group)
        save(folder / "trace.json", result)
        report.update(case_id=case, source=source, rule="Scanning_Probe", diagnosis=result["attack_type"])
        if report["retrieval"] == "ok" and report["asset_role"] == "web" and eligible(result, group):
            action = executor.evaluate_action(
                "rate_limit", target_ip=source, target_type="web",
                asset_id=group[0]["asset_id"],
                evidence_log_ids=result["evidence_log_ids"], case_id=case,
            )
            report["action"] = action
        recent = [r for r in recent if r["src_ip"] != source]
        save(folder / "decision.json", report)
        queue.register(DATA, report, group)
        if exchange and source in (*SUBJECTS, CONTROL):
            save(Path(exchange) / f"{case}.request", {"rows": group, "memory": report["memory"]})
        save(DATA / f"{source}.json", report)
        print(f"{case} {report['diagnosis']} {report.get('action', {}).get('status', 'review')}", flush=True)
    state.update(offset=offset, recent=recent[-500:])
    save(DATA / "cursor.json", state)


def audit_closure(report: dict, visits: dict, check: dict) -> bool:
    """同时核对独立客户端、服务器访问日志、处置单和到期审计，缺一项就保留待审。"""
    action = report["action"]
    try:
        recovered = datetime.fromisoformat(visits["recovered_at"])
        expires = datetime.fromisoformat(action["expires_at"])
    except (KeyError, TypeError, ValueError):
        return False
    return (
        visits["case"] == report["case_id"] == action["record"]["case_id"]
        and visits["source"] == report["source"] == action["record"]["target"]
        and visits["action_id"] == action["action_id"] == check["action_id"]
        and visits["before"] == [200, 200]
        and visits["misses"] == [404] * 5
        and visits["during"] == [429, 200]
        and visits["after"] == [200, 200]
        and recovered.tzinfo is not None and expires.tzinfo is not None and recovered >= expires
        and check["lifecycle"] == executor.REVOKED
        and check["passed"] and check["blocked_retries"] > 0
        and check["business_impact"]["normal_successes"] > 0
    )


def review_effect(folder, exchange, state):
    """独立会话查询动作前后的真实日志。复核队列与到期解除相互独立。"""
    report = read(folder / "decision.json")
    action = report["action"]["record"]
    case = report["case_id"]
    path = exchange / f"{case}.check"
    receipt = path.with_suffix(".checked")
    start = datetime.fromisoformat(action["executed_at"])
    end = datetime.fromisoformat(action["expires_at"])
    if not path.exists():
        observations = [
            {**r, "trace_id": case} for r in state.get("observations", [])
            if r["src_ip"] in {report["source"], CONTROL}
            and start < datetime.fromisoformat(r["timestamp"]) <= end + timedelta(seconds=15)
        ]
        if len(observations) < 4 and datetime.now(UTC) < end + timedelta(seconds=15):
            return None
        request = {
            "rows": read(folder / "evidence.json"), "observations": observations,
            "executed_at": action["executed_at"], "expires_at": action["expires_at"],
        }
        if report.get("memory"):
            request["memory"] = report["memory"]
        save(folder / "effect_input.json", request)
        save(path, request)
        return None
    if not receipt.exists():
        if time.time() - path.stat().st_mtime > 600:
            return {"verified": False, "status": "timeout"}
        return None
    model = read(receipt)
    request = read(folder / "effect_input.json")
    verdict = model.get("result", {})
    refs = set(verdict.get("evidence_log_ids", []))
    expected = {
        (report["source"], "during", 429), (CONTROL, "during", 200),
        (report["source"], "after", 200), (CONTROL, "after", 200),
    }
    observed = {
        (r["src_ip"], "during" if datetime.fromisoformat(r["timestamp"]) < end else "after", r["status_code"])
        for r in request["observations"] if r["log_id"] in refs
    }
    labels = set(re.findall(r"\bEFFECT_(?:OK|ADJUST|UNKNOWN)\b", verdict.get("unknown_items", ""), re.ASCII))
    model["verified"] = (
        model.get("status") == "completed" and verdict.get("case_id") == "CHECK-" + case.removeprefix("PATROL-")
        and verdict.get("victim_asset") == ASSET and verdict.get("attacker_ip") == report["source"]
        and verdict.get("is_malicious") is True and verdict.get("attack_type") == "Scan"
        and labels == {"EFFECT_OK"} and observed == expected
        and verdict.get("requires_human_approval") is False and verdict.get("recommended_action") == "none"
        and refs == {r["log_id"] for r in request["rows"] + request["observations"]}
    )
    return model


def finalize(kb, folder: Path, access: Path, model=None, effect=None) -> None:
    """实验回执仅能发布到本地演练索引，正式库没有写入入口。"""
    report = read(folder / "decision.json")
    visits = read(folder / "visits.json")
    case = report["case_id"]
    check = run_target_post_check(report["action"]["action_id"], log_path=access)
    save(folder / "post_check.json", check)
    if not audit_closure(report, visits, check):
        save(folder / "result.json", {"case_id": case, "status": "needs_review"})
        return

    def ranked(excluded=None):
        cards = kb.search(QUESTION, top_k=3, filters={
            "attack_category": "Scan", "exclude_scenario_ids": [excluded] if excluded else [],
        })
        return [card["card_id"] for card in cards]

    # 第二轮只检验第一轮的经验能否被新任务实际召回，避免重复发布同一条经验。
    card_id = "MEM-LAB-HTTP-404"
    summary = {
        "case_id": case, "status": "verified", "tools": report["tools"],
        "retrieved": report["cards"], "diagnosis": report["diagnosis"],
        "action": report["action"]["record"], "observed": visits, "post_check": check,
        "base": read(DATA / "base.json"),
    }
    trace_path = folder / "trace.json"
    if model is not None:
        summary["hengnao"] = model
        summary["effect_review"] = effect
        verdict = model.get("result", {})
        if verdict:
            trace_path = folder / "hengnao.json"
            save(trace_path, verdict)
        # 模型可建议人工复核，只有同案证据、判断、建议和实测结果全部吻合时才发布经验。
        if (
            not effect or not effect["verified"]
            or model.get("status") != "completed" or verdict.get("case_id") != case
            or verdict.get("attacker_ip") != report["source"]
            or not eligible(verdict, read(folder / "evidence.json"))
        ):
            summary["status"] = "needs_review"
            if verdict.get("evidence_log_ids"):
                draft = propose_case_memory(
                    trace_path, root=ROOT, raw_logs=folder / "evidence.json",
                    card_id="MEM-REVIEW-" + case, output_dir=folder / "pending",
                )
                summary["candidate"] = draft["card_id"]
            save(folder / "result.json", summary)
            return
        card_id = "MEM-LAB-HENGNAO-404"
    if kb.store.get("default", card_id, 1):
        summary.update(reused=card_id in report["cards"], top3=ranked())
        if model is not None:
            memory = report.get("memory") or {}
            summary["model_reused"] = (
                memory.get("card_id") == card_id
                and model.get("memory_ref") == f"{card_id}@v{memory.get('version')}"
                and model.get("memory_cited") is True
            )
        save(folder / "result.json", summary)
        return

    uri = f"urn:seclog:patrol:{case}"
    evidence = read(folder / "evidence.json")
    unique_paths = len({r["uri_or_target"].split("?")[0] for r in evidence})
    reference_count = len(report["action"]["record"]["evidence_log_ids"])
    duration = report["action"]["record"]["max_duration_minutes"]
    review = {
        "case_id": case,
        "title": "同源连续访问不同路径返回 404，核查目录扫描及限速误伤",
        "summary": "对照访问日志中的来源、去重路径数和响应码，并用正常访客检查限速范围。",
        "investigation_goal": QUESTION,
        "trigger_conditions": ["同一来源在 30 秒内访问至少 5 条不同路径且均收到 404。"],
        "rule_condition": "排除授权检查和失效链接重试后，同一来源仍连续访问多个不存在的路径。",
        "rule_next_step": "核实是否有成功响应，限速期间对照目标的 429 与普通访客的 200。",
        "investigation_steps": [
            "按 Web 访问日志中的来源和时间分组，对路径去重，排除反复刷新同一失效页面。",
            "核对授权来源和维护时段，区分扫描行为和已成功访问。",
            "核对处置单、两类访客响应及到期后的访问恢复情况。",
        ],
        "keywords": ["目录扫描", "404", "同源", "限速", "误伤", "正常访客"],
        "applicability_limits": ["仅在隔离靶机验证。404 不能证明资源已泄露，阈值需结合业务基线。"],
        "environment_summary": "容器回环 HTTP 靶机，规则调查器与 BGE 混合检索。",
        "outcome": "confirmed_attack",
        "final_judgement": "已在受控演练中确认目录探测，未观察到目标资源读取成功。",
        "dimension_labels": {"diagnosis": "correct", "evidence": "correct", "response": "correct"},
        "response_summary": (
            f"对目标来源限速 {duration} 分钟。目标返回 {visits['during'][0]}，"
            f"普通访客返回 {visits['during'][1]}，到期后两者均恢复正常访问。"
        ),
        "response_result": "effective",
        "verification": {
            "method": "controlled_experiment", "reference": uri,
            "notes": (
                f"{unique_paths} 个不同路径，处置单引用 {reference_count} 条日志。"
                "依据 visits.json、post_check.json 与执行器到期审计交叉核验。"
            ),
        },
        "source_reference": uri,
        "sources": [{
            "source_id": "SRC-LOGS", "title": "隔离实验的访问证据与处置回执", "uri": uri,
            "locator": "evidence.json, visits.json, post_check.json",
            "accessed_at": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        }],
    }
    if model is not None:
        review.update(
            title="目录枚举还是单个失效页面重试？核对不同路径数和限速响应",
            environment_summary="隔离靶机、恒脑工作流及执行台账联合核验。",
            disposition_receipt={"case_id": case, "action_id": check["action_id"], "executed": True},
        )
    save(folder / "review.json", review)
    proposal = propose_case_memory(
        trace_path, folder / "review.json", root=ROOT,
        raw_logs=folder / "evidence.json", card_id=card_id, output_dir=folder / "pending",
    )
    manifest = SourceManifest(Path(proposal["manifest_path"]), ROOT)
    files = [Path(proposal["card_path"])]
    pending = kb.ingest_files(files, manifest=manifest)[0]
    before = ranked()
    if pending["status"] != "pending" or card_id in before or not proposal["ready_for_approval"]:
        raise ValueError("候选隔离或审核校验失败")
    published = kb.ingest_files(files, manifest=manifest, reviewed_by="isolated-controlled-test")[0]
    summary.update(pending_top3=before, published=published, top3=ranked(), same_case=ranked(case))
    if published["status"] != "published" or card_id not in summary["top3"] or card_id in summary["same_case"]:
        summary["status"] = "memory_check_failed"
    save(folder / "result.json", summary)


def visit(source: str, path: str = "/") -> tuple[int, str]:
    """固定回环地址，只访问本进程的隔离靶机。"""
    conn = HTTPConnection("127.0.0.1", PORT, timeout=5, source_address=(source, 0))
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        response.read()
        return response.status, response.getheader("X-SecLog-Action-Id", "")
    finally:
        conn.close()


def exercise(source: str) -> None:
    """独立客户端不调用处置接口，只记录响应、核对单号并等待真实到期。"""
    decision = DATA / f"{source}.json"
    previous = read(decision)["case_id"] if decision.exists() else None
    before = [visit(source)[0], visit(CONTROL)[0]]
    if before != [200, 200]:
        raise RuntimeError("实验开始时已有生效动作")
    started = time.monotonic()
    misses = []
    for i in range(5):
        visit(CONTROL, "/fictional/same-missing-page")
        misses.append(visit(source, f"/fictional/page-{i}")[0])
        if i == 1:
            time.sleep(1.2)
    last_event = time.monotonic()
    while not decision.exists() or read(decision)["case_id"] == previous:
        if time.monotonic() - started > 45:
            raise TimeoutError("未收到巡检结果")
        time.sleep(0.15)
    report = read(decision)
    latency = round(time.monotonic() - last_event, 3)
    if report.get("action", {}).get("status") != executor.EXECUTED:
        raise RuntimeError(f"巡检未执行限速，见 {decision}")
    time.sleep(1.2)
    status, action_id = visit(source)
    during = [status, visit(CONTROL)[0]]
    print("DETECTED", report["case_id"], report["diagnosis"], latency, during, flush=True)
    expiry = datetime.fromisoformat(report["action"]["expires_at"])
    time.sleep(max(0, (expiry - datetime.now(UTC)).total_seconds()) + 2)
    after = [visit(source)[0], visit(CONTROL)[0]]
    folder = DATA / report["case_id"]
    save(folder / "visits.json", {
        "case": report["case_id"], "source": source, "before": before, "misses": misses,
        "latency_seconds": latency, "action_id": action_id, "during": during, "after": after,
        "recovered_at": datetime.now(UTC).isoformat(timespec="seconds"),
    })
    deadline = time.monotonic() + (700 if os.getenv("PATROL_EXCHANGE") else 30)
    while not (folder / "result.json").exists():
        if time.monotonic() > deadline:
            raise TimeoutError("未收到处置核验与案例入库结果")
        time.sleep(0.5)
    result = read(folder / "result.json")
    print(json.dumps(result, ensure_ascii=False), flush=True)
    if result["status"] != "verified" or not result.get("reused", True) or not result.get("model_reused", True):
        raise RuntimeError("独立核验或历史案例复用未通过")


def observe_response(folder, report, state, now):
    """若没有独立客户端访问，主动做一次无副作用的 HTTP 对照检查。"""
    action = report["action"]["record"]
    start = datetime.fromisoformat(action["executed_at"])
    end = datetime.fromisoformat(action["expires_at"])
    source = report["source"]
    if source not in SUBJECTS:
        return now >= end
    during = now < end
    threshold = start if during else end
    if now < threshold + timedelta(seconds=4):
        return False
    phase = "during" if during else "after"
    probe = folder / f"{phase}.json"
    if not probe.exists() and now < threshold + timedelta(seconds=12):
        seen = {
            row["src_ip"] for row in state.get("observations", [])
            if threshold < datetime.fromisoformat(row["timestamp"]) <= now
        }
        checks = {}
        for ip in (source, CONTROL):
            if ip not in seen:
                checks[ip] = visit(ip)
        save(probe, {"time": now.isoformat(), "responses": checks})
        if checks:
            return False
    return not during


def draft_pending(folder, result):
    """从本案原始回执提取候选。无独立复核信息就保持待审，不接触检索索引。"""
    verdict = (result.get("hengnao") or {}).get("result") or {}
    if result["status"] != "needs_review" or result.get("candidate") or not verdict.get("evidence_log_ids"):
        return
    if folder.name != verdict.get("case_id") or folder.name != result["case_id"]:
        raise ValueError("回执与候选案例编号不一致")
    trace_path = folder / "hengnao.json"
    card_id = "MEM-REVIEW-" + folder.name
    output = folder / "pending"
    card_path = output / f"{card_id}.json"
    if not card_path.exists():
        save(trace_path, verdict)
        propose_case_memory(
            trace_path, root=ROOT, raw_logs=folder / "evidence.json",
            card_id=card_id, output_dir=output,
        )
    card = read(card_path)
    if (
        card["origin"]["case_id"] != folder.name or card["review_status"] != "pending"
        or card["case_details"]["verification"]["method"] != "unverified"
        or not (output / "manifest.json").is_file()
    ):
        raise ValueError("候选审核状态不一致")
    result["candidate"] = card_id


def advance(kb, state, access, job):
    """服务端独立推进任务。重启后用 SQLite 中的未结案记录接续，不重新申请处置。"""
    case = job["case_id"]
    folder = DATA / case
    result_path = folder / "result.json"
    if result_path.exists():
        queue.complete(DATA, case, read(result_path))
        return
    report = read(folder / "decision.json")
    executed = report.get("action", {}).get("status") == executor.EXECUTED
    if executed and not observe_response(folder, report, state, datetime.now(UTC)):
        return
    model = effect = None
    exchange = os.getenv("PATROL_EXCHANGE")
    if exchange and report["source"] in (*SUBJECTS, CONTROL):
        response = Path(exchange) / (case + ".response")
        if not response.exists():
            if time.time() - job["started"] < 300:
                return
            model = {"status": "timeout"}
        else:
            model = read(response)
        if executed and model.get("status") == "completed":
            effect = review_effect(folder, Path(exchange), state)
            if effect is None:
                return
    if executed and (folder / "visits.json").exists():
        finalize(kb, folder, access, model, effect)
    else:
        # 自发事件没有实验真值。即使模型与程序判断一致，也只登记待审，不能自动发布。
        result = {
            "case_id": case, "status": "needs_review", "diagnosis": report["diagnosis"],
            "hengnao": model, "effect_review": effect, "action": report.get("action"),
        }
        if executed:
            result["post_check"] = run_target_post_check(job["action_id"], log_path=access)
        draft_pending(folder, result)
        save(result_path, result)
    queue.complete(DATA, case, read(result_path))


def serve() -> None:
    # 保留 NAS 现有的轮询周期，升级时无需修改容器内源码。
    poll_seconds = max(1, int(os.getenv("SECLOG_LAB_POLL_SECONDS", "1")))
    configure()
    kb = indexed_library()
    access = DATA / "access.log"
    target = lab_target.TargetApp(
        access_log=access, missing_prefix="/fictional/", on_block=lambda receipt: queue.record_block(DATA, receipt),
    )
    state = read(DATA / "cursor.json") if (DATA / "cursor.json").exists() else {}
    with make_server("127.0.0.1", PORT, app=target, proxy_protocol=False) as httpd:
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        print("READY", read(DATA / "base.json"), flush=True)
        try:
            while True:
                patrol(kb, state, access)
                for job in queue.active(DATA):
                    try:
                        advance(kb, state, access, job)
                    except (OSError, KeyError, ValueError, TypeError, RuntimeError) as exc:
                        failed = {"case_id": job["case_id"], "status": "needs_review", "error": type(exc).__name__}
                        save(DATA / job["case_id"] / "result.json", failed)
                        queue.complete(DATA, job["case_id"], failed)
                        print(job["case_id"], "needs_review", type(exc).__name__, flush=True)
                case_feedback.process_one(DATA, ROOT, kb)
                time.sleep(poll_seconds)
        finally:
            httpd.shutdown()
            kb.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["serve", "exercise", "repeat"])
    args = parser.parse_args()
    if args.command == "serve":
        serve()
    else:
        exercise(SUBJECTS[int(args.command == "repeat")])
