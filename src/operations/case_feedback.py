"""案例复核。审核决定与证据快照绑定，演练和实时调查各自消费审批记录并维护独立索引。"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Feedback(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    snapshot: str = Field(pattern=r"^[0-9a-f]{64}$")
    decision: Literal["confirm", "correct", "reject"]
    outcome: Literal["confirmed_attack", "benign"] | None = None
    diagnosis: Literal["correct", "incorrect"] | None = None
    evidence: Literal["correct", "incorrect"] | None = None
    response: Literal["correct", "incorrect", "not_applicable"] | None = None
    title: str = Field(default="", max_length=100)
    condition: str = Field(default="", max_length=240)
    conclusion: str = Field(min_length=5, max_length=400)
    next_step: str = Field(default="", max_length=300)
    error_reason: str = Field(default="", max_length=300)
    stage_decision: Literal["include", "exclude"] | None = None
    retained_evidence: list[str] | None = Field(default=None, min_length=1, max_length=200)
    category: Literal[
        "Scan", "Brute_Force", "SQL_Injection", "XSS", "Path_Traversal_Privilege",
        "Malicious_Upload", "C2_Exfiltration",
    ] | None = None


def location():
    return os.getenv("SECLOG_FEEDBACK_DATABASE", "")


@contextmanager
def _db():
    if not location():
        raise ValueError("未启用案例复核")
    with closing(sqlite3.connect(location(), timeout=3)) as db, db:
        db.row_factory = sqlite3.Row
        db.execute("""CREATE TABLE IF NOT EXISTS feedback (
            case_id TEXT PRIMARY KEY, reviewer TEXT NOT NULL, created TEXT NOT NULL,
            decision TEXT NOT NULL, payload TEXT NOT NULL, state TEXT NOT NULL,
            card_id TEXT, failure TEXT, object_checks TEXT NOT NULL DEFAULT '[]')""")
        # 审核台和巡检进程可能同时打开旧库，拿到写锁后再确认一次。
        if not any(c["name"] == "object_checks" for c in db.execute("PRAGMA table_info(feedback)")):
            db.execute("BEGIN IMMEDIATE")
            if not any(c["name"] == "object_checks" for c in db.execute("PRAGMA table_info(feedback)")):
                db.execute("ALTER TABLE feedback ADD COLUMN object_checks TEXT NOT NULL DEFAULT '[]'")
        db.execute("""CREATE TABLE IF NOT EXISTS superseded_feedback (
            case_id TEXT NOT NULL, reviewer TEXT NOT NULL, created TEXT NOT NULL,
            decision TEXT NOT NULL, payload TEXT NOT NULL, state TEXT NOT NULL,
            card_id TEXT, object_checks TEXT NOT NULL, superseded_at TEXT NOT NULL)""")
        yield db


def object_checks(db, cases):
    """按触发访问还原审核人看到的逐笔回执，忽略与案件无关的后来访问。"""
    checks = {}
    if not cases:
        return checks
    tables = db.execute(
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('object_visits','object_receipts')"
    ).fetchone()[0]
    if not tables:
        return checks
    if tables != 2:
        raise sqlite3.OperationalError("对象回执台账不完整")
    markers = ",".join("?" for _ in cases)
    for case, visit, audit, fact in db.execute(f"""
        SELECT v.case_id,v.visit_id,r.audit_id,coalesce(r.fact,'audit_pending')
        FROM object_visits v LEFT JOIN object_receipts r ON r.binding=v.binding
        WHERE v.case_id IN ({markers})
        ORDER BY v.case_id,v.visit_id""", tuple(cases)):
        checks.setdefault(case, []).append({"visit_id": visit, "audit_id": audit, "fact": fact})
    return checks


def _checks(root, cases):
    """API 只读挂载调查库。没有签名访问的旧案沿用原审核快照。"""
    path = Path(root) / "investigations.sqlite3"
    if not cases or not path.exists():
        return {}
    uri = path.resolve().as_uri() + "?mode=ro"
    if not path.with_name(path.name + "-wal").exists():
        uri += "&immutable=1"
    with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
        return object_checks(db, cases)


def _approval_checks(checks):
    return json.dumps(checks, sort_keys=True, separators=(",", ":"))


def audit_risk(record, checks=()):
    """只分级应用侧已核实的越权事件。晚到回执按原请求关联，恒脑原判单列。"""
    if any(row.get("fact") == "denied_completed" and re.fullmatch(r"LOG-[0-9]{8}-[0-9]{4}", row.get("audit_id") or "")
           for row in checks):
        return "HIGH"
    triggers = {k for k in (record.get("input") or {}).get("evidence_log_ids") or []
                if isinstance(k, str) and re.fullmatch(r"LOG-[0-9]{8}-[0-9]{4}", k)}
    violations = set(record.get("audit_violation_ids") or [])
    attempts = set(record.get("audit_attempt_ids") or [])
    if violations and violations <= triggers:
        return "HIGH"
    if len(attempts) >= 5 and attempts <= triggers:
        return "MEDIUM"
    return None


def _review_block(checks):
    if any(r["fact"] == "audit_conflict" for r in checks):
        return "同一请求存在冲突的授权回执，暂缓收录"
    if any(r["fact"] not in {"allowed_completed", "denied_completed"}
           or not re.fullmatch(r"LOG-[0-9]{8}-[0-9]{4}", r["audit_id"] or "") for r in checks):
        return "对象授权或事务结果仍待核实，暂缓收录"
    return None


def correction_digest(record, rows):
    """争议原判不生成候选卡。仅为可追溯、未干预的误报复核绑定原始查询与日志。"""
    verdict = record.get("result") or {}
    seed = record.get("input") or {}
    if (
        record.get("registry_verified") is not True or verdict.get("is_malicious") is not True
        or record.get("status") != "needs_review" or record.get("diagnosis") != "insufficient_evidence"
        or (record.get("disposition") or {}).get("status") != "manual_only"
        or record.get("action") or record.get("approval_id") or record.get("candidate")
        or record.get("error") not in {
            "unconfirmed_scan", "unconfirmed_web_signal", "server_errors_only",
            "unconfirmed_auth_pattern", "unconfirmed_remote_endpoint", "missing_web_evidence",
            "object_permission_unknown",
        }
        or not rows or not any(r.get("log_id") in seed.get("evidence_log_ids", [])
                               and r.get("src_ip") == seed.get("src_ip") for r in rows)
        or any(r.get("asset_id") != seed.get("asset_id")
               or not re.fullmatch(r"STREAM-[0-9a-f]{24}", r.get("trace_id") or "") for r in rows)
    ):
        return None
    facts = [seed, verdict, record["error"], rows]
    return hashlib.sha256(json.dumps(facts, sort_keys=True).encode()).hexdigest()


BLOCKS = {"block_ip": "长效封禁", "block_ip_short_term": "短时封禁"}


def _block_history(result):
    """仅根据同一张已解除执行单还原期限。旧回执缺字段时仍可复核诊断，不能推定封禁时长。"""
    record = result.get("action") or {}
    actual = record.get("action")
    if actual not in BLOCKS or record.get("status") != "revoked":
        return None
    order = result.get("disposition") or {}
    if (not record.get("action_id") or record["action_id"] != order.get("action_id")
            or not record.get("approval_id") or record["approval_id"] != result.get("approval_id")
            or any(record.get(k) != order.get(k) for k in (
                "action", "approval_id", "asset_id", "target", "status", "duration_minutes",
                "requested_duration_minutes", "executed_at", "expires_at", "revoked_at",
            )) or record.get("target") != result["input"]["src_ip"]
            or record.get("asset_id") != result["input"]["asset_id"]):
        return None
    approved = record.get("duration_minutes")
    limit = record.get("requested_duration_minutes")
    if type(approved) is not int or type(limit) is not int or not 0 < approved <= limit:
        return None
    try:
        start, deadline, end = (datetime.fromisoformat(record[k]) for k in ("executed_at", "expires_at", "revoked_at"))
        if (not all(t.tzinfo for t in (start, deadline, end)) or end < start
                or (deadline - start).total_seconds() != approved * 60):
            return None
    except (KeyError, TypeError, ValueError):
        return None
    return {"action": actual, "requested_minutes": limit, "approved_minutes": approved,
            "active_seconds": int((min(end, deadline) - start).total_seconds())}


def _paired_recovery(result):
    """核对同单据的两次恢复响应。旧记录缺少接口配对标识时只保留调查经验。"""
    action = result.get("action") or {}
    check = result.get("post_check") or {}
    recovery = check.get("recovery") or {}
    if (action.get("case_id") != (action.get("local_case_id") or result.get("case_id"))
            or action.get("post_check") != check or action != result.get("disposition")
            or recovery.get("paired") is not True or recovery.get("state") != "restored"
            or any(type(check.get(k)) is not int or check[k] < 1 for k in ("blocked", "control_ok"))):
        return False
    try:
        end = min(datetime.fromisoformat(action[k]) for k in ("expires_at", "revoked_at"))
        return bool(end.tzinfo and end == datetime.fromisoformat(recovery["ended_at"]) and all(
            recovery[role]["status"] == 200
            and 0 < (datetime.fromisoformat(recovery[role]["at"]) - end).total_seconds() <= 300
            for role in ("target", "control")
        ))
    except (KeyError, TypeError, ValueError):
        return False


def _rate_history(result):
    """把限速期限绑定到同一调查、执行单及解除后的访问对照，先行处置使用本地调查号。"""
    action = result.get("action") or {}
    seed = result.get("input") or {}
    check = result.get("post_check") or {}
    recovery = check.get("recovery") or {}
    owner = action.get("local_case_id") or result.get("case_id")
    minutes = action.get("duration_minutes")
    if (action.get("action") != "rate_limit" or action.get("status") != "revoked"
            or not owner or action.get("case_id") != owner or not action.get("action_id")
            or action != result.get("disposition") or action.get("post_check") != check
            or action.get("target") != seed.get("src_ip") or action.get("asset_id") != seed.get("asset_id")
            or action.get("provisional") is not bool(action.get("local_case_id"))
            or type(minutes) is not int or minutes <= 0 or (action["provisional"] and minutes > 2)):
        return None
    try:
        start, expiry, revoked = (datetime.fromisoformat(action[k]) for k in ("executed_at", "expires_at", "revoked_at"))
        end = min(expiry, revoked)
        if (not all(t.tzinfo for t in (start, expiry, revoked)) or end < start
                or (expiry - start).total_seconds() != minutes * 60
                or datetime.fromisoformat(recovery["ended_at"]) != end):
            return None
    except (KeyError, TypeError, ValueError):
        return None
    return {"minutes": minutes, "active_seconds": int((end - start).total_seconds()),
            "provisional": action["provisional"]}


def _reviewed_response(snapshot, feedback):
    """保留诊断经验。只有实际执行、恢复和效果都核实的动作才可成为后续处置建议。"""
    if not snapshot["executed"]:
        detail = "审批未通过，未执行处置。" if snapshot["disposition"] == "rejected" else "未执行处置。"
        return "none", detail
    effective = (snapshot["effect"] is True and snapshot["recovery"] == "restored"
                 and snapshot.get("paired_recovery") is True
                 and feedback.response == "correct" and feedback.outcome == "confirmed_attack")
    if snapshot.get("executed_action") in BLOCKS:
        receipt = snapshot.get("block_history")
        if not receipt:
            return "none", "封禁已解除，缺少可核对的完整时长回执。"
        action = receipt["action"]
        minutes, seconds = receipt["approved_minutes"], receipt["active_seconds"]
        detail = f"{BLOCKS[action]}批准 {minutes} 分钟，实际生效 {seconds} 秒后解除。"
        if not effective or minutes != receipt["requested_minutes"] or seconds != minutes * 60:
            return "none", detail + "完整申请期限的效果未经核实。"
        return action, detail
    if snapshot.get("executed_action") == "rate_limit":
        receipt = snapshot.get("rate_history")
        if not receipt:
            return "none", "限速已解除，缺少可核对的执行期限或处置回执。"
        name = "先行限速" if receipt["provisional"] else "限速"
        minutes, seconds = receipt["minutes"], receipt["active_seconds"]
        detail = f"{name}期限 {minutes} 分钟，实际生效 {seconds} 秒后解除。"
        if (effective and not receipt["provisional"] and seconds == minutes * 60
                and snapshot["recommended"] == "rate_limit"
                and feedback.diagnosis == feedback.evidence == "correct"):
            return "rate_limit", detail + "同一接口的目标和对照访客均已恢复。"
        return "none", detail + "仅保留本次记录，不复用常规限速建议。"
    return "none", "仅保留实际处置记录，不复用原建议。"


def inspect_case(root, case):
    if not re.fullmatch(r"(?:PATROL-[a-f0-9]{12}|INV-STREAM-[a-f0-9]{18})", case):
        raise ValueError("调查编号无效")
    stream = case.startswith("INV-")
    folder = Path(root) / case
    result = json.loads((folder / "result.json").read_text(encoding="utf-8"))
    rows = json.loads((folder / "evidence.json").read_text(encoding="utf-8"))
    candidate = "MEM-REVIEW-" + case
    eligible = result["status"] == "needs_review" or (
        stream and result["status"] == "patrol_clear" and result.get("input", {}).get("patrol")
    )
    correction_only = stream and "correction_digest" in result
    if result["case_id"] != case or not eligible:
        raise ValueError("该调查没有可复核的候选案例")
    if correction_only:
        digest = correction_digest(result, rows)
        if not digest or digest != result["correction_digest"]:
            raise ValueError("争议调查与原始证据不一致")
        candidate = card = None
    else:
        if result.get("candidate") != candidate:
            raise ValueError("该调查没有可复核的候选案例")
        card = json.loads((folder / "pending" / (candidate + ".json")).read_text(encoding="utf-8"))
        if card["review_status"] != "pending" or card["origin"]["case_id"] != case or card["card_id"] != candidate:
            raise ValueError("案例来源或审核状态不一致")
    verdict = result["result"] if stream else result["hengnao"]["result"]
    cited = set(verdict["evidence_log_ids"])
    if (
        verdict["case_id"] != case or not cited or not cited <= {r["log_id"] for r in rows}
        or len({r["log_id"] for r in rows}) != len(rows)
    ):
        raise ValueError("证据不属于本次调查")
    if stream:
        seed = result["input"]
        if card and (
            card["dataset_split"] != "production"
            or {ref["source_id"] for ref in card["evidence_refs"]} != cited
            or not {r["trace_id"] for r in rows} <= set(card["origin"]["scenario_ids"])
        ):
            raise ValueError("候选案例与原始证据不一致")
        start, end = (datetime.fromisoformat(seed[k]) for k in ("time_start", "time_end"))
        if (
            result.get("registry_verified") is not True or seed["case_id"] != case
            or seed["asset_id"] != verdict["victim_asset"]
            or cited != {r["log_id"] for r in rows} or not cited.intersection(seed["evidence_log_ids"])
            or any(
                r["asset_id"] != seed["asset_id"] or not re.fullmatch(r"STREAM-[0-9a-f]{24}", r["trace_id"])
                or not start <= datetime.fromisoformat(r["timestamp"]) < end
                for r in rows
            )
        ):
            raise ValueError("实时调查与原始证据不一致")
    elif any(
        r["trace_id"] != case or
        r["src_ip"] != rows[0]["src_ip"] or r["asset_id"] != "web-prod-01" or r["status_code"] != 404
        or not re.fullmatch(r"/fictional/(page-\d+|same-missing-page)", r["uri_or_target"])
        for r in rows
    ):
        raise ValueError("仅支持同源隔离靶机访问证据")
    if json.loads((folder / "hengnao.json").read_text(encoding="utf-8")) != verdict:
        raise ValueError("模型回执发生变化")
    disposition = (result.get("disposition") or {}).get("status")
    # 只修订被明确禁止的建议。人工拒批、等待回执和先行处置另按各自的事实复核。
    blocked_proposal = bool(
        stream and not correction_only and not result.get("action") and verdict["recommended_action"] != "none"
        and disposition in {"blocked_by_policy", "shared_source", "control_source", "masked_source",
                            "outside_scope", "scope_mismatch", "invalid_target"}
    )
    supplement = (result.get("stage_review") or {}).get("supplement") if stream else None
    if supplement is not None:
        # 复核对象仍是模型原判。补判必须以同一快照内已登记的引用为依据。
        added = supplement.get("added")
        refs = supplement.get("log_ids") or []
        expected = verdict["attack_type"] + "_After_" + str(added)
        if "upload_access" in supplement or (verdict["attack_type"] == "Malicious_Upload" and added == "Scan"):
            from .web_evidence import upload_scan_supplement

            if upload_scan_supplement(seed, verdict, result["stage_review"], rows) != supplement:
                raise ValueError("上传前探测与原始证据不一致")
        if ("path_revisit" in supplement or any(stage.get("observation") == "denied_path_revisited"
                                                 for stage in result["stage_review"].get("stages", []))):
            from .web_evidence import revisit_supplement

            if revisit_supplement(seed, verdict, result["stage_review"], rows) != supplement:
                raise ValueError("路径回访补判与原始证据不一致")
        if ("login_pairs" in supplement or any(
                r["log_id"] in refs and r.get("log_source") == "auth_log" for r in rows)):
            # 重新读取原始日志核对每次登录提交与失败回执，拒绝单独改写阶段顺序或证据编号。
            from .web_evidence import login_supplement

            rebuilt = login_supplement(seed, verdict, result["stage_review"], rows)
            if not rebuilt or rebuilt != supplement:
                raise ValueError("登录补判与认证证据不一致")
            expected = rebuilt["diagnosis"]
        if (added not in {"Brute_Force", "Scan"} or not refs or not set(refs) <= cited
                or len(refs) != len(set(refs)) or added in verdict["attack_type"].split("_After_")
                or supplement.get("diagnosis") != expected
                or result.get("diagnosis") != supplement["diagnosis"] or result.get("error")):
            raise ValueError("补判阶段与原始证据不一致")
    checks = _checks(root, [case]).get(case, []) if stream else []
    direct = {}
    if stream:
        from src.web_signals import audit_fact

        # 已验签的应用审计也能独立触发调查，未必另有网站访问与之配对。
        for row in rows:
            if (row["src_ip"] == seed["src_ip"]
                    and (row.get("payload_summary") or "").startswith('{"object_audit_v1":')):
                direct[row["log_id"]] = audit_fact(row) or "audit_uncertain"
        signed = {r["log_id"] for r in rows if r["log_id"] in seed["evidence_log_ids"]
                  and (r.get("payload_summary") or "").startswith('{"web_v1":')
                  and '"request_link":' in r["payload_summary"]}
        if not signed <= {r["visit_id"] for r in checks}:
            raise ValueError("无法核对签名访问的授权回执")
    facts = [result, card, rows]
    if checks:
        facts.append(checks)
    digest = hashlib.sha256(json.dumps(facts, sort_keys=True).encode()).hexdigest()
    block = _review_block(checks)
    if "audit_uncertain" in direct.values():
        block = block or "应用授权或执行结果仍待核实，暂缓收录"
    return {
        "case_id": case, "snapshot": digest, "candidate": candidate,
        "object_checks": checks, "direct_audits": direct, "review_block": block,
        "correction_only": correction_only, "supplement": supplement,
        "correction_anchors": [
            r["log_id"] for r in rows if r["log_id"] in seed["evidence_log_ids"] and r["src_ip"] == seed["src_ip"]
        ] if correction_only else [],
        "stream": stream, "malicious": verdict["is_malicious"],
        "disposition": disposition, "blocked_proposal": blocked_proposal,
        "conclusion": verdict["attack_chain_summary"], "diagnosis": verdict["attack_type"],
        "executed": bool(result.get("action")), "effect": (result.get("post_check") or {}).get("passed"),
        "recovery": ((result.get("post_check") or {}).get("recovery") or {}).get("state"),
        "paired_recovery": _paired_recovery(result) if stream else False,
        "recommended": verdict["recommended_action"],
        "executed_action": (result.get("action") or {}).get("action") if stream else None,
        "block_history": _block_history(result) if stream else None,
        "rate_history": _rate_history(result) if stream else None,
        "evidence": [
            {**{k: r[k] for k in ("log_id", "timestamp", "src_ip", "uri_or_target", "status_code")},
             "log_source": r.get("log_source"), "action": r.get("action_or_method"),
             "trace_id": r["trace_id"], "capture_id": r.get("capture_id"), "cited": r["log_id"] in cited}
            for r in rows
        ],
    }


def validate(snapshot, feedback):
    if feedback.snapshot != snapshot["snapshot"]:
        raise ValueError("证据已经变化，请重新查看后复核")
    if feedback.decision == "reject":
        return
    checks = snapshot.get("object_checks") or []
    if reason := snapshot.get("review_block") or _review_block(checks):
        raise ValueError(reason)
    direct = snapshot.get("direct_audits") or {}
    denied = _denied_evidence(snapshot)
    if feedback.outcome == "benign" and denied:
        raise ValueError("发现授权拒绝后仍执行的记录，不能收录为正常案例")
    if (checks or direct) and feedback.category == "Path_Traversal_Privilege" and feedback.outcome == "confirmed_attack":
        retained = set(feedback.retained_evidence or [r["log_id"] for r in snapshot["evidence"]])
        allowed = {r["visit_id"] for r in checks if r["fact"] == "allowed_completed"}
        allowed.update(key for key, fact in direct.items() if fact == "allowed_completed")
        if retained <= allowed:
            raise ValueError("保留的访问均已获授权，不能仅凭这些访问确认越权")
    supplement = snapshot.get("supplement")
    if bool(supplement) != bool(feedback.stage_decision):
        raise ValueError("请按本案证据确认是否采纳补判阶段")
    if feedback.stage_decision == "exclude" and feedback.category == supplement["added"]:
        raise ValueError("不采纳的补判阶段不能用作案例类别")
    if feedback.stage_decision == "include":
        if (feedback.decision != "correct" or feedback.diagnosis != "incorrect"
                or feedback.outcome != "confirmed_attack"
                or feedback.category not in supplement["diagnosis"].split("_After_")):
            raise ValueError("采纳补判请修订原诊断，选择对应攻击类别并说明漏判原因")
        if feedback.retained_evidence is not None and not set(supplement["log_ids"]) <= set(feedback.retained_evidence):
            raise ValueError("采纳补判须保留各阶段的对应证据")
    if snapshot.get("correction_only") and (
        feedback.decision != "correct" or feedback.diagnosis != "incorrect" or feedback.outcome != "benign"
        or feedback.category != snapshot["diagnosis"].split("_After_")[0]
    ):
        raise ValueError("仅可将已核实的误报按原调查类别修订为正常行为")
    if feedback.retained_evidence is not None:
        if feedback.decision != "correct" or feedback.evidence != "incorrect":
            raise ValueError("只有纠正证据时才可重新选择日志")
        selected = set(feedback.retained_evidence)
        if len(selected) != len(feedback.retained_evidence) or not selected <= {
            r["log_id"] for r in snapshot["evidence"]
        }:
            raise ValueError("只能选择本次复核快照中的日志，编号不能重复")
        if snapshot.get("correction_only") and not selected.intersection(snapshot["correction_anchors"]):
            raise ValueError("纠错须保留至少一条触发原调查的同来源日志")
    if snapshot["stream"] and snapshot["disposition"] in {"approval_required", "unknown", "executed"}:
        raise ValueError("处置结果尚未核实，暂缓收录")
    if snapshot["stream"] and snapshot["executed"]:
        if snapshot["disposition"] != "revoked" or snapshot["recovery"] in {None, "waiting", "active"}:
            raise ValueError("等待解除后的访问核验，暂缓收录")
        if feedback.response == "correct" and snapshot["recovery"] != "restored":
            raise ValueError("缺少目标与对照访客恢复访问的证据，无法确认处置正确")
    labels = [feedback.diagnosis, feedback.evidence, feedback.response]
    if not all([*labels, feedback.title, feedback.outcome, feedback.condition, feedback.next_step]):
        raise ValueError("请填写适用条件、查证步骤、结论和三项复核结果")
    if snapshot.get("blocked_proposal"):
        if feedback.decision != "correct" or feedback.response != "incorrect":
            raise ValueError("处置建议已被策略拒绝，请纠正处置建议或拒绝入库")
    elif (feedback.response == "not_applicable") == snapshot["executed"]:
        raise ValueError("处置评价与实际执行状态不一致")
    if feedback.decision == "correct":
        if "incorrect" not in labels or not feedback.error_reason:
            raise ValueError("纠错须指出错误维度、原因和正确做法")
    elif "incorrect" in labels or feedback.error_reason:
        raise ValueError("有错误的调查应选择纠错")
    if feedback.diagnosis == "correct" and (
        snapshot["diagnosis"] == "insufficient_evidence"
        or (feedback.outcome == "confirmed_attack") != snapshot["malicious"]
    ):
        raise ValueError("原诊断未得出该结论，请选择纠错或暂缓审核")
    if feedback.response == "correct" and snapshot["effect"] is not True:
        raise ValueError("缺少支持处置有效的独立回执")
    if snapshot["stream"]:
        if not feedback.category:
            raise ValueError("实时案例须指定调查类别")
        if feedback.diagnosis == "correct" and snapshot["malicious"] and feedback.category not in snapshot["diagnosis"].split("_After_"):
            raise ValueError("所选类别与原诊断不一致，请按纠错提交")
    if feedback.outcome == "confirmed_attack" and not snapshot["stream"]:
        rows = snapshot["evidence"]
        if feedback.retained_evidence:
            rows = [row for row in rows if row["log_id"] in feedback.retained_evidence]
        times = [datetime.fromisoformat(r["timestamp"]) for r in rows]
        if len({r["uri_or_target"] for r in rows}) < 5 or (max(times) - min(times)).total_seconds() > 30:
            raise ValueError("该组证据不足以确认靶机目录探测")
    elif feedback.outcome == "benign" and snapshot["executed"] and feedback.response == "correct":
        raise ValueError("正常访客被限速应标记为处置错误")


def _denied_evidence(snapshot):
    """关联回执指向原访问编号，独立审计使用自身编号，两者都须与保留的证据相交。"""
    linked = {r["visit_id"] for r in snapshot.get("object_checks") or [] if r["fact"] == "denied_completed"}
    direct = snapshot.get("direct_audits") or {}
    return linked | {key for key, fact in direct.items() if fact == "denied_completed"}


def submit(root, case, feedback, reviewer):
    if reviewer.startswith("agent:"):
        raise ValueError("自动复核使用独立审核入口")
    return _submit(root, case, feedback, reviewer)


def _submit(root, case, feedback, reviewer, *, deduplicate=False):
    snapshot = inspect_case(root, case)
    validate(snapshot, feedback)
    state = "rejected" if feedback.decision == "reject" else "queued"
    with _db() as db:
        if deduplicate:
            # 同一资产、条件和结论只发布一份。已有人工决定和回执变更后的重审不被覆盖。
            if not db.in_transaction:
                db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM feedback WHERE case_id=?", (case,)).fetchone():
                return {"case_id": case, "state": "reviewed"}
            if db.execute("SELECT 1 FROM feedback WHERE reviewer=? AND state IN ('queued','published')",
                          (reviewer,)).fetchone():
                return {"case_id": case, "state": "duplicate"}
        # 旧决定已归档，仅重新开放被新回执撤回的案件。并发提交仍然只接受一份。
        db.execute("DELETE FROM feedback WHERE case_id=? AND state='recheck'", (case,))
        db.execute(
            "INSERT INTO feedback(case_id,reviewer,created,decision,payload,state,object_checks) VALUES(?,?,?,?,?,?,?)",
            (case, reviewer, datetime.now(UTC).isoformat(), feedback.decision, feedback.model_dump_json(), state,
             _approval_checks(snapshot["object_checks"])),
        )
    return {"case_id": case, "state": state}


def statuses():
    if not location() or not Path(location()).exists():
        return {}
    with _db() as db:
        rows = db.execute("SELECT case_id,state,reviewer,created,decision,card_id FROM feedback")
        return {row["case_id"]: dict(row) for row in rows}


def _review_card_id(item, snapshot):
    # 保留旧编号。逐笔回执发生变化时新决定须有独立卡号，不能重新启用已撤回的版本。
    suffix = "-" + snapshot[:16] if item["object_checks"] != "[]" else ""
    if item["reviewer"].startswith("agent:"):
        return "MEM-AGENT-" + item["reviewer"].split(":")[1] + "-" + item["case_id"] + suffix
    return "MEM-HUMAN-" + item["case_id"] + suffix


def current_memory(root, notes):
    """派发前对照审核记录和最新回执。重试可能复用几分钟前排队时保存的卡片。"""
    if not notes or not location() or not Path(location()).is_file():
        return []
    ids = [n["card_id"] for n in notes]
    markers = ",".join("?" for _ in ids)
    with _db() as db:
        approved = {r["card_id"]: r for r in db.execute(
            f"SELECT case_id,card_id,payload,object_checks FROM feedback WHERE state='published' "
            f"AND case_id GLOB 'INV-STREAM-*' AND card_id IN ({markers})", ids,
        )}
    checks = _checks(root, [r["case_id"] for r in approved.values()])
    allowed = []
    for note in notes:
        row = approved.get(note["card_id"])
        if row is None or note.get("version") != 1:
            continue
        if row["object_checks"] != _approval_checks(checks.get(row["case_id"], [])):
            continue
        if note.get("reference") == "urn:seclog:feedback:" + json.loads(row["payload"])["snapshot"]:
            allowed.append(note)
    return allowed


def _retire_changed(kb, item, checks):
    """先从索引下架，再归档旧决定并开放复核。两步间中断时，派发前的核对仍会拦截旧卡。"""
    if item["object_checks"] == _approval_checks(checks):
        return False
    if not checks:
        # 整批关联记录消失通常是台账暂不可读。此时暂停使用，不因空读撤回原有审核。
        raise sqlite3.OperationalError("未读到原对象授权记录")
    case = item["case_id"]
    snapshot = json.loads(item["payload"])["snapshot"]
    card_id = item["card_id"] or _review_card_id(item, snapshot)
    card = kb.store.get("default", card_id, 1)
    if card:
        if card["origin"]["case_id"] != case or card["origin"]["source_feedback_id"] != snapshot:
            raise ValueError("卡片与原审核记录不一致")
        kb.withdraw(card_id, reviewed_by="object_audit", reason="对象授权回执变更，等待重新审核")
    with _db() as db:
        archived = db.execute("""
            INSERT INTO superseded_feedback
            SELECT case_id,reviewer,created,decision,payload,state,card_id,object_checks,?
            FROM feedback WHERE case_id=? AND created=? AND state IN ('queued','published')
        """, (datetime.now(UTC).isoformat(), case, item["created"]))
        if archived.rowcount:
            db.execute("UPDATE feedback SET state='recheck',failure=NULL WHERE case_id=?", (case,))
    return True


def _reconcile_receipts(root, kb):
    with _db() as db:
        live = db.execute("SELECT case_id,reviewer,created,object_checks,payload,card_id FROM feedback WHERE state IN ('queued','published') "
                          "AND case_id GLOB 'INV-STREAM-*'").fetchall()
    for offset in range(0, len(live), 300):
        batch = live[offset:offset + 300]
        checks = _checks(root, [r["case_id"] for r in batch])
        for item in batch:
            _retire_changed(kb, item, checks.get(item["case_id"], []))


def process_one(root, project, kb, *, stream=False):
    """单个巡检进程接续处理，保留原候选与审批原文。已发布卡重试时不重复建索引。"""
    if not location() or not Path(location()).exists():
        return
    if stream:
        _reconcile_receipts(root, kb)
    with _db() as db:
        item = db.execute(
            "SELECT * FROM feedback WHERE state='queued' AND case_id GLOB ? ORDER BY created LIMIT 1",
            ("INV-*" if stream else "PATROL-*",),
        ).fetchone()
    if item is None:
        return
    failure = None
    try:
        card_id = _publish(root, project, kb, item)
    except Exception as exc:  # noqa: BLE001 - 隔离单份审核失败，不能中断到期解除
        failure = type(exc).__name__
    # 向量化与写索引期间可能晚到一份回执。即使校验已失败，也应重新开放复核而非锁死案例。
    case = item["case_id"]
    if stream and _retire_changed(kb, item, _checks(root, [case]).get(case, [])):
        return
    with _db() as db:
        if failure:
            db.execute("UPDATE feedback SET state='failed',failure=? WHERE case_id=? AND state='queued' AND created=?",
                       (failure, case, item["created"]))
        else:
            db.execute("UPDATE feedback SET state='published',card_id=? WHERE case_id=? AND state='queued' AND created=?",
                       (card_id, case, item["created"]))


def _publish(root, project, kb, item):
    from scripts.ops.propose_case_memory import propose_case_memory
    from src.knowledge.loader import SourceManifest

    case = item["case_id"]
    folder = root / case
    snapshot = inspect_case(root, case)
    feedback = Feedback.model_validate_json(item["payload"])
    validate(snapshot, feedback)
    response = _reviewed_response(snapshot, feedback) if snapshot["stream"] else None
    if feedback.decision not in {"correct", "confirm"} or feedback.decision != item["decision"]:
        raise ValueError("无发布授权")
    retained = set(feedback.retained_evidence or [r["log_id"] for r in snapshot["evidence"]])
    breach = (feedback.outcome == "confirmed_attack" and feedback.category == "Path_Traversal_Privilege"
              and bool(retained.intersection(_denied_evidence(snapshot))))
    card_id = _review_card_id(item, feedback.snapshot)
    agent = item["reviewer"].startswith("agent:")
    lab = agent and item["reviewer"].startswith("agent:lab-")
    method = "controlled_experiment" if lab else "agent_evidence_review" if agent else "human_evidence_review"
    previous = kb.store.get("default", card_id, 1)
    if previous:
        if previous["review_status"] != "approved" or previous["origin"]["source_feedback_id"] != feedback.snapshot:
            raise ValueError("已有卡片与复核记录冲突")
        if response and previous["recommended_action"] != response[0]:
            raise ValueError("已有卡片的处置建议与执行回执不一致")
        if breach and previous["case_details"]["risk_level"] != "high":
            raise ValueError("已有卡片的越权风险与执行回执不一致")
        return card_id
    output = folder / "reviewed"
    if snapshot["object_checks"]:
        output = output / feedback.snapshot
        output.mkdir(parents=True, exist_ok=True)
    manifest = output / "manifest.json"
    # 纠错卡只引用复核人保留的日志。原始调查和全量证据不可改写，仍参与排除同案检索。
    selected = [r for r in snapshot["evidence"] if r["log_id"] in retained]
    if not manifest.exists():
        review = {
            "case_id": case, "title": feedback.title, "summary": feedback.conclusion,
            "trigger_conditions": [feedback.condition], "rule_condition": feedback.condition,
            "rule_next_step": feedback.next_step, "investigation_steps": [feedback.next_step],
            "outcome": feedback.outcome, "attack_category": feedback.category if snapshot["stream"] else "Scan",
            "final_judgement": feedback.conclusion, "source_feedback_id": feedback.snapshot,
            "dimension_labels": {k: getattr(feedback, k) for k in ("diagnosis", "evidence", "response")},
            "verification": {
                "method": method, "reference": "urn:seclog:feedback:" + feedback.snapshot,
                "notes": feedback.conclusion,
            },
            "response_result": "not_executed" if not snapshot["executed"] else
                ("effective" if snapshot["effect"] is True and feedback.response == "correct" else "unknown"),
            "response_summary": "未执行处置" if not snapshot["executed"] else "处置回执见本案 result.json",
            "applicability_limits": ["仅在隔离靶机中复核。使用前须核对本站授权范围和流量基线。"],
            "evidence_log_ids": [r["log_id"] for r in selected],
        }
        if response:
            review.update(recommended_action=response[0], response_summary=response[1])
            if (snapshot.get("executed_action") in BLOCKS and not snapshot.get("block_history")
                    or snapshot.get("executed_action") == "rate_limit" and not snapshot.get("rate_history")
                    or snapshot["executed"] and not snapshot["paired_recovery"]):
                review["response_result"] = "unknown"
        if feedback.decision == "correct":
            review.update(error_reason=feedback.error_reason, corrected_steps=[feedback.next_step])
        if snapshot.get("blocked_proposal"):
            review.update(recommended_action="none", response_summary="原处置建议被策略拒绝，未执行。")
        if feedback.stage_decision == "include":
            # 复核人选择主类别，其余已确认阶段保留为关联类别，供按另一阶段查找同类案例。
            stages = snapshot["supplement"]["diagnosis"].split("_After_")
            review["attack_category"] = "_After_".join(dict.fromkeys([feedback.category, *stages]))
        if feedback.outcome == "benign":
            review["risk_level"] = "low"
        elif breach:
            # 风险依据是审核保留的拒绝后执行凭据，不沿用原案误判正常时的低风险。
            review["risk_level"] = "high"
        stream_options = {}
        if snapshot["stream"]:
            review["origin"] = {"scenario_ids": [r["trace_id"] for r in snapshot["evidence"]]}
            review["applicability_limits"] = ["复用前核对资产、来源、授权范围和事件时间。"]
            review["environment_summary"] = "ClickHouse 流式日志与恒脑实际查询回执。"
            stream_options = {
                "dataset_split": "development" if lab else "production",
                "stream_bindings": {r["log_id"]: r["trace_id"] for r in selected},
            }
        if agent:
            review["recommended_action"] = "none"
            review["applicability_limits"] = ["仅用于核对当前调查事实，不从历史记录继承处置权限。"]
            if lab:
                review["environment_summary"] = "隔离靶机探测演练。仅用于开发集，处置时效与权限需另行核实。"
        path = (output if snapshot["object_checks"] else folder) / ("agent_review.json" if agent else "human_review.json")
        path.write_text(json.dumps(review, ensure_ascii=False), encoding="utf-8")
        proposal = propose_case_memory(
            folder / "hengnao.json", path, root=project, raw_logs=folder / "evidence.json",
            card_id=card_id, output_dir=output, **stream_options,
        )
        if not proposal["ready_for_approval"]:
            raise ValueError("复核信息不完整")
    card = output / (card_id + ".json")
    raw = json.loads(card.read_text(encoding="utf-8"))
    if agent and (raw["case_details"]["verification"]["method"] != method
                  or raw["dataset_split"] != ("development" if lab else "production")
                  or raw["recommended_action"] != "none"):
        raise ValueError("自动审核卡的来源、用途或动作不符")
    if raw["origin"]["source_feedback_id"] != feedback.snapshot or raw["origin"]["case_id"] != case:
        raise ValueError("案例与复核不一致")
    if {ref["source_id"] for ref in raw["evidence_refs"]} != retained:
        raise ValueError("案例引用与复核保留的证据不一致")
    if response and raw["recommended_action"] != response[0]:
        raise ValueError("拒绝发布与实际处置回执不一致的建议")
    if breach and raw["case_details"]["risk_level"] != "high":
        raise ValueError("越权风险与执行回执不一致")
    if response and not snapshot.get("blocked_proposal") and raw["case_details"]["response_summary"] != response[1]:
        raise ValueError("案例处置说明与复核回执不符")
    if snapshot.get("blocked_proposal") and (
        raw["recommended_action"] != "none" or raw["card_type"] != "verified_error_revision"
    ):
        raise ValueError("禁止将被拦截的动作收录为处置经验")
    published = kb.ingest_files([card], manifest=SourceManifest(manifest, project), reviewed_by=item["reviewer"])[0]
    if published["status"] != "published":
        raise ValueError("索引未发布")
    return card_id
