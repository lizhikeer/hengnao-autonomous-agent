#!/usr/bin/env python3
"""候选案例卡自动生成（Issue #82 · P1 案例记忆自进化 MVP）。

输入：
    --trace  恒脑 V3 调查输出归档 JSON（11 字段：case_id / attack_type / evidence_log_ids / ...）
    --review 人工复核纠偏 JSON（可含 disposition_receipt 处置回执字段）
    --receipt 可选：独立处置回执 JSON，合并进 review["disposition_receipt"]

流程：
    1. **盲测集门禁**：输入若出现冻结盲测集 CHAIN-CASE-13~20 或其日志 ID，立即拒绝并返回
       非零退出码（防污染实证），不落盘任何文件；
    2. 读取 repo 原始全链路日志，按 evidence_log_ids 生成脱敏证据摘录与 SHA-256 校验；
    3. 生成符合 ``CardValidator`` 的 1.1 案例卡，``review_status`` 强制为 ``pending``，
       落盘到独立待审区 ``data/case_memories_pending/`` 并维护独立 manifest.json；
    4. 管理员另行执行现有 ``scripts/ingest_knowledge.py ingest --approve-by <审核人>``
       批准发布并同步索引；普通导入只会把候选隔离在 SQLite，不进入 Qdrant。

用法：
    python scripts/ops/propose_case_memory.py \\
        --trace data/agent_traces/v3/platform/2026-12-03/CHAIN-CASE-04.json \\
        --review path/to/review.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[2]
for _path in (str(ROOT), str(ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from src.ai_engine.redaction import redact_text  # noqa: E402
from src.knowledge.loader import scenario_key, scenario_references  # noqa: E402
from src.knowledge.schema import CardValidator, normalize_card, utc_now  # noqa: E402

DEFAULT_HOLDOUT = tuple(f"CHAIN-CASE-{number:02d}" for number in range(13, 21))
REPO_BLOB = "https://github.com/lizhikeer/hengnao-autonomous-agent/blob/main/"
HOLDOUT_CASE_PATTERN = re.compile(r"(?:CHAIN[-_ ]*)?CASE[-_ ]?(0?1[3-9]|0?20)(?![0-9])", re.IGNORECASE)
CARD_TYPES = ("verified_correct_case", "verified_error_revision")
OUTCOME_VALUES = ("confirmed_attack", "benign", "inconclusive")
RISK_VALUES = ("low", "medium", "high", "critical")
DIMENSION_VALUES = ("correct", "incorrect", "unknown", "not_applicable")
RESPONSE_RESULTS = ("effective", "ineffective", "not_executed", "unknown")
VERIFICATION_METHODS = ("unverified", "controlled_experiment", "human_evidence_review")


class HoldoutContaminationError(ValueError):
    """输入触碰冻结盲测集（CHAIN-CASE-13~20 或其日志 ID）。"""

    def __init__(self, hits: list[str]) -> None:
        self.hits = hits
        super().__init__("输入涉及冻结盲测集 CHAIN-CASE-13~20 或其日志 ID，拒绝生成候选案例卡")


def _utc_ms(value: Any) -> str:
    text = str(value or "").strip()
    if text:
        try:
            moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
            moment = moment.astimezone(timezone.utc)
            return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"
        except ValueError:
            pass
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def _rel(path: Optional[Path], root: Path) -> str:
    if path is None:
        return "unknown"
    resolved = Path(path).resolve()
    try:
        return resolved.relative_to(root.resolve()).as_posix()
    except ValueError:
        return resolved.name


def _repo_uri(relative: str) -> str:
    return REPO_BLOB + quote(relative, safe="/")


def _iter_rows(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if text.startswith("[") or text.startswith("{"):
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, list):
            return [item for item in payload if isinstance(item, dict)]
        if isinstance(payload, dict):
            return [payload]
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            rows.append(item)
    return rows


def _row_files(source: Path) -> list[Path]:
    if source.is_file():
        return [source]
    if source.is_dir():
        return sorted(
            path
            for path in list(source.rglob("*.json")) + list(source.rglob("*.jsonl"))
            if path.is_file()
            and "truth" not in path.name.lower()
            and "manifest" not in path.name.lower()
        )
    return []


def holdout_guard_data(root: Path) -> tuple[set[str], set[str], list[str]]:
    """从数据集清单与案例记忆清单读取冻结盲测场景编号与日志 ID。"""
    scenario_ids: set[str] = set()
    log_ids: set[str] = set()
    excluded_raw: list[str] = []
    dataset_manifest = root / "data" / "full_chain_logs" / "dataset_manifest.json"
    if dataset_manifest.exists():
        try:
            document = json.loads(dataset_manifest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            document = {}
        splits = document.get("splits") or {}
        excluded_raw = list(splits.get("holdout_test") or []) or list(DEFAULT_HOLDOUT)
        holdout_cases = set(excluded_raw)
        for case in document.get("cases") or []:
            if not isinstance(case, dict):
                continue
            case_id = str(case.get("case_id") or "")
            if case_id in holdout_cases or case.get("split") in {"holdout_test", "holdout"}:
                if case_id:
                    holdout_cases.add(case_id)
                for key in ("log_file", "truth_file"):
                    relative = case.get(key)
                    if not relative:
                        continue
                    for row in _iter_rows(root / relative):
                        if row.get("log_id"):
                            log_ids.add(str(row["log_id"]))
                        for item in row.get("evidence_log_ids") or []:
                            log_ids.add(str(item))
    else:
        excluded_raw = list(DEFAULT_HOLDOUT)
    memory_manifest = root / "data" / "case_memories" / "manifest.json"
    if memory_manifest.exists():
        try:
            memory = json.loads(memory_manifest.read_text(encoding="utf-8"))
            for item in memory.get("excluded_scenario_ids") or []:
                excluded_raw.append(str(item))
        except (OSError, json.JSONDecodeError):
            pass
    for item in excluded_raw or list(DEFAULT_HOLDOUT):
        scenario_ids.add(scenario_key(str(item)))
    return scenario_ids, log_ids, list(dict.fromkeys(excluded_raw))


def detect_holdout_contamination(
    payload: Any,
    *,
    root: Path,
    paths: Iterable[Optional[Path]] = (),
) -> list[str]:
    """返回命中的盲测场景/日志 ID/路径；空列表表示通过门禁。"""
    scenario_ids, log_ids, _ = holdout_guard_data(root)
    text = json.dumps(payload, ensure_ascii=False, default=str)
    hits: list[str] = []
    for match in HOLDOUT_CASE_PATTERN.finditer(text):
        key = scenario_key(match.group(0))
        for holdout in scenario_ids:
            if key == holdout or key.endswith(holdout):
                hits.append(match.group(0))
                break
    for log_id in sorted(log_ids):
        if log_id in text:
            hits.append(log_id)
    for path in paths:
        if path is not None and "holdout" in str(path).lower():
            hits.append(str(path))
    return list(dict.fromkeys(hits))


def _snapshot_summary(row: dict[str, Any]) -> str:
    fields = (
        "timestamp",
        "asset_id",
        "src_ip",
        "dest_ip",
        "dest_port",
        "action_or_method",
        "user",
        "session_id",
        "uri_or_target",
        "payload_summary",
        "status_code",
        "bytes_out",
    )
    parts: list[str] = []
    for field in fields:
        value = row.get(field)
        if field == "user" and value in (None, ""):
            value = row.get("user_name")
        if value in (None, ""):
            continue
        cleaned = redact_text(str(value)).replace("\r", " ").replace("\n", " ").strip()
        if field == "payload_summary":
            cleaned = cleaned[:240]
        parts.append(f"{field}={cleaned}")
    summary = " ".join(parts) or f"log_id={row.get('log_id') or 'unknown'}"
    return summary[:800]


def load_raw_logs(
    root: Path,
    *,
    case_id: str,
    raw_logs: Optional[Path] = None,
) -> tuple[list[dict[str, Any]], str]:
    if raw_logs is not None:
        files = _row_files(Path(raw_logs))
        rows = [row for path in files for row in _iter_rows(path)]
        relative = _rel(Path(raw_logs), root)
        return rows, relative
    manifest_path = root / "data" / "full_chain_logs" / "dataset_manifest.json"
    candidates: list[Path] = []
    if manifest_path.exists():
        try:
            document = json.loads(manifest_path.read_text(encoding="utf-8"))
            for case in document.get("cases") or []:
                if str(case.get("case_id") or "").upper() == case_id.upper():
                    if case.get("log_file"):
                        candidates.append(root / case["log_file"])
        except (OSError, json.JSONDecodeError):
            pass
    if not candidates:
        directory = root / "data" / "full_chain_logs"
        if directory.exists():
            candidates = [
                path
                for path in sorted(directory.glob("chain_case_*.json"))
                if "truth" not in path.name.lower()
            ]
    for path in candidates:
        rows = _iter_rows(path)
        if rows and (
            any(str(row.get("trace_id") or "").upper() == case_id.upper() for row in rows)
            or path.name.lower().startswith(f"chain_case_{case_id[-2:].lower()}")
        ):
            return rows, _rel(path, root)
        if rows and raw_logs is None and manifest_path.exists():
            return rows, _rel(path, root)
    raise ValueError(f"找不到案件 {case_id} 的原始证据日志，可用 --raw-logs 显式指定")


def _text(value: Any, fallback: str) -> str:
    text = str(value if value is not None else "").strip() or fallback
    return redact_text(text).strip() or fallback


def _string_list(values: Any, fallback: list[str]) -> list[str]:
    raw = values if isinstance(values, list) else ([values] if values else [])
    result: list[str] = []
    for item in raw:
        text = _text(item, "")
        if text and text not in result:
            result.append(text)
    return result or list(fallback)


def _nullable(value: Any) -> Optional[str]:
    text = str(value).strip() if value is not None else ""
    return text or None


def _infer_card_type(review: dict[str, Any]) -> str:
    explicit = str(review.get("card_type") or "").strip()
    if explicit in CARD_TYPES:
        return explicit
    labels = review.get("dimension_labels") or {}
    has_error = bool(
        review.get("error_reason")
        or review.get("error_revision_note")
        or any(str(value).lower() == "incorrect" for value in labels.values())
    )
    return "verified_error_revision" if has_error else "verified_correct_case"


def _next_card_id(root: Path, output_dir: Path) -> str:
    existing: set[str] = set()
    for directory in (root / "data" / "case_memories", output_dir):
        if directory.exists():
            existing.update(path.stem for path in directory.glob("*.json"))
    number = 1
    while f"MEM-DEV-{number:03d}" in existing:
        number += 1
    return f"MEM-DEV-{number:03d}"


def build_card(
    trace: dict[str, Any],
    review: dict[str, Any],
    *,
    root: Path,
    card_id: Optional[str] = None,
    version: int = 1,
    output_dir: Optional[Path] = None,
    raw_logs: Optional[Path] = None,
    dataset_split: Optional[str] = None,
    trace_path: Optional[Path] = None,
    review_path: Optional[Path] = None,
) -> tuple[dict[str, Any], str]:
    """构建并校验一张 pending 候选案例卡，返回 ``(card, card_id)``。"""
    effective_output = Path(output_dir) if output_dir is not None else root / "data" / "case_memories_pending"
    case_id = str(trace.get("case_id") or trace.get("trace_id") or review.get("case_id") or "").strip()
    if not case_id:
        raise ValueError("调查输出缺少 case_id / trace_id")
    trace_id = str(trace.get("trace_id") or case_id).strip()
    tenant_id = str(review.get("tenant_id") or os.getenv("KNOWLEDGE_TENANT_ID", "default")).strip() or "default"
    split = str(dataset_split or review.get("dataset_split") or "development").strip()
    if split not in {"development", "production"}:
        raise ValueError("案例卡 dataset_split 只能是 development 或 production")

    rows, raw_rel = load_raw_logs(root, case_id=case_id, raw_logs=raw_logs)
    raw_map = {str(row.get("log_id") or ""): row for row in rows if row.get("log_id")}
    evidence_ids_raw = review.get("evidence_log_ids") or trace.get("evidence_log_ids") or []
    evidence_ids = [str(item).strip() for item in evidence_ids_raw if str(item).strip()]
    if not evidence_ids:
        raise ValueError("调查输出与复核均未提供 evidence_log_ids，无法生成案例证据")
    missing = [log_id for log_id in evidence_ids if log_id not in raw_map]
    if missing:
        raise ValueError(f"证据日志不在原始日志中：{', '.join(missing[:8])}")

    card_type = _infer_card_type(review)
    attack_type = _text(trace.get("attack_type") or review.get("attack_type"), "unknown_attack")
    attack_category = _text(review.get("attack_category") or trace.get("attack_type"), attack_type)
    recommended_action = _text(trace.get("recommended_action"), "block_ip_short_term")
    outcome = str(review.get("outcome") or ("confirmed_attack" if trace.get("is_malicious") else "benign"))
    if outcome not in OUTCOME_VALUES:
        raise ValueError(f"review.outcome 非法：{outcome}")
    risk_level = str(review.get("risk_level") or trace.get("risk_level") or "medium").lower()
    if risk_level not in RISK_VALUES:
        raise ValueError(f"risk_level 非法：{risk_level}")
    recommended_action = str(recommended_action)

    now = utc_now()
    trace_rel = _rel(trace_path, root)
    review_rel = _rel(review_path, root)
    observed_logs = [raw_map[log_id] for log_id in evidence_ids]
    log_sources = sorted(
        {str(row.get("log_source") or "") for row in observed_logs if row.get("log_source")}
    )
    evidence_refs: list[dict[str, Any]] = []
    used_ids: set[str] = set()
    for index, log_id in enumerate(evidence_ids, start=1):
        row = raw_map[log_id]
        suffix = log_id.rsplit("-", 1)[-1][-4:]
        evidence_id = f"E{suffix}" if suffix.isdigit() else f"E{index:04d}"
        if evidence_id in used_ids:
            evidence_id = f"E{index:04d}"
        used_ids.add(evidence_id)
        summary = _snapshot_summary(row)
        evidence_refs.append(
            {
                "evidence_id": evidence_id,
                "ref_type": "log",
                "source_table": "security_logs",
                "source_id": log_id,
                "locator": f"{raw_rel}#{log_id}",
                "observed_at": _utc_ms(row.get("timestamp")),
                "snapshot_summary": summary,
                "snapshot_sha256": hashlib.sha256(summary.encode("utf-8")).hexdigest(),
            }
        )

    default_sources = [
        {
            "source_id": "SRC-TRACE",
            "title": "恒脑 V3 调查输出归档",
            "uri": _repo_uri(trace_rel),
            "locator": "case_id、attack_type、evidence_log_ids、attack_chain_summary、recommended_action",
            "accessed_at": now,
        },
        {
            "source_id": "SRC-REVIEW",
            "title": "人工复核纠偏与处置回执",
            "uri": _repo_uri(review_rel),
            "locator": "final_judgement、dimension_labels、corrected_steps、disposition_receipt",
            "accessed_at": now,
        },
        {
            "source_id": "SRC-LOGS",
            "title": "全链路原始日志",
            "uri": _repo_uri(raw_rel),
            "locator": "按 evidence_refs.source_id 定位记录",
            "accessed_at": now,
        },
    ]
    sources = review.get("sources") if isinstance(review.get("sources"), list) and review.get("sources") else default_sources
    source_ids = [str(item.get("source_id")) for item in sources if isinstance(item, dict) and item.get("source_id")]

    title = _text(review.get("title"), f"{attack_type} 调查结论与人工复核")
    final_judgement = _text(
        review.get("final_judgement")
        or review.get("error_revision_note")
        or review.get("error_reason")
        or trace.get("attack_chain_summary"),
        f"{case_id} 经人工复核确认的调查结论",
    )
    summary = _text(review.get("summary"), final_judgement[:400])
    investigation_goal = _text(
        review.get("investigation_goal"),
        f"针对 {attack_type} 异常，如何依据原始日志核实攻击类型、证据边界与处置建议？",
    )
    trigger_conditions = _string_list(
        review.get("trigger_conditions"),
        [f"日志中出现 {attack_type} 相关异常并已完成一轮调查输出"],
    )
    key_indicators = _string_list(review.get("key_indicators"), trigger_conditions)
    keywords = _string_list(
        review.get("keywords"),
        [attack_type, "人工复核", "案例记忆"],
    )
    applicability_limits = _string_list(
        review.get("applicability_limits"),
        ["仅适用于本卡所列现象与已核验证据范围；不得把单一字段或阶段标签当作充分结论。"],
    )
    original_judgement = _text(
        review.get("original_judgement"),
        f"{trace.get('attack_type') or attack_type}：{trace.get('attack_chain_summary') or '调查输出未提供摘要'}",
    )
    error_reason = ""
    corrected_steps: list[str] = []
    if card_type == "verified_error_revision":
        error_reason = _text(
            review.get("error_reason") or review.get("error_revision_note"),
            "",
        )
        if not error_reason:
            raise ValueError("verified_error_revision 需要 review.error_reason（纠偏原因）")
        corrected_steps = _string_list(review.get("corrected_steps"), [])
        if not corrected_steps:
            raise ValueError("verified_error_revision 需要 review.corrected_steps（纠偏步骤）")
    else:
        corrected_steps = _string_list(review.get("corrected_steps"), [])
    error_revision_note = error_reason if card_type == "verified_error_revision" else ""
    investigation_steps = _string_list(
        review.get("investigation_steps"),
        corrected_steps or [final_judgement],
    )
    lessons = _string_list(review.get("lessons"), [final_judgement])

    default_labels = (
        {"diagnosis": "correct", "evidence": "correct", "response": "not_applicable"}
        if card_type == "verified_correct_case"
        else {"diagnosis": "incorrect", "evidence": "incorrect", "response": "not_applicable"}
    )
    dimension_labels = {**default_labels, **(review.get("dimension_labels") or {})}
    for key in ("diagnosis", "evidence", "response"):
        if dimension_labels.get(key) not in DIMENSION_VALUES:
            raise ValueError(f"dimension_labels.{key} 非法：{dimension_labels.get(key)!r}")
    if card_type == "verified_error_revision" and not any(
        value == "incorrect" for value in dimension_labels.values()
    ):
        raise ValueError("verified_error_revision 至少需要一个维度标记为 incorrect")

    required_data = review.get("required_data")
    if not isinstance(required_data, list) or not required_data:
        required_data = [
            {
                "data_id": "D1",
                "description": f"{case_id} 的原始全链路日志（{', '.join(log_sources) or 'nginx_access'}）",
                "log_sources": log_sources or ["nginx_access"],
                "fields": [
                    "timestamp",
                    "src_ip",
                    "dest_ip",
                    "asset_id",
                    "action_or_method",
                    "uri_or_target",
                    "payload_summary",
                    "status_code",
                    "bytes_out",
                ],
                "purpose": "逐条核对攻击请求、响应状态与来源资产，支撑证据边界判断。",
                "if_missing": "列出缺失字段与日志源，保留未知项，不凭单一记录推断未观察到的阶段。",
            }
        ]
    rule_source_ids = [item for item in ("SRC-TRACE", "SRC-REVIEW", "SRC-LOGS") if item in source_ids]
    if not rule_source_ids:
        rule_source_ids = source_ids[:1] or ["SRC-TRACE"]
    next_step = corrected_steps[0] if corrected_steps else investigation_steps[0]
    analysis_rules = review.get("analysis_rules")
    if not isinstance(analysis_rules, list) or not analysis_rules:
        analysis_rules = [
            {
                "rule_id": "R1",
                "data_ids": ["D1"],
                "condition": _text(
                    review.get("rule_condition"),
                    f"调查输出与人工复核针对 {case_id} 的定性或证据范围存在需要核对之处。",
                ),
                "conclusion": final_judgement,
                "next_step": _text(review.get("rule_next_step"), next_step),
                "source_ids": rule_source_ids,
            }
        ]
    rule_ids = [str(rule.get("rule_id") or f"R{idx}") for idx, rule in enumerate(analysis_rules, 1)]
    analysis_rules = [
        {
            "rule_id": rule_ids[idx - 1],
            "data_ids": list(rule.get("data_ids") or ["D1"]),
            "condition": _text(rule.get("condition"), final_judgement),
            "conclusion": _text(rule.get("conclusion"), final_judgement),
            "next_step": _text(rule.get("next_step"), next_step),
            "source_ids": list(rule.get("source_ids") or rule_source_ids),
        }
        for idx, rule in enumerate(analysis_rules, 1)
    ]

    evidence_ids_set = [item["evidence_id"] for item in evidence_refs]
    investigation_trace = review.get("investigation_trace")
    if not isinstance(investigation_trace, list) or not investigation_trace:
        investigation_trace = [
            {
                "step_id": "S1",
                "question": investigation_goal,
                "action": _text(next_step, "逐条核对调查输出与原始日志证据"),
                "evidence_ids": evidence_ids_set,
                "rule_ids": [rule_ids[0]],
                "observation": analysis_rules[0]["condition"],
                "conclusion": analysis_rules[0]["conclusion"],
                "next_step": analysis_rules[0]["next_step"],
            }
        ]
    verification = review.get("verification")
    if not isinstance(verification, dict) or verification.get("method") not in VERIFICATION_METHODS:
        verification = {
            "method": "human_evidence_review",
            "reference": _repo_uri(review_rel) if review_path is not None else None,
            "notes": _text(
                review.get("verification_notes"),
                "人工逐条核对调查输出、原始日志与处置回执后生成候选案例卡；发布前须由管理员批准。",
            ),
        }
    else:
        verification = {
            "method": verification["method"],
            "reference": _nullable(verification.get("reference")),
            "notes": _text(verification.get("notes"), "人工复核生成"),
        }
    response_result = str(review.get("response_result") or "not_executed")
    if response_result not in RESPONSE_RESULTS:
        raise ValueError(f"response_result 非法：{response_result}")
    response_summary = _text(
        review.get("response_summary"),
        review.get("response_summary")
        or f"推荐动作 {recommended_action}；处置需人工审批后按策略执行，到期自动解除。",
    )
    origin_raw = review.get("origin") if isinstance(review.get("origin"), dict) else {}
    scenario_ids = [str(item).strip() for item in (origin_raw.get("scenario_ids") or [case_id]) if str(item).strip()]
    if not scenario_ids:
        scenario_ids = [case_id]
    origin = {
        "case_id": str(origin_raw.get("case_id") or case_id),
        "investigation_id": str(origin_raw.get("investigation_id") or review.get("investigation_id") or case_id),
        "event_id": _nullable(origin_raw.get("event_id") or review.get("event_id")),
        "judgement_id": _nullable(origin_raw.get("judgement_id") or review.get("judgement_id")),
        "source_feedback_id": _nullable(origin_raw.get("source_feedback_id") or review.get("source_feedback_id")),
        "agent_run_id": _nullable(origin_raw.get("agent_run_id") or review.get("agent_run_id")),
        "trace_id": _nullable(origin_raw.get("trace_id") or trace_id) or trace_id,
        "attack_chain_id": _nullable(origin_raw.get("attack_chain_id") or review.get("attack_chain_id")),
        "scenario_ids": scenario_ids,
    }

    chosen_card_id = str(card_id or review.get("card_id") or _next_card_id(root, effective_output)).strip()
    card: dict[str, Any] = {
        "schema_version": "1.1",
        "tenant_id": tenant_id,
        "card_id": chosen_card_id,
        "version": int(version or review.get("version") or 1),
        "card_type": card_type,
        "title": title,
        "summary": summary,
        "investigation_goal": investigation_goal,
        "trigger_conditions": trigger_conditions,
        "required_data": required_data,
        "analysis_rules": analysis_rules,
        "applicability_limits": applicability_limits,
        "attack_category": attack_category,
        "mitre_id": review.get("mitre_id") or None,
        "applicable_log_sources": log_sources,
        "keywords": keywords,
        "key_indicators": key_indicators,
        "investigation_steps": investigation_steps,
        "recommended_action": recommended_action,
        "error_revision_note": error_revision_note,
        "source_reference": _text(
            review.get("source_reference"),
            _repo_uri(trace_rel),
        ),
        "sources": sources,
        "review_status": "pending",
        "reviewed_by": None,
        "reviewed_at": None,
        "valid_from": utc_now(),
        "valid_until": _utc_ms(review["valid_until"]) if review.get("valid_until") else None,
        "dataset_split": split,
        "created_at": now,
        "updated_at": now,
        "origin": origin,
        "evidence_refs": evidence_refs,
        "case_details": {
            "symptom_summary": title,
            "environment_summary": _text(
                review.get("environment_summary"),
                f"案件 {case_id} 的恒脑 V3 调查输出归档与人工复核/处置回执。",
            ),
            "investigation_summary": investigation_steps,
            "original_judgement": original_judgement,
            "final_judgement": final_judgement,
            "outcome": outcome,
            "risk_level": risk_level,
            "dimension_labels": dimension_labels,
            "error_reason": error_reason,
            "corrected_steps": corrected_steps,
            "lessons": lessons,
            "investigation_trace": investigation_trace,
            "verification": verification,
            "response_summary": response_summary,
            "response_result": response_result,
        },
    }

    # 防泄漏兜底：生成后再用场景引用检查一遍，卡片正文不允许出现任何盲测场景编号。
    references = scenario_references(card)
    guarded, _, _ = holdout_guard_data(root)
    leaked = sorted(reference for reference in references if reference in guarded)
    if leaked:
        raise HoldoutContaminationError(leaked)

    normalized = normalize_card(card, tenant_id=tenant_id)
    CardValidator().validate(normalized)
    return normalized, chosen_card_id


def write_pending_card(
    card: dict[str, Any],
    *,
    root: Path,
    output_dir: Optional[Path] = None,
) -> dict[str, Any]:
    target_dir = Path(output_dir) if output_dir is not None else root / "data" / "case_memories_pending"
    if not target_dir.resolve().is_relative_to(Path(root).resolve()):
        raise ValueError("候选案例卡待审区必须位于项目根目录内，便于管理员通过来源清单受控导入")
    target_dir.mkdir(parents=True, exist_ok=True)
    path = target_dir / f"{card['card_id']}.json"
    content = json.dumps(card, ensure_ascii=False, indent=2) + "\n"
    path.write_text(content, encoding="utf-8")
    sha256 = hashlib.sha256(path.read_bytes()).hexdigest()

    manifest_path = target_dir / "manifest.json"
    _, _, excluded_raw = holdout_guard_data(root)
    if manifest_path.exists():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            manifest = {}
    else:
        manifest = {}
    manifest.setdefault("version", 1)
    manifest["excluded_scenario_ids"] = excluded_raw
    files = manifest.setdefault("files", {})
    try:
        relative = path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        relative = path.name
    files[relative] = {
        "tenant_id": card["tenant_id"],
        "dataset_split": card["dataset_split"],
        "card_ids": [card["card_id"]],
        "scenario_ids": list(card["origin"]["scenario_ids"]),
        "sha256": sha256,
    }
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {
        "card_id": card["card_id"],
        "version": card["version"],
        "review_status": card["review_status"],
        "card_type": card["card_type"],
        "card_path": str(path),
        "manifest_path": str(manifest_path),
        "sha256": sha256,
        "relative_card_path": relative,
    }


def propose_case_memory(
    trace_path: Path,
    review_path: Path,
    *,
    root: Path,
    receipt_path: Optional[Path] = None,
    raw_logs: Optional[Path] = None,
    card_id: Optional[str] = None,
    version: int = 1,
    output_dir: Optional[Path] = None,
    dataset_split: Optional[str] = None,
) -> dict[str, Any]:
    trace = json.loads(Path(trace_path).read_text(encoding="utf-8"))
    review = json.loads(Path(review_path).read_text(encoding="utf-8"))
    if not isinstance(trace, dict) or not isinstance(review, dict):
        raise ValueError("trace 与 review 必须是 JSON 对象")
    if receipt_path is not None:
        try:
            review = {**review, "disposition_receipt": json.loads(Path(receipt_path).read_text(encoding="utf-8"))}
        except json.JSONDecodeError as exc:
            raise ValueError(f"处置回执 JSON 解析失败：{exc}") from exc
    hits = detect_holdout_contamination(
        {"trace": trace, "review": review},
        root=root,
        paths=(trace_path, review_path, receipt_path, raw_logs),
    )
    if hits:
        raise HoldoutContaminationError(hits)
    card, chosen_card_id = build_card(
        trace,
        review,
        root=root,
        card_id=card_id,
        version=version,
        output_dir=output_dir,
        raw_logs=raw_logs,
        dataset_split=dataset_split,
        trace_path=trace_path,
        review_path=review_path,
    )
    report = write_pending_card(card, root=root, output_dir=output_dir)
    output_rel = Path(report["card_path"]).parent
    try:
        output_rel = output_rel.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        pass
    report["approve_command"] = (
        f"python scripts/ingest_knowledge.py ingest --library case_memories "
        f"--input {output_rel} --manifest {output_rel}/manifest.json --approve-by <审核人>"
    )
    return report


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="候选案例卡生成（pending 隔离 + 盲测门禁）")
    parser.add_argument("--trace", type=Path, required=True, help="恒脑 V3 调查输出归档 JSON")
    parser.add_argument("--review", type=Path, required=True, help="人工复核纠偏 JSON")
    parser.add_argument("--receipt", type=Path, default=None, help="可选：独立处置回执 JSON")
    parser.add_argument("--raw-logs", type=Path, default=None, help="可选：原始日志文件/目录")
    parser.add_argument("--card-id", default=None)
    parser.add_argument("--version", type=int, default=1)
    parser.add_argument("--dataset-split", default=None)
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--project-root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    root = args.project_root.resolve()
    output_dir = args.output_dir
    if output_dir is not None and not output_dir.is_absolute():
        output_dir = root / output_dir
    try:
        report = propose_case_memory(
            args.trace,
            args.review,
            root=root,
            receipt_path=args.receipt,
            raw_logs=args.raw_logs,
            card_id=args.card_id,
            version=args.version,
            output_dir=output_dir,
            dataset_split=args.dataset_split,
        )
    except HoldoutContaminationError as exc:
        print(
            json.dumps(
                {
                    "error": "holdout_contamination_blocked",
                    "message": str(exc),
                    "hits": exc.hits,
                    "written": False,
                },
                ensure_ascii=False,
            ),
            file=sys.stderr,
        )
        return 3
    except (ValueError, KeyError, OSError, json.JSONDecodeError) as exc:
        print(
            json.dumps({"error": type(exc).__name__, "message": str(exc)}, ensure_ascii=False),
            file=sys.stderr,
        )
        return 1
    print(json.dumps({"status": "pending_proposed", **report}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
