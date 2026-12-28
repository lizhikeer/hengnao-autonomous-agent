#!/usr/bin/env python3
"""候选案例卡自动生成（Issue #82 · P1 案例记忆自进化 MVP）。

输入：
    --trace  恒脑 V3 调查输出归档 JSON（11 字段：case_id / attack_type / evidence_log_ids / ...）
    --review 可选人工复核 JSON。省略时生成未核实草稿，不能直接发布。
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
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[2]
for _path in (str(ROOT), str(ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from src.ai_engine.attack_types import VALID_CODES  # noqa: E402
from src.ai_engine.redaction import redact_text  # noqa: E402
from src.knowledge.loader import scenario_key, scenario_references  # noqa: E402
from src.knowledge.schema import CardValidator, canonical_hash, normalize_card, utc_now  # noqa: E402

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
        except ValueError as exc:
            raise ValueError("时间字段格式无效") from exc
    raise ValueError("缺少时间字段")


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
        document = json.loads(dataset_manifest.read_text(encoding="utf-8"))
        splits = document.get("splits") or {}
        excluded_raw = [*DEFAULT_HOLDOUT, *(splits.get("holdout_test") or [])]
        holdout_cases = set(excluded_raw)
        for case in document.get("cases") or []:
            if not isinstance(case, dict):
                continue
            case_id = str(case.get("case_id") or "")
            if case_id in holdout_cases or case.get("split") in {"holdout_test", "holdout"}:
                if case_id:
                    excluded_raw.append(case_id)
                # 只取日志编号，不需要读取独立评测答案。
                rows = _iter_rows(root / case["log_file"])
                if not rows or any(not row.get("log_id") for row in rows):
                    raise ValueError("独立评测日志编号清单不完整，暂停生成候选")
                log_ids.update(str(row["log_id"]) for row in rows)
    else:
        excluded_raw = list(DEFAULT_HOLDOUT)
    memory_manifest = root / "data" / "case_memories" / "manifest.json"
    if memory_manifest.exists():
        memory = json.loads(memory_manifest.read_text(encoding="utf-8"))
        excluded_raw.extend(str(item) for item in memory.get("excluded_scenario_ids") or [])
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
        hits.append(match.group(0))
    hits.extend(sorted(scenario_references(payload) & scenario_ids))
    upper = text.upper()
    for log_id in sorted(log_ids):
        if log_id.upper() in upper:
            hits.append(log_id)
    for path in paths:
        if path is not None and ("holdout" in str(path).lower() or HOLDOUT_CASE_PATTERN.search(path.name)):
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
        "capture_id",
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
        if any(scenario_key(str(row.get("trace_id") or "")) == scenario_key(case_id) for row in rows):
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


def _check_review(review: dict[str, Any], case_id: str) -> bool:
    """调查结论、人工复核、实际处置分别取证。空复核或模拟回执不能证明调查正确。"""
    receipt = review.get("disposition_receipt") or {}
    origin = review.get("origin") or {}
    verification = review.get("verification") or {}
    labels = review.get("dimension_labels") or {}
    for item in (review, receipt, origin, verification, labels):
        if not isinstance(item, dict):
            raise ValueError("复核、来源、维度和回执应为 JSON 对象")
        if item.get("case_id") and item["case_id"] != case_id:
            raise ValueError("复核或处置回执与调查编号不一致")
    if receipt.get("mock") is True or receipt.get("executed") is False:
        if review.get("response_result") in {"effective", "ineffective"}:
            raise ValueError("模拟或未执行的回执不能确认实际处置效果")
    if verification.get("method", "unverified") not in VERIFICATION_METHODS:
        raise ValueError("不支持的复核方式")
    return bool(
        verification.get("method") in {"controlled_experiment", "human_evidence_review"}
        and _nullable(verification.get("reference"))
        and _nullable(review.get("title"))
        and _nullable(review.get("final_judgement"))
        and review.get("outcome") in {"confirmed_attack", "benign"}
        and all(labels.get(key) in {"correct", "incorrect"} for key in ("diagnosis", "evidence"))
        and labels.get("response") in {"correct", "incorrect", "not_applicable"}
    )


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
    stream_bindings: Optional[dict[str, str]] = None,
) -> tuple[dict[str, Any], str]:
    """构建并校验一张 pending 候选案例卡，返回 ``(card, card_id)``。"""
    effective_output = Path(output_dir) if output_dir is not None else root / "data" / "case_memories_pending"
    case_id = str(trace.get("case_id") or trace.get("trace_id") or review.get("case_id") or "").strip()
    if not case_id:
        raise ValueError("调查输出缺少 case_id / trace_id")
    confirmed = _check_review(review, case_id)
    trace_id = str(trace.get("trace_id") or review.get("trace_id") or case_id).strip()
    tenant_id = str(review.get("tenant_id") or os.getenv("KNOWLEDGE_TENANT_ID", "default")).strip() or "default"
    split = str(dataset_split or review.get("dataset_split") or "development").strip()
    if split not in {"development", "production"}:
        raise ValueError("案例卡 dataset_split 只能是 development 或 production")

    rows, raw_rel = load_raw_logs(root, case_id=trace_id, raw_logs=raw_logs)
    evidence_ids_raw = review.get("evidence_log_ids") or trace.get("evidence_log_ids") or []
    if not isinstance(evidence_ids_raw, list) or not evidence_ids_raw:
        raise ValueError("调查输出与复核均未提供 evidence_log_ids，无法生成案例证据")
    evidence_ids = list(dict.fromkeys(str(item).strip() for item in evidence_ids_raw))
    # 实流量演练通过独立回执核验后仍属开发样本。它和正式案例一样逐条绑定本案日志。
    experiment = split == "development" and confirmed and review["verification"]["method"] == "controlled_experiment"
    if stream_bindings is not None and (
        (split != "production" and not experiment) or not re.fullmatch(r"INV-STREAM-[a-f0-9]{18}", case_id)
        or set(stream_bindings) != set(evidence_ids)
        or not all(re.fullmatch(r"STREAM-[0-9a-f]{24}", value) for value in stream_bindings.values())
    ):
        raise ValueError("实时调查的证据绑定不完整")
    raw_map = {}
    for row in rows:
        log_id = row.get("log_id")
        if not log_id or log_id not in evidence_ids:
            continue
        if log_id in raw_map:
            raise ValueError("原始日志存在重复证据编号")
        # 流式日志逐条编号，实际日志链必须与经服务端查询核对的逐条映射吻合。
        expected = stream_bindings[log_id] if stream_bindings is not None else trace_id
        if scenario_key(str(row.get("trace_id") or "")) != scenario_key(expected):
            raise ValueError("引用证据来自其他日志链")
        raw_map[log_id] = row
    missing = [log_id for log_id in evidence_ids if log_id not in raw_map]
    if missing:
        raise ValueError(f"证据日志不在原始日志中：{', '.join(missing[:8])}")

    card_type = _infer_card_type(review)
    attack_type = _text(trace.get("attack_type") or review.get("attack_type"), "unknown_attack")
    category = _text(review.get("attack_category"), attack_type)
    known = {code.lower(): code for code in VALID_CODES}
    categories = list(dict.fromkeys(
        known.get(part.lower(), part) for part in category.split("_After_") if part
    ))
    attack_category = categories[0] if categories else "unknown_attack"
    recommended_action = _text(review.get("recommended_action") or trace.get("recommended_action"), "none")
    outcome = str(review.get("outcome") or "inconclusive")
    if outcome not in OUTCOME_VALUES:
        raise ValueError(f"review.outcome 非法：{outcome}")
    risk_level = str(review.get("risk_level") or trace.get("risk_level") or "medium").lower()
    if risk_level not in RISK_VALUES:
        raise ValueError(f"risk_level 非法：{risk_level}")
    if outcome != "confirmed_attack" or (
        (review.get("dimension_labels") or {}).get("response") == "incorrect"
        and not review.get("recommended_action")
    ):
        recommended_action = "none"

    now = utc_now()
    trace_rel = _rel(trace_path, root)
    review_rel = _rel(review_path, root)
    observed_logs = [raw_map[log_id] for log_id in evidence_ids]
    hits = detect_holdout_contamination(observed_logs, root=root)
    if hits:
        raise HoldoutContaminationError(hits)
    log_sources = sorted(
        {str(row.get("log_source") or "") for row in observed_logs if row.get("log_source")}
    )
    evidence_refs: list[dict[str, Any]] = []
    used_ids: set[str] = set()
    for index, log_id in enumerate(evidence_ids, start=1):
        row = raw_map[log_id]
        suffix = log_id.rsplit("-", 1)[-1][-4:]
        evidence_id = f"E{suffix}" if suffix.isdigit() else f"E{index:04d}"
        fallback = index
        while evidence_id in used_ids:
            evidence_id = f"E{fallback:04d}"
            fallback += 1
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
    if review_path is None:
        default_sources = [item for item in default_sources if item["source_id"] != "SRC-REVIEW"]
    sources = review.get("sources") if isinstance(review.get("sources"), list) and review.get("sources") else default_sources
    source_ids = [str(item.get("source_id")) for item in sources if isinstance(item, dict) and item.get("source_id")]

    title = _text(review.get("title"), f"{case_id} 待核实的 {attack_type} 调查记录")
    final_judgement = _text(
        review.get("final_judgement"), "待复核调查结论及支持证据",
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

    default_labels = dict.fromkeys(("diagnosis", "evidence", "response"), "unknown")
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
    if not confirmed:
        verification = {
            "method": "unverified",
            "reference": None,
            "notes": "待补充复核依据、题目、结论、事件性质和三项判断。",
        }
    else:
        verification = {
            "method": verification["method"],
            "reference": _nullable(verification.get("reference")),
            "notes": _text(verification.get("notes"), "人工复核生成"),
        }
    receipt = review.get("disposition_receipt") or {}
    simulated = receipt.get("mock") is True or receipt.get("executed") is False
    response_result = str(review.get("response_result") or ("not_executed" if simulated else "unknown"))
    if response_result not in RESPONSE_RESULTS:
        raise ValueError(f"response_result 非法：{response_result}")
    response_summary = _text(
        review.get("response_summary"),
        "模拟回执或未执行，实际效果待核实。" if simulated else "处置效果待核实。",
    )
    origin_raw = review.get("origin") if isinstance(review.get("origin"), dict) else {}
    if origin_raw.get("trace_id") and origin_raw["trace_id"] != trace_id:
        raise ValueError("复核来源与实际日志链不一致")
    scenario_ids = list(dict.fromkeys([
        trace_id, *(origin_raw.get("scenario_ids") or []), *(stream_bindings or {}).values(),
    ]))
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
        "related_attack_categories": categories[1:],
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
                f"案件 {case_id} 的恒脑 V3 调查输出归档。",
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
    validator = CardValidator()
    validator.validate(normalized)
    if confirmed:
        # 审核态有额外条件。预检只验证副本，写出的卡始终待审。
        validator.validate(normalize_card(normalized, tenant_id=tenant_id, reviewed_by="preflight"))
    return normalized, chosen_card_id


def write_pending_card(
    card: dict[str, Any],
    *,
    root: Path,
    output_dir: Optional[Path] = None,
    retry_stream: bool = False,
) -> dict[str, Any]:
    target_dir = Path(output_dir) if output_dir is not None else root / "data" / "case_memories_pending"
    target_dir = target_dir.resolve()
    if not target_dir.is_relative_to(Path(root).resolve()):
        raise ValueError("候选案例卡待审区必须位于项目根目录内，便于管理员通过来源清单受控导入")
    if target_dir == root.resolve() or any(
        target_dir.is_relative_to((root / "data" / name).resolve())
        for name in ("case_memories", "knowledge_cards", "full_chain_logs", "agent_traces")
    ):
        raise ValueError("必须使用独立待审区")
    if not re.fullmatch(r"MEM-[a-zA-Z0-9_-]{1,96}", card["card_id"]):
        raise ValueError("候选编号须以 MEM- 开头，仅使用字母、数字、下划线和连字符")
    target_dir.mkdir(parents=True, exist_ok=True)
    # 并发提交时只能有一个写者读取并替换清单。其他进程保留原始调查记录供重试。
    lock = target_dir / ".proposal.lock"
    with lock.open("x", encoding="utf-8"):
        pass
    try:
        return _persist_candidate(card, root, target_dir, retry_stream=retry_stream)
    finally:
        lock.unlink(missing_ok=True)


def _candidate_fingerprint(card):
    # 重跑时有效期起点和来源访问时间会改变，其他业务字段必须一致。
    stable = {**card, "valid_from": None}
    stable["sources"] = [{**source, "accessed_at": None} for source in card["sources"]]
    return canonical_hash(stable)


def _persist_candidate(card: dict[str, Any], root: Path, target_dir: Path, *, retry_stream=False) -> dict[str, Any]:
    path = target_dir / f"{card['card_id']}.json"
    manifest_path = target_dir / "manifest.json"
    if manifest_path.is_symlink():
        raise ValueError("待审清单不能是符号链接")
    _, _, excluded_raw = holdout_guard_data(root)
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
            raise ValueError("待审清单格式错误")
    else:
        manifest = {}
    manifest.setdefault("version", 1)
    manifest["excluded_scenario_ids"] = excluded_raw
    files = manifest.setdefault("files", {})
    relative = path.relative_to(root.resolve()).as_posix()
    fingerprint = _candidate_fingerprint(card)
    report = {
        "card_id": card["card_id"], "version": card["version"], "review_status": card["review_status"],
        "card_type": card["card_type"], "card_path": str(path), "manifest_path": str(manifest_path),
        "relative_card_path": relative,
    }
    if path.is_symlink():
        raise ValueError("候选文件不能是符号链接")
    if path.exists() or relative in files:
        # 仅处理巡检写完候选、尚未写回调查结果时的重试。编号相同不足以复用，须同时核对
        # 清单、文件完整性、候选版本和审核状态。人工提案仍遵循原有的同编号拒绝规则。
        record = files.get(relative)
        if retry_stream and isinstance(record, dict) and path.is_file():
            raw = path.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            if (record.get("sha256") == digest and record.get("content_hash") == fingerprint
                    and record.get("card_ids") == [card["card_id"]] and record.get("tenant_id") == card["tenant_id"]
                    and record.get("dataset_split") == card["dataset_split"] == "production"
                    and record.get("scenario_ids") == card["origin"]["scenario_ids"]):
                saved = json.loads(raw)
                if (isinstance(saved, dict) and saved.get("review_status") == card["review_status"] == "pending"
                        and all(saved.get(k) == card[k] for k in ("tenant_id", "card_id", "version", "reviewed_at", "reviewed_by"))
                        and _candidate_fingerprint(saved) == fingerprint):
                    return {**report, "sha256": digest}
        raise ValueError("待审编号已存在，请另选编号，保留原始记录")
    for record in files.values():
        if record.get("tenant_id") == card["tenant_id"] and record.get("content_hash") == fingerprint:
            raise ValueError(f"相同内容已在待审清单中：{record['card_ids'][0]}")
    content = (json.dumps(card, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    sha256 = hashlib.sha256(content).hexdigest()
    files[relative] = {
        "content_hash": fingerprint,
        "tenant_id": card["tenant_id"],
        "dataset_split": card["dataset_split"],
        "card_ids": [card["card_id"]],
        "scenario_ids": list(card["origin"]["scenario_ids"]),
        "sha256": sha256,
    }
    with path.open("xb") as stream:
        stream.write(content)
    # 清单写完再原子替换，避免审核端读到半份 JSON。
    temporary = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=target_dir, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
        temporary.replace(manifest_path)
    except OSError:
        path.unlink(missing_ok=True)
        if temporary is not None:
            temporary.unlink(missing_ok=True)
        raise
    return {**report, "sha256": sha256}


def propose_case_memory(
    trace_path: Path,
    review_path: Optional[Path] = None,
    *,
    root: Path,
    receipt_path: Optional[Path] = None,
    raw_logs: Optional[Path] = None,
    card_id: Optional[str] = None,
    version: int = 1,
    output_dir: Optional[Path] = None,
    dataset_split: Optional[str] = None,
    stream_bindings: Optional[dict[str, str]] = None,
) -> dict[str, Any]:
    trace = json.loads(Path(trace_path).read_text(encoding="utf-8"))
    review = json.loads(Path(review_path).read_text(encoding="utf-8")) if review_path else {}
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
    card, _ = build_card(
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
        stream_bindings=stream_bindings,
    )
    retry_stream = bool(stream_bindings and not review_path and not receipt_path and dataset_split == "production"
                        and card_id == "MEM-REVIEW-" + str(trace.get("case_id"))
                        and re.fullmatch(r"INV-STREAM-[a-f0-9]{18}", str(trace.get("case_id"))))
    report = write_pending_card(card, root=root, output_dir=output_dir, retry_stream=retry_stream)
    # 仅对本次复核的单张卡展示审批命令，禁止顺带发布同目录的其他候选。
    ready = card["case_details"]["verification"]["method"] != "unverified"
    report["ready_for_approval"] = ready
    if ready:
        relative = report["relative_card_path"]
        manifest = Path(relative).with_name("manifest.json").as_posix()
        report["approve_command"] = (
            'python scripts/ingest_knowledge.py ingest --library case_memories '
            f'--input "{relative}" --manifest "{manifest}" --approve-by 审核人标识'
        )
    return report


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="候选案例卡生成（pending 隔离 + 盲测门禁）")
    parser.add_argument("--trace", type=Path, required=True, help="恒脑 V3 调查输出归档 JSON")
    parser.add_argument("--review", type=Path, help="人工复核 JSON，省略时只生成未核实草稿")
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
