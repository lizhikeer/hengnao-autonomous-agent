"""Format adapter for the read-only candidate. Bundled with the frozen verifier."""
import json
import re
from types import SimpleNamespace


def _unique_keys(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate_key")
    return obj


def _decode_output(raw, audit):
    if isinstance(raw, str):
        text = raw.strip()
        fence = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", text, re.I | re.S)
        if fence:
            text = fence[1]
            audit.append("markdown_fence")
        # Keep accepting a single object surrounded by prose, never pick
        # one of two possible verdicts or an object from a broken wrapper.
        if not text.startswith(('"', '[', '{')) and '{' in text:
            text = text[text.index('{'):]
        decoder = json.JSONDecoder(object_pairs_hook=_unique_keys)
        try:
            obj, end = decoder.raw_decode(text)
        except json.JSONDecodeError:
            # One syntax-only pass. Skip whole quoted strings, including
            # escaped quotes. Never complete truncated values or invent keys.
            fixed = re.sub(r'"(?:[^"\\]|\\.)*"|,(?=\s*[\]}])',
                           lambda m: "" if m[0] == "," else m[0], text)
            if fixed == text:
                raise
            obj, end = decoder.raw_decode(fixed)
            text = fixed
            audit.append("trailing_comma")
        if any(char in text[end:] for char in '{}[]'):
            raise ValueError("ambiguous_output")
        raw = obj
    if isinstance(raw, dict) and set(raw) in ({"result_key"}, {"results"}):
        raw = next(iter(raw.values()))
        audit.append("result_wrapper")
    if isinstance(raw, str):
        raw = json.loads(raw, object_pairs_hook=_unique_keys)
        audit.append("encoded_json")
    if not isinstance(raw, dict):
        raise ValueError("not_object")
    return raw.copy()


def _evidence_summary(result, rows):
    ids = set(result["evidence_log_ids"])
    cited = [r for r in rows if r["log_id"] in ids]
    if len(cited) != len(ids) or not any(r["asset_id"] == result["victim_asset"] for r in cited):
        raise ValueError("无法根据本案、目标资产和引用编号补齐摘要")
    sources = "、".join(sorted({r["log_source"] for r in cited}))
    first, last = cited[0], cited[-1]
    return (f'模型未提供摘要。引用的 {len(cited)} 条记录来自 {sources}，涉及 {result["victim_asset"]}。'
            f'首条为 {first["timestamp"]}（{first["log_id"]}），末条为 {last["timestamp"]}（{last["log_id"]}）。'
            '仅列已核实的日志范围，具体影响需复核。')


def _review_model(args):
    seed = _object(args.input.seed)
    # Only node7 consumes the original run mode. Investigation stays
    # read-only and keeps the independent approval ID and source trace ID.
    if seed.get("run_mode") == "evaluation" or (seed.get("run_mode") == "approval_demo" and "trace_id" in seed):
        seed.pop("run_mode")
    rows = _window_rows(seed)
    audit = []
    try:
        raw = _decode_output(args.input.input, audit)
    except json.JSONDecodeError:
        raw = {}
        audit.append("invalid_json")
    except ValueError as exc:
        raw = {}
        audit.append(str(exc))
    if "case_id" in raw and raw["case_id"] != seed["case_id"]:
        raise ValueError("自规划输出 case_id 与告警不一致")
    missing = sorted(REQUIRED_FIELDS - raw.keys() - {"attack_chain_summary"})
    if missing:
        if raw or not audit:
            audit.append("missing:" + ",".join(missing))
        raw = {}
    else:
        kind = raw["attack_type"]
        if isinstance(kind, str):
            aliases = {"Data_Exfiltration": "C2_Exfiltration",
                       "Path_Traversal": "Path_Traversal_Privilege", "IDOR": "Path_Traversal_Privilege"}
            stages = kind.split("_After_")
            if any(stage in aliases for stage in stages):
                raw["attack_type"] = "_After_".join(aliases.get(stage, stage) for stage in stages)
                audit.append("attack_type_alias")
        notes = raw.get("unknown_items")
        if isinstance(notes, list) and all(isinstance(s, str) for s in notes):
            raw["unknown_items"] = "。".join(notes)
            audit.append("notes_list")
        summary = raw.get("attack_chain_summary")
        ids = raw["evidence_log_ids"]
        if summary is None or isinstance(summary, str) and not summary.strip():
            if isinstance(ids, list) and ids and all(isinstance(i, str) for i in ids):
                raw["attack_chain_summary"] = _evidence_summary(raw, rows)
                audit.append("summary_from_evidence")
            else:
                raw = {}
                audit.append("no_citations")
    # The original verifier still checks the complete contract before review.
    prepared = SimpleNamespace(input=SimpleNamespace(seed=seed, input=raw))
    triage = _normalize_and_verify(prepared)["result_key"]
    response = _review_window(seed, triage, rows)
    response["format_audit"] = audit
    return response
