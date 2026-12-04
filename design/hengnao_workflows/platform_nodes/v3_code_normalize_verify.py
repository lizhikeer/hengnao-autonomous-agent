"""Structure the investigation result without a second model."""
import json
import re
import urllib.request
from itertools import groupby
from runtime import Args

BASE_URL = "https://seclog.91666.icu:18443"
FIELDS = (
    "case_id", "is_malicious", "attack_type", "risk_level", "attacker_ip",
    "victim_asset", "evidence_log_ids", "attack_chain_summary",
    "recommended_action", "requires_human_approval", "unknown_items",
)
CITATION = re.compile(r"\bLOG-(?:[0-9]{8}-)?[0-9]{4}\b")


def handler(args: Args) -> dict:
    return _normalize_and_verify(args)


def _post_json(path, payload):
    req = urllib.request.Request(
        BASE_URL + path, data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=15) as response:
        return json.load(response)


def _read_result(raw):
    if isinstance(raw, dict) and all(key in raw for key in FIELDS):
        return {key: raw[key] for key in FIELDS}
    if isinstance(raw, str):
        decoder = json.JSONDecoder()
        candidates = []
        for match in re.finditer(r"\{", raw):
            try:
                obj, _ = decoder.raw_decode(raw, match.start())
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and all(key in obj for key in FIELDS):
                candidates.append(obj)
        if len(candidates) == 1:
            return {key: candidates[0][key] for key in FIELDS}
    raise ValueError("自规划节点须输出一个包含 11 个字段的 JSON 对象")


def _complete_evidence(result, seed):
    evidence = result["evidence_log_ids"]
    suffixes = {log_id.rsplit("-", 1)[-1] for log_id in evidence}
    citations = list(dict.fromkeys(CITATION.findall(result["attack_chain_summary"])))
    missing = [
        citation for citation in citations
        if citation not in evidence
        and (len(citation) != 8 or citation[4:] not in suffixes)
    ]
    if not missing or not all(seed.get(key) for key in ("trace_id", "time_start", "time_end")):
        return
    query = {key: seed[key] for key in ("case_id", "trace_id", "time_start", "time_end")}
    receipt = _post_json("/tools/query_logs", {**query, "limit": 200})
    meta, logs = receipt["meta"], receipt["items"]
    if meta["data_source"] != "clickhouse" or meta["time_base"] != "absolute" or meta["total"] != len(logs):
        raise ValueError("补引证据须来自同案完整的 ClickHouse 绝对时间窗")
    available = {
        log["log_id"] for log in logs
        if log.get("trace_id") == seed["trace_id"] and CITATION.fullmatch(log.get("log_id", ""))
    }
    for citation in missing:
        matches = (
            [i for i in available if i.endswith("-" + citation[4:])]
            if len(citation) == 8 else [citation] if citation in available else []
        )
        if len(matches) == 1 and matches[0] not in evidence:
            evidence.append(matches[0])


def _normalize_and_verify(args) -> dict:
    seed = json.loads(args.input.seed) if isinstance(args.input.seed, str) else args.input.seed
    result = _read_result(args.input.input)
    if result["case_id"] != seed["case_id"]:
        raise ValueError("自规划输出 case_id 与告警不一致")
    evidence = result["evidence_log_ids"]
    if not isinstance(evidence, list) or any(not isinstance(i, str) for i in evidence):
        raise ValueError("evidence_log_ids 必须是字符串数组")
    if not isinstance(result["attack_chain_summary"], str):
        raise ValueError("attack_chain_summary 必须是字符串")

    result["evidence_log_ids"] = list(dict.fromkeys(evidence))
    result["attack_type"] = "_After_".join(
        stage for stage, _ in groupby(result["attack_type"].split("_After_"))
    )
    _complete_evidence(result, seed)
    if not result["evidence_log_ids"]:
        result.update(
            is_malicious=False, attack_type="insufficient_evidence", risk_level="LOW",
            attacker_ip="unknown", victim_asset="unknown", recommended_action="none",
            requires_human_approval=True,
            attack_chain_summary="本案未取得可引用的日志证据，暂无法定性。",
        )
    if result["recommended_action"] in {"block_ip", "block_ip_short_term"}:
        result["requires_human_approval"] = True

    verified = _post_json("/tools/verify_results", {"case_id": seed["case_id"], "results": result})
    if verified.get("verified") is not True:
        raise ValueError(verified.get("verify_msg", "证据校验失败"))
    return {"result_key": verified["triage"]}
