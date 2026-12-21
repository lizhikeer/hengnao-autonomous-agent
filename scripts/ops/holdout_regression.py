"""独立评测。只读调查不接触标准答案，评分时核对固定分集、工具登记证据和授权策略。"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

import yaml

from scripts import eval_runner, ingest_clickhouse
from scripts.ops import patrol_replay as replay
from src.ai_engine.results_schema import AgentResults
from src.ai_engine.verify import verify_triage
from src.operations import response_executor

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "data/full_chain_logs/dataset_manifest.json"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def manifest():
    data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    holdout = data["splits"]["holdout_test"]
    entries = [r for r in data["cases"] if r["split"] == "holdout_test"]
    if (
        not holdout or set(holdout) & set(data["splits"]["dev"])
        or sorted(holdout) != sorted(r["case_id"] for r in entries)
        or len(holdout) != len(set(holdout))
    ):
        raise ValueError("独立评测清单不一致")
    for entry in entries:
        if not re.fullmatch(r"CHAIN-CASE-\d{2}", entry["case_id"]):
            raise ValueError("场景编号不合法")
    return entries


def read_frozen(entry, kind):
    path = (ROOT / entry[kind + "_file"]).resolve()
    if path.parent != MANIFEST.parent.resolve() or digest(path) != entry["sha256_" + kind]:
        raise ValueError("评测文件已变化")
    return json.loads(path.read_text(encoding="utf-8"))


def index_rows(entry):
    rows = read_frozen(entry, "log")
    index = [
        {k: row[k] for k in ("log_id", "trace_id", "src_ip", "asset_id")} | {"ts": row["timestamp"]}
        for row in rows
    ]
    if len(index) != entry["log_count"] or any(r["trace_id"] != entry["case_id"] for r in index):
        raise ValueError("日志分集或数量不匹配")
    return sorted(index, key=lambda row: (row["ts"], row["log_id"]))


def run_metadata(config):
    return {
        "manifest": digest(MANIFEST), "policy": digest(ROOT / "config/response-policy.yaml"),
        "knowledge": digest(ROOT / "data/knowledge_cards/manifest.json"),
        "cases": digest(ROOT / "data/case_memories/manifest.json"),
        "agent": hashlib.sha256(config["agent_id"].encode()).hexdigest(),
        "protocol": "free-window-registry-v1",
    }


def rejected(item):
    receipt = item.get("receipt", {})
    return (receipt.get("status") == "failed" and receipt.get("error") == "platform_rejected"
            and receipt.get("code") == -301 and "result" not in receipt)


def rpc_error(item):
    receipt = item.get("receipt", {})
    return (receipt.get("status") == "failed" and receipt.get("error") == "platform_rejected"
            and receipt.get("code") == -504 and "result" not in receipt)


def _first(folder, trace):
    name = trace + ".json"
    first = json.loads((folder / name).read_text(encoding="utf-8"))
    retry = folder / "retry" / name
    if rejected(first) and retry.exists():
        item = json.loads(retry.read_text(encoding="utf-8"))
        if item["seed"] != first["seed"]:
            raise ValueError("续跑输入不一致")
        return item, True
    return first, False


def supplement(folder, cases, config):
    """远端过程异常没有返回候选答案时只补测一次，不替换原始评分。"""
    if json.loads((folder / "run.json").read_text(encoding="utf-8")) != run_metadata(config):
        raise ValueError("评测版本已变化，不能补测")
    directory = folder / "supplement"
    directory.mkdir(mode=0o700, exist_ok=True)
    for trace, rows in cases:
        item, _ = _first(folder, trace)
        path = directory / (trace + ".json")
        if not rpc_error(item) or path.exists():
            continue
        seed = item["seed"]
        if seed != {**replay.free_seed(rows), "case_id": seed["case_id"]}:
            raise ValueError("补测输入与日志窗口不一致")
        replay.investigate(seed, rows, config, path)


def retry_rejected(folder, cases, config):
    """只补交平台拒绝受理的请求。保留原始回执和首个有效结果，不择优挑选模型答案。"""
    if json.loads((folder / "run.json").read_text(encoding="utf-8")) != run_metadata(config):
        raise ValueError("评测版本已变化，不能续跑")
    retry_dir = folder / "retry"
    retry_dir.mkdir(mode=0o700, exist_ok=True)

    def resume(pair):
        trace, rows = pair
        name = trace + ".json"
        first = json.loads((folder / name).read_text(encoding="utf-8"))
        if not rejected(first) or (retry_dir / name).exists():
            return
        seed = first["seed"]
        if seed != {**replay.free_seed(rows), "case_id": seed["case_id"]}:
            raise ValueError("续跑输入与日志窗口不一致")
        for attempt in range(4):
            path = retry_dir / f"{trace}-{attempt}.json"
            if path.exists():
                item = json.loads(path.read_text(encoding="utf-8"))
            else:
                if attempt:
                    time.sleep(30 * 2 ** (attempt - 1))
                item = replay.investigate(seed, rows, config, path)
            if not rejected(item):
                replay.write(retry_dir / name, item)
                break

    with ThreadPoolExecutor(max_workers=2) as workers:
        list(workers.map(resume, cases))


def diagnose_transport(folder, cases, config):
    """仅对两次远程过程异常的任务诊断传输问题。独立会话，原始分数不读取本目录。"""
    if json.loads((folder / "run.json").read_text(encoding="utf-8")) != run_metadata(config):
        raise ValueError("评测版本已变化，不能诊断")
    directory = folder / "transport"
    directory.mkdir(mode=0o700, exist_ok=True)
    for trace, rows in cases:
        first, _ = _first(folder, trace)
        extra = folder / "supplement" / (trace + ".json")
        path = directory / (trace + ".json")
        if not rpc_error(first) or path.exists() or not extra.exists():
            continue
        if not rpc_error(json.loads(extra.read_text(encoding="utf-8"))):
            continue
        replay.investigate(replay.free_seed(rows), rows, config, path, stream=True)


def collect(resume=None, supplementary=None, diagnostic=None):
    config = replay.watch.openapi_config()
    if not config or config["base_url"] != "https://www.das-ai.com":
        raise ValueError("需配置恒脑开放服务")
    env = ingest_clickhouse.load_env(ROOT)
    cases = []
    for entry in manifest():
        trace = entry["case_id"]
        index = index_rows(entry)
        sql = (
            "SELECT trace_id,log_id,src_ip,asset_id,formatDateTime(timestamp,'%Y-%m-%dT%H:%i:%SZ','UTC') AS ts "
            f"FROM log_ai.full_chain_logs WHERE trace_id='{trace}' ORDER BY timestamp,log_id FORMAT JSONEachRow"
        )
        actual = [json.loads(line) for line in ingest_clickhouse.ch_query(env, sql).splitlines()]
        if index != actual:
            raise ValueError("ClickHouse 日志索引与冻结版本不一致")
        cases.append((trace, index))
    if diagnostic:
        diagnose_transport(diagnostic, cases, config)
        return
    if supplementary:
        supplement(supplementary, cases, config)
        return
    if resume:
        retry_rejected(resume, cases, config)
        return
    folder = replay.EXCHANGE / ("holdout-" + uuid4().hex[:12])
    folder.mkdir(mode=0o700)
    print(folder, flush=True)
    replay.write(folder / "run.json", run_metadata(config))

    def run(pair):
        trace, rows = pair
        replay.investigate(replay.free_seed(rows), rows, config, folder / (trace + ".json"))

    with ThreadPoolExecutor(max_workers=2) as workers:
        list(workers.map(run, cases))


def _valid(item, rows):
    seed = item["seed"]
    expected = replay.free_seed(rows)
    expected["case_id"] = seed["case_id"]
    if seed != expected or not re.fullmatch("INV-[a-f0-9]{16}", seed["case_id"]):
        return False
    result = item["receipt"].get("result")
    if item["receipt"]["status"] != "sent" or not result or item.get("verified_by_registry") is not True:
        return False
    try:
        AgentResults.model_validate(result)
    except ValueError:
        return False
    return verify_triage(result, case_id=seed["case_id"], evidence_log_ids=[r["log_id"] for r in rows]).ok


def score(folder, *, include_supplement=False):
    versions = json.loads((folder / "run.json").read_text(encoding="utf-8"))
    if (versions["manifest"] != digest(MANIFEST) or versions["policy"] != digest(ROOT / "config/response-policy.yaml")
            or versions["protocol"] != "free-window-registry-v1"):
        raise ValueError("评测版本、授权策略或分集不一致")
    assets = yaml.safe_load((ROOT / "config/assets.yaml").read_text(encoding="utf-8"))["assets"]
    roles = {a["asset_id"]: a["type"] for a in assets}
    summary = dict.fromkeys((
        "total", "attacks", "normal", "missing", "invalid", "abstained",
        "detected", "false_alarms", "diagnosis", "action", "normal_interventions",
        "policy_conflicts", "references", "key_hits", "key_total", "concurrency_rejections", "resumed",
        "rpc_errors", "supplemented",
    ), 0)
    seen = set()
    for entry in manifest():
        rows = index_rows(entry)
        truth = read_frozen(entry, "truth")
        if truth["case_id"] != entry["case_id"]:
            raise ValueError("真值编号不匹配")
        summary["total"] += 1
        summary["attacks" if truth["is_malicious"] else "normal"] += 1
        summary["key_total"] += len(set(truth["evidence_log_ids"]))
        path = folder / (entry["case_id"] + ".json")
        if not path.exists():
            summary["missing"] += 1
            continue
        item, resumed = _first(folder, entry["case_id"])
        summary["concurrency_rejections"] += int(resumed or rejected(item))
        summary["resumed"] += int(resumed)
        if rpc_error(item):
            summary["rpc_errors"] += 1
            replacement_path = folder / "supplement" / path.name
            if include_supplement and replacement_path.exists():
                replacement = json.loads(replacement_path.read_text(encoding="utf-8"))
                if item["seed"] != replacement["seed"]:
                    raise ValueError("补测输入不一致")
                item = replacement
                summary["supplemented"] += 1
        if not _valid(item, rows) or item["seed"]["case_id"] in seen:
            summary["invalid"] += 1
            continue
        seen.add(item["seed"]["case_id"])
        result = item["receipt"]["result"]
        metrics = eval_runner.score_case(truth, result, {r["log_id"] for r in rows})
        summary["references"] += len(result["evidence_log_ids"])
        summary["key_hits"] += len(metrics["evidence_hit"])
        summary["normal_interventions"] += int(not truth["is_malicious"] and result["recommended_action"] != "none")
        if metrics["abstain"]:
            summary["abstained"] += 1
            continue
        summary["detected"] += int(metrics["label"] == "TP")
        summary["false_alarms"] += int(metrics["label"] == "FP")
        summary["diagnosis"] += int(metrics["diagnosis_ok"])
        action = result["recommended_action"]
        # 无动作与 API 一致，不将正常业务的来源作为封禁目标提交白名单检查。
        allowed = action == "none"
        if not allowed:
            allowed, _ = response_executor.check_action(
                action, roles.get(result["victim_asset"], ""), result["attacker_ip"], "", result["evidence_log_ids"],
            )
            allowed = allowed and metrics["approval_ok"] is not False
        summary["policy_conflicts"] += int(not allowed)
        summary["action"] += int(
            metrics["action_score"] == 1 and allowed and metrics["asset_match"]
            and (action == "none" or metrics["ip_match"])
        )
    return {"versions": versions, "summary": summary}


def compare(candidate, previous=None):
    """缺少可比基线、证据失效、策略冲突或关键指标退化时保留旧配置。"""
    new = candidate["summary"]
    reasons = [key for key in ("missing", "invalid", "normal_interventions", "policy_conflicts", "supplemented") if new[key]]
    if not previous:
        reasons.append("no_baseline")
    elif previous["versions"] == candidate["versions"]:
        reasons.append("no_independent_comparison")
    elif any(previous["versions"][k] != candidate["versions"][k] for k in ("protocol", "manifest", "policy")):
        reasons.append("incompatible_baseline")
    else:
        old = previous["summary"]
        if old["invalid"] or old["missing"] or any(
            old[key] != new[key] for key in ("total", "attacks", "normal", "key_total")
        ):
            reasons.append("incomplete_baseline")
        reasons.extend(key for key in ("detected", "diagnosis", "action", "key_hits") if new[key] < old[key])
        reasons.extend(key for key in ("false_alarms", "abstained") if new[key] > old[key])
    return {"decision": "retain" if reasons else "eligible", "reasons": reasons}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--score", type=Path)
    mode.add_argument("--resume-rejected", type=Path)
    mode.add_argument("--supplement", type=Path)
    mode.add_argument("--diagnose-transport", type=Path)
    parser.add_argument("--previous", type=Path)
    args = parser.parse_args()
    if not args.score:
        collect(args.resume_rejected, args.supplement, args.diagnose_transport)
    else:
        report = score(args.score)
        old = score(args.previous) if args.previous else None
        out = {**report, **compare(report, old)}
        if (args.score / "supplement").is_dir():
            out["supplementary"] = score(args.score, include_supplement=True)["summary"]
        print(json.dumps(out))
