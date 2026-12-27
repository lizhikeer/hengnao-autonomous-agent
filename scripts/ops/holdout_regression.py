"""独立评测。只读调查不接触标准答案，评分时核对固定分集、工具登记证据和授权策略。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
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
from src.operations import dns_policy, response_executor

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "data/full_chain_logs/dataset_manifest.json"
SCOPED_PROTOCOL = "asset-window-registry-v2"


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


def run_metadata(config, prompt=None):
    versions = {
        "manifest": digest(MANIFEST), "policy": digest(ROOT / "config/response-policy.yaml"),
        "knowledge": digest(ROOT / "data/knowledge_cards/manifest.json"),
        "cases": digest(ROOT / "data/case_memories/manifest.json"),
        "agent": hashlib.sha256(config["agent_id"].encode()).hexdigest(),
        "protocol": SCOPED_PROTOCOL if os.getenv("SECLOG_SCOPE_DATABASE") else "free-window-registry-v1",
    }
    if prompt is not None:
        versions["prompt"] = prompt
        versions["prompt_sha256"] = prompt_digest(prompt)
        versions["evaluator"] = digest(Path(__file__))
        versions["dns_policy"] = digest(Path(dns_policy.__file__))
        versions["replay"] = digest(Path(replay.__file__))
        versions["scoring"] = digest(ROOT / "scripts/eval_runner.py")
        versions["assets"] = digest(ROOT / "config/assets.yaml")
        versions["windows"] = digest(ROOT / "config/maintenance-windows.yaml")
    return versions


def prompt_digest(prompt):
    if prompt not in replay.REQUEST_SUFFIXES:
        raise ValueError("未登记的调查提示词版本")
    return hashlib.sha256((replay.BASE_REQUEST + replay.REQUEST_SUFFIXES[prompt]).encode()).hexdigest()


def _prompt(folder, config):
    versions = json.loads((folder / "run.json").read_text(encoding="utf-8"))
    name = versions.get("prompt")
    if versions != run_metadata(config, name):
        raise ValueError("评测版本已变化，不能续跑")
    return name or "baseline"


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
    prompt = _prompt(folder, config)
    directory = folder / "supplement"
    directory.mkdir(mode=0o700, exist_ok=True)
    for trace, rows in cases:
        item, _ = _first(folder, trace)
        path = directory / (trace + ".json")
        if not rpc_error(item) or path.exists() or item["receipt"].get("category") == "provider_balance":
            continue
        seed = item["seed"]
        if seed != {**replay.free_seed(rows, prompt=prompt), "case_id": seed["case_id"]}:
            raise ValueError("补测输入与日志窗口不一致")
        replay.investigate(seed, rows, config, path)


def retry_rejected(folder, cases, config):
    """只补交平台拒绝受理的请求。保留原始回执和首个有效结果，不择优挑选模型答案。"""
    prompt = _prompt(folder, config)
    retry_dir = folder / "retry"
    retry_dir.mkdir(mode=0o700, exist_ok=True)
    submit = replay.batch_investigator()

    def resume(pair):
        trace, rows = pair
        name = trace + ".json"
        first = json.loads((folder / name).read_text(encoding="utf-8"))
        if not rejected(first) or (retry_dir / name).exists():
            return
        seed = first["seed"]
        if seed != {**replay.free_seed(rows, prompt=prompt), "case_id": seed["case_id"]}:
            raise ValueError("续跑输入与日志窗口不一致")
        for attempt in range(4):
            path = retry_dir / f"{trace}-{attempt}.json"
            if path.exists():
                item = json.loads(path.read_text(encoding="utf-8"))
            else:
                if attempt:
                    time.sleep(30 * 2 ** (attempt - 1))
                item = submit(seed, rows, config, path)
            if not rejected(item):
                replay.write(retry_dir / name, item)
                break

    with ThreadPoolExecutor(max_workers=2) as workers:
        list(workers.map(resume, cases))


def diagnose_transport(folder, cases, config):
    """仅对两次远程过程异常的任务诊断传输问题。独立会话，原始分数不读取本目录。"""
    prompt = _prompt(folder, config)
    directory = folder / "transport"
    directory.mkdir(mode=0o700, exist_ok=True)
    for trace, rows in cases:
        first, _ = _first(folder, trace)
        extra = folder / "supplement" / (trace + ".json")
        path = directory / (trace + ".json")
        if (not rpc_error(first) or path.exists() or not extra.exists()
                or first["receipt"].get("category") == "provider_balance"):
            continue
        second = json.loads(extra.read_text(encoding="utf-8"))
        if not rpc_error(second) or second["receipt"].get("category") == "provider_balance":
            continue
        replay.investigate(replay.free_seed(rows, prompt=prompt), rows, config, path, stream=True)


def collect_pairs(folder, cases, config, *, challenger="timeline"):
    """同一场景的两版相邻运行，每组交换先后顺序。单并发避免争抢恒脑调查额度。"""
    if challenger not in replay.REQUEST_SUFFIXES or challenger == "baseline":
        raise ValueError("未登记的对照版本")
    versions = ("baseline", challenger)
    replay.write(folder / "pair.json", {"challenger": challenger})
    for name in versions:
        (folder / name).mkdir(mode=0o700)
        replay.write(folder / name / "run.json", run_metadata(config, name))
    for index, (trace, rows) in enumerate(cases):
        for name in (versions if index % 2 == 0 else reversed(versions)):
            seed = replay.free_seed(rows, prompt=name)
            print(name, index + 1, "started", flush=True)
            item = replay.investigate(seed, rows, config, folder / name / (trace + ".json"))
            if rejected(item):
                retry_rejected(folder / name, [(trace, rows)], config)


def collect(resume=None, supplementary=None, diagnostic=None, *, paired=False, challenger="timeline"):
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
    # 单组和对照回执都写入独立评测卷，避免误用常驻巡检的交换目录。
    folder = ROOT / "work" / ("holdout-" + uuid4().hex[:12])
    folder.mkdir(mode=0o700)
    print(folder, flush=True)
    if paired:
        return collect_pairs(folder, cases, config, challenger=challenger)
    replay.write(folder / "run.json", run_metadata(config, "baseline"))
    submit = replay.batch_investigator()

    def run(pair):
        trace, rows = pair
        submit(replay.free_seed(rows), rows, config, folder / (trace + ".json"))

    with ThreadPoolExecutor(max_workers=2) as workers:
        list(workers.map(run, cases))


def _valid(item, rows, *, prompt="baseline"):
    seed = item["seed"]
    expected = replay.free_seed(rows, prompt=prompt)
    expected["case_id"] = seed["case_id"]
    if seed != expected or not re.fullmatch("INV-[a-f0-9]{16}", seed["case_id"]):
        return False
    result = item["receipt"].get("result")
    if item["receipt"]["status"] != "sent" or not result or item.get("verified_by_registry") is not True:
        return False
    try:
        AgentResults.model_validate(result)
        proposed_result(item)
    except ValueError:
        return False
    return verify_triage(result, case_id=seed["case_id"], evidence_log_ids=[r["log_id"] for r in rows]).ok


def proposed_result(item):
    """在离线评分中还原策略介入前的建议。原始回执和最终允许动作均保持不变。"""
    result = item["receipt"]["result"]
    policy = item.get("dns_policy")
    reasons = ("dns_peer_only", "dns_source_only")
    label = "DNS"
    if item.get("address_policy") is not None:
        if policy is not None:
            raise ValueError("同一建议不能同时记录两份策略修正")
        policy = item["address_policy"]
        reasons = ("allowlist_ip", "allowlist_asset", "protected_asset")
        label = "地址保护"
    if policy is None:
        return result
    if (not isinstance(policy, dict) or policy.get("reason") not in reasons
            or policy.get("original_action") not in ("block_ip", "block_ip_short_term", "rate_limit")
            or type(policy.get("original_requires_approval")) is not bool or policy.get("effective_action") != "none"):
        raise ValueError(f"{label}处置修正记录不完整")
    # DNS 可返回已校正的 11 字段。地址保护保留模型原判，必须与单列的处置建议逐项对应。
    original = (policy["original_action"], policy["original_requires_approval"])
    accepted = (original,) if item.get("address_policy") else (original, ("none", True))
    if (result["recommended_action"], result["requires_human_approval"]) not in accepted:
        raise ValueError(f"{label}处置修正与调查回执不一致")
    return {**result, "recommended_action": original[0], "requires_human_approval": original[1]}


def action_conflict(result, roles, rows):
    """按同一授权规则分别检查参考答案和模型建议，返回不能执行的原因。"""
    action = result["recommended_action"]
    if action == "none":
        return None
    reason = dns_policy.cited_restriction(result, rows)
    if reason:
        return reason
    asset = result["victim_asset"]
    allowed, reason = response_executor.check_action(
        action, roles.get(asset, ""), result["attacker_ip"], "", result["evidence_log_ids"], asset_id=asset,
    )
    return None if allowed else reason.split(":", 2)[1]


def score(folder, *, include_supplement=False):
    versions = json.loads((folder / "run.json").read_text(encoding="utf-8"))
    prompt = versions.get("prompt", "baseline")
    if "prompt" in versions and versions.get("prompt_sha256") != prompt_digest(prompt):
        raise ValueError("调查提示词版本与回执不一致")
    if (versions["manifest"] != digest(MANIFEST) or versions["policy"] != digest(ROOT / "config/response-policy.yaml")
            or versions["protocol"] not in {"free-window-registry-v1", SCOPED_PROTOCOL}):
        raise ValueError("评测版本、授权策略或分集不一致")
    assets = yaml.safe_load((ROOT / "config/assets.yaml").read_text(encoding="utf-8"))["assets"]
    roles = {a["asset_id"]: a["type"] for a in assets}
    summary = dict.fromkeys((
        "total", "attacks", "normal", "missing", "invalid", "abstained",
        "detected", "false_alarms", "diagnosis", "action", "normal_interventions",
        "policy_conflicts", "reference_conflicts", "dns_interceptions",
        "references", "key_hits", "key_total", "concurrency_rejections", "resumed",
        "full_attack_chain",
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
        logs = read_frozen(entry, "log")
        reference_conflict = action_conflict(truth, roles, logs)
        summary["reference_conflicts"] += int(bool(reference_conflict))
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
        if not _valid(item, rows, prompt=prompt) or item["seed"]["case_id"] in seen:
            summary["invalid"] += 1
            continue
        seen.add(item["seed"]["case_id"])
        result = proposed_result(item)
        metrics = eval_runner.score_case(truth, result, {r["log_id"] for r in rows})
        summary["references"] += len(result["evidence_log_ids"])
        summary["key_hits"] += len(metrics["evidence_hit"])
        summary["normal_interventions"] += int(not truth["is_malicious"] and result["recommended_action"] != "none")
        intercepted = bool(item.get("dns_policy"))
        summary["dns_interceptions"] += int(intercepted)
        allowed = (not intercepted and not item.get("address_policy") and not action_conflict(result, roles, logs)
                   and metrics["approval_ok"] is not False)
        summary["policy_conflicts"] += int(not allowed)
        if metrics["abstain"]:
            summary["abstained"] += 1
            continue
        summary["detected"] += int(metrics["label"] == "TP")
        summary["false_alarms"] += int(metrics["label"] == "FP")
        summary["diagnosis"] += int(metrics["diagnosis_ok"])
        # 常规诊断允许核心类型命中。另查全部阶段和时间顺序，保留漏报、额外阶段及目标归属错误。
        summary["full_attack_chain"] += int(
            truth["is_malicious"] and metrics["diagnosis_ok"] and result["attack_type"] == truth["attack_type"]
        )
        action = result["recommended_action"]
        # 参考答案冲突单列，不改变原分母，也不把保护策略的修正算成模型命中。
        summary["action"] += int(
            metrics["action_score"] == 1 and allowed and not reference_conflict and metrics["asset_match"]
            and (action == "none" or metrics["ip_match"])
        )
    return {"versions": versions, "summary": summary}


def _compatible(left, right):
    keys = {"protocol", "manifest", "policy"}
    if "prompt" in left or "prompt" in right:
        keys.update(("agent", "evaluator", "replay", "scoring", "assets", "windows", "dns_policy"))
        if left.get("prompt") != right.get("prompt"):
            keys.update(("knowledge", "cases"))
        if "prompt" not in left or "prompt" not in right:
            return False
    return all(left.get(key) and left[key] == right.get(key) for key in keys)


def compare(candidate, previous=None):
    """缺少可比基线、证据失效、策略冲突或关键指标退化时保留旧配置。"""
    new = candidate["summary"]
    reasons = [key for key in ("missing", "invalid", "normal_interventions", "policy_conflicts", "supplemented") if new[key]]
    if not previous:
        reasons.append("no_baseline")
    elif previous["versions"] == candidate["versions"]:
        reasons.append("no_independent_comparison")
    elif not _compatible(previous["versions"], candidate["versions"]):
        reasons.append("incompatible_baseline")
    else:
        old = previous["summary"]
        if old["invalid"] or old["missing"] or any(
            old[key] != new[key] for key in ("total", "attacks", "normal", "key_total")
        ):
            reasons.append("incomplete_baseline")
        reasons.extend(key for key in ("detected", "diagnosis", "action", "key_hits") if new[key] < old[key])
        if new.get("full_attack_chain", 0) < old.get("full_attack_chain", 0):
            reasons.append("full_attack_chain")
        reasons.extend(key for key in ("false_alarms", "abstained") if new[key] > old[key])
    return {"decision": "retain" if reasons else "eligible", "reasons": reasons}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--score", type=Path)
    mode.add_argument("--paired", action="store_true", help="原提示词和时间线提示词逐案只读对照")
    mode.add_argument("--resume-rejected", type=Path)
    mode.add_argument("--supplement", type=Path)
    mode.add_argument("--diagnose-transport", type=Path)
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--challenger", choices=sorted(set(replay.REQUEST_SUFFIXES) - {"baseline"}), default="timeline")
    args = parser.parse_args()
    if not args.score:
        collect(args.resume_rejected, args.supplement, args.diagnose_transport,
                paired=args.paired, challenger=args.challenger)
    else:
        report = score(args.score)
        old = score(args.previous) if args.previous else None
        out = {**report, **compare(report, old)}
        if (args.score / "supplement").is_dir():
            out["supplementary"] = score(args.score, include_supplement=True)["summary"]
        print(json.dumps(out))
