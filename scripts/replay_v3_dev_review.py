"""Pair V3 dev findings with the same real UTC logs. No LLM or approval calls."""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]
from ai_engine.results_schema import validate_results
from design.hengnao_workflows.platform_nodes import v3_code_evidence_review as review
from scripts.eval_runner import aggregate, score_case

with patch.dict(sys.modules, runtime=SimpleNamespace(Args=object)):
    from design.hengnao_workflows.platform_nodes import v3_code_response as response

FROZEN = ROOT / "data/agent_traces/v3/platform/2026-12-09/week5-final"


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write(path, data):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


def dev_cards():
    manifest = read(ROOT / "data/full_chain_logs/dataset_manifest.json")
    allowed = set(manifest["splits"]["dev"])
    cards = [c for c in manifest["cases"] if c["split"] == "dev"]
    if (allowed.intersection(manifest["splits"]["holdout_test"]) or len(cards) != len(allowed)
            or {c["case_id"] for c in cards} != allowed):
        raise ValueError("开发集划分不一致")
    return cards


def run_case(card, directory, client):
    cid = card["case_id"]
    original = read(FROZEN / f"{cid}.json")
    trace = read(FROZEN / f"{cid}.trace.json")
    seed = trace["input"]
    if (trace["split"] != "dev" or seed["case_id"] != cid or seed["trace_id"] != cid
            or "run_mode" in seed or seed.get("service_url") != review.BASE_URL):
        raise ValueError(f"{cid} 输入不属于只读开发集")
    logs = read(ROOT / card["log_file"])
    expected = {r["log_id"] for r in logs if r["trace_id"] == cid}
    calls = []

    def record(path, payload):
        if path not in {"/tools/query_logs", "/tools/get_context", "/tools/verify_results"}:
            raise ValueError(path)
        for attempt in range(2):
            reply = client.post(path, json=payload)
            if attempt == 0 and reply.status_code in {502, 503, 504}:
                calls.append({"path": path, "http_error": reply.status_code})
                continue
            reply.raise_for_status()
            value = reply.json()
            break
        if path == "/tools/query_logs":
            if (len(expected) != card["log_count"] or
                    {r["log_id"] for r in value["items"]} != expected):
                raise ValueError(f"{cid} 线上与开发集编号不一致")
        meta = value.get("meta", {})
        calls.append({"path": path, **{key: meta[key] for key in
                      ("data_source", "time_base", "total", "mock", "degraded") if key in meta},
                      **({"verified": value["verified"]} if "verified" in value else {})})
        return value

    args = SimpleNamespace(input=SimpleNamespace(seed=seed, triage=original))
    started = datetime.now(timezone.utc)
    with patch.object(review, "_post_json", record):
        result = review.handler(args)["result_key"]
    validate_results(result)
    prepared = response.handler(SimpleNamespace(input=SimpleNamespace(
        phase="prepare", seed=seed, triage=result)))["result_key"]
    resolved = response.handler(SimpleNamespace(input=SimpleNamespace(
        phase="resolve", staged=prepared)))["result_key"]
    receipt = resolved["receipt"]
    if (resolved["show_approval"] or receipt["executed"] or receipt["action_id"]
            or receipt["approval_id"] or receipt["status"] not in {"evaluation_only", "manual_review", "no_action"}):
        raise ValueError(f"{cid} 非只读回执")
    detail = dict(case_id=cid, split="dev", origin="frozen_triage_live_evidence_review",
                  input=seed, started_at_utc=started.isoformat(), ended_at_utc=datetime.now(timezone.utc).isoformat(),
                  calls=calls, changed_fields=[k for k in original if original[k] != result[k]], receipt=receipt)
    write(directory / f"{cid}.json", result)
    write(directory / f"{cid}.trace.json", detail)
    print(cid, result["attack_type"], receipt["status"], flush=True)


def score(directory, cards):
    # Truth is first opened here, after all read-only investigations finish.
    for label, folder in (("baseline", FROZEN), ("candidate", directory)):
        pairs = []
        for card in cards:
            cid = card["case_id"]
            original = read(ROOT / card["truth_file"])
            result = read(folder / f"{cid}.json")
            ids = {r["log_id"] for r in read(ROOT / card["log_file"]) if r["trace_id"] == cid}
            if result["case_id"] != cid or original["case_id"] != cid or not set(result["evidence_log_ids"]) <= ids:
                raise ValueError(cid)
            pairs.append((cid, score_case(original, result, ids)))
        summary = aggregate(pairs)
        # diagnosis_accuracy_strict in the shared scorer measures binary
        # classification. Count all four diagnostic fields separately.
        hits = sum(item["diagnosis_ok"] and not item["abstain"] for _, item in pairs)
        summary["four_field_hits"] = hits
        summary["four_field_accuracy_including_abstentions"] = hits / len(pairs)
        print(label, json.dumps(summary, ensure_ascii=False))
        for cid, item in pairs:
            if not item["diagnosis_ok"]:
                print(cid, item["label"], [k for k in ("ip_match", "asset_match", "type_hit") if not item[k]])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="New directory for replay or existing directory to score")
    parser.add_argument("--score-only", action="store_true")
    opts = parser.parse_args()
    development = dev_cards()
    if not opts.score_only:
        opts.output.mkdir(parents=True, exist_ok=False)
        with httpx.Client(base_url=review.BASE_URL, timeout=20, trust_env=False) as client:
            for card in development:
                run_case(card, opts.output, client)
    score(opts.output, development)
