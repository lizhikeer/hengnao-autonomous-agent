"""在同一已发布索引上比较 RRF 权重，逐题检查前三条结果与同案隔离。"""

import argparse
import hashlib
import json
import os
import sys
from collections import Counter
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.ops.verify_knowledge_release import fetch, read_tool  # noqa: E402
from src.knowledge.config import KnowledgeConfig  # noqa: E402
from src.knowledge.loader import SourceManifest, scenario_key, scenario_references  # noqa: E402
from src.knowledge.search import KnowledgeService  # noqa: E402

# 开发回归题只描述观察现象。正例检索使用独立查询，在隔离检查中另行传入来源案件。
QUERIES = [
    ("SSH 登录在多个用户名上失败，之后有一条成功记录", "MEM-DEV-006"),
    ("缺少请求正文，内网机器定期联系相同目的地，随后传输变大", "MEM-DEV-008"),
    ("上传请求、脚本访问和服务器主动连接应怎样排列调查顺序", "MEM-DEV-002"),
    ("扫描告警对应已登记工单，如何核对目标与窗口", "MEM-DEV-009"),
    ("登录服务反复拒绝口令，如何核对 SSH 认证日志", "KB-BF-002"),
    ("数据库查询耗时随请求周期变化，如何排除正常慢查询", "KB-WSTG-015"),
    ("访问其他用户的订单，如何核实对象权限", "KB-WSTG-009"),
    ("DNS 心跳间隔规律，如何结合主机用途确认", "KB-WSTG-019"),
    ("Web 服务连接一直不释放且并发上涨", "KB-FUT-004"),
    ("Web 接口接收文件后如何核验文件是否被发布", "KB-FUT-001"),
]

V2_C2_QUERY = "内网主机向境外可疑地址持续外连、周期心跳与数据外传如何研判与处置"


def verify_endpoint(url: str) -> list[dict]:
    """按 V2 调用顺序核验部署，检查真实响应、错题正文和同案排除。"""

    with httpx.Client(base_url=url, timeout=60) as client:
        return check_cross_case(client)


def check_cross_case(client: httpx.Client) -> list[dict]:
    checks = []
    cases = SourceManifest(ROOT / "data/case_memories/manifest.json", ROOT)
    for scenario in ("CHAIN-CASE-08", "CHAIN-CASE-02"):
        case = f"RETRIEVAL-CHECK-{uuid4().hex}"
        log_result = read_tool(
            client,
            "query_logs",
            {
                "case_id": case,
                "trace_id": scenario,
                "time_start": "2026-10-01T00:00:00Z",
                "time_end": "2026-12-31T23:59:59Z",
                "limit": 1,
            },
        )
        cards = fetch(
            client,
            {
                "case_id": case,
                "query": V2_C2_QUERY,
                "attack_category": "C2_Exfiltration",
                "limit": 5,
            },
        )
        if log_result["meta"].get("mock") or not any(
            row.get("trace_id") == scenario for row in log_result["items"]
        ):
            raise ValueError(f"日志端未返回场景 {scenario}")
        target = next((c for c in cards if c["card_id"] == "MEM-DEV-002"), None)
        # 同一场景可以产生多张修订卡，场景号与卡片顺序号相互独立。
        own = {
            c["card_id"]
            for relative in cases.files
            for c in cases.read(ROOT / relative, "default")
            if scenario in c["origin"]["scenario_ids"]
        }
        if not cards or any(c["card_id"] in own for c in cards):
            raise ValueError(f"{scenario} 返回同案案例")
        if scenario.endswith("08") and not (
            target
            and target.get("corrected_steps")
            and target.get("error_revision_note")
            and any(c["card_type"] == "security_knowledge" for c in cards)
        ):
            raise ValueError("V2 跨阶段检索缺少知识卡或已审核纠错指引")
        ids = [c["card_id"] for c in cards]
        checks.append({"scenario": scenario, "backend": "hybrid_search", "top5": ids})
        print(f"{scenario} hybrid_search Top-5: {ids}")
    return checks


def export(report: dict, path: Path | None) -> None:
    """只在全部核验通过后写入结果。报告保留卡号和排名，省略原始调查内容。"""
    if path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def score_queries(queries: list, search) -> dict:
    """按独立检索题比较前三名。来源场景只在后续隔离复测时作为排除条件。"""
    rows = []
    for question, expected, filters, _ in queries:
        ids = [item["card_id"] for item in search(question, filters)][:3]
        rows.append({"query": question, "expected": expected, "top3": ids, "hit": expected in ids})
    return {"hits": sum(r["hit"] for r in rows), "queries": len(rows), "rows": rows}


def score_endpoint(url: str, queries: list) -> dict:
    # 独立检索题不绑定原调查，避免原调查的同案过滤与目标卡命中判分冲突。
    params = {"case_id": f"KB-DEV-{uuid4().hex}", "trace_id": "RETRIEVAL-DEV", "limit": 3}
    with httpx.Client(base_url=url, timeout=30) as client:

        def search(question, filters):
            return fetch(client, {**params, **filters, "query": question})

        return score_queries(queries, search)


def check_holdout(active: dict[str, int], blocked: set[str]) -> dict:
    """在已核验索引上回放原始日志。仅统计查询与返回卡片，不向调查器传入答案。"""
    if (
        os.getenv("SECLOG_DATA_SOURCE") != "dataset_replay"
        or os.getenv("SECLOG_SEARCH_MODE") != "auto"
    ):
        raise ValueError("独立回放要求 SECLOG_DATA_SOURCE=dataset_replay、SECLOG_SEARCH_MODE=auto")
    folder = ROOT / "data/full_chain_logs"
    if Path(os.getenv("SECLOG_DATASET_DIR", folder)).resolve() != folder.resolve():
        raise ValueError("请使用仓库中的已核验日志目录")
    sys.path.insert(0, str(ROOT / "src"))
    from ai_engine.investigation import InvestigationSession

    manifest = json.loads((folder / "dataset_manifest.json").read_text("utf-8"))
    cases = set(manifest["splits"]["holdout_test"])
    if not cases or cases.intersection(manifest["splits"]["dev"]):
        raise ValueError("盲测划分为空或与开发集重叠")
    entries = {entry["case_id"]: entry for entry in manifest["cases"]}
    calls = items = 0
    for case in sorted(cases):
        entry = entries[case]
        data = (ROOT / entry["log_file"]).read_bytes()
        if hashlib.sha256(data).hexdigest() != entry["sha256_log"]:
            raise ValueError(f"{case} 日志哈希与数据集清单不一致")
        session = InvestigationSession(case_id=case, seed_trace_id=case)
        session.run()
        if not session.logs or not any(row["trace_id"] == case for row in session.logs):
            raise ValueError(f"{case} 未取得本场景日志")
        previous = calls
        for call, result in zip(session.calls, session.results, strict=True):
            if call.tool != "search_knowledge":
                continue
            meta = result.get("meta", {})
            if meta.get("retrieval_mode") != "hybrid" or not result.get("items"):
                raise ValueError(f"{case} 未取得真实混合检索结果")
            calls += 1
            for card in result["items"]:
                key = card["card_id"]
                if (
                    key not in active
                    or active[key] != card["version"]
                    or scenario_references(card) & blocked
                ):
                    raise ValueError(f"{case} 返回未核验版本或盲测引用：{key}")
                items += 1
        if calls == previous:
            raise ValueError(f"{case} 缺少知识检索调用")
    return {"cases": len(cases), "calls": calls, "items": items, "violations": 0}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", help="验证已部署的 REST 服务，例如 https://host:port")
    parser.add_argument("--output", type=Path, help="导出逐题排名及隔离核验记录")
    parser.add_argument(
        "--check-holdout", action="store_true", help="额外执行独立日志回放和返回内容检查"
    )
    parser.add_argument(
        "--extra-queries",
        type=Path,
        action="append",
        default=[],
        help="追加开发评测题 JSON，含 query、expected，可附 attack_category 和 scenario_id",
    )
    args = parser.parse_args()
    queries = [(query, expected, {}, None) for query, expected in QUERIES]
    for path in args.extra_queries:
        for item in json.loads(path.read_text("utf-8")):
            category = item.get("attack_category")
            filters = {"attack_category": category} if category else {}
            queries.append((item["query"], item["expected"], filters, item.get("scenario_id")))
    blocked = SourceManifest(ROOT / "data/case_memories/manifest.json", ROOT).excluded_scenarios
    if any(
        (scenario and scenario_key(scenario) in blocked)
        or scenario_references({"query": question}) & blocked
        for question, _, _, scenario in queries
    ):
        raise ValueError("独立盲测场景禁止用于开发检索调参")
    if args.url:
        if args.check_holdout:
            parser.error("独立回放只在本地冻结索引上执行")
        remote = {"endpoint": args.url, "checks": verify_endpoint(args.url)}
        if args.extra_queries:
            remote["development"] = score_endpoint(args.url, queries)
            print(f"公网 Top-3：{remote['development']['hits']}/{len(queries)}")
        remote["checked_at"] = datetime.now(UTC).isoformat(timespec="seconds")
        export(remote, args.output)
        return
    config = KnowledgeConfig.from_env()
    service = KnowledgeService(config)
    try:
        active = service.store.db.execute(
            "SELECT card_id, version, card_type, origin_json FROM kb_searchable_versions WHERE tenant_id=?",
            (config.tenant_id,),
        ).fetchall()
        ids = {row["card_id"] for row in active}
        missing = {expected for _, expected, _, _ in queries} - ids
        if missing:
            raise ValueError(f"测试库缺少已发布的目标卡：{sorted(missing)}")
        origins = {}
        report = {
            "index_profile": service.encoder.profile,
            "cards": dict(Counter(row["card_type"] for row in active)),
            "comparisons": [],
            "isolation": {
                "excluded_scenarios": len(blocked),
                "active_cards_checked": len(active),
                "same_case_checks": 0,
                "returned_cards_checked": 0,
            },
        }
        for row in active:
            origin = json.loads(row["origin_json"] or "{}")
            origins[row["card_id"]] = origin
            identifiers = [origin.get("case_id"), *origin.get("scenario_ids", [])]
            if {scenario_key(s) for s in identifiers if s} & blocked:
                raise ValueError(f"发现已发布的盲测来源：{row['card_id']}")
            card = service.store.get(config.tenant_id, row["card_id"], row["version"])
            if not card or scenario_references(card) & blocked:
                raise ValueError(f"发现已发布的盲测引用：{row['card_id']}")
        for weight, grouped in [(0.5, False), (config.semantic_weight, True)]:
            service.config = replace(config, semantic_weight=weight)

            def search(question, filters, baseline=not grouped):
                return service.search(question, top_k=3, filters=filters, baseline=baseline)

            comparison = {
                "mode": "weighted_card" if grouped else "equal_chunk",
                "semantic_weight": weight,
                **score_queries(queries, search),
            }
            report["comparisons"].append(comparison)
            print(json.dumps(comparison, ensure_ascii=False))
        for question, expected, filters, scenario in queries:
            excluded = set(origins[expected].get("scenario_ids", []))
            if scenario:
                excluded.add(scenario)
            for current in sorted(excluded):
                hits = service.search(
                    question, top_k=20, filters={**filters, "exclude_scenario_ids": [current]}
                )
                report["isolation"]["same_case_checks"] += 1
                report["isolation"]["returned_cards_checked"] += len(hits)
                for hit in hits:
                    source = hit.get("origin", {})
                    identifiers = [source.get("case_id"), *source.get("scenario_ids", [])]
                    if {scenario_key(s) for s in identifiers if s} & (
                        blocked | {scenario_key(current)}
                    ):
                        raise ValueError(f"检索泄漏：{hit['card_id']}")
        # 使用 V2 实际请求的类别、自然语言问题和 limit。检查跨案召回与同案排除。
        question = V2_C2_QUERY
        for trace, allowed in [("CHAIN-CASE-08", True), ("CHAIN-CASE-02", False)]:
            hits = service.search(
                question,
                top_k=5,
                filters={
                    "attack_category": "C2_Exfiltration",
                    "exclude_investigation_id": "V2-REPLAY",
                    "exclude_scenario_ids": [trace],
                },
            )
            result_ids = [card["card_id"] for card in hits]
            if ("MEM-DEV-002" in result_ids) != allowed:
                raise ValueError(f"V2 跨阶段检索或同案隔离失败：{trace} {result_ids}")
            print(f"V2 {trace} Top-5: {result_ids}")
        report["isolation"]["violations"] = 0
    finally:
        service.close()
    # Qdrant Local 同一目录只允许一个客户端持锁，先关闭评分服务再走正常工具入口。
    if args.check_holdout:
        versions = {row["card_id"]: row["version"] for row in active}
        report["holdout_replay"] = check_holdout(versions, blocked)
    export(report, args.output)
    print("同案及盲测来源检查通过")


if __name__ == "__main__":
    main()
