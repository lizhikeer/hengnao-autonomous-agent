"""从只读检索端点核对清单中的卡号、类型和版本，导出可复查的发布记录。"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from time import sleep
from uuid import uuid4

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from src.knowledge.loader import SourceManifest  # noqa: E402
from src.knowledge.schema import CardValidator, normalize_card  # noqa: E402


def release_cards(root: Path) -> tuple[dict, dict]:
    """以选定版本的两份清单为准，拒绝文件被替换或同名卡重复出现。"""
    cards = {}
    checksums = {}
    validator = CardValidator()
    for folder in ("knowledge_cards", "case_memories"):
        path = root / "data" / folder / "manifest.json"
        manifest = SourceManifest(path, root)
        actual = {p.relative_to(root).as_posix() for p in path.parent.glob("*.json") if p != path}
        if actual != set(manifest.files):
            raise ValueError(f"{folder} 目录与清单文件不一致")
        checksums[folder] = hashlib.sha256(path.read_bytes()).hexdigest()
        for relative in sorted(manifest.files):
            for card in manifest.read(root / relative, "default"):
                validator.validate(
                    normalize_card(card, tenant_id="default", reviewed_by="release-check")
                )
                key = card["card_id"]
                if key in cards:
                    raise ValueError(f"卡号重复：{key}")
                cards[key] = card
    if not cards:
        raise ValueError("清单为空")
    return cards, checksums


def audit_evidence(root: Path, cards: dict) -> dict:
    """只读取开发集原始日志，核验文件校验值、ID、场景、时间与摘要哈希。"""
    dataset_path = root / "data/full_chain_logs/dataset_manifest.json"
    dataset = json.loads(dataset_path.read_text("utf-8"))
    development = set(dataset["splits"]["dev"])
    holdout = set(dataset["splits"]["holdout_test"])
    if development & holdout or not holdout:
        raise ValueError("数据划分缺少独立盲测集或场景重叠")
    entries = {item["case_id"]: item for item in dataset["cases"]}
    loaded = {}
    counts = {}
    for key, card in cards.items():
        if card["card_type"] == "security_knowledge":
            continue
        origins = set(card["origin"]["scenario_ids"])
        if not origins or not origins <= development:
            raise ValueError(f"{key} 的来源超出开发集")
        count = 0
        for ref in card["evidence_refs"]:
            if ref["ref_type"] != "log":
                continue
            relative, _, log_id = ref["locator"].partition("#")
            matches = [s for s in origins if entries[s]["log_file"] == relative]
            if len(matches) != 1 or log_id != ref["source_id"]:
                raise ValueError(f"{key} 证据文件或编号与声明不符")
            case = matches[0]
            if case not in loaded:
                path = (root / relative).resolve()
                if not path.is_relative_to((root / "data/full_chain_logs").resolve()):
                    raise ValueError(f"{key} 日志路径越界")
                data = path.read_bytes()
                if hashlib.sha256(data).hexdigest() != entries[case]["sha256_log"]:
                    raise ValueError(f"{key} 日志文件哈希不匹配")
                records = json.loads(data)
                loaded[case] = {row["log_id"]: row for row in records}
                if len(records) != len(loaded[case]):
                    raise ValueError(f"{case} 日志编号重复")
            row = loaded[case].get(log_id)
            if (
                not row
                or row["trace_id"] != case
                or (
                    datetime.fromisoformat(row["timestamp"])
                    != datetime.fromisoformat(ref["observed_at"])
                )
            ):
                raise ValueError(f"{key} 日志来源或时间错误：{log_id}")
            count += 1
        counts[key] = count
    return {
        "dataset_manifest_sha256": hashlib.sha256(dataset_path.read_bytes()).hexdigest(),
        "development_cases_used": len(loaded),
        "holdout_cases_excluded": len(holdout),
        "verified_log_references": sum(counts.values()),
        "references_by_card": counts,
    }


def read_tool(client: httpx.Client, tool: str, payload: dict) -> dict:
    """只读查询在公网连接中断时重试，HTTP 状态错误原样返回。"""
    for attempt in range(3):
        try:
            response = client.post(f"tools/{tool}", json=payload)
            response.raise_for_status()
            result = response.json()
            break
        except httpx.TransportError:
            if attempt == 2:
                raise
            sleep(attempt + 1)
    return result


def fetch(client: httpx.Client, payload: dict) -> list[dict]:
    """检索评测仅接受真实混合检索响应。"""
    result = read_tool(client, "search_knowledge", payload)
    meta = result["meta"]
    if (
        meta.get("data_source") != "hybrid_search"
        or meta.get("mock") is not False
        or meta.get("degraded")
    ):
        raise ValueError("端点没有返回真实混合检索结果")
    return result["items"]


def verify(url: str | None, root: Path) -> dict:
    cards, checksums = release_cards(root)
    report = {
        "checked_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "manifest_sha256": checksums,
        "expected_count": len(cards),
        "source_counts": dict(Counter(c["card_type"] for c in cards.values())),
        "evidence": audit_evidence(root, cards),
    }
    if not url:
        return report
    observed = {}
    # 使用独立的版本核验编号，与真实调查和评测场景隔离。
    params = {"case_id": f"RELEASE-{uuid4().hex}", "trace_id": "RELEASE-AUDIT", "limit": 20}
    with httpx.Client(base_url=url, timeout=30) as client:
        for key, card in sorted(cards.items()):
            if key in observed:
                continue
            items = fetch(
                client,
                {**params, "query": card["title"], "attack_category": card["attack_category"]},
            )
            for item in items:
                identity = (item["version"], item["card_type"])
                if observed.setdefault(item["card_id"], identity) != identity:
                    raise ValueError("核验期间出现版本变化，请在索引稳定后重试")
    expected = {key: (card["version"], card["card_type"]) for key, card in cards.items()}
    differences = {
        key: {"expected": expected.get(key), "observed": observed.get(key)}
        for key in sorted(set(expected) | set(observed))
        if expected.get(key) != observed.get(key)
    }
    return {
        **report,
        "endpoint": url.rstrip("/") + "/tools/search_knowledge",
        "observed_by_type": dict(Counter(kind for _, kind in observed.values())),
        "differences": differences,
        "observed": dict(sorted(observed.items())),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", help="另外逐类查询线上卡号、版本和类型")
    parser.add_argument("--source-root", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = verify(args.url, args.source_root.resolve())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(report["source_counts"], report.get("differences", {}))
    return int(bool(report.get("differences")))


if __name__ == "__main__":
    raise SystemExit(main())
