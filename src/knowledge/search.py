"""知识服务：受控入库、候选隔离、语义/BM25 召回、RRF 合并和原文恢复。"""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Iterator
from contextlib import nullcontext
from functools import lru_cache
from pathlib import Path
from threading import Lock
from typing import Any
from uuid import NAMESPACE_URL, uuid5
from weakref import WeakValueDictionary

from src.memory.knowledge_store import KnowledgeStore

from .categories import categories_for
from .config import KnowledgeConfig
from .embedding import QUERY_PREFIX, BGEEncoder, Encoder
from .loader import SourceManifest, scenario_key
from .qdrant_client import VectorStore
from .schema import CardValidator, canonical_hash, normalize_card, utc_now
from .text import expand_query, match_query, sections, terms


def reciprocal_rank_fusion(
    rankings: list[list[str]], weights: tuple[float, ...] | None = None
) -> list[tuple[str, float]]:
    """按名次融合，避免直接相加含义不同的余弦距离与 BM25 原始分数。"""
    scores: dict[str, float] = defaultdict(float)
    for ranking, weight in zip(rankings, weights or (1.0,) * len(rankings), strict=True):
        for rank, key in enumerate(dict.fromkeys(ranking), start=1):
            scores[key] += weight / (60 + rank)
    return sorted(scores.items(), key=lambda item: (-item[1], item[0]))


class KnowledgeService:
    """由后端为每个可信租户创建实例；写操作只给管理员脚本，不注册给普通 Agent。"""

    def __init__(
        self,
        config: KnowledgeConfig,
        *,
        encoder: Encoder | None = None,
        vectors: VectorStore | None = None,
    ) -> None:
        self.config = config
        self.store = KnowledgeStore(config.sqlite_path)
        self._vectors = vectors
        self.validator = CardValidator()
        self._encoder = encoder

    @property
    def vectors(self) -> VectorStore:
        # 暂存候选时只访问 SQLite，即使向量服务掉线也可送审。
        if self._vectors is None:
            self._vectors = VectorStore(self.config)
        return self._vectors

    @property
    def encoder(self) -> Encoder:
        # 校验、候选存储、集合初始化不需要加载模型，减少启动开销。
        if self._encoder is None:
            self._encoder = BGEEncoder(self.config.model_path)
        return self._encoder

    def ingest_files(
        self,
        paths: list[Path],
        *,
        manifest: SourceManifest,
        reviewed_by: str | None = None,
        preserve_approved: bool = False,
    ) -> list[dict[str, Any]]:
        return list(
            self.iter_ingest_files(
                paths,
                manifest=manifest,
                reviewed_by=reviewed_by,
                preserve_approved=preserve_approved,
            )
        )

    def iter_ingest_files(
        self,
        paths: list[Path],
        *,
        manifest: SourceManifest,
        reviewed_by: str | None = None,
        preserve_approved: bool = False,
    ) -> Iterator[dict[str, Any]]:
        """所有来源和卡片先预检；显式 reviewed_by 表示维护者批准此次导入。"""
        cards = []
        for path in paths:
            for raw in manifest.read(path, self.config.tenant_id):
                card = normalize_card(raw, tenant_id=self.config.tenant_id, reviewed_by=reviewed_by)
                self.validator.validate(card)
                cards.append(card)
        identities = {(card["tenant_id"], card["card_id"], card["version"]) for card in cards}
        if len(identities) != len(cards):
            raise ValueError("同一次导入包含重复卡片版本")
        # 版本冲突也在写入前检查，避免格式错误使整批只导入一半。
        unchanged = set()
        for card in cards:
            previous = self.store.get(card["tenant_id"], card["card_id"], card["version"])
            if previous and canonical_hash(previous) != canonical_hash(card):
                raise ValueError(f"{card['card_id']} 同版本内容冲突，请增加 version")
            if (
                previous
                and previous["review_status"] == "approved"
                and card["review_status"] != "approved"
            ):
                if preserve_approved:
                    unchanged.add((card["card_id"], card["version"]))
                    continue
                raise ValueError("已批准版本不能降回候选；请提交新版本")
        if any(card["review_status"] == "approved" for card in cards):
            self.vectors.initialize()
        for card in cards:
            if (card["card_id"], card["version"]) in unchanged:
                yield {
                    "card_id": card["card_id"],
                    "version": card["version"],
                    "status": "already_approved",
                    "points": 0,
                }
            else:
                yield self._ingest(card)

    def _ingest(self, card: dict[str, Any]) -> dict[str, Any]:
        duplicate = self.store.duplicate(card)
        if duplicate is not None:
            # 新文件的批准操作不改变另一编号的审核状态，重复内容交由管理员沿用已有条目。
            return {
                "card_id": card["card_id"],
                "status": "duplicate",
                "version": card["version"],
                "points": 0,
                "duplicate_of": duplicate["card_id"],
                "existing_review_status": duplicate["review_status"],
            }
        self.store.save(card)
        result = {
            "card_id": card["card_id"],
            "version": card["version"],
            "status": "pending",
            "points": 0,
        }
        if card["review_status"] != "approved":
            return result
        now = utc_now()
        not_yet_valid = card["valid_from"] > now
        if not_yet_valid or (card["valid_until"] is not None and card["valid_until"] <= now):
            return {
                **result,
                "status": "outside_validity",
                "reason": "not_yet_valid" if not_yet_valid else "expired",
                "valid_from": card["valid_from"],
                "valid_until": card["valid_until"],
            }
        profile = self.encoder.profile
        generation, job = self.store.begin_publish(card, profile)
        try:
            chunks = []
            for section_path, text in sections(card):
                for part in self.encoder.split(text):
                    number = len(chunks)
                    # JSON 序列化身份避免拼接字符串的分隔符碰撞。
                    identity = json.dumps(
                        [card["tenant_id"], card["card_id"], card["version"], profile, number]
                    )
                    chunks.append(
                        {
                            "point_id": str(uuid5(NAMESPACE_URL, identity)),
                            "chunk_index": number,
                            "collection_name": self.vectors.collection(card["card_type"]),
                            "section_path": section_path,
                            "text": part,
                            "search_text": " ".join(
                                terms(
                                    " ".join(
                                        [
                                            part,
                                            card["attack_category"],
                                            card.get("mitre_id") or "",
                                            card["source_reference"],
                                            *card.get("keywords", []),
                                        ]
                                    )
                                )
                            ),
                            "token_count": self.encoder.count_tokens(part),
                        }
                    )
            encoded = self.encoder.encode_documents([chunk["text"] for chunk in chunks])
            self.vectors.upsert(card, chunks, encoded, profile)
            self.store.publish(card, chunks, profile, generation, job)
        except Exception as exc:
            self.store.fail_job(job, exc)
            raise
        result.update(status="published", points=len(chunks))
        obsolete = self.store.obsolete_chunks(card, profile)
        try:
            for collection in {row["collection_name"] for row in obsolete}:
                ids = [row["point_id"] for row in obsolete if row["collection_name"] == collection]
                self.vectors.delete_points(ids, collection)
                self.store.remove_chunks(ids)
        except Exception as exc:
            # 发布已经成功；清理失败保留旧分块，重复导入时继续清理，不误报发布失败。
            result["cleanup_pending"] = type(exc).__name__
        return result

    def search(
        self,
        query: str,
        *,
        top_k: int = 5,
        filters: dict[str, Any] | None = None,
        baseline: bool = False,
    ) -> list[dict[str, Any]]:
        """最终返回前复查 SQLite 发布版本；旧 Qdrant 点不会越过审核、下架和租户边界。"""
        if not isinstance(query, str) or not 2 <= len(query.strip()) <= 500:
            raise ValueError("query 长度必须在 2~500 之间")
        if isinstance(top_k, bool) or not isinstance(top_k, int) or not 1 <= top_k <= 20:
            raise ValueError("top_k 必须为 1~20 的整数")
        if filters is not None and not isinstance(filters, dict):
            raise ValueError("filters 必须是对象")
        filters = filters or {}
        allowed = {
            "tenant_id",
            "attack_category",
            "log_sources",
            "exclude_investigation_id",
            "exclude_scenario_ids",
            "knowledge_only",
        }
        if set(filters) - allowed:
            raise ValueError("不支持的检索过滤参数")
        if filters.get("tenant_id", self.config.tenant_id) != self.config.tenant_id:
            raise ValueError("调用者不能扩大后台租户范围")
        category = filters.get("attack_category")
        if category is not None and not isinstance(category, str):
            raise ValueError("attack_category 必须是字符串")
        categories = categories_for(category)
        if filters.get("exclude_investigation_id") is not None and not isinstance(
            filters["exclude_investigation_id"], str
        ):
            raise ValueError("exclude_investigation_id 必须是字符串")
        for name in ("log_sources", "exclude_scenario_ids"):
            if name in filters and (
                not isinstance(filters[name], list)
                or any(not isinstance(value, str) for value in filters[name])
            ):
                raise ValueError(f"{name} 必须是字符串数组")
        knowledge_only = filters.get("knowledge_only", False)
        if not isinstance(knowledge_only, bool):
            raise ValueError("knowledge_only 必须为布尔值")
        self.vectors.initialize(knowledge_only=knowledge_only)
        if not baseline:
            # 原问题优先，靠近输入上限时不再追加术语，避免挤掉末尾的关键条件。
            expanded = expand_query(query, category=category)
            if (
                expanded != query
                and len(expanded) <= 500
                and self.encoder.count_tokens(QUERY_PREFIX + expanded)
                <= getattr(self.encoder, "max_tokens", 512)
            ):
                query = expanded
        vector, now, profile = self.encoder.encode_query(query), utc_now(), self.encoder.profile
        # 旧点清理可能滞后；有限扩大候选池，补足被最终复核排除的结果。
        depth = max(20, top_k * 2)
        while True:
            dense = self.vectors.search(
                vector,
                tenant_id=self.config.tenant_id,
                profile=profile,
                now=now,
                limit=depth,
                categories=categories,
                knowledge_only=knowledge_only,
            )
            lexical = self.store.keyword_search(
                match_query(query),
                tenant_id=self.config.tenant_id,
                profile=profile,
                now=now,
                limit=depth * 2,
                categories=categories,
                knowledge_only=knowledge_only,
            )
            dense_ids, lexical_ids, candidates = [], [], {}
            for hit in dense:
                key = str(hit.id)
                dense_ids.append(key)
                candidates[key] = hit.payload
            for hit in lexical:
                key = hit["point_id"]
                lexical_ids.append(key)
                candidates[key] = dict(hit)
            results = []
            seen = set()
            semantic = self.config.semantic_weight
            weights = (2 * semantic, 2 * (1 - semantic))
            ranked = reciprocal_rank_fusion([dense_ids, lexical_ids], weights)
            if not baseline:
                # 同一卡的规则与纠错段可能分别命中两路，按版本合并两票，并保留最佳段落。
                identities = {k: (p["card_id"], p["version"]) for k, p in candidates.items()}
                best = {}
                for key, _ in ranked:
                    best.setdefault(identities[key], key)
                ranked = reciprocal_rank_fusion(
                    [[best[identities[k]] for k in route] for route in (dense_ids, lexical_ids)],
                    weights,
                )
            for key, score in ranked:
                item = candidates[key]
                identity = (item["card_id"], item["version"])
                if identity in seen or not self.store.visible(
                    self.config.tenant_id, *identity, now
                ):
                    continue
                card = self.store.get(self.config.tenant_id, *identity)
                if card is None or not self._in_scope(card, filters):
                    continue
                seen.add(identity)
                # 原文恢复包括完整条件、步骤、来源与错误修订，避免返回 tokenizer 截断片段。
                results.append(
                    {
                        **card,
                        "score": min(score / (2 / 61), 1.0),
                        "rrf_score": score,
                        "matched_section": item["section_path"],
                    }
                )
                if len(results) == top_k and not category:
                    break
            if len(results) >= top_k or depth >= 200:
                if category and top_k >= 5 and not baseline:
                    # V2 已明确调查类别时，给该类别的审核案例保留最多一半名额。
                    # 先排除同案，再按原排名取案例，剩余名额仍按融合分补齐。
                    cases = [r for r in results if r["card_type"] != "security_knowledge"][
                        : top_k // 2
                    ]
                    reserved = {r["card_id"] for r in cases}
                    for hit in results:
                        if len(reserved) == top_k:
                            break
                        reserved.add(hit["card_id"])
                    return [r for r in results if r["card_id"] in reserved]
                return results[:top_k]
            depth = min(depth * 2, 200)

    @staticmethod
    def _in_scope(card: dict[str, Any], filters: dict[str, Any]) -> bool:
        if filters.get("knowledge_only") and (
            card["card_type"] != "security_knowledge" or card.get("dataset_split") != "knowledge"
        ):
            return False
        sources = set(card["applicable_log_sources"])
        requested = set(filters.get("log_sources", []))
        if sources and requested and not sources & requested:
            return False
        origin = card.get("origin", {})
        if (
            filters.get("exclude_investigation_id")
            and origin.get("investigation_id") == filters["exclude_investigation_id"]
        ):
            return False
        identities = [
            *origin.get("scenario_ids", []),
            origin.get("case_id"),
            origin.get("trace_id"),
            origin.get("investigation_id"),
        ]
        excluded = [
            *filters.get("exclude_scenario_ids", []),
            filters.get("exclude_investigation_id"),
        ]
        return not {scenario_key(s) for s in identities if s} & {
            scenario_key(s) for s in excluded if s
        }

    def withdraw(self, card_id: str, *, reviewed_by: str, reason: str) -> None:
        rows = self.store.withdraw(
            self.config.tenant_id, card_id, reviewed_by=reviewed_by, reason=reason
        )
        for collection in {row["collection_name"] for row in rows}:
            self.vectors.delete_points(
                [row["point_id"] for row in rows if row["collection_name"] == collection],
                collection,
            )

    def close(self) -> None:
        self.store.close()
        if self._vectors is not None:
            self._vectors.close()


_model_lock = Lock()
_directories = WeakValueDictionary()
_directory_lock = Lock()


def _local_access(path):
    """本地 Qdrant 独占存储目录。仅同一进程内使用同一目录的请求需要排队。"""
    if not path:
        return nullcontext()
    resolved = Path(path).resolve()
    with _directory_lock:
        # 请求在等待、读取和关闭客户端期间持有强引用，闲置目录无需永久保留。
        return _directories.setdefault(resolved, Lock())


class _QueryEncoder(BGEEncoder):
    """仅供并发查询共享，避免分词器在不同请求间同时修改截断和填充设置。"""

    def count_tokens(self, text: str) -> int:
        with _model_lock:
            return super().count_tokens(text)

    def encode_query(self, text: str) -> list[float]:
        with _model_lock:
            return super().encode_query(text)


@lru_cache(maxsize=1)
def _query_encoder(model_path: str, files: tuple) -> _QueryEncoder:
    # 缓存键包含权重与分词文件的版本。重新加载时仍由 BGEEncoder 校验文件内容和向量维度。
    return _QueryEncoder(model_path)


def _shared_encoder(model_path: str) -> _QueryEncoder:
    directory = Path(model_path)
    files = []
    for path in sorted(directory.rglob("*")):
        if path.suffix in {".json", ".txt", ".safetensors", ".bin"} and path.is_file():
            stat = path.stat()
            files.append((path, stat.st_size, stat.st_mtime_ns, stat.st_ino))
    # lru_cache 允许并发首次调用重复进入构造函数。锁必须覆盖缓存查找和整个权重加载。
    with _model_lock:
        return _query_encoder(model_path, tuple(files))


def hybrid_search(query: str, *, top_k: int = 5, filters: dict | None = None) -> list[dict]:
    """保留基础设施约定的函数签名，供接口负责人封装到 FastAPI/MCP。"""
    config = KnowledgeConfig.from_env()
    encoder = _shared_encoder(config.model_path)
    with _local_access(config.qdrant_path):
        # 每次请求都使用独立的 SQLite、Qdrant 客户端与租户条件，关闭后才释放本地目录。
        service = KnowledgeService(config, encoder=encoder)
        try:
            return service.search(query, top_k=top_k, filters=filters)
        finally:
            service.close()
