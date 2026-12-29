"""程序化证据校验：Agent 引用的 log_id 必须由本次调查真实查询返回。

设计要点（对应 Issue #4 第 6 条要求）
------------------------------------
1. **拒绝伪造**：任何从未被 ``/tools/query_logs`` 返回过的 log_id 一律拒绝，
   模型无法凭空写出一个看起来合理的编号来"造证据"。
2. **拒绝跨任务引用**：以 ``case_id`` 查询得到的证据登记在该 case 私有桶中，
   另一个 case 提交处置时引用它会被判为 ``foreign`` 并拒绝。
3. 未携带 case_id 的查询只返回数据，不登记可供处置引用的证据。
4. **只登记、不判定**：本模块只回答"这个编号是不是本次调查查到的"，
   不做恶意/良性判断——那是模型与评测脚本的职责。
5. **无副作用**：登记表驻留内存，进程重启即清空；不写数据库、不发通知。

并发说明：恒脑云端可能并发调用多个工具，登记与校验都在锁内完成。
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Iterable

from operations.rate_evidence import RateEvent

#: 保留旧共享桶名称作为拒绝登记的保留值；无 case_id 的查询不登记证据。
UNSCOPED_BUCKET = "__unscoped__"


@dataclass(frozen=True)
class EvidenceRecord:
    """一条已登记证据的溯源信息（供审计与调试）。"""

    log_id: str
    case_id: str | None
    bucket: str
    registered_at: float
    query_params: dict[str, Any] = field(default_factory=dict)
    asset_id: str | None = None
    addresses: tuple[str, ...] = ()
    user: str | None = None
    capture_id: str | None = None
    rate_event: RateEvent | None = None
    stream: bool = False
    # None 为普通查询，True 为本案初始来源，False 为已绑定资产的其他上下文记录。
    scope_anchor: bool | None = None
    failure_tag: str | None = None
    # 仅从查询返回行标记 DNS 对端。保留原地址供查询溯源，但不能单凭解析流量对地址下发处置。
    dns_peer: str | None = None
    log_source: str | None = None
    replay_login_at: str | None = None
    login_action: str | None = None
    # 首次查回时绑定时间、服务和来源。后续同编号记录变化时，不再作为登录补查示例。
    login_fingerprint: bytes | None = None
    # 时间取自日志本身，不能从模型传来的 at_time 或查询窗口推断记录发生时间。
    observed_at: str | None = None


@dataclass
class EvidenceCheckResult:
    """一次证据校验的结果。"""

    ok: bool
    accepted: list[str] = field(default_factory=list)
    #: 从未被任何查询返回过的编号（伪造嫌疑）
    unknown: list[str] = field(default_factory=list)
    #: 属于其它 case 私有桶的编号（跨任务引用）
    foreign: list[str] = field(default_factory=list)


class EvidenceRegistry:
    """按 case 隔离的证据登记表。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # bucket -> log_id -> record
        self._buckets: dict[str, dict[str, EvidenceRecord]] = {}
        # 全局集合只用于区分“他案有记录”和“未登记”，接受证据始终以当前案件为准。
        self._registered_ids: set[str] = set()
        self._traces: dict[str, set[str]] = {}
        self._action_reviews: dict[str, tuple[str, str, bool]] = {}
        # 只记同案上次命中的卡片版本，不保存查询词、正文或向量。
        self._last_cards: dict[str, frozenset[tuple[str, int | None]]] = {}
        # 仅用于核对后续工具调用，不改动已登记的证据，也不向日志输出具体编号。
        self._login_hints: OrderedDict[tuple[str, str], float] = OrderedDict()
        self._login_errors: OrderedDict[str, float] = OrderedDict()

    # -- 写入 ---------------------------------------------------------------

    def register(
        self,
        log_ids: Iterable[str],
        *,
        trace_ids: Iterable[str | None] = (),
        case_id: str | None = None,
        query_params: dict[str, Any] | None = None,
        facts: dict[str, tuple[str | None, tuple[str, ...], str | None]] | None = None,
        captures: dict[str, str] | None = None,
        rate_events: dict[str, RateEvent] | None = None,
        stream_ids: set[str] | None = None,
        scope_anchors: set[str] | None = None,
        failure_tags: dict[str, str] | None = None,
        dns_peers: dict[str, str] | None = None,
        log_sources: dict[str, str] | None = None,
        replay_logins: dict[str, str] | None = None,
        login_actions: dict[str, str] | None = None,
        login_fingerprints: dict[str, bytes] | None = None,
        observed_times: dict[str, str] | None = None,
    ) -> int:
        """登记一次查询返回的证据编号，返回新登记条数。"""
        if not case_id or not case_id.strip() or case_id == UNSCOPED_BUCKET:
            return 0
        bucket = case_id
        params = dict(query_params or {})
        now = time.time()
        added = 0
        with self._lock:
            self._traces.setdefault(bucket.strip().casefold(), set()).update(
                value.strip() for value in trace_ids if value and value.strip()
            )
            store = self._buckets.setdefault(bucket, {})
            for log_id in log_ids:
                if not isinstance(log_id, str) or not log_id.strip():
                    continue
                if log_id in store:
                    continue
                asset_id, addresses, user = (facts or {}).get(log_id, (None, (), None))
                store[log_id] = EvidenceRecord(
                    log_id=log_id,
                    case_id=case_id,
                    bucket=bucket,
                    registered_at=now,
                    query_params=params,
                    asset_id=asset_id,
                    addresses=addresses,
                    user=user,
                    capture_id=(captures or {}).get(log_id),
                    rate_event=(rate_events or {}).get(log_id),
                    stream=bool(stream_ids and log_id in stream_ids),
                    scope_anchor=log_id in scope_anchors if scope_anchors is not None else None,
                    failure_tag=(failure_tags or {}).get(log_id),
                    dns_peer=(dns_peers or {}).get(log_id),
                    log_source=(log_sources or {}).get(log_id),
                    replay_login_at=(replay_logins or {}).get(log_id),
                    login_action=(login_actions or {}).get(log_id),
                    login_fingerprint=(login_fingerprints or {}).get(log_id),
                    observed_at=(observed_times or {}).get(log_id),
                )
                self._registered_ids.add(log_id)
                added += 1
        return added

    # -- 读取 ---------------------------------------------------------------

    def check(self, log_ids: Iterable[str], *, case_id: str) -> EvidenceCheckResult:
        """校验一组证据编号是否属于 ``case_id`` 本次调查。

        接受：本 case 私有桶中的编号。
        拒绝：从未登记过的编号（unknown）、其它 case 私有桶中的编号（foreign）。
        """
        bucket = case_id or UNSCOPED_BUCKET
        accepted: list[str] = []
        unknown: list[str] = []
        foreign: list[str] = []
        # 锁外消费调用方迭代器，锁内仅查提交的编号，不复制全部历史调查。
        requested = list(log_ids)
        with self._lock:
            own = self._buckets.get(bucket, {})
            for log_id in requested:
                if not isinstance(log_id, str) or not log_id.strip():
                    unknown.append(log_id)
                elif case_id and case_id != UNSCOPED_BUCKET and log_id in own:
                    accepted.append(log_id)
                elif log_id in self._registered_ids:
                    foreign.append(log_id)
                else:
                    unknown.append(log_id)
        return EvidenceCheckResult(
            ok=not unknown and not foreign,
            accepted=accepted,
            unknown=unknown,
            foreign=foreign,
        )

    def snapshot(self, *, case_id: str) -> list[EvidenceRecord]:
        """返回该 case 当前可引用的全部证据（仅本 case）。"""
        bucket = case_id or UNSCOPED_BUCKET
        with self._lock:
            records = list(self._buckets.get(bucket, {}).values())
        return sorted(records, key=lambda r: r.log_id)

    def known_log_ids(self, *, case_id: str) -> set[str]:
        with self._lock:
            return set(self._buckets.get(case_id or UNSCOPED_BUCKET, {}))

    def lookup(self, case_id: str, log_id: str) -> EvidenceRecord | None:
        """补查只读取本案首次登记的单条事实，避免复制、排序全部历史。"""
        with self._lock:
            return self._buckets.get(case_id, {}).get(log_id)

    def capture_anchor(self, case_id: str, log_id: str) -> EvidenceRecord | None:
        """抓包补查只接受本案从 ClickHouse 查到的网络证据，不能由调用者指定文件。"""
        with self._lock:
            anchor = self._buckets.get(case_id, {}).get(log_id)
            if (
                case_id.startswith("INV-STREAM-") and anchor and anchor.capture_id
                and anchor.asset_id and len(anchor.addresses) == 2
                and anchor.query_params.get("data_source") == "clickhouse"
            ):
                return anchor
        return None

    def trace_ids(self, case_id: str) -> set[str]:
        """返回本调查查询过的全部日志链，重复查询不会覆盖早先的关联。"""
        with self._lock:
            return self._traces.get(case_id.strip().casefold(), set()).copy()

    def compare_cards(self, case_id, cards):
        """并发请求按完成顺序比较。演练任务也须先在同案查回靶机日志。"""
        current = frozenset((card.card_id, card.version) for card in cards)
        with self._lock:
            bucket = self._buckets.get(case_id, {})
            trace = "PATROL-" + case_id.partition("-")[2] if case_id.startswith(("PATROL-", "CHECK-")) else None
            if not current or not any(
                r.scope_anchor is not None or (
                    trace and r.query_params.get("data_source") == "clickhouse"
                    and r.query_params.get("trace_id") == trace
                ) for r in bucket.values()
            ):
                return None
            previous = self._last_cards.get(case_id, frozenset())
            self._last_cards[case_id] = current
            return len(current - previous)

    def note_login_hint(self, case_id: str, log_id: str) -> None:
        """只保留最近的未使用提示。同一条记录被反复提示时，以最早一次为准。"""
        with self._lock:
            if log_id in self._buckets.get(case_id, {}):
                self._login_hints.setdefault((case_id, log_id), time.perf_counter())
                if len(self._login_hints) > 1024:
                    self._login_hints.popitem(last=False)

    def note_login_error(self, case_id: str) -> None:
        """仅对已登记的案件保留一次补查提示机会，不保存错误编号。"""
        with self._lock:
            if case_id in self._buckets:
                self._login_errors[case_id] = time.perf_counter()
                self._login_errors.move_to_end(case_id)
                if len(self._login_errors) > 1024:
                    self._login_errors.popitem(last=False)

    def consume_login_error(self, case_id: str, started: float) -> bool:
        """不把并行在途的查询当成重试，成功补查或已展示提示后即清除。"""
        with self._lock:
            if case_id not in self._login_errors or self._login_errors[case_id] >= started:
                return False
            del self._login_errors[case_id]
            return True

    def match_login_hint(self, case_id: str, log_id: str, started: float) -> bool:
        """只统计提示发出后才开始的同案、同编号成功查询。并行在途和后续重复查询不计入。"""
        with self._lock:
            key = (case_id, log_id)
            if key not in self._login_hints or self._login_hints[key] >= started:
                return False
            del self._login_hints[key]
            return True

    def action_review(self, case_id, fingerprint, proposal=None):
        """同案只保存一份处置修正前的枚举。二次核对整份结论的摘要，禁止把旧建议附给新结论。"""
        with self._lock:
            if case_id not in self._buckets:
                return None
            if proposal:
                self._action_reviews[case_id] = (fingerprint, *proposal)
            saved = self._action_reviews.get(case_id)
            if saved and saved[0] == fingerprint:
                return saved[1:]
        return None

    # -- 维护 ---------------------------------------------------------------

    def clear(self) -> None:
        """清空全部登记（仅供测试与本地调试）。"""
        with self._lock:
            self._buckets.clear()
            self._registered_ids.clear()
            self._traces.clear()
            self._action_reviews.clear()
            self._last_cards.clear()
            self._login_hints.clear()
            self._login_errors.clear()

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {bucket: len(store) for bucket, store in self._buckets.items()}


#: 进程内单例。FastAPI 与 MCP 服务共用同一份登记表。
registry = EvidenceRegistry()
