"""多轮自主调查会话骨架（Week 1）。

它解决的是"Agent 到底怎么决定下一步查什么"这个问题：
**不是把工具固定串行跑一遍**，而是每拿到一次工具返回就重新判断，
例如——
* 查日志零结果 → 换更宽的检索条件重试，而不是立刻宣布"没有攻击"；
* 查到认证爆破 → 去查账号基线与资产重要性，判断是广域扫描还是定向打点；
* 查到利用阶段 → 去检索处置知识卡，而不是凭模型记忆给建议；
* 出现外连行为或证据链成型 → 提交处置（高危动作只登记待审批）；
* 连续两轮没有新证据 / 达到轮次上限 → 收束，且结论必须标"证据不足"而不是"安全"。

在恒脑平台上，这套判断逻辑由【模型节点】承担（模型自主决定调用哪个工具）；
本模块是同一套判断的可执行参照实现，用途有三：
1. 本地可复现地验证"决策依赖返回结果"这一性质（见 tests/test_investigation.py）；
2. 给【模型节点】的系统提示词提供决策清单（见 design/hengnao_workflows/week1_workflow_design.md）；
3. 将来若改用【自规划节点】+ MCP，可直接作为规划器骨架。

注意：本模块**不做**任何真实网络/数据库调用，默认执行器走的是 Mock 工具服务。
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
import os
import sys
from dataclasses import dataclass, field
from typing import Any, Callable, Optional
from urllib.parse import unquote_plus

# 允许以 `python src/ai_engine/investigation.py` 单独运行
_SRC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from ai_engine import attack_types, behavior_rules  # noqa: E402
from ai_engine.redaction import redact_text  # noqa: E402
from ai_engine.results_schema import AgentResults, build_insufficient_evidence  # noqa: E402
from web_signals import (
    SQLI_PATTERN,
    XSS_PATTERN,
    audit_fact,
    blocked_object_attempts,
    confirmed_types,
    object_evidence,
    path_revisits,
    probe_subject,
    probe_windows,
    same_web_client,
    upload_pairs,
    web_probe_context,
)

#: 内部/保留地址段，不当作攻击源
_PRIVATE_PREFIXES = ("10.", "127.", "192.168.", "169.254.")
_PRIVATE_172 = tuple(f"172.{i}." for i in range(16, 32))

MAX_ROUNDS_DEFAULT = 8

#: 需要维护窗口佐证的账号类型：运维/服务账号在受管资产上的操作必须有窗口依据。
#: 普通业务账号（application_admin 等）不在此列，避免给正常访问强加运维约束。
WINDOW_REQUIRED_ACCOUNT_TYPES = {"legit_operator", "service"}
MAX_EMPTY_STREAK = 2  # 连续两轮零新增证据即收束
VULNERABILITY_SCANNER_MARKERS = (
    "acunetix", "nuclei/", "nikto", "dirsearch", "masscan", "nmap", "nessus",
    "openvas", "burp", "owasp zap", "qualys", "arachni", "w3af",
)


def _ip_matches_scope(address: str, scopes: list[str]) -> bool:
    """按 IP 或 CIDR 检查来源地址；无效配置项不匹配。"""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    for scope in scopes:
        try:
            if ip in ipaddress.ip_network(scope, strict=False):
                return True
        except ValueError:
            continue
    return False


#: 知识卡调查步骤里出现的日志源说法 → 契约 log_source。
#: 用于把 ``investigation_steps`` 变成**可执行的补查动作**，而不是只做展示。
_LOG_SOURCE_HINTS: dict[str, tuple[str, ...]] = {
    "nginx_access": ("nginx", "web 访问", "web访问", "访问日志", "request_uri"),
    "auth_log": ("auth", "认证日志", "认证事件", "登录日志", "失败登录"),
    "zeek_conn": ("zeek_conn", "连接记录", "连接日志", "网络连接", "外连"),
    "zeek_http": ("zeek_http", "http 请求", "http请求", "请求方法", "响应状态"),
    "zeek_dns": ("zeek_dns", "dns"),
}

#: 错题卡 ``error_revision_note`` → 复查项。关键词命中即执行对应复查，
#: 复查结果写进轨迹（哪张卡、因为哪句话、改了什么判断）。
#: 这里只做"路由"，具体判断仍由日志事实决定，避免把提示词当结论。
_REVISION_RULES: tuple[tuple[tuple[str, ...], str, str], ...] = (
    (
        ("输错", "失败次数", "请求频率", "后续登录"),
        "login_retry_pattern",
        "按错题提示复查：失败次数/间隔节奏/后续是否登录成功，避免仅凭失败次数定性",
    ),
    (
        ("周期", "单一目的", "连接频率", "payload"),
        "outbound_needs_corroboration",
        "按错题提示复查：外连须由目的地址、周期性、连接模式共同支撑，不以端口或流量单独定性",
    ),
    (
        ("账户数量", "多账号", "撞库", "多个账户"),
        "multi_account_bruteforce",
        "按错题提示复查：多账号连续失败同样可能是爆破，需结合来源与成功登录判断",
    ),
    (
        ("正常业务", "备份", "合法", "白名单"),
        "benign_context_check",
        "按错题提示复查：先排除备份/合法运维/授权扫描等正常业务，再定性",
    ),
)


@dataclass
class ToolCall:
    """一次待执行的工具调用，``why`` 记录决策理由（可解释性）。

    ``triggered_by`` 记录"这次调用是谁要求的"：知识卡的哪一步、或哪条错题提示。
    轨迹据此回答"哪张卡触发了哪次补查"，而不是事后推测。
    """

    tool: str
    args: dict[str, Any]
    why: str
    triggered_by: Optional[dict[str, Any]] = None


@dataclass
class InvestigationSession:
    """一次调查会话的状态机。"""

    case_id: str
    seed_src_ip: Optional[str] = None
    seed_trace_id: Optional[str] = None
    seed_asset_id: Optional[str] = None
    max_rounds: int = MAX_ROUNDS_DEFAULT
    tools: Optional[dict[str, Callable[[dict[str, Any]], dict[str, Any]]]] = None

    # -- 运行期状态 --
    round: int = 0
    calls: list[ToolCall] = field(default_factory=list)
    results: list[dict[str, Any]] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    logs: list[dict[str, Any]] = field(default_factory=list)
    empty_streak: int = 0
    no_new_evidence_streak: int = 0
    seen: dict[str, bool] = field(default_factory=dict)  # 已执行过的工具/查询形态
    findings: dict[str, Any] = field(default_factory=dict)
    #: 已按 log_source 补查过的来源（知识卡驱动补查时避免重复）
    queried_sources: set[str] = field(default_factory=set)
    #: 知识检索状态：not_called / ok / zero_hit / failed / degraded
    retrieval_state: str = "not_called"
    #: 检索流程：降级模式、后端、原因（区分"失败"与"降级"）
    retrieval_meta: dict[str, Any] = field(default_factory=dict)
    #: 已执行的知识卡补查（供轨迹展示"哪张卡触发了哪次补查"）
    card_triggered_queries: list[dict[str, Any]] = field(default_factory=list)
    #: 错题卡复查记录
    revision_checks: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.seen.setdefault("query_logs", False)
        self.seen.setdefault("query_logs_broadened", False)
        self.seen.setdefault("get_context", False)
        self.seen.setdefault("search_knowledge", False)
        self.seen.setdefault("request_response", False)

    # ------------------------------------------------------------------
    # 决策
    # ------------------------------------------------------------------

    def decide(self) -> Optional[ToolCall]:
        """返回下一步该做什么；返回 ``None`` 表示调查应当收束。"""
        if self.round >= self.max_rounds:
            return None
        if self.no_new_evidence_streak >= MAX_EMPTY_STREAK:
            return None

        # 1) 还没查过日志：先取全链路日志
        if not self.seen["query_logs"]:
            if self.seed_trace_id:
                # 仅对明确指定的追踪编号回溯一天，避免长调查的前半段落在默认一小时之外。
                args = {"case_id": self.case_id, "trace_id": self.seed_trace_id, "time_window": "24h", "limit": 200}
                why = "以线索 trace_id 拉取同一攻击故事链的全阶段日志"
            elif self.seed_src_ip:
                args = {"case_id": self.case_id, "src_ip": self.seed_src_ip, "time_window": "1h", "limit": 50}
                why = "以可疑源 IP 拉取近 1 小时关联日志"
            elif self.seed_asset_id:
                args = {"case_id": self.case_id, "dest_ip": self.seed_asset_id, "limit": 50}
                why = "缺少源侧线索，先从受害资产侧反查日志"
            else:
                return None  # 连线索都没有，交人工提供
            return ToolCall("query_logs", args, why)

        # 2) 上一轮零结果：放宽条件重试一次（不要立刻判"无攻击"）
        if self.empty_streak == 1 and not self.seen["query_logs_broadened"]:
            if self.seed_trace_id:
                return None  # 精确场景不存在，不能转为全库扫描
            args = {"case_id": self.case_id, "limit": 100}
            if self.seed_src_ip:
                args["src_ip"] = self.seed_src_ip
                args["time_window"] = "24h"
            elif self.seed_asset_id:
                args["dest_ip"] = self.seed_asset_id
                args["time_window"] = "24h"
            else:
                args["log_source"] = "nginx_access"
            return ToolCall(
                "query_logs",
                args,
                "上一轮零结果，把时间窗放宽到 24h 再查一次：零结果既可能是没有攻击，也可能是线索时间窗不对",
            )

        # 3) 有日志但还没有账号/资产上下文：判断"广域扫描"还是"定向打点"必须靠基线
        if not self.seen["get_context"] and (self.seed_asset_id or self._first_user() or self._first_asset()):
            args: dict[str, Any] = {}
            if self._first_user():
                args["user"] = self._first_user()
            if self.seed_asset_id or self._first_asset():
                args["asset_id"] = self.seed_asset_id or self._first_asset()
            # 带上被调查行为的时间，服务端才能判断是否落在维护窗口内
            focus = self._focus_time()
            if focus:
                args["at_time"] = focus
            if args:
                return ToolCall(
                    "get_context",
                    args,
                    "已见到认证/账号相关行为，需用行为基线与资产重要性区分定向打点与正常运维",
                )

        # 4) 结论前必须取知识依据：有可疑迹象、或已经查过账号/资产上下文时都要检索一次
        if not self.seen["search_knowledge"] and (self._suspicion() or self.seen["get_context"]):
            kind = self._leading_kind()
            args: dict[str, Any] = {
                "query": self._knowledge_query(kind),
                "limit": 5,
                # 带上当前 case_id：检索端据此排除同案案例，避免把答案带进调查
                "case_id": self.case_id,
            }
            category = attack_types.knowledge_category(kind) if kind else None
            if category:
                args["attack_category"] = category
            return ToolCall(
                "search_knowledge",
                args,
                "已出现可疑行为，先取安全知识卡与已确认案例：用卡里的调查步骤决定补查哪个日志源，"
                "用错题修订提示复查易误判点",
            )

        # 5) 按知识卡的 investigation_steps 定向补查尚未核对的日志源
        supplement = self._card_driven_query()
        if supplement is not None:
            return supplement

        # 调查只生成建议；处置申请由人工审批后的独立步骤调用。
        return None  # 收束

    # ------------------------------------------------------------------
    # 决策辅助
    # ------------------------------------------------------------------

    def _suspicion(self) -> bool:
        """是否已有"值得查知识"的迹象。

        只看日志事实（强特征、认证失败、对外连接、异常状态码），
        不看结论——此时还没到下结论的时候。
        """
        facts = self._behavior_facts()
        if facts["has_attack"] or facts["impact"]:
            return True
        if facts["auth"].failure_logs:
            return True
        if any(group.signals.get("connections", 0) >= 2 for group in facts["outbound"]):
            return True
        return any(int(log.get("status_code") or 0) >= 400 for log in self.logs)

    def _leading_kind(self) -> Optional[str]:
        """当前最值得检索的攻击类别（用于收窄知识卡范围）。"""
        facts = self._behavior_facts()
        codes = set(facts.get("kinds") or [])
        for code in reversed(self._TYPE_ORDER):
            if code in codes:
                return code
        if facts["auth"].failure_logs:
            return "Brute_Force"
        if any(group.corroborated for group in facts["outbound"]):
            return "C2_Exfiltration"
        if facts.get("authorized_scans"):
            return "Scan"
        # 只有登录入口请求时，查认证知识核实失败与成功次数；这是查询方向，不作为爆破证据。
        if any(
            row.get("action_or_method") == "POST"
            and "login" in str(row.get("uri_or_target") or "").lower().split("?", 1)[0].split("/")[-1]
            for row in self.logs
        ):
            return "Brute_Force"
        return None

    def _card_driven_query(self) -> Optional[ToolCall]:
        """把知识卡的调查步骤翻译成一次定向补查。

        每张卡都会声明 ``applicable_log_sources`` 并在 ``investigation_steps`` 里说清
        "去哪个日志源看什么"。本方法按卡得分顺序找第一条"尚未定向查过"的日志源，
        发出的查询把 ``triggered_by`` 写成卡片编号与步骤序号，轨迹据此可追溯。
        预算最多 2 次，避免把轮次耗在重复查询上。
        """
        if len(self.card_triggered_queries) >= 2:
            return None
        for card in self.findings.get("knowledge") or []:
            steps = card.get("investigation_steps") or []
            declared = [str(item) for item in (card.get("applicable_log_sources") or [])]
            for index, step in enumerate(steps):
                text = str(step)
                for source, hints in _LOG_SOURCE_HINTS.items():
                    if source in self.queried_sources:
                        continue
                    if not any(hint.lower() in text.lower() for hint in hints):
                        continue
                    args: dict[str, Any] = {
                        "case_id": self.case_id,
                        "log_source": source,
                        "limit": 50,
                    }
                    if self.seed_trace_id:
                        args["trace_id"] = self.seed_trace_id
                        args["time_window"] = "2h"
                    elif self.seed_src_ip:
                        args["src_ip"] = self.seed_src_ip
                        args["time_window"] = "24h"
                    elif self.seed_asset_id:
                        args["dest_ip"] = self.seed_asset_id
                        args["time_window"] = "24h"
                    why = (
                        f"知识卡 {card.get('card_id')} 调查步骤 {index + 1}「{text[:60]}」"
                        f"要求补查 {source}；定向复核比首轮 trace 级查询更细，"
                        "可暴露被截断或缺失的日志源"
                    )
                    return ToolCall(
                        "query_logs",
                        args,
                        why,
                        triggered_by={
                            "card_id": card.get("card_id"),
                            "card_type": card.get("card_type"),
                            "step_index": index + 1,
                            "step": text,
                            "declared_log_sources": declared,
                            "log_source": source,
                        },
                    )
        return None

    # ------------------------------------------------------------------
    # 观察（工具返回 → 状态更新）
    # ------------------------------------------------------------------

    def observe(self, call: ToolCall, result: dict[str, Any]) -> None:
        """记录一次工具返回并更新会话状态。"""
        if call.tool == "query_logs" and result.get("items"):
            # 直接从文件回放时也先隔离评分标签，原始记录仍可单独用于评分。
            result = {**result, "items": [
                {key: value for key, value in item.items() if key != "attack_stage_hint"}
                for item in result["items"]
            ]}
        self.round += 1
        self.calls.append(call)
        self.results.append(result)
        self.seen[call.tool] = True
        if call.tool == "query_logs" and call.args.get("time_window") == "24h":
            self.seen["query_logs_broadened"] = True

        new_evidence = 0
        if call.tool == "query_logs":
            items = result.get("items") or []
            if not items:
                self.empty_streak += 1
            else:
                self.empty_streak = 0
            for item in items:
                log_id = item.get("log_id")
                if log_id and log_id not in self.evidence_ids:
                    self.evidence_ids.append(log_id)
                    # 同一场景会被多次查询（首轮 trace 级 + 知识卡驱动的定向补查），
                    # 重复条目会让"失败次数/连接次数"这类计数翻倍，必须按 log_id 去重
                    self.logs.append(item)
                    new_evidence += 1
            source = str(call.args.get("log_source") or "all")
            if source != "all":
                self.queried_sources.add(source)
            if call.triggered_by:
                # 记录"哪张卡的第几步触发了这次补查"，并如实标注是否补到新日志
                self.card_triggered_queries.append(
                    {
                        "round": self.round,
                        **call.triggered_by,
                        "returned_total": len(items),
                        "new_log_ids": new_evidence,
                        "status": "ok" if items else "empty",
                    }
                )
                self.findings["card_triggered_queries"] = self.card_triggered_queries
        elif call.tool == "get_context":
            self.findings["context"] = {
                "user_profile": result.get("user_profile"),
                "asset_context": result.get("asset_context"),
                "total": (result.get("meta") or {}).get("total", 0),
            }
        elif call.tool == "search_knowledge":
            self.findings["knowledge_status"] = result
            self.findings["knowledge"] = result.get("items") or []
            self._record_retrieval_state(result)
        elif call.tool == "request_response":
            self.findings["response"] = result

        if call.tool == "query_logs":
            self.no_new_evidence_streak = self.no_new_evidence_streak + 1 if new_evidence == 0 else 0

    def _record_retrieval_state(self, result: dict[str, Any]) -> None:
        """把检索结果分成四态：成功 / 零命中 / 降级 / 失败。

        这三类必须分开，否则"检索挂了"会被读成"知识库没有这条知识"，
        进而把无依据的结论当成有依据。
        """
        items = result.get("items") or []
        meta = result.get("meta") or {}
        degraded = bool(meta.get("degraded"))
        if result.get("code"):
            state = "failed"
        elif degraded:
            state = "degraded" if items else "degraded_zero_hit"
        elif not items:
            state = "zero_hit"
        else:
            state = "ok"
        self.retrieval_state = state
        self.retrieval_meta = {
            "state": state,
            "retrieval_mode": meta.get("retrieval_mode"),
            "backend": meta.get("dataset"),
            "degraded": degraded,
            "hits": len(items),
            "error_code": result.get("code"),
            "error_message": redact_text(str(result.get("message") or "")) if result.get("code") else None,
            "notes": meta.get("notes") or [],
        }
        self.findings["retrieval"] = self.retrieval_meta

    # ------------------------------------------------------------------
    # 执行（默认走 Mock 工具服务）
    # ------------------------------------------------------------------

    def _execute(self, call: ToolCall) -> dict[str, Any]:
        executor = self.tools or default_tools()
        fn = executor.get(call.tool)
        if fn is None:
            raise KeyError(f"未注册的工具：{call.tool}")
        return fn(call.args)

    def run(self) -> AgentResults:
        """按决策循环执行直到收束，返回结构化结论。"""
        while True:
            call = self.decide()
            if call is None:
                break
            self.observe(call, self._execute(call))
        return self.build_results()

    # ------------------------------------------------------------------
    # 结论
    # ------------------------------------------------------------------

    # ------------------------------------------------------------------
    # 行为事实（与人工标签无关）
    # ------------------------------------------------------------------

    #: 常见 C2 回连端口；仅作为"外连可疑"的辅助信号，不单独定性
    _C2_PORTS = {4444, 5555, 1337, 6667, 8888, 9001}

    @staticmethod
    def _event_time(log: dict[str, Any]) -> _dt.datetime:
        from api.datasource import _parse_ts
        return _parse_ts(log.get("timestamp")) or _dt.datetime.min.replace(tzinfo=_dt.timezone.utc)

    @staticmethod
    def _interactive_login(log: dict[str, Any]) -> bool:
        action = str(log.get("action_or_method") or "").lower()
        target = str(log.get("uri_or_target") or "").lower()
        return ("ssh" in action or "interactive" in action or
                (log.get("log_source") == "auth_log" and target == "sshd"
                 and action in {"login_success", "session_opened"}))

    def _c2_signal(self, log: dict[str, Any]) -> bool:
        """只把明确的回连行为描述作为线索，端口与人工标签不证明 C2。"""
        payload = str(log.get("payload_summary") or "").lower()
        fields = dict(part.strip().split("=", 1) for part in payload.split(";") if "=" in part)
        if fields.get("conn_state") != "sf" or "beacon" not in payload or any(word in payload for word in ("disabled", "health", "backup", "approved")):
            return False
        if not self._is_external(log.get("dest_ip")) or log.get("log_source") not in {"zeek_conn", "zeek_http"}:
            return False
        # 回连必须关联同一主机此前的明确 Webshell 行为，单独心跳不定性。
        from urllib.parse import urlsplit
        from ipaddress import ip_address
        import re
        try:
            destination = ip_address(str(log.get("dest_ip")))
        except ValueError:
            return False
        for prior in self.logs:
            if not (prior.get("dest_ip") == log.get("src_ip")
                    and self._event_time(prior) < self._event_time(log)
                    and prior.get("log_source") in {"nginx_access", "zeek_http"}
                    and 200 <= (prior.get("status_code") or 0) < 300):
                continue
            text = str(prior.get("payload_summary") or "")
            # URL 与括号地址先整体消费，不能再从 IPv6 内提取 IPv4 尾部。
            tokens = re.findall(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s\"'<>;]+|\[[0-9a-fA-F:.]+\](?::[0-9]+)?|(?<![\w:.])[0-9a-fA-F:.]+(?![\w:.])", text)
            addresses = set()
            for token in tokens:
                try:
                    if "://" in token or token.startswith("["):
                        host = urlsplit(token if "://" in token else "//" + token).hostname
                        addresses.add(ip_address(host))
                    else:
                        try:
                            addresses.add(ip_address(token))
                        except ValueError:
                            # 裸 IPv4:port；完整裸 IPv6 已由上一步解析。
                            addresses.add(ip_address(urlsplit("//" + token).hostname))
                except ValueError:
                    continue
            if destination not in addresses:
                continue
            try:
                path = urlsplit(str(prior.get("uri_or_target") or "")).path
            except ValueError:
                errors = self.findings.setdefault("request_target_errors", {})
                errors[str(prior.get("log_id") or "unknown")] = "请求目标解析失败，未用于 C2 关联"
                continue
            if path.lower().rsplit("/", 1)[-1] in {"shell.php", "c99.php"}:
                return True
        return False

    @staticmethod
    def _request_signals(log):
        """请求结构和客户端声明分开核查。授权检查、风险判定和证据选择使用同一份请求事实。"""
        text = " ".join(str(log.get(k) or "") for k in ("uri_or_target", "payload_summary"))
        if log.get("log_source") in {"nginx_access", "zeek_http"}:
            text = unquote_plus(text)
        signals = attack_types.classify_signals(text)
        # 关键词初筛会匹配名称片段。原始日志与入口防护、采集摘要按同一组完整标识符核验。
        for kind, pattern in (("SQL_Injection", SQLI_PATTERN), ("XSS", XSS_PATTERN)):
            if kind in signals["strong"] and not pattern.search(text):
                signals["strong"].remove(kind)
        signals["strong"] = list(dict.fromkeys([*signals["strong"], *sorted(confirmed_types(log))]))
        return text, signals

    def _probe_ids(self) -> set[str]:
        """同源失败路径按名称去重。网站和网络同时记录一次访问时，按一个路径计数。"""
        probes = probe_windows(
            (self._event_time(row), row.get("asset_id") or "", probe_subject(row),
             row.get("uri_or_target") or "", row.get("log_id") or "")
            for row in self.logs if row.get("log_source") in {"nginx_access", "zeek_http"}
            and row.get("status_code") in {403, 404} and behavior_rules.parse_ts(row.get("timestamp"))
        )
        return {key for group in probes.values() for key in group}

    def _correlate_probes(self, attack, log_kinds, confirmed, authorized_scans):
        """复合链中的探测需有独立行为依据，孤立的敏感资源访问仍作为待查记录保留。"""
        if not any(set(kinds) - {"Scan"} for kinds in log_kinds.values()):
            return [], [], []
        authorized = {r["log"].get("log_id") for r in authorized_scans}
        context = []
        linked = set()
        revisits = []
        for sequence in [*web_probe_context(self.logs), *path_revisits(self.logs)]:
            if (authorized.intersection(sequence["context_ids"])
                    or not set(log_kinds.get(sequence["followup_id"], [])) & self._EXPLOIT_KINDS):
                continue
            if sequence.get("denied_id"):
                # 探测阶段只计被拒绝的请求。后续回访单独佐证目录遍历尝试。
                if "Path_Traversal_Privilege" not in log_kinds[sequence["followup_id"]]:
                    continue
                revisits.append(sequence)
                for key in sequence["probe_ids"]:
                    if log_kinds.get(key) == ["Path_Traversal_Privilege"]:
                        log_kinds[key] = ["Scan"]
            linked.update(sequence["probe_ids"])
            context.extend(sequence["context_ids"])
        tentative = []
        for row in self.logs:
            ident = row.get("log_id")
            kinds = log_kinds.get(ident, [])
            if ident in linked and not kinds:
                log_kinds[ident] = ["Scan"]
                attack.append(row)
            elif kinds == ["Scan"] and ident not in confirmed and ident not in linked:
                tentative.append(row)
                del log_kinds[ident]
        if tentative:
            attack[:] = [row for row in attack if row.get("log_id") in log_kinds]
        return list(dict.fromkeys(context)), tentative, revisits

    def _behavior_facts(self) -> dict[str, Any]:
        """从日志事实提取攻击证据，**不以人工阶段标签为依据**。

        分层（V2）：

        * ``attack``：命中**强特征**（注入语法、攻击工具 UA、webshell 路径、
          参数枚举、多账号爆破、被多信号确认的可疑外连）。只有这些才支撑"攻击成立"；
        * ``impact``：攻击成立后的影响迹象——会话被异地复用、失陷主机外连、
          攻击源批量导出数据。它们不新增攻击类别，但决定风险与证据；
        * ``leads``：弱特征或已被解释的行为（低频输错口令后正常登录）；
        * ``unexplained``：带可疑标记却无法用任何模式解释的行为，是弃权的依据。

        HTTP 2xx 只表示请求被处理过，**不能单独**证明利用成功；外部 IP 只是来源属性，
        不参与定性。``auth`` / ``outbound`` 分别是认证与外连的结构化事实，供结论复用。
        """
        auth_rows = [r for r in self.logs if not self.seed_src_ip or r.get("src_ip") == self.seed_src_ip]
        auth = behavior_rules.assess_authentication(auth_rows)
        outbound = behavior_rules.assess_outbound(self.logs)
        corroborated = [group for group in outbound if group.corroborated]
        asset = ((self.findings.get("context") or {}).get("asset_context") or {})
        trusted = asset.get("whitelisted_ips") or []
        registry = {asset["asset_id"]: asset["ip"]} if asset.get("asset_id") and asset.get("ip") else {}
        trails = behavior_rules.authentication_trails(auth_rows, registry)
        linked_failures = {key for trail in trails for key in trail["failure_ids"]}
        prior_probes = {key for trail in trails for key in trail["probe_ids"]}
        unsupported = behavior_rules.unsupported_multi_user_failures(auth, trails)
        dns = [group for group in behavior_rules.dns_channels(self.logs)
               if not _ip_matches_scope(group["dest_ip"], trusted)]
        dns_ids = {key for group in dns for key in group["query_ids"] + group["flow_ids"]}
        c2_group_ids = {
            str(log.get("log_id"))
            for group in corroborated
            for log in group.logs
            if log.get("log_id")
        }
        sessions = behavior_rules.detect_session_reuse(self.logs)
        takeover_ids = {
            str(log.get("log_id")) for item in sessions for log in item["logs"] if log.get("log_id")
        }
        enumerations = behavior_rules.detect_parameter_enumeration(self.logs, sessions=sessions)
        enum_ids = {str(log.get("log_id")) for item in enumerations for log in item["logs"]}
        submitted_ids = {key for item in enumerations if item.get("operation_ids") for key in object_evidence(item)}
        linked_ids = {key for batch in enumerations if batch.get("script_id") for key in batch["log_ids"]}

        failure_ids = {str(log.get("log_id")) for log in auth.failure_logs if log.get("log_id")}
        brute_failure_ids = set(auth.evidence_ids)
        success_ids = {str(log.get("log_id")) for log in auth.success_logs if log.get("log_id")}
        retry_ids = (failure_ids | success_ids) if auth.benign_retry else set()

        probe_ids = self._probe_ids()
        followup_probes = set()
        confirmed_scanners = {}
        for item in self.logs:
            if item.get("log_id") in probe_ids and self._is_vulnerability_scanner(item):
                subject = (item.get("asset_id"), probe_subject(item))
                confirmed_scanners.setdefault(subject, []).append(self._event_time(item))
        uploads = list(upload_pairs(self.logs))
        upload_ids = {item.get("log_id") for pair in uploads for item in pair if item.get("log_id")}

        attack: list[dict[str, Any]] = []
        c2_logs: list[dict[str, Any]] = []
        responded: list[dict[str, Any]] = []
        impact: list[dict[str, Any]] = []
        leads: list[dict[str, Any]] = []
        unexplained: list[dict[str, Any]] = []
        authorized_scans: list[dict[str, Any]] = []
        #: 每条日志各自命中的类别，供分类/摘要/证据回溯
        log_kinds: dict[str, list[str]] = {}
        audits = {}
        denied_attempts = {key for batch in blocked_object_attempts(self.logs) for key in batch["log_ids"]}
        error_attempts = []

        prior_requests = {}
        for log in sorted(self.logs, key=self._event_time):
            log_id = str(log.get("log_id") or "")
            # 同站其他访客可以佐证会话变化，但不能作为被调查来源的入站攻击。
            if log.get("log_source") in {"nginx_access", "zeek_http", "auth_log"} and log_id not in c2_group_ids and (
                (self.seed_src_ip and log.get("src_ip") != self.seed_src_ip)
                or (self.seed_asset_id and log.get("asset_id") != self.seed_asset_id)
            ):
                continue
            if fact := audit_fact(log):
                audits[log_id] = fact
                if fact == "denied_completed" or log_id in denied_attempts:
                    attack.append(log)
                    log_kinds[log_id] = ["Path_Traversal_Privilege"]
                    if fact == "denied_completed":
                        responded.append(log)
                elif fact == "allowed_completed":
                    leads.append(log)
                else:
                    unexplained.append(log)
                continue
            text, signals = self._request_signals(log)
            status = log.get("status_code") or 0
            c2 = self._c2_signal(log)

            strong = [k for k in signals["strong"] if k not in {"Brute_Force", "C2_Exfiltration", "Scan"}]
            if log_id in upload_ids:
                strong.append("Malicious_Upload")
            # ``cmd=cat /etc/passwd`` 是 webshell 执行命令的参数，不是文件读取路径；
            # 把它算成"目录遍历"会把上传与遍历混为一类（V1 CASE-02 的分类偏差来源）。
            if ("Path_Traversal_Privilege" in strong and ("cmd=" in text.lower()
                    or (log_id in upload_ids and "Path_Traversal_Privilege" not in confirmed_types(log)))):
                strong = [kind for kind in strong if kind != "Path_Traversal_Privilege"]

            scanner = self._is_authorized_scan_candidate(log) or log_id in probe_ids
            # User-Agent 可任意填写。仅在敏感路径也命中，或同源同站的扫描窗口内，才补入探测阶段。
            path = str(log.get("uri_or_target") or "").partition("?")[0].lower()
            subject = (log.get("asset_id"), probe_subject(log))
            previous = prior_requests.get(subject)
            # 同主体已出现独立的请求载荷，随后才出现扫描器标识时保留先后顺序。
            follows = (previous is not None and self._is_vulnerability_scanner(log)
                       and 0 < (self._event_time(log) - previous).total_seconds() <= 300)
            confirmed_scan = log_id in probe_ids or (scanner and (
                follows or any(token.startswith("/") and token in path for token in attack_types.STRONG_INDICATORS["Scan"])
                or any(abs((self._event_time(log) - t).total_seconds()) <= 300
                       for t in confirmed_scanners.get(subject, ()))
            ))
            if confirmed_scan and not strong:
                strong.append("Scan")
                if follows:
                    # 后续探测已有同一主体的请求佐证，单独保留时序，处置仍需通过探测阈值检查。
                    followup_probes.add(log_id)
            if log_id in prior_probes:
                strong.append("Scan")
            if log_id in linked_failures or (auth.brute_force and log_id not in unsupported
                                             and (log_id in brute_failure_ids or log_id in success_ids)):
                # 只有达到爆破门槛的失败才算攻击；低频人工输错走下面的"已解释"分支
                strong.append("Brute_Force")
            if c2 or log_id in c2_group_ids or log_id in dns_ids:
                strong.append("C2_Exfiltration")
            if log_id in linked_ids:
                strong.append("Path_Traversal_Privilege")

            policy_window = self._authorized_scan_window(log, strong) if scanner else None
            if policy_window:
                authorized_scans.append({"log": log, "window": policy_window})
                leads.append(log)
                continue
            # 服务端报错可证明请求到达，不足以确认执行。保留请求和错误作为线索，另查独立的响应或影响。
            if (log.get("log_source") in {"nginx_access", "zeek_http"}
                    and 500 <= status < 600 and set(strong).intersection(self._EXPLOIT_KINDS)):
                strong = [kind for kind in strong if kind not in self._EXPLOIT_KINDS]
                error_attempts.append(log)
            # 扫描器收到明确拒绝/未命中响应时，只能证明发生了探测；不能把被拒绝的
            # 利用载荷当成已成立的 XSS、遍历或上传攻击。
            if scanner and isinstance(status, int) and 400 <= status < 500:
                strong = ["Scan"] if confirmed_scan else []

            strong = list(dict.fromkeys(strong))
            if strong:
                if subject[0] and subject[1] and set(strong) & {"SQL_Injection", "Malicious_Upload", "XSS", "Path_Traversal_Privilege"}:
                    prior_requests[subject] = self._event_time(log)
                attack.append(log)
                if log_id:
                    log_kinds[log_id] = strong
                established = "conn_state=sf" in [
                    part.strip() for part in str(log.get("payload_summary") or "").lower().split(";")
                ]
                if "C2_Exfiltration" in strong and (established or (
                    log_id not in dns_ids and self._is_external(log.get("dest_ip"))
                )):
                    c2_logs.append(log)
                elif 200 <= status < 300 and any(
                    kind in strong
                    for kind in {"SQL_Injection", "XSS", "Path_Traversal_Privilege", "Malicious_Upload"}
                ):
                    # 强特征 + 2xx：说明攻击请求得到了响应，**不等于利用成功**
                    responded.append(log)
            elif log_id in unsupported:
                unexplained.append(log)
            elif log_id in enum_ids and (self._is_external(log.get("src_ip")) or log_id in takeover_ids
                                         or log_id in submitted_ids):
                # HTTP 200 只能证明请求收到响应。对象归属和授权需另查，不能据此自动封禁。
                unexplained.append(log)
            elif log_id in retry_ids:
                # 已被"低频输错→成功登录→正常业务"模式解释，不再作为待解释行为
                leads.append(log)
            elif status >= 500 or (status >= 400 and not log.get("user") and self._is_external(log.get("src_ip"))):
                unexplained.append(log)
            elif signals["weak"]:
                leads.append(log)

        probe_context, tentative, revisits = self._correlate_probes(
            attack, log_kinds, probe_ids | prior_probes | followup_probes, authorized_scans,
        )
        # 调查范围内可以出现其他访客。只关联与异常请求属于同一访客、同一服务的探测。
        # 路径回访已逐条核对专用摘要，跨采集点认证也有独立的配对依据。
        exploits = [r for r in attack if r.get("log_source") in {"nginx_access", "zeek_http"}
                    and self._EXPLOIT_KINDS.intersection(log_kinds.get(r.get("log_id"), []))]
        independent = []
        if exploits:
            # 未指定访客的混合查询以最新异常输入为主。其他来源保留独立编号，不能对其中一方自动处置。
            latest = max(exploits, key=lambda r: (self._event_time(r), r["log_id"]))
            anchor = probe_subject(latest)
            for row in attack:
                key = row["log_id"]
                if key == latest["log_id"] or row.get("log_source") not in {"nginx_access", "zeek_http", "auth_log"}:
                    continue
                codes = set(log_kinds.get(key, ()))
                if not codes.intersection(self._EXPLOIT_KINDS | {"Brute_Force"}) or key in audits:
                    continue
                # 同类请求可由网站和网络采集点分别报告。跨阶段才要求服务及身份互相匹配。
                subject = probe_subject(row)
                different_stage = codes.isdisjoint(log_kinds[latest["log_id"]])
                if (row.get("src_ip") != latest.get("src_ip") or row.get("asset_id") != latest.get("asset_id")
                        or (subject and anchor and subject[0] != anchor[0])
                        or (different_stage and not same_web_client(row, latest))):
                    independent.append(key)
                    log_kinds.pop(key, None)
            if independent:
                exploits = [r for r in exploits if r["log_id"] in log_kinds]
                attack = [r for r in attack if r.get("log_id") in log_kinds]
                responded = [r for r in responded if r.get("log_id") in log_kinds]
                # 被剔除来源的登录成功、配对连接和后续操作也不能抬高该访客的风险。
                matched = {k for k, codes in log_kinds.items() if "Brute_Force" in codes}
                auth = behavior_rules.assess_authentication([r for r in attack if r["log_id"] in matched])
                trails = [t for t in trails if set(t["failure_ids"]) <= matched]
        separate = []
        if exploits:
            linked = prior_probes | {k for step in revisits for k in step["probe_ids"]}
            for row in attack:
                key = row.get("log_id")
                if (log_kinds.get(key) == ["Scan"] and key not in linked
                        and not any(same_web_client(row, target) for target in exploits)):
                    separate.append(key)
                    del log_kinds[key]
            if separate:
                attack = [r for r in attack if r.get("log_id") in log_kinds]
        kinds = list(dict.fromkeys(kind for codes in log_kinds.values() for kind in codes))
        uploads = [(sent, visit) for sent, visit in uploads if all(
            "Malicious_Upload" in log_kinds.get(row.get("log_id"), ()) for row in (sent, visit)
        )]
        # 先完成请求定性，再关联有依据的后续访问。单独换网不应提高同批其他事件的风险。
        followups = behavior_rules.web_followups(self.logs, log_kinds, sessions)
        impact_ids = {entry["export_id"] for entry in followups["exports"]}
        for change in followups["sessions"]:
            impact_ids.update([change["view_id"], *change["reuse_ids"]])
        impact_ids.difference_update(log_kinds)
        impact.extend(log for log in self.logs if log.get("log_id") in impact_ids)

        benign_pattern = self._benign_retry_pattern(auth, bool(attack), bool(corroborated), sessions)

        return {
            "attack": attack,
            "c2": c2_logs,
            "responded": responded,
            "impact": impact,
            "leads": leads,
            "unexplained": unexplained,
            "authorized_scans": authorized_scans,
            "kinds": kinds,
            "log_kinds": log_kinds,
            "has_attack": bool(attack),
            "probe_context": probe_context,
            "independent_probes": separate,
            "independent_requests": independent,
            "path_revisits": revisits,
            "tentative_probes": tentative,
            "error_attempts": error_attempts,
            # 确认影响：外连建立、会话被复用、失陷后对外通信或批量导出
            "has_confirmed_impact": bool(c2_logs) or bool(impact),
            "auth": auth,
            "authentication_trails": trails,
            "unsupported_failures": sorted(unsupported),
            "outbound": outbound,
            "dns_channels": dns,
            "upload_pairs": [(sent["log_id"], visit["log_id"]) for sent, visit in uploads],
            "upload_network_context": self._upload_network_context(uploads, asset, log_kinds, corroborated),
            "sessions": [s for s in sessions if "XSS" in log_kinds.get(s.get("script_id"), ())],
            "web_followups": followups,
            "enumerations": enumerations,
            "object_audits": audits,
            "denied_attempts": denied_attempts,
            "benign_pattern": benign_pattern,
        }

    def _benign_retry_pattern(
        self,
        auth: behavior_rules.AuthAssessment,
        has_attack: bool,
        has_corroborated_outbound: bool,
        sessions: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """低频输错口令 → 同源登录成功 → 后续正常业务，是否构成"正常登录重试"。

        这三件事必须同时成立才算解释清楚，缺一条就只能保留不确定性：
        次数少且节奏像人只说明"不像脚本"，不说明"就是本人"；
        真正把行为归因为正常的是"同一来源随后登录成功，并在会话内做常规业务"。
        """
        if has_attack or has_corroborated_outbound or sessions or not auth.benign_retry:
            return {"established": False}
        successes = [log for log in auth.success_logs if log.get("log_id")]
        if not successes:
            return {"established": False}
        login = max(successes, key=self._event_time)
        subject_src = str(login.get("src_ip") or "")
        subject_user = str(login.get("user") or "")
        if not subject_user or not login.get("asset_id") or login["asset_id"] == "unknown":
            return {"established": False}
        last_success = self._event_time(login)
        # 登录页响应可以辅助定位会话。成功依据来自认证服务，正常业务须在它之后另有记录。
        requests = []
        activity: list[dict[str, Any]] = []
        for log in self.logs:
            if (log.get("log_source") != "nginx_access" or not log.get("log_id")
                    or any(log.get(k) != login.get(k) for k in ("src_ip", "asset_id", "user"))
                    or not 200 <= int(log.get("status_code") or 0) < 300):
                continue
            if any(login.get(k) and login[k] != log.get(k) for k in ("session_id", "dest_ip")):
                continue
            seconds = (self._event_time(log) - last_success).total_seconds()
            path = (log.get("uri_or_target") or "").partition("?")[0].lower()
            if any(marker in path for marker in ("login", "signin", "logout", "signout")):
                if seconds == 0 and log.get("action_or_method") == "POST":
                    requests.append(log)
            elif 0 < seconds <= 900 and log.get("action_or_method") == "GET" and path:
                activity.append(log)
        login_sessions = {r["session_id"] for r in requests if r.get("session_id")}
        if login_sessions:
            activity = [r for r in activity if len(login_sessions) == 1 and r.get("session_id") in login_sessions]
        if not activity:
            return {"established": False}
        anchors = [log for log in auth.failure_logs + successes + requests if log.get("log_id")]
        return {
            "established": True,
            "subject_src": subject_src,
            "subject_user": subject_user,
            "attempts": auth.attempts,
            "median_interval": auth.median_interval,
            "reasons": auth.benign_reasons,
            "anchors": anchors,
            "activity": activity,
        }

    # ------------------------------------------------------------------
    # 授权核对
    # ------------------------------------------------------------------

    @staticmethod
    def _window_matches(window: dict[str, Any], timestamp: Optional[str]) -> bool:
        """按日志时间检查单个窗口（配置时区为 Asia/Shanghai，即 UTC+8）。"""
        if not timestamp:
            return False
        try:
            text = str(timestamp).replace("Z", "+00:00")
            dt = _dt.datetime.fromisoformat(text)
        except ValueError:
            return False
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=_dt.timezone.utc)
        local = dt.astimezone(_dt.timezone(_dt.timedelta(hours=8)))
        weekday = local.strftime("%a").lower()[:3]
        days = [
            str(d).lower()[:3]
            for d in (window.get("days") or window.get("weekdays") or [])
        ]
        if days and weekday not in days:
            return False
        try:
            sh, sm = (int(x) for x in str(window.get("start", "00:00")).split(":"))
            eh, em = (int(x) for x in str(window.get("end", "00:00")).split(":"))
        except ValueError:
            return False
        start = local.replace(hour=sh, minute=sm, second=0, microsecond=0)
        end = local.replace(hour=eh, minute=em, second=0, microsecond=0)
        if end <= start:
            end += _dt.timedelta(days=1)
        return start <= local <= end

    @classmethod
    def _in_window(cls, asset: dict[str, Any], timestamp: Optional[str]) -> bool:
        """按日志时间判断是否落在资产的任一维护窗口内。"""
        return any(
            cls._window_matches(window, timestamp)
            for window in (asset.get("maintenance_windows") or [])
        )

    @staticmethod
    def _is_vulnerability_scanner(log: dict[str, Any]) -> bool:
        user_agent = str(log.get("user_agent") or "").lower()
        return any(marker in user_agent for marker in VULNERABILITY_SCANNER_MARKERS)

    def _is_authorized_scan_candidate(self, log: dict[str, Any]) -> bool:
        if self._is_vulnerability_scanner(log):
            return True
        return log.get("log_source") == "zeek_conn" and any(
            self._is_vulnerability_scanner(other)
            and other.get("src_ip") == log.get("src_ip")
            and other.get("asset_id") == log.get("asset_id")
            for other in self.logs
        )

    def _authorized_scan_window(
        self, log: dict[str, Any], signal_codes: list[str]
    ) -> Optional[dict[str, Any]]:
        """只有资产、扫描源、时间窗和扫描动作同时匹配，才认可授权扫描。"""
        asset = ((self.findings.get("context") or {}).get("asset_context") or {})
        if not asset or log.get("asset_id") != asset.get("asset_id"):
            return None
        never_exempt_codes = {
            "sql_injection": "SQL_Injection",
            "malicious_upload": "Malicious_Upload",
            "webshell_access": "Malicious_Upload",
            "suspicious_outbound": "C2_Exfiltration",
            "failed_login_spike": "Brute_Force",
            "brute_force": "Brute_Force",
            "lateral_movement": "Lateral_Movement",
        }
        signals = set(signal_codes)
        for window in asset.get("maintenance_windows") or []:
            actions = set(window.get("allowed_actions") or [])
            if not actions.intersection({"vuln_scan", "probe"}):
                continue
            if window.get("asset_id") != log.get("asset_id"):
                continue
            if not _ip_matches_scope(
                str(log.get("src_ip") or ""),
                list(window.get("authorized_src_ips") or []),
            ):
                continue
            if not self._window_matches(window, log.get("timestamp")):
                continue
            blocked = {
                never_exempt_codes[item]
                for item in (window.get("never_exempt") or [])
                if item in never_exempt_codes
            }
            if signals.intersection(blocked):
                continue
            return window
        return None

    def _scan_authorization_decisions(self) -> list[dict[str, Any]]:
        decisions = []
        for log in self.logs:
            if not self._is_authorized_scan_candidate(log):
                continue
            _, evidence = self._request_signals(log)
            signals = evidence["strong"]
            if not signals:
                signals = ["Scan"]
            decisions.append({
                "log_id": log.get("log_id"),
                "src_ip": log.get("src_ip"),
                "asset_id": log.get("asset_id"),
                "timestamp": log.get("timestamp"),
                "window": self._authorized_scan_window(
                    log,
                    [kind for kind in signals if kind not in {"Brute_Force", "C2_Exfiltration"}],
                ),
            })
        return decisions

    def _authorization(self) -> dict[str, Any]:
        """核对账号、来源、目标资产与维护窗口。

        三条硬要求：
        1. **画像必须与被判断的账号一一对应**，不能拿一个账号的画像批准整批日志；
        2. **空配置不等于不限范围**：缺来源/资产依据时保留不确定性，而不是跳过检查；
        3. **按行为类型取必要条件**：只有运维/服务类账号才要求落在维护窗口内，
           普通业务访问不强行套窗口。
        """
        ctx = self.findings.get("context") or {}
        profile = ctx.get("user_profile")
        asset = ctx.get("asset_context")
        checks: dict[str, bool] = {}
        notes: list[str] = []

        if not ctx.get("total"):
            return {
                "available": False,
                "authorized": False,
                "checks": {},
                "failed": [],
                "notes": ["未取得账号与资产上下文，无法核对授权"],
                "subjects": [],
                "evidence": {},
            }

        account_logs = [log for log in self.logs if log.get("user")]
        if any(not log.get("src_ip") or not log.get("asset_id") for log in account_logs):
            notes.append("行为缺少来源或实际资产，无法核对授权")
        if any(log.get("asset_id") != (asset or {}).get("asset_id") for log in account_logs):
            notes.append("实际资产与上下文不匹配，不能复用其他资产窗口")
        if profile and profile.get("is_service_account") and any(self._interactive_login(log) for log in account_logs):
            notes.append("服务账号交互式登录不在授权范围")
        scan_decisions = self._scan_authorization_decisions()
        # never_exempt 与"有没有账号"无关：纯扫描场景同样要核对窗口禁止豁免项
        never_exempt_hits = self._never_exempt_hits(asset or {})
        if not account_logs:
            if scan_decisions and all(item["window"] for item in scan_decisions) and not never_exempt_hits:
                return {
                    "available": True,
                    "authorized": True,
                    "checks": {
                        "扫描源匹配授权范围": True,
                        "扫描资产与配置一致": True,
                        "扫描时间处于授权窗口": True,
                        "扫描行为未命中禁止豁免类别": True,
                    },
                    "failed": [],
                    "notes": [],
                    "subjects": [],
                    "evidence": {
                        "authorized_scan_logs": scan_decisions,
                        "maintenance_windows": (asset or {}).get("maintenance_windows") or [],
                        "never_exempt_hits": never_exempt_hits,
                    },
                }
            return {
                "available": True,
                "authorized": False,
                "checks": {"账号已登记": False},
                "failed": ["账号已登记"],
                "notes": (
                    ["日志中未出现账号信息，无法核对授权"]
                    + (
                        [
                            "维护窗口 never_exempt 命中（窗口不构成豁免）："
                            + "、".join(
                                f"{item['code']}@{item['log_id']}" for item in never_exempt_hits[:5]
                            )
                        ]
                        if never_exempt_hits
                        else []
                    )
                ),
                "subjects": [],
                "evidence": {
                    "authorized_scan_logs": scan_decisions,
                    "maintenance_windows": (asset or {}).get("maintenance_windows") or [],
                    "never_exempt_hits": never_exempt_hits,
                },
            }

        users = sorted({log["user"] for log in account_logs})
        if len(users) > 1:
            raise_multi = f"同一批日志出现多个账号：{', '.join(users)}，无法用单一画像批准"
            checks["账号唯一"] = False
            notes.append(raise_multi)
        elif profile is None or profile.get("user") != users[0]:
            checks["账号已登记"] = False
            notes.append(
                f"画像与日志账号不匹配（画像 {profile.get('user') if profile else None}，日志 {users[0]}）"
            )
        else:
            checks["账号已登记"] = True
            checks["账号类型可执行该操作"] = profile.get("account_type") in {
                "legit_operator",
                "service",
                "application_admin",
            }

            # 来源：必须有**行为授权范围**才能判断"这个来源是否被允许"。
            # 注意 config/response-policy.yaml#allowlist.ips 是"处置豁免名单"
            # （不自动封禁），不是"账号只能从这些 IP 登录"，不能拿来当授权依据。
            srcs = {log.get("src_ip") for log in account_logs if log.get("src_ip")}
            source_scope = "common_src_ips" in profile or profile.get("source_scope_provided") is True
            if not source_scope:
                checks["来源授权范围"] = False
                notes.append(
                    "配置未提供该账号的来源授权范围（allowlist 只是处置豁免），"
                    f"无法确认来源 {sorted(srcs)} 是否被允许"
                )
            else:
                allowed_src = list(profile.get("common_src_ips") or [])
                if not allowed_src:
                    checks["来源授权范围"] = False
                    notes.append("账号画像的来源授权范围为空，不能视为不限范围")
                else:
                    outside = sorted(src for src in srcs if not _ip_matches_scope(src, allowed_src))
                    checks["来源 IP 符合授权范围"] = not outside
                    if outside:
                        notes.append(f"来源 IP {outside} 不在授权范围")

            # 资产：同理，必须来自配置的账号-资产范围；未提供就不能判"未越权"。
            targets = {log.get("asset_id") for log in account_logs if log.get("asset_id")}
            asset_scope = "allowed_assets" in profile or profile.get("asset_scope_provided") is True
            if targets and not asset_scope:
                checks["资产授权范围"] = False
                notes.append(
                    f"配置未提供该账号的资产授权范围，无法确认 {sorted(targets)} 是否属于授权资产"
                )
            elif targets:
                allowed_assets = list(profile.get("allowed_assets") or [])
                if not allowed_assets:
                    checks["资产授权范围"] = False
                    notes.append("账号画像的资产授权范围为空")
                else:
                    checks["目标资产在授权范围"] = targets <= set(allowed_assets)
                    if not checks["目标资产在授权范围"]:
                        notes.append(f"资产 {sorted(targets - set(allowed_assets))} 不在授权范围")

            # 是否需要维护窗口佐证，由**账号类型**这条规则决定，而不是"配置里有没有窗口"。
            # 否则"没配置"会被读成"不需要检查"，把缺失当成合规。
            needs_window = profile.get("account_type") in WINDOW_REQUIRED_ACCOUNT_TYPES
            if needs_window:
                windows = (asset or {}).get("maintenance_windows") or []
                if not windows:
                    checks["维护窗口配置"] = False
                    notes.append(
                        f"账号类型 {profile.get('account_type')} 要求维护窗口佐证，"
                        "但资产未配置任何 maintenance_windows，无法核验"
                    )
                else:
                    outside = [
                        log
                        for log in account_logs
                        if not self._in_window(asset or {}, log.get("timestamp"))
                    ]
                    checks["全部行为在维护窗口内"] = not outside
                    if outside:
                        notes.append(
                            f"{len(outside)} 条账号行为落在维护窗口外（"
                            + ", ".join(sorted({str(log.get('timestamp')) for log in outside})[:3])
                            + "）"
                        )

        if asset is not None:
            checks["资产已登记"] = True
        else:
            notes.append("未取得目标资产上下文")

        if scan_decisions:
            scans_authorized = all(item["window"] for item in scan_decisions)
            checks["所有扫描源、资产、时间窗和行为均在扫描授权范围"] = scans_authorized
            if not scans_authorized:
                denied = [str(item.get("log_id") or "unknown") for item in scan_decisions if not item["window"]]
                notes.append("扫描日志未匹配授权扫描范围：" + ", ".join(denied))

        # never_exempt：维护窗口只是降权因子，明确禁止豁免的行为一旦命中，
        # 窗口不能把整批行为洗成"正常运维"。这里按**具体窗口配置**逐条比对，
        # 而不是写死一个全局黑名单。
        if never_exempt_hits:
            checks["未命中窗口禁止豁免行为"] = False
            notes.append(
                "维护窗口 never_exempt 命中（窗口不构成豁免）："
                + "、".join(
                    f"{item['code']}@{item['log_id']}" for item in never_exempt_hits[:5]
                )
            )

        authorized = bool(checks) and all(checks.values()) and not notes
        return {
            "available": True,
            "authorized": authorized,
            "checks": checks,
            "failed": [k for k, v in checks.items() if not v],
            "notes": notes,
            "subjects": users,
            "evidence": {
                "account_type": (profile or {}).get("account_type"),
                "allowed_src_ips": (profile or {}).get("common_src_ips") or [],
                "allowed_assets": (profile or {}).get("allowed_assets") or [],
                "source_scope_provided": "common_src_ips" in (profile or {})
                or (profile or {}).get("source_scope_provided") is True,
                "asset_scope_provided": "allowed_assets" in (profile or {})
                or (profile or {}).get("asset_scope_provided") is True,
                "disposition_exempt": (profile or {}).get("disposition_exempt"),
                "observed_src_ips": sorted({log.get("src_ip") for log in account_logs if log.get("src_ip")}),
                "observed_assets": sorted({log.get("asset_id") for log in account_logs if log.get("asset_id")}),
                "evaluated_at": self._focus_time(),
                "maintenance_windows": (asset or {}).get("maintenance_windows") or [],
                "authorized_scan_logs": scan_decisions,
                "never_exempt_hits": never_exempt_hits,
                "per_log_in_window": (
                    {
                        str(log.get("timestamp")): self._in_window(asset or {}, log.get("timestamp"))
                        for log in account_logs
                    }
                    if (asset or {}).get("maintenance_windows")
                    else {}
                ),
            },
        }

    #: 配置里的 never_exempt 代码 → 七类结果分类（与 ``_authorized_scan_window`` 同源）
    _NEVER_EXEMPT_TO_KIND = {
        "sql_injection": "SQL_Injection",
        "malicious_upload": "Malicious_Upload",
        "webshell_access": "Malicious_Upload",
        "suspicious_outbound": "C2_Exfiltration",
        "failed_login_spike": "Brute_Force",
        "brute_force": "Brute_Force",
        "lateral_movement": "Lateral_Movement",
    }

    def _never_exempt_hits(self, asset: dict[str, Any]) -> list[dict[str, Any]]:
        """逐窗口核对：窗口内是否出现了配置声明"即便在窗口内也要告警"的行为。

        只用日志事实判断（强特征 + 认证失败），不看人工阶段标签；
        命中项会保留告警与证据，窗口不再作为豁免依据。
        """
        windows = asset.get("maintenance_windows") or []
        if not windows:
            return []
        asset_id = asset.get("asset_id")
        hits: list[dict[str, Any]] = []
        for window in windows:
            codes = set(window.get("never_exempt") or [])
            if not codes:
                continue
            blocked = {
                self._NEVER_EXEMPT_TO_KIND[code] for code in codes if code in self._NEVER_EXEMPT_TO_KIND
            }
            if not blocked:
                continue
            for log in self.logs:
                if asset_id and log.get("asset_id") != asset_id:
                    continue
                if not self._window_matches(window, log.get("timestamp")):
                    continue
                _, evidence = self._request_signals(log)
                kinds = set(evidence["strong"])
                if behavior_rules.is_auth_failure(log):
                    kinds.add("Brute_Force")
                matched = kinds & blocked
                if not matched:
                    continue
                hits.append(
                    {
                        "log_id": log.get("log_id"),
                        "code": sorted(codes)[0],
                        "kinds": sorted(matched),
                        "window": {
                            "start": window.get("start"),
                            "end": window.get("end"),
                            "days": window.get("days") or window.get("weekdays"),
                        },
                        "timestamp": log.get("timestamp"),
                    }
                )
        return hits

    def _focus_time(self) -> Optional[str]:
        """优先取初始来源的最近事件时间，避免其他来源改变维护窗口判断。"""
        timed = [row for row in self.logs if row.get("timestamp")]
        focus = [row for row in timed if self.seed_src_ip and row.get("src_ip") == self.seed_src_ip]
        return max(focus or timed, key=self._event_time)["timestamp"] if timed else None

    def _build_non_attack(
        self, *, attacker_ip: Optional[str], victim_asset: str, facts: dict[str, Any]
    ) -> AgentResults:
        """没有确认的攻击：授权核对通过、或行为已被正常模式解释，才判"正常"。

        V2 新增的第二条正常路径：**低频输错口令 → 同源登录成功 → 会话内正常业务**。
        它不依赖账号画像（画像只回答"是否登记"，回答不了"这次失败是不是手抖"），
        而是要求三件事同时成立，缺一条就只能保持不确定。
        """
        auth = self.findings.get("authorization") or self._authorization()
        # 存下来供轨迹核验"为什么这么判"
        self.findings["authorization"] = auth
        evidence = self._evidence_ids(facts)
        unresolved = facts["unexplained"]
        pattern = facts.get("benign_pattern") or {}

        audits = facts.get("object_audits") or {}
        if audits and len(audits) == len(self.logs) and set(audits.values()) == {"allowed_completed"}:
            summary = "本次对象访问均有应用授权和完成回执，未发现越权。"
            self._record_conclusion_basis(facts, attack_type="none", risk="LOW", summary=summary, attacker_ip=attacker_ip)
            return AgentResults(
                case_id=self.case_id, is_malicious=False, attack_type="none", risk_level="LOW",
                attacker_ip=attacker_ip or self.logs[0]["src_ip"], victim_asset=victim_asset,
                evidence_log_ids=list(audits), attack_chain_summary=summary, recommended_action="none",
                requires_human_approval=False, unknown_items="仅核实本次所列的访问记录。",
            )
        if pattern.get("established") and not unresolved:
            basis = "；".join(pattern.get("reasons") or []) or "低频失败后同源登录成功"
            summary = (
                f"来源 {pattern.get('subject_src')} 的账号 {pattern.get('subject_user')} "
                f"共失败 {pattern.get('attempts')} 次（{basis}），随后同源登录成功，"
                f"并在会话内完成 {len(pattern.get('activity') or [])} 次常规业务请求，"
                "未出现攻击载荷、越权参数或异常外连；判定为正常登录重试，不作恶意处置。"
            )
            self._record_conclusion_basis(
                facts, attack_type="none", risk="LOW", summary=summary, attacker_ip=attacker_ip
            )
            return AgentResults(
                case_id=self.case_id,
                is_malicious=False,
                attack_type="none",
                risk_level="LOW",
                attacker_ip=attacker_ip or "unknown",
                victim_asset=victim_asset,
                evidence_log_ids=evidence,
                attack_chain_summary=summary,
                recommended_action="none",
                requires_human_approval=False,
                unknown_items=self._pattern_unknown_items(auth, str(pattern.get("subject_user") or "")),
            )

        if auth["authorized"] and not unresolved:
            basis = "、".join(k for k, v in auth["checks"].items() if v) or "账号/来源/资产/窗口"
            authorized_scan_logs = (auth.get("evidence") or {}).get("authorized_scan_logs") or []
            if authorized_scan_logs:
                scanner_sources = sorted({str(item.get("src_ip")) for item in authorized_scan_logs})
                summary = (
                    f"漏洞扫描源 {', '.join(scanner_sources)} 对已登记资产进行探测；"
                    f"逐条核对来源、目标、授权时间窗及禁止行为（{basis}），"
                    "未发现需告警的利用或禁止行为，判定为授权安全测试。"
                )
            else:
                summary = (
                    f"未发现攻击载荷或外连迹象；账号 {', '.join(auth.get('subjects') or []) or '-'} "
                    f"经上下文核对（{basis}）与授权范围一致，判定为授权运维/业务行为。"
                )
            self._record_conclusion_basis(
                facts, attack_type="none", risk="LOW", summary=summary, attacker_ip=attacker_ip
            )
            return AgentResults(
                case_id=self.case_id,
                is_malicious=False,
                attack_type="none",
                risk_level="LOW",
                attacker_ip=attacker_ip or "unknown",
                victim_asset=victim_asset,
                evidence_log_ids=evidence,
                attack_chain_summary=summary,
                recommended_action="none",
                requires_human_approval=False,
                unknown_items=self._unknown_items(),
            )

        missing: list[str] = []
        if facts.get("error_attempts"):
            missing.append("可疑请求返回服务端错误，需补查对应应用异常与执行审计")
        if facts.get("unsupported_failures"):
            missing.append("多个账号各自少量认证失败，缺少同端点连接、网站认证或后续登录旁证")
        if "denied_blocked" in audits.values():
            missing.append("应用已拒绝操作，需核对来源和访问意图")
        if "audit_uncertain" in audits.values():
            missing.append("应用授权或执行结果缺失或不一致，需补查原始事务")
        batches = facts.get("enumerations") or []
        if batches:
            if any(not r.get("user") for item in batches for r in item["logs"]):
                missing.append("对象请求缺少操作账号，需按请求编号补查应用登录会话")
            missing.append("核实对象归属、访问授权和提交的事务结果" if any(b.get("operation_ids") for b in batches)
                           else "核实对象归属、访问权限和批量任务授权")
        elif not auth["available"]:
            missing.append("上下文不可用，无法判断该行为是否属授权范围")
        else:
            if auth["failed"]:
                missing.append("授权核对未通过：" + "、".join(auth["failed"]))
            if auth["notes"]:
                missing.append("；".join(auth["notes"]))
        for log_id, reason in self.findings.get("request_target_errors", {}).items():
            missing.append(f"{log_id}：{reason}，保留待查")
        if unresolved and not batches:
            missing.append(
                f"{len(unresolved)} 条日志存在未解释的行为，无攻击载荷特征，需核实请求身份和服务异常"
            )
        elif not batches and not auth["authorized"]:
            missing.append("无攻击载荷特征，现有证据也未能确认业务授权")
        if self.round >= self.max_rounds:
            missing.append("调查达到轮次上限，尚不能确认不存在攻击")
        if not missing:
            missing.append("证据不足以判定该行为是否恶意")

        abstain_summary = "未确认攻击成立，也未取得充分的授权依据，不判定为正常，交人工复核。"
        if batches:
            batch = max(batches, key=lambda b: (len(b.get("followups", [])), len(b.get("operation_ids", [])),
                                                len(b["log_ids"])))
            abstain_summary = f"同一接口返回 {len(batch['log_ids'])} 个不同对象的成功响应。"
            if submitted := batch.get("operation_ids"):
                abstain_summary += f"随后提交了其中 {len(submitted)} 个对象。"
            if links := batch.get("followups"):
                abstain_summary += f"还有 {len(links)} 次查询与提交中引用的其他对象匹配。"
            abstain_summary += "需核实提交权限和事务结果。" if submitted else "需核实访问权限。"
        self._record_conclusion_basis(
            facts,
            attack_type="insufficient_evidence",
            risk="LOW",
            summary=abstain_summary,
            attacker_ip=attacker_ip,
        )
        return build_insufficient_evidence(
            case_id=self.case_id,
            attacker_ip=attacker_ip or "unknown",
            victim_asset=victim_asset,
            evidence_log_ids=evidence,
            missing=missing,
            summary=abstain_summary,
        )

    @staticmethod
    def _ordered_ids(logs: list[dict[str, Any]]) -> list[str]:
        """按发生时间排序列出日志编号（去重）。证据顺序应与攻击链顺序一致。"""
        seen: set[str] = set()
        out: list[str] = []
        for log in sorted(logs, key=lambda item: (InvestigationSession._event_time(item), str(item.get("log_id") or ""))):
            log_id = log.get("log_id")
            if not log_id or str(log_id) in seen:
                continue
            seen.add(str(log_id))
            out.append(str(log_id))
        return out

    def _correlated_attempt_logs(self, facts: dict[str, Any]) -> list[dict[str, Any]]:
        """与认证失败同一秒、同一来源、同一账号的 Web 侧请求。

        同一次口令尝试会在 nginx 与 auth_log 两侧各留一条记录：auth_log 记"失败"，
        nginx 记"这次请求"。只引用其中一侧会让人以为证据不全，因此把成对的另一侧补上。
        """
        if not any(kind == "Brute_Force" for kind in facts.get("kinds") or []):
            return []
        attack_ids = {str(log.get("log_id")) for log in facts["attack"]}
        buckets: dict[tuple[str, str, int], list[dict[str, Any]]] = {}
        for log in self.logs:
            stamp = behavior_rules.parse_ts(log.get("timestamp"))
            if stamp is None:
                continue
            key = (str(log.get("src_ip") or ""), str(log.get("user") or ""), int(stamp.timestamp()))
            buckets.setdefault(key, []).append(log)
        extra: list[dict[str, Any]] = []
        for log in facts["attack"]:
            if "Brute_Force" not in facts["log_kinds"].get(log.get("log_id"), ()):
                continue
            stamp = behavior_rules.parse_ts(log.get("timestamp"))
            if stamp is None:
                continue
            key = (str(log.get("src_ip") or ""), str(log.get("user") or ""), int(stamp.timestamp()))
            for peer in buckets.get(key, []):
                if (str(peer.get("log_id")) in attack_ids or peer.get("asset_id") != log.get("asset_id")
                        or peer.get("dest_ip") != log.get("dest_ip") or peer.get("dest_port") != log.get("dest_port")):
                    continue
                extra.append(peer)
        return extra

    def _post_compromise_logs(self, facts: dict[str, Any]) -> list[dict[str, Any]]:
        """口令被猜中之后的行为：失陷主机外连，以及攻击源维持的长会话。

        这些日志本身可能没有任何"攻击载荷"字样，但它们是"爆破成功"这一结论的
        必要佐证，必须进证据；否则结论说"失陷"，证据却只到登录失败为止。
        """
        auth = facts["auth"]
        if not auth.compromise or not auth.success_logs:
            return []
        last_success = max(
            (behavior_rules.parse_ts(log.get("timestamp")) for log in auth.success_logs
             if behavior_rules.parse_ts(log.get("timestamp"))),
            default=None,
        )
        if last_success is None:
            return []
        attacker_sources = {log["src_ip"] for log in auth.success_logs if log.get("src_ip")}
        victim_ips = {log["dest_ip"] for log in auth.success_logs if log.get("dest_ip")}
        attack_ids = {str(log.get("log_id")) for log in facts["attack"]}
        out: list[dict[str, Any]] = []
        for log in self.logs:
            stamp = behavior_rules.parse_ts(log.get("timestamp"))
            if stamp is None or stamp < last_success or log.get("log_source") not in {"zeek_conn", "zeek_http"}:
                continue
            if str(log.get("log_id")) in attack_ids:
                continue
            src = str(log.get("src_ip") or "")
            # 失陷主机主动向外部地址发起非常规/长时连接
            if (
                src in victim_ips
                and not behavior_rules.is_external_ip(src)
                and behavior_rules.is_external_ip(log.get("dest_ip"))
                and (
                    behavior_rules.is_unusual_egress_port(log)
                    or (behavior_rules.connection_duration(log) or 0) >= 240
                )
            ):
                out.append(log)
                continue
            # 攻击源在登录成功后维持的远程会话连接
            if (
                src in attacker_sources
                and log.get("dest_ip") in victim_ips
                and behavior_rules.dest_port(log) in {22, 3389, 445, 5985}
                and (behavior_rules.connection_duration(log) or 0) >= 30
            ):
                out.append(log)
        return out

    def _upload_network_context(self, pairs, asset, classified, corroborated):
        """只保留同一台账主机在文件访问后 15 分钟内的外连线索，不增加攻击阶段或影响等级。"""
        host, target = asset.get("ip"), asset.get("asset_id")
        if not pairs or not host or not target:
            return []
        visits = [(self._event_time(visit), sent["log_id"]) for sent, visit in pairs
                  if sent.get("src_ip") != host and all(row.get("asset_id") == target and row.get("dest_ip") == host
                                                        for row in (sent, visit))]
        if not visits:
            return []
        uploaders = {sent["src_ip"] for sent, _ in pairs}
        # 同一外部地址的其他端口只提供核查方向。连接确实建立后，才能对照该地址的 HTTP 活动。
        connected = {}
        for group in corroborated:
            for flow in group.logs:
                if (flow.get("asset_id") == target and flow.get("src_ip") == host and flow.get("dest_port") != 53
                        and flow.get("log_source") == "zeek_conn" and flow.get("log_id") in classified
                        and "conn_state=SF" in (flow.get("payload_summary") or "").split(";")):
                    connected.setdefault(group.dest_ip, []).append(self._event_time(flow))
        leads = []
        window = _dt.timedelta(minutes=15)
        for row in self.logs:
            peer, port = row.get("dest_ip"), row.get("dest_port")
            if (not row.get("log_id") or row["log_id"] in classified or row.get("asset_id") != target
                    or row.get("src_ip") != host or peer == host or not behavior_rules.is_external_ip(peer)
                    or type(port) is not int or not 1 <= port <= 65535 or port == 53 or peer in uploaders
                    or _ip_matches_scope(peer, asset.get("whitelisted_ips") or [])):
                continue
            address = ipaddress.ip_address(peer)
            if address.is_multicast or address.is_unspecified or address == ipaddress.ip_network(
                    (address, 24 if address.version == 4 else 64), strict=False).network_address:
                continue
            when = self._event_time(row)
            if len({key for stamp, key in visits if _dt.timedelta() < when - stamp <= window}) != 1:
                continue
            unusual = (row.get("log_source") == "zeek_conn" and behavior_rules.is_unusual_egress_port(row)
                       and "conn_state=SF" in (row.get("payload_summary") or "").split(";"))
            revisit = (row.get("log_source") == "zeek_http" and 200 <= (row.get("status_code") or 0) < 300
                       and any(_dt.timedelta() < when - start <= window for start in connected.get(peer, ())))
            if unusual or revisit:
                leads.append(row)
        # 多个不同对端同时活动时无法定位单个核查对象，不把整批背景流量写入报告。
        return leads if len({r["dest_ip"] for r in leads}) == 1 else []

    def _evidence_plan(self, facts: dict[str, Any]) -> list[tuple[str, list[str]]]:
        """证据计划：每一组证据回答结论中的哪一部分。

        与 V1 的差别是**分组**而不是"取一批编号"：攻击、影响、配对请求、
        失陷后行为各自成组，轨迹里能看到每组为什么进证据。
        """
        if facts["has_attack"]:
            plan: list[tuple[str, list[str]]] = [("attack", self._ordered_ids(facts["attack"]))]
            if facts.get("probe_context"):
                plan.append(("probe_context", facts["probe_context"]))
            for name in ("tentative_probes", "error_attempts"):
                if facts.get(name):
                    plan.append((name, self._ordered_ids(facts[name])))
            for trail in facts.get("authentication_trails", []):
                plan.append(("paired_connections", trail["flow_ids"]))
                if trail["followup_ids"]:
                    plan.append(("subsequent_activity", trail["followup_ids"]))
            subjects = {(row.get("asset_id"), row.get("src_ip")) for row in facts["attack"]}
            for batch in facts.get("enumerations", []):
                if (batch["logs"][0].get("asset_id"), batch["src_ip"]) in subjects:
                    plan.append(("object_access", object_evidence(batch)))
            if facts["impact"]:
                plan.append(("impact", self._ordered_ids(facts["impact"])))
            correlated = self._correlated_attempt_logs(facts)
            if correlated:
                plan.append(("correlated_attempt", self._ordered_ids(correlated)))
            post = self._post_compromise_logs(facts)
            if post:
                plan.append(("post_compromise", self._ordered_ids(post)))
            if facts.get("upload_network_context"):
                plan.append(("upload_network_context", self._ordered_ids(facts["upload_network_context"])))
            return plan

        scans = [item["log"] for item in facts.get("authorized_scans") or []]
        if scans:
            return [("authorized_scan", self._ordered_ids(scans))]

        pattern = facts.get("benign_pattern") or {}
        if pattern.get("established"):
            return [
                (
                    "benign_retry_pattern",
                    self._ordered_ids(list(pattern.get("anchors") or []) + list(pattern.get("activity") or [])),
                )
            ]

        unresolved = facts["unexplained"]
        batches = facts.get("enumerations") or []
        plan = [("object_access", object_evidence(batch)) for batch in batches]
        if unresolved:
            return [*plan, ("unexplained", self._ordered_ids(unresolved))]

        # 批量任务仍要核对同源的账号和传输记录，其他访客的登录不能证明本批已获授权。
        subjects = {(item["logs"][0]["asset_id"], item["src_ip"]) for item in batches}
        context = [r for r in self.logs if not subjects or (r.get("asset_id"), r.get("src_ip")) in subjects]
        account = [log for log in context if log.get("user") and log.get("log_id")]
        if account:
            plan.append(("account_activity", self._ordered_ids(account)[:8]))
        bulk = [
            log
            for log in context
            if isinstance(log.get("bytes_out"), (int, float)) and log.get("bytes_out") >= 1_000_000
        ]
        if bulk:
            plan.append(("bulk_transfer", self._ordered_ids(bulk)))
        if plan:
            return plan
        ids = [str(log.get("log_id")) for log in self.logs if log.get("log_id")]
        return [("fallback", ids[:1] + ids[-1:] if len(ids) > 1 else ids)]

    def _pattern_unknown_items(self, auth: dict[str, Any], subject_user: str = "") -> str:
        """正常登录重试结论下的未确认事项：说清边界，不留"无"。

        这条结论不依赖账号画像（画像是"是否登记"，解释不了"这次输错"），
        所以要把"画像未覆盖"和"同批其他账号未纳入模式"如实写出来。
        """
        notes: list[str] = []
        if not auth.get("authorized"):
            notes.append("该结论依据行为模式（低频失败+同源成功+后续业务），未依赖账号画像授权")
        others = [user for user in (auth.get("subjects") or []) if user and user != subject_user]
        if others:
            notes.append(
                f"同批日志另含账号 {', '.join(others)}，其活动未纳入本次重试模式判定，需按各自画像另行核对"
            )
        retrieval = self.retrieval_state
        if retrieval in {"degraded", "degraded_zero_hit", "failed", "zero_hit"}:
            notes.append(f"知识检索状态为 {retrieval}，处置建议缺少标准知识卡佐证")
        return "；".join(notes) + "。" if notes else ""

    def _evidence_ids(self, facts: Optional[dict[str, Any]] = None) -> list[str]:
        """挑出支撑结论的证据编号，**依据与判定同一套行为事实**。

        结论由哪些日志推出，证据就引用哪些日志，并按组记录理由（见 ``_evidence_plan``）。
        刻意不按 ``attack_stage_hint`` 挑证据：标签是人工标注，
        用它挑证据会出现"结论来自载荷、证据却引用普通访问"的错配。
        """
        facts = facts if facts is not None else self._behavior_facts()
        plan = self._evidence_plan(facts)
        self.findings["evidence_plan"] = [
            {"group": group, "log_ids": ids, "count": len(ids)} for group, ids in plan
        ]
        merged: list[str] = []
        for _, ids in plan:
            for log_id in ids:
                if log_id not in merged:
                    merged.append(log_id)
        return merged

    def build_results(self) -> AgentResults:
        # 先算行为事实：攻击源、分类、风险、摘要、证据**全部**从这一份事实派生，
        # 避免"结论来自 A、证据引用 B、风险来自 C"的不同源问题。
        facts = self._behavior_facts()
        # 授权核对在**所有**结论路径上都要记录：判恶意时它回答"行为有没有被窗口/白名单豁免"，
        # 判正常时它回答"凭什么批准"，两条路径都需要可核验的依据。
        self.findings["authorization"] = self._authorization()
        # 错题卡复查对"判恶意"和"判正常"都要做：漏在正常路径上做，
        # 就正好漏掉了错题卡最想纠正的那类误判（把人工输错判成爆破）
        self.findings["revision_checks"] = self._evaluate_revisions(facts)
        attacker_ip = self._guess_attacker_ip(facts)
        if not facts["has_attack"] and not attacker_ip:
            # 判正常时字段填"被核查的来源"，而不是 unknown——否则下游无法追问核查对象
            attacker_ip = self._benign_subject(facts)
        targets = {r.get("asset_id") for r in facts["attack"] if r.get("asset_id")}
        only_target = next(iter(targets)) if len(targets) == 1 else None
        victim_asset = self.seed_asset_id or only_target or self._first_asset() or "unknown"

        errors = [r for r in self.results if r.get("code")]
        if errors and not self.evidence_ids:
            return build_insufficient_evidence(case_id=self.case_id, attacker_ip="unknown", victim_asset=victim_asset, evidence_log_ids=[], missing=[redact_text(str(r.get("message") or r.get("code"))) for r in errors], summary="日志工具调用失败，未取得可核验证据；不能视为零命中。")
        if not self.evidence_ids:
            return build_insufficient_evidence(
                case_id=self.case_id,
                attacker_ip=attacker_ip or "unknown",
                victim_asset=victim_asset,
                evidence_log_ids=[],
                missing=[
                    "本次调查未取得任何可引用日志",
                    "无法确认攻击源与受害资产，需人工核对日志采集链路与时间窗",
                ],
                summary="当前关联条件下未取得日志，无法判断是否存在攻击。",
            )

        if not facts["has_attack"]:
            return self._build_non_attack(
                attacker_ip=attacker_ip, victim_asset=victim_asset, facts=facts
            )

        # 字节量只能说明传输规模，不能证明数据外泄。
        scan_only = set(facts.get("kinds") or []) == {"Scan"}
        compromise = bool((facts.get("auth") or behavior_rules.AuthAssessment()).compromise)
        if scan_only:
            risk = "MEDIUM"
        elif facts["c2"] or facts["responded"] or facts["impact"] or compromise:
            # 高风险表示需要优先查证，仍须区分访问响应、会话建立和实际影响。
            risk = "HIGH"
        else:
            risk = "MEDIUM"

        # 解析器可能是共享转发节点。只观察到 DNS 异常时，保留告警并转交核查受影响主机。
        dns_only = bool(facts.get("dns_channels")) and set(facts["kinds"]) == {"C2_Exfiltration"} and not any(
            group.corroborated and group.dest_port != 53 for group in facts["outbound"]
        )
        # 越权执行需要按请求号追查事务和账号。来源可能是共享出口，不能据此封禁整个地址。
        audit_only = all(row.get("log_id") in facts["object_audits"] for row in facts["attack"])
        action = "none" if dns_only or audit_only or facts.get("independent_requests") else self._recommended_action(
            risk=risk, scan_only=scan_only, attacker_ip=attacker_ip
        )
        evidence_ids = self._evidence_ids(facts)
        # 授权决定能否处置该地址，不改变先前按行为判定的攻击阶段和风险。
        self.findings.pop("response_restriction", None)
        if action != "none" and attacker_ip:
            from operations import dns_policy, rate_evidence, response_executor

            proposal = {"victim_asset": victim_asset, "attacker_ip": attacker_ip,
                        "recommended_action": action, "evidence_log_ids": evidence_ids}
            reason = dns_policy.cited_restriction(proposal, self.logs)
            if not reason:
                # 访问来源摘要可以串联事件，无法恢复可执行的单一地址。建议阶段沿用执行端保护范围。
                reason = rate_evidence.protected_source(attacker_ip)
            if not reason:
                reason = response_executor.recommendation_restriction(
                    action, victim_asset, attacker_ip, evidence_ids, requires_approval=action != "rate_limit",
                )
            if reason:
                self.findings["response_restriction"] = reason
                action = "none"
        attack_type = self._attack_type(facts)
        summary = self._chain_summary(facts, attacker_ip, victim_asset)
        self._record_conclusion_basis(
            facts,
            attack_type=attack_type,
            risk=risk,
            summary=summary,
            attacker_ip=attacker_ip,
        )
        return AgentResults(
            case_id=self.case_id,
            is_malicious=True,
            attack_type=attack_type,
            risk_level=risk,  # type: ignore[arg-type]
            attacker_ip=attacker_ip or "unknown",
            victim_asset=victim_asset,
            evidence_log_ids=evidence_ids,
            attack_chain_summary=summary,
            recommended_action=action,  # type: ignore[arg-type]
            requires_human_approval=action != "rate_limit",
            unknown_items=self._unknown_items(facts=facts, action=action),
        )

    def _recommended_action(self, *, risk: str, scan_only: bool, attacker_ip: Optional[str]) -> str:
        """处置建议必须落在 ``config/response-policy.yaml`` 的授权范围内。

        ``block_ip`` 只允许 Web。短时封禁和限速只允许 Web 与主机。
        """
        role = str(
            ((self.findings.get("context") or {}).get("asset_context") or {}).get("role") or ""
        ).lower()
        if not attacker_ip or (role and role not in {"web", "host"}):
            return "none"
        if scan_only:
            return "rate_limit"
        if risk not in {"HIGH", "CRITICAL"}:
            return "block_ip_short_term"
        return "block_ip" if role == "web" else "block_ip_short_term"

    def _evaluate_revisions(self, facts: dict[str, Any]) -> list[dict[str, Any]]:
        """把错题卡的 ``error_revision_note`` 变成一次可核验的复查。

        本地控制器没有自然语言推理能力，因此按关键词把提示路由到确定的复查项，
        并把"哪张卡、因为哪句话、复查结论是什么"原样写进轨迹。
        复查只影响**记录与解释**，不直接改写结论——结论必须由日志事实支撑。
        """
        checks: list[dict[str, Any]] = []
        for card in self.findings.get("knowledge") or []:
            note = str(card.get("error_revision_note") or "")
            if not note:
                continue
            for keywords, check_id, description in _REVISION_RULES:
                if not any(word in note for word in keywords):
                    continue
                outcome = self._run_revision_check(check_id, facts)
                checks.append(
                    {
                        "card_id": card.get("card_id"),
                        "note": note[:220],
                        "check": check_id,
                        "check_description": description,
                        "outcome": outcome["result"],
                        "detail": outcome["detail"],
                    }
                )
                break
        self.findings["revision_checks"] = checks
        return checks

    def _run_revision_check(self, check_id: str, facts: dict[str, Any]) -> dict[str, Any]:
        if check_id == "login_retry_pattern":
            pattern = facts.get("benign_pattern") or {}
            if pattern.get("established"):
                return {"result": "pattern_confirmed_benign", "detail": "；".join(pattern.get("reasons") or [])}
            if facts.get("auth").brute_force:
                return {"result": "brute_force_confirmed", "detail": "失败次数与节奏已超过人工输入范围"}
            return {"result": "no_match", "detail": "未同时满足低频、同源、后续成功登录"}
        if check_id == "outbound_needs_corroboration":
            groups = [group for group in facts.get("outbound") or [] if group.corroborated]
            if groups:
                return {
                    "result": "corroborated",
                    "detail": "；".join(reason for group in groups for reason in group.reasons[:2]),
                }
            return {"result": "no_match", "detail": "外连未达到多信号确认门槛，不作 C2 定性"}
        if check_id == "multi_account_bruteforce":
            auth = facts.get("auth")
            if facts.get("unsupported_failures"):
                return {"result": "insufficient_evidence", "detail": "仅有多账号失败，缺少同源旁证"}
            if auth.brute_force or facts.get("authentication_trails"):
                return {"result": "confirmed", "detail": "多账号连续失败已达爆破门槛"}
            return {"result": "no_match", "detail": "多账号失败未达门槛"}
        if check_id == "benign_context_check":
            scans = facts.get("authorized_scans") or []
            if scans:
                return {"result": "authorized_context", "detail": f"{len(scans)} 条日志命中授权扫描范围"}
            return {"result": "no_match", "detail": "未命中授权扫描/维护窗口范围"}
        return {"result": "not_implemented", "detail": "未登记的复查项"}

    # ------------------------------------------------------------------
    # 内部辅助
    # ------------------------------------------------------------------

    def _first_user(self) -> Optional[str]:
        return next((log.get("user") for log in self.logs if log.get("user")), None)

    def _first_asset(self) -> Optional[str]:
        # 连接记录可由其他主机采集。集中失败明确指向一个认证服务时，优先查该服务的台账。
        targets = {}
        for row in self.logs:
            if (row.get("log_source") == "auth_log" and row.get("action_or_method") == "login_failure"
                    and row.get("src_ip") and row.get("user") and row.get("asset_id") not in (None, "", "unknown")):
                targets.setdefault((row["asset_id"], row["src_ip"]), set()).add(row["user"])
        candidates = {asset for (asset, _), users in targets.items() if len(users) >= 3}
        if len(candidates) == 1:
            return next(iter(candidates))
        return next((log.get("asset_id") for log in self.logs if log.get("asset_id")), None)

    def _is_external(self, ip: str | None) -> bool:
        if not ip:
            return False
        if ip.startswith(_PRIVATE_PREFIXES) or ip.startswith(_PRIVATE_172):
            return False
        return True

    def _guess_attacker_ip(self, facts: Optional[dict[str, Any]] = None) -> Optional[str]:
        """从**攻击行为日志**定位攻击源。

        不再按 ``benign`` 标签排除：标签是人工标注，而"这条日志带注入载荷"是日志事实。
        优先取攻击日志的外部来源地址；当攻击全部表现为"受害主机主动外连"时
        （无 HTTP payload 的 C2），攻击方就是外连的目的地址。
        两者都没有时返回 ``None``（判正常的场景由 :meth:`_benign_subject` 决定填谁）。
        """
        facts = facts if facts is not None else self._behavior_facts()
        pool = facts["attack"] or facts["unexplained"] or facts["impact"]
        if pool and all(row.get("log_id") in facts.get("object_audits", {}) for row in pool):
            return pool[0].get("src_ip")
        counter: dict[str, int] = {}
        for log in pool:
            ip = log.get("src_ip")
            if self._is_external(ip):
                counter[ip] = counter.get(ip, 0) + 1
        if counter:
            return max(counter.items(), key=lambda kv: kv[1])[0]
        # 内网来源也能发起探测。仅在多端口与认证已配对或整组扫描指向同一来源时采用。
        linked = {t["source"] for t in facts.get("authentication_trails", [])}
        if len(linked) == 1:
            return next(iter(linked))
        if set(facts.get("kinds", [])) == {"Scan"}:
            sources = {r.get("src_ip") for r in pool if r.get("src_ip")}
            if len(sources) == 1 and self._probe_ids().intersection(r.get("log_id") for r in pool):
                return next(iter(sources))
        # C2 场景：攻击方是外连的目的地址（日志里它只出现在 dest_ip 上）
        for group in facts.get("outbound") or []:
            if group.corroborated and self._is_external(group.dest_ip):
                return str(group.dest_ip)
        if facts.get("dns_channels"):
            return facts["dns_channels"][0]["dest_ip"]
        return None

    def _benign_subject(self, facts: dict[str, Any]) -> Optional[str]:
        """判正常时 ``attacker_ip`` 该填谁：本次被调查行为的来源地址。

        结论是"没有攻击"，但字段仍需给出**被核查的对象**，否则下游无法追问
        "你到底核查了谁"。优先级：授权扫描源 → 账号行为来源 → 异常状态码来源 → 出现最多的来源。
        """
        scans = facts.get("authorized_scans") or []
        if scans:
            sources = [str(item["log"].get("src_ip")) for item in scans if item["log"].get("src_ip")]
            if sources:
                return sources[0]
        account = [log.get("src_ip") for log in self.logs if log.get("user") and log.get("src_ip")]
        if account:
            return max(set(account), key=account.count)
        noisy = [
            log.get("src_ip")
            for log in self.logs
            if log.get("src_ip") and int(log.get("status_code") or 0) >= 400
        ]
        if noisy:
            return max(set(noisy), key=noisy.count)
        every = [log.get("src_ip") for log in self.logs if log.get("src_ip")]
        return max(set(every), key=every.count) if every else None

    _KIND_QUERY = {
        "C2_Exfiltration": "内网主机向境外可疑地址持续外连、周期心跳与数据外传如何研判与处置",
        "Malicious_Upload": "Web 上传点被写入 webshell 后如何研判与处置，是否需要封禁来源 IP",
        "SQL_Injection": "Web 登录接口出现 SQL 注入载荷并成功响应后如何研判与处置",
        "XSS": "站内被投放脚本并出现会话复用（会话劫持）时如何研判与处置",
        "Path_Traversal_Privilege": "目录遍历与编号越权批量读取数据如何研判与处置",
        "Brute_Force": "多账号/单账号口令爆破后是否成功登录，如何研判与处置",
        "Scan": "可疑漏洞扫描探测如何研判，是否需要限速",
    }

    def _knowledge_query(self, kind: Optional[str] = None) -> str:
        """按已观察到的行为类构造检索问题（不依赖人工阶段标签）。"""
        kind = kind or self._leading_kind()
        if kind in self._KIND_QUERY:
            return self._KIND_QUERY[kind]
        return "可疑安全事件：如何结合多源日志研判并给出受控处置建议"

    #: 知识检索优先级。摘要和分类按实际发生时间排列。
    _TYPE_ORDER = (
        "Scan",
        "Brute_Force",
        "SQL_Injection",
        "XSS",
        "Path_Traversal_Privilege",
        "Malicious_Upload",
        "C2_Exfiltration",
    )
    _EXPLOIT_KINDS = {"SQL_Injection", "XSS", "Path_Traversal_Privilege", "Malicious_Upload"}

    def _stage_times(self, facts):
        """摘要、证据说明和分类共用每个阶段首次命中的时间。"""
        codes = set(facts.get("kinds") or [])
        first_seen = {}
        for log in facts["attack"]:
            for code in facts["log_kinds"].get(str(log.get("log_id")), []):
                stamp = self._event_time(log)
                first_seen[code] = min(first_seen.get(code, stamp), stamp)
        ordered = sorted(codes, key=lambda code: (first_seen.get(code, _dt.datetime.min.replace(tzinfo=_dt.timezone.utc)), code))
        return ordered, first_seen

    def _attack_type(self, facts: dict[str, Any]) -> str:
        """按时间排列阶段，最新阶段写在最前。"""
        ordered, first_seen = self._stage_times(facts)
        # 同时命中的类别不声称先后；只输出最后时刻的一类，其余在依据中保留。
        if len(set(first_seen.values())) < len(first_seen):
            ordered = ordered[-1:]
        return "_After_".join(reversed(ordered)) if ordered else "Unknown_Attack"

    #: 类别 → 摘要措辞（摘要里声称的每个阶段都必须有对应日志）
    _KIND_PHRASE = {
        "Scan": "扫描探测",
        "Brute_Force": "账号爆破",
        "SQL_Injection": "SQL 注入尝试",
        "XSS": "跨站脚本尝试",
        "Path_Traversal_Privilege": "目录遍历/越权访问",
        "Malicious_Upload": "恶意上传或 webshell 访问",
        "C2_Exfiltration": "可疑外连",
    }

    def _chain_summary(
        self, facts: dict[str, Any], attacker: str | None, asset: str
    ) -> str:
        """摘要只陈述**有日志证据**的行为，不按标签编造阶段。"""
        per_kind: dict[str, int] = {}
        for kinds in (facts.get("log_kinds") or {}).values():
            for kind in kinds:
                per_kind[kind] = per_kind.get(kind, 0) + 1

        if "Brute_Force" in per_kind:
            # 只统计进入本次结论的失败尝试。双端记录和后续成功登录都保留在证据中。
            matched = [row for row in facts["attack"]
                       if "Brute_Force" in facts["log_kinds"].get(row.get("log_id"), [])]
            attempts = behavior_rules.assess_authentication(matched).attempts
            if attempts:
                per_kind["Brute_Force"] = attempts

        seg = []
        for code in self._stage_times(facts)[0]:
            if code == "Malicious_Upload" and facts.get("upload_pairs"):
                sent, visits = (set(keys) for keys in zip(*facts["upload_pairs"], strict=True))
                seg.append(f"有 {len(sent)} 条可疑脚本提交记录，随后有 {len(visits)} 条同名文件访问记录")
            elif per_kind.get(code):
                seg.append(f"{self._KIND_PHRASE.get(code, code)} {per_kind[code]} 次")
        if not seg:
            seg.append("观察到未解释的行为")

        if facts["attack"] and all(r["log_id"] in facts["object_audits"] for r in facts["attack"]):
            rejected = len(facts["denied_attempts"])
            executed = sum(f == "denied_completed" for f in facts["object_audits"].values())
            parts = []
            if rejected:
                parts.append(f"检测到针对他人对象的连续越权写入尝试，应用已拦截所列 {rejected} 次操作。")
            if executed:
                parts.append(f"授权拒绝后仍有 {executed} 次操作执行完成，需按请求编号核实并撤销未授权变更。")
            return "".join(parts)

        if facts.get("dns_channels") and set(per_kind) == {"C2_Exfiltration"}:
            group = facts["dns_channels"][0]
            matches = len(group["session_pairs"])
            support = (f"{matches} 条连接与 TXT 查询的会话和时间匹配。" if matches else
                       f"同期有 {group['connections']} 条周期性 DNS 连接，缺少逐条会话匹配。")
            return (
                f"{asset} 向 {group['dest_ip']} 周期性发送 TXT 查询，"
                f"观测到 {group['distinct']} 个不同长标签，典型间隔 {group['interval']:.0f} 秒。"
                f"{support}疑似 DNS 隧道通信，需核实进程和授权。"
            )
        if set(per_kind) == {"C2_Exfiltration"}:
            for group in facts["outbound"]:
                exchange = group.signals.get("web_exchange")
                transfer = group.signals.get("transfer")
                if group.corroborated and transfer and group.dest_ip == attacker:
                    return (f"{asset} 主动外连，先出现 {len(transfer['connections'])} 次周期性小流量通信，"
                            f"随后一条连接外发 {transfer['sent']} 字节。需核对传输内容与任务授权。")
                if group.corroborated and exchange and group.dest_ip == attacker:
                    return (
                        f"{asset} 主动外连，向同一接口发起 {len(exchange['reads'])} 次 GET，"
                        f"间隔中位数 {exchange['interval']:.0f} 秒。同期有 {len(exchange['connections'])} 条长连接，"
                        "随后向另一接口提交 POST。疑似控制通信，需核实业务用途。"
                    )
        if facts.get("path_revisits") and set(per_kind) == {"Scan", "Path_Traversal_Privilege"}:
            return (f"{asset} 先记录了配置文件探测和两个不同目录外目标的访问失败。"
                    "同一来源随后回访被拒绝的路径，网站返回 200。已观察到目录遍历尝试，文件读取结果待核实。")
        text = f"{asset} 的调查对象为 {attacker or '未确定'}。" + "，".join(seg)
        if facts.get("c2"):
            text += "。该资产已建立对外连接"
        if facts.get("upload_network_context"):
            text += f"。文件访问后另有 {len(facts['upload_network_context'])} 条外连记录待核查"
        followups = facts.get("web_followups") or {}
        if followups.get("sessions"):
            text += "。用户浏览脚本提交页面后，同一账号和会话从脚本提交来源发起请求"
        if any(batch.get("script_id") for batch in facts.get("enumerations", [])):
            text += "。该会话随后访问多个对象，疑似越权"
        if exports := followups.get("exports"):
            size = sum(item["bytes_out"] for item in exports)
            text += f"。同一来源随后发起 {len(exports)} 次导出或下载请求，响应共 {size} 字节"
        if (facts.get("auth") or behavior_rules.AuthAssessment()).compromise:
            text += "。同一来源在多次失败后成功登录，需核对实际登录人和会话操作"
        if not facts.get("c2") and facts.get("responded"):
            text += "。攻击请求得到响应（未确认利用成功）"
        return text + "。"

    def _record_conclusion_basis(
        self,
        facts: dict[str, Any],
        *,
        attack_type: str,
        risk: str,
        summary: str,
        attacker_ip: Optional[str],
    ) -> None:
        """记录"分类 / 风险 / 攻击源 / 摘要"分别依据哪些日志，供轨迹核对。

        只写日志编号与规则名，不重复存日志正文。
        """
        kind_logs: dict[str, list[str]] = {}
        for log_id, kinds in (facts.get("log_kinds") or {}).items():
            for kind in kinds:
                kind_logs.setdefault(kind, []).append(str(log_id))

        compromise = bool((facts.get("auth") or behavior_rules.AuthAssessment()).compromise)
        if risk == "HIGH":
            risk_pool = facts["c2"] or facts["impact"] or facts["responded"] or (
                facts["auth"].success_logs if compromise else []
            )
            if facts.get("object_audits") and all(r["log_id"] in facts["object_audits"] for r in facts["attack"]):
                risk_rule = "应用拒绝授权后仍执行完成"
            elif facts["c2"]:
                risk_rule = "已建立对外连接"
            elif facts["impact"]:
                risk_rule = "出现会话复用或攻击源批量导出等影响迹象"
            elif compromise:
                risk_rule = "同一来源在多次认证失败后成功登录，账号有被冒用风险"
            else:
                risk_rule = "强特征请求得到响应（未确认利用成功）"
        elif risk == "MEDIUM":
            risk_pool = facts["attack"]
            risk_rule = ("应用已拦截针对多个他人对象的写入尝试" if facts.get("denied_attempts")
                         else "存在强攻击特征但请求未被受理/无响应")
        else:
            risk_pool = []
            risk_rule = "未确认攻击"

        src_pool = facts["attack"] or facts["unexplained"] or facts["impact"]
        # 攻击源可能来自 src_ip（有载荷的攻击），也可能只出现在 dest_ip（受害主机主动外连）
        attacker_log_ids = sorted(
            str(log["log_id"])
            for log in src_pool
            if log.get("log_id")
            and (log.get("src_ip") == attacker_ip or log.get("dest_ip") == attacker_ip)
        )
        self.findings["conclusion_basis"] = {
            "attack_type": {
                "value": attack_type,
                "segments": [
                    {"code": code, "log_ids": sorted(kind_logs.get(code, []))}
                    for code in self._stage_times(facts)[0]
                ],
            },
            "risk_level": {
                "value": risk,
                "rule": risk_rule,
                "log_ids": sorted(str(row["log_id"]) for row in risk_pool if row.get("log_id")),
            },
            "attacker_ip": {
                # 与 AgentResults 口径一致：定位不到就是 unknown
                "value": attacker_ip or "unknown",
                "log_ids": attacker_log_ids,
            },
            "summary": {
                "text": summary,
                "stage_counts": {code: len(ids) for code, ids in kind_logs.items()},
            },
        }

    def _unknown_items(self, facts: Optional[dict[str, Any]] = None, *, action: str = "none") -> str:
        facts = facts if facts is not None else self._behavior_facts()
        missing: list[str] = []
        for log_id, reason in self.findings.get("request_target_errors", {}).items():
            missing.append(f"{log_id}：{reason}，保留待查")
        if facts.get("auth") and facts["auth"].compromise:
            missing.append("登录结果无法证明账号归属，需核对本人授权和登录后的操作。")
        if facts.get("sessions"):
            missing.append("核对页面实际渲染内容、会话签发记录和设备变化，确认是否发生会话劫持。")
        if facts.get("denied_attempts"):
            missing.append("按请求编号核对发起账号、会话及批量操作授权，检查同期是否有其他操作成功。")
        if (facts.get("web_followups") or {}).get("exports"):
            missing.append("核对导出任务、访问授权和响应内容，确认是否包含敏感数据。")
        if facts.get("authentication_trails"):
            missing.append("网络记录只用于核对端点和时间，登录结果以认证服务记录为准。")
        if facts.get("upload_pairs"):
            missing.append("核对文件落盘路径和服务进程记录，确认同名文件是否执行。")
            if facts.get("upload_network_context") or facts.get("c2"):
                missing.append("按连接时刻核对发起进程，尚未确认外连由上传文件触发。")
        if facts.get("enumerations"):
            missing.append("需核对会话归属、对象访问授权和应用处理结果。")
        if facts.get("path_revisits"):
            missing.append("核对回访请求对应的文件访问审计及响应内容，确认是否读取了目录外文件。")
        if facts.get("independent_probes"):
            missing.append("另有探测记录与本次异常请求的访客或服务未能对应，需分开核查。")
        if facts.get("independent_requests"):
            missing.append("同时存在其他访客的异常请求，按来源分案核对后再处置。")
        if facts.get("dns_channels"):
            missing.append("目的地址仅标识 DNS 对端。需核实解析器授权、进程来源与实际传输内容，尚未确认数据泄露。")
        if any(g.corroborated and (g.signals.get("web_exchange") or g.signals.get("transfer"))
               for g in facts.get("outbound", [])):
            missing.append("需核实发起进程、监控与备份任务授权及实际发送内容，尚未确认数据泄露。")
        if facts.get("tentative_probes") or (facts.get("probe_context") and "Scan" not in facts["kinds"]):
            missing.append("另有零散探测线索，未确认其构成独立阶段。")
        if facts.get("error_attempts"):
            missing.append("另有请求返回服务端错误，需补查执行审计。")
        if not self._guess_attacker_ip(facts) and facts["has_attack"]:
            missing.append("处置目标未能定位，交人工复核，不建议封禁")
        times = [log.get("timestamp") for log in facts["attack"]]
        if len(set(facts.get("kinds", []))) > 1 and (
            len(set(times)) < len(times)
            or any(len(kinds) > 1 for kinds in facts["log_kinds"].values())
        ):
            missing.append("部分分类同时命中，时序不确定；主分类外的类别保留在 conclusion_basis")
        if facts["has_attack"]:
            if action == "none":
                reason = self.findings.get("response_restriction")
                if reason in {"allowlist_ip", "allowlist_asset", "protected_asset"}:
                    missing.append("该目标受处置策略保护，保留告警并核对来源授权和操作时间。")
                elif reason == "masked_source":
                    missing.append("当前仅能定位脱敏网段，请在业务侧核对会话归属和单一访问来源。")
                elif reason in {"shared_source", "control_source"}:
                    missing.append("该地址为共享入口或对照来源，需结合账号与服务端访问记录确认操作人。")
                elif reason in {"dns_peer_only", "dns_source_only"}:
                    missing.append("DNS 记录不足以授权限制该地址，请核实发起进程与通信对象。")
                else:
                    missing.append("未生成可提交的处置建议，交人工复核")
            elif action == "rate_limit":
                missing.append("仅生成限速建议；本调查器未调用处置工具")
            else:
                missing.append("处置建议尚未经过人工审批，未提交处置申请")
        if facts["unexplained"]:
            missing.append("另有未解释的访问或服务异常，需核对身份与响应记录。")
        if not self.findings.get("context") or not (self.findings["context"].get("total") or 0):
            missing.append("未取得账号行为基线与资产重要性上下文")
        retrieval = self.findings.get("knowledge_status")
        state = self.retrieval_state
        if retrieval is None:
            missing.append("未调用知识检索工具")
        elif state == "failed":
            missing.append("知识检索调用失败：" + redact_text(str(retrieval.get("message") or retrieval.get("code"))))
        elif state in {"degraded", "degraded_zero_hit"}:
            missing.append(
                "知识检索处于降级模式（"
                + str(self.retrieval_meta.get("retrieval_mode") or "未知")
                + "，非混合检索），结论仅作本地验证参考"
                + ("；本次降级检索零命中" if state == "degraded_zero_hit" else "")
            )
        elif state == "zero_hit" or not self.findings.get("knowledge"):
            missing.append("知识检索成功但零命中，处置建议缺少标准依据")
        # 维护窗口 never_exempt 命中：窗口不构成豁免，告警与证据照常保留
        hits = ((self.findings.get("authorization") or {}).get("evidence") or {}).get("never_exempt_hits") or []
        if hits:
            missing.append(
                "维护窗口 never_exempt 命中 "
                + "、".join(str(item.get("log_id")) for item in hits[:5])
                + "，窗口不作为豁免依据"
            )
        pattern = facts.get("benign_pattern") or {}
        if pattern.get("established") and facts.get("unexplained"):
            missing.append("已按低频登录重试模式解释，未见攻击载荷/越权/外连")
        resp = self.findings.get("response") or {}
        if resp.get("status") == "approval_required":
            missing.append(f"处置单 {resp.get('approval_id')} 仍在待审批，处置尚未生效")
        if not missing:
            return ""
        return "；".join(missing) + "。"


# ---------------------------------------------------------------------------
# 默认执行器：转发到 Mock 工具服务（与 HTTP / MCP 同一份实现）
# ---------------------------------------------------------------------------


def default_tools() -> dict[str, Callable[[dict[str, Any]], dict[str, Any]]]:
    from api import app as api_app  # 延迟导入，避免测试注入时被强依赖
    from api.schemas import (
        GetContextRequest,
        QueryLogsRequest,
        RequestResponseRequest,
        SearchKnowledgeRequest,
    )

    def _unwrap(result: Any) -> dict[str, Any]:
        if hasattr(result, "model_dump"):
            return result.model_dump()
        # JSONResponse（错误分支）
        import json

        return json.loads(result.body.decode("utf-8"))

    return {
        "query_logs": lambda a: _unwrap(api_app.query_logs(QueryLogsRequest(**a))),
        "get_context": lambda a: _unwrap(api_app.get_context(GetContextRequest(**a))),
        "search_knowledge": lambda a: _unwrap(api_app.search_knowledge(SearchKnowledgeRequest(**a))),
        "request_response": lambda a: _unwrap(
            api_app.request_response(RequestResponseRequest(**a))
        ),
    }


if __name__ == "__main__":  # pragma: no cover - 手动演示
    from api.evidence_check import registry

    registry.clear()
    session = InvestigationSession(
        case_id="EVAL-CHAIN-001",
        seed_trace_id="CHAIN-ATTACK-01",
        seed_asset_id="web-prod-01",
    )
    final = session.run()
    print(f"轮次：{session.round}，证据：{len(session.evidence_ids)} 条")
    for c in session.calls:
        print(f"  - {c.tool}: {c.why}")
    print(final.model_dump_json(indent=2))
