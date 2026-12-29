"""独立隔离靶机：按受控处置台账实时返回 403 / 429 / 200。

定位（Issue #82 · Week 6 亮点冲刺）
--------------------------------
本模块只服务一个**独立隔离的模拟 Web 靶机**，用于答辩现场演示"真实 HTTP 入口受控自防御"：

* 读取 ``response_executor.list_actions()`` 的生效台账（不读宿主机网络配置、不调用任何
  防火墙/SSH/iptables 命令，绝不触碰 NAS 宿主机与校园物理网络）；
* 命中 ``block_ip`` / ``block_ip_short_term`` 生效动作 → 对攻击源 IP 返回 **403**，
  页面明确写出 ``Blocked by SecLog-Agent`` / ``Action ID`` / ``Expires UTC``；
* 命中 ``rate_limit`` 生效动作 → 对攻击源 IP 返回 **429 Too Many Requests**；
* 其他正常访客 IP → 始终 **200 OK**（零误伤）；
* `/healthz` 健康探针静默返回 200 `ok`，**不写访问日志**，避免容器探活污染证据窗口；
* 动作到期并由 ``/tools/sweep_expired`` 撤销后，原攻击源立即恢复 **200 OK**（自动自愈）；
* 每次业务请求按 Nginx combined 格式追加到靶机自己的访问日志，供实时监听脚本消费。

边界：仅影响靶机进程自身的 HTTP 入口；动作目标按 IP 精确匹配，不做网段扩大。
"""

from __future__ import annotations

import html
import json
import os
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs
from uuid import uuid4

from . import response_executor

BLOCK_ACTIONS = frozenset({"block_ip", "block_ip_short_term"})
RATE_LIMIT_ACTION = "rate_limit"
NORMAL_STATUS = 200
BLOCKED_STATUS = 403
RATE_LIMITED_STATUS = 429
HEALTH_PATH = "/healthz"

_MONTHS = (
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
)
_log_lock = threading.Lock()


@dataclass(frozen=True)
class TargetDecision:
    """一次靶机请求的判定结果（纯数据，无副作用）。"""

    status: int = NORMAL_STATUS
    action: str = ""
    action_id: str = ""
    expires_at: str = ""
    case_id: str = ""
    asset_id: str = ""

    @property
    def blocked(self) -> bool:
        return self.status != NORMAL_STATUS


def _now() -> datetime:
    return datetime.now(timezone.utc)


def log_path() -> Path:
    """靶机访问日志路径：``LAB_TARGET_ACCESS_LOG`` 优先，其次状态目录。"""
    explicit = os.getenv("LAB_TARGET_ACCESS_LOG", "").strip()
    if explicit:
        return Path(explicit)
    return response_executor.state_dir() / "lab_target_access.log"


def _active_records(actions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """筛出真正处于生效状态的处置动作（已撤销、已到期或非 IP 动作一律忽略）。"""
    active: List[Dict[str, Any]] = []
    for item in actions or []:
        if not isinstance(item, dict):
            continue
        if item.get("lifecycle") != response_executor.EXECUTED or item.get("expired"):
            continue
        action = str(item.get("action") or "").strip()
        if action not in BLOCK_ACTIONS and action != RATE_LIMIT_ACTION:
            continue
        target = str(item.get("target") or "").strip()
        if not target:
            continue
        active.append(item)
    return active


def _newest(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    return sorted(
        items,
        key=lambda item: (
            str(item.get("executed_at") or item.get("ts") or ""),
            str(item.get("action_id") or ""),
        ),
    )[-1]


def resolve_decision(
    remote_ip: str,
    *,
    asset_id: str = "web-prod-01",
    actions: Optional[List[Dict[str, Any]]] = None,
    now: Optional[datetime] = None,
) -> TargetDecision:
    """根据生效台账判定某源 IP 访问靶机时应返回的 HTTP 状态。

    ``actions`` 仅供测试注入；默认每次调用都重新读取
    ``response_executor.list_actions()``，保证审批通过或到期解除后下一请求即时生效。
    同一 IP 同时命中封禁与限速时，封禁优先级更高。
    """
    ip = str(remote_ip or "").strip()
    if not ip:
        return TargetDecision()
    moment = now or _now()
    source = actions if actions is not None else response_executor.list_actions(now=moment)
    # 生产演练只接受本资产的动作。单站旧夹具可在默认演练站点读取没有资产编号的历史回执。
    legacy = asset_id == "web-prod-01" and os.getenv("LAB_TARGET_REQUIRE_ASSET") != "1"
    hits = [
        item for item in _active_records(source)
        if str(item.get("target") or "").strip() == ip
        and item.get("target_type", "web") == "web"
        and ((asset_id and item.get("asset_id") == asset_id) or (legacy and not item.get("asset_id")))
    ]
    if not hits:
        return TargetDecision()
    blocks = [item for item in hits if str(item.get("action") or "").strip() in BLOCK_ACTIONS]
    if blocks:
        chosen = _newest(blocks)
        return TargetDecision(
            status=BLOCKED_STATUS,
            asset_id=str(chosen.get("asset_id") or ""),
            action=str(chosen.get("action") or ""),
            action_id=str(chosen.get("action_id") or ""),
            expires_at=str(chosen.get("expires_at") or ""),
            case_id=str(chosen.get("case_id") or ""),
        )
    chosen = _newest(hits)
    return TargetDecision(
        status=RATE_LIMITED_STATUS,
        asset_id=str(chosen.get("asset_id") or ""),
        action=str(chosen.get("action") or ""),
        action_id=str(chosen.get("action_id") or ""),
        expires_at=str(chosen.get("expires_at") or ""),
        case_id=str(chosen.get("case_id") or ""),
    )


def _page(title: str, rows: List[str], body_html: str = "") -> str:
    row_html = "".join(f"<p>{row}</p>" for row in rows)
    return (
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
        f"<title>{html.escape(title)}</title></head><body>"
        f"<h1>{html.escape(title)}</h1>{row_html}{body_html}</body></html>"
    )


def render_page(decision: TargetDecision, target: str, asset_id: str) -> Tuple[int, str, str]:
    """返回 ``(status, content_type, body_text)``。"""
    path = str(target or "/").split("?", 1)[0]
    if decision.status == BLOCKED_STATUS:
        rows = [
            "<strong>Blocked by SecLog-Agent</strong>",
            f"Action ID: {html.escape(decision.action_id or '-')}",
            f"Expires UTC: {html.escape(decision.expires_at or '-')}",
            f"Action: {html.escape(decision.action)} | Case: {html.escape(decision.case_id or '-')}",
            "本响应仅作用于独立隔离靶机入口，未触碰 NAS 宿主机 SSH 与校园物理防火墙。",
        ]
        return (
            BLOCKED_STATUS,
            "text/html; charset=utf-8",
            _page("403 Forbidden · SecLog-Agent 受控封禁", rows),
        )
    if decision.status == RATE_LIMITED_STATUS:
        rows = [
            "<strong>Rate limited by SecLog-Agent</strong>",
            f"Action ID: {html.escape(decision.action_id or '-')}",
            f"Expires UTC: {html.escape(decision.expires_at or '-')}",
            f"Action: {html.escape(decision.action)} | Case: {html.escape(decision.case_id or '-')}",
            "当前来源触发受控限速，到期自动解除。",
        ]
        return (
            RATE_LIMITED_STATUS,
            "text/html; charset=utf-8",
            _page("429 Too Many Requests · SecLog-Agent 受控限速", rows),
        )
    safe_path = html.escape(path)
    links = (
        "<hr><h2>模拟探测入口（仅靶机自身演示）</h2>"
        "<ul>"
        "<li><a href=\"/.env\">/.env 敏感文件探测</a></li>"
        "<li><a href=\"/search?id=1%27%20UNION%20SELECT%201,2,3--\">SQL 注入探测（UNION SELECT）</a></li>"
        "<li><a href=\"/../../etc/passwd\">路径遍历探测</a></li>"
        "<li><a href=\"javascript:location.reload()\">高频刷新</a></li>"
        "</ul>"
    )
    rows = [
        f"独立隔离靶机（asset_id={html.escape(asset_id)}）",
        f"当前路径：<code>{safe_path}</code>",
        "HTTP 200 OK —— 正常业务未被阻断。",
    ]
    return NORMAL_STATUS, "text/html; charset=utf-8", _page("SecLog-Agent 独立靶机", rows, links)


def _clean_log_field(value: Any) -> str:
    text = str(value if value is not None else "-")
    return "".join(
        "_" if ch in "\r\n\t" else ("" if ch == "\"" else ch)
        for ch in text
    ) or "-"


def format_access_log(
    *,
    remote_ip: str,
    method: str,
    target: str,
    status: int,
    bytes_sent: int,
    user: str = "-",
    referer: str = "-",
    user_agent: str = "-",
    now: Optional[datetime] = None,
) -> str:
    """按 Nginx combined 文本格式写一行访问日志（不含敏感请求体）。"""
    moment = (now or _now()).astimezone(timezone.utc)
    stamp = (
        f"{moment.day:02d}/{_MONTHS[moment.month - 1]}/{moment.year:04d}:"
        f"{moment.hour:02d}:{moment.minute:02d}:{moment.second:02d} +0000"
    )
    request = f"{_clean_log_field(method)} {_clean_log_field(target)} HTTP/1.1"
    return (
        f"{_clean_log_field(remote_ip)} - {_clean_log_field(user)} [{stamp}] "
        f"\"{request}\" {int(status)} {max(0, int(bytes_sent))} "
        f"\"{_clean_log_field(referer)}\" \"{_clean_log_field(user_agent)}\""
    )


def append_access_log(line: str, path: Optional[Path] = None) -> None:
    target = Path(path) if path is not None else log_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with _log_lock, target.open("a", encoding="utf-8") as handle:
        handle.write(line.rstrip("\n") + "\n")


class TargetApp:
    """靶机 HTTP 应用核心：可脱离 socket 单测，也可被标准库 HTTPServer 调用。"""

    def __init__(
        self,
        *,
        access_log: Optional[Path] = None,
        asset_id: Optional[str] = None,
        now_fn: Optional[Callable[[], datetime]] = None,
        actions_fn: Optional[Callable[[datetime], List[Dict[str, Any]]]] = None,
        missing_prefix: Optional[str] = None,
        request_guard: bool | None = None,
        on_block: Callable[[dict], None] | None = None,
    ) -> None:
        self.access_log = Path(access_log) if access_log is not None else log_path()
        self.asset_id = (asset_id or os.getenv("LAB_TARGET_ASSET_ID", "web-prod-01")).strip()
        self._now = now_fn or _now
        self._actions_fn = actions_fn
        self._missing_prefix = missing_prefix
        self.guarded = os.getenv("LAB_TARGET_REQUEST_GUARD") == "1" if request_guard is None else request_guard
        self._on_block = on_block

    def _actions(self, moment: datetime) -> List[Dict[str, Any]]:
        if self._actions_fn is not None:
            return self._actions_fn(moment)
        return response_executor.list_actions(now=moment)

    def handle(
        self,
        method: str,
        target: str,
        remote_ip: str,
        headers: Optional[Dict[str, str]] = None,
        body: bytes = b"",
        *,
        server_port: int | None = None,
    ) -> Tuple[int, Dict[str, str], bytes]:
        request_headers = {str(k).lower(): v for k, v in (headers or {}).items()}
        path_only = str(target or "/").split("?", 1)[0]
        if path_only == HEALTH_PATH:
            # 容器健康探针：直接返回 ok，不读台账、不写访问日志，避免污染证据窗口
            payload = b"ok"
            return NORMAL_STATUS, {
                "Content-Type": "text/plain; charset=utf-8",
                "Content-Length": str(len(payload)),
                "Cache-Control": "no-store",
            }, payload
        moment = self._now()
        decision = resolve_decision(
            remote_ip, asset_id=self.asset_id, actions=self._actions(moment), now=moment
        )
        rule = None
        if self.guarded and decision.status == NORMAL_STATUS:
            from .request_guard import check

            rule = check(method, target, request_headers, body)
        if rule:
            status, content_type, text = BLOCKED_STATUS, "text/plain; charset=utf-8", "Request rejected"
        else:
            status, content_type, text = render_page(decision, target, self.asset_id)
        # 隔离演练以无业务数据的虚构路径产生真实 404，封禁或限速仍优先执行。
        if status == NORMAL_STATUS and self._missing_prefix and path_only.startswith(self._missing_prefix):
            status, content_type, text = 404, "text/plain", "Not Found"
        payload = text.encode("utf-8")
        user = str(request_headers.get("x-lab-user") or "-")
        if user == "-" and "?" in str(target) and not self.guarded:
            query = parse_qs(str(target).split("?", 1)[1])
            user = str((query.get("user") or ["-"])[0])[:64]
        request_id = "GUARD-" + uuid4().hex[:18] if rule else ""
        if self.guarded or decision.asset_id:
            # 请求级拒绝与访客限制可能都返回 403。编号由服务端生成，来访者不能通过请求头指定。
            access_line = json.dumps({
                "time_iso8601": moment.astimezone(UTC).isoformat(timespec="seconds"),
                "remote_addr": remote_ip, "request": f"{method} {path_only} HTTP/1.1",
                "status": status, "body_bytes_sent": len(payload), "asset_id": self.asset_id,
                # 仅记录服务端实际监听的端口，Host 和代理请求头里的端口不能作为限速依据。
                **({"server_port": server_port} if server_port is not None else {}),
                "action_id": decision.action_id, "guard_rule": rule, "guard_id": request_id,
            }, separators=(",", ":"))
        else:
            access_line = format_access_log(
                remote_ip=remote_ip, method=method, target=target, status=status, bytes_sent=len(payload),
                user=user, referer=str(request_headers.get("referer") or request_headers.get("referrer") or "-"),
                user_agent=str(request_headers.get("user-agent") or "-"), now=moment,
            )
        append_access_log(access_line, self.access_log)
        response_headers = {
            "Content-Type": content_type,
            "Content-Length": str(len(payload)),
            "Cache-Control": "no-store",
        }
        if rule:
            response_headers["X-SecLog-Guard"] = rule
            response_headers["X-SecLog-Request-Id"] = request_id
            if self._on_block:
                self._on_block({
                    "request_id": request_id, "source": remote_ip, "asset_id": self.asset_id,
                    "timestamp": moment.isoformat(), "method": method, "rule": rule, "status_code": status,
                })
        if decision.action_id:
            response_headers["X-SecLog-Action-Id"] = decision.action_id
        if status == RATE_LIMITED_STATUS:
            response_headers["Retry-After"] = "60"
        return status, response_headers, payload
