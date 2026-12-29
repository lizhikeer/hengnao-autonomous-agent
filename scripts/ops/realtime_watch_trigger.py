#!/usr/bin/env python3
"""实时日志监听与自动告警触发（Issue #82 · P1）。

每 ``--interval`` 秒（默认 10 秒）轮询靶机新增访问日志：
1. 按字节偏移只读取新增行，复用 ``scripts/log_cleaners/normalize_logs.py`` 洗成 18 字段，
   入库 ClickHouse 前对外部 IP 做末段脱敏（告警与处置仍使用完整来源 IP）；
2. 调用现有 ``scripts/detect_clues.py`` 做规则 + UEBA 基线初筛；
3. 正常请求静默放行；筛出高可疑线索后组装标准告警 JSON：
   - 配置了恒脑开放服务凭据（``HENGNAO_OPENAPI_BASE_URL`` / ``HENGNAO_APP_KEY`` /
     ``HENGNAO_APP_SECRET`` / ``HENGNAO_AGENT_ID``）→ 自动 POST 拉起恒脑工作流；
   - 未配置或调用失败 → 落盘待查工单 ``pending_tickets.jsonl`` + 复用
     ``notify_bridge`` / ``email_notifier`` 发送受控测试告警邮件（无 SMTP 凭据自动进 outbox）
     + 终端高亮输出告警载荷；
4. 游标文件记录文件偏移与按日日志序号，失败时不推进游标，下轮自动重试。

用法：
    python scripts/ops/realtime_watch_trigger.py --once          # 处理一轮后退出
    python scripts/ops/realtime_watch_trigger.py                 # 每 10 秒持续监听
    python scripts/ops/realtime_watch_trigger.py --once --skip-clickhouse  # 本地离线演练
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[2]
for _path in (str(ROOT), str(ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from ai_engine.redaction import redact_text  # noqa: E402
from ai_engine.results_schema import AgentResults  # noqa: E402
from operations import lab_target, notify_bridge, response_executor  # noqa: E402
from scripts.log_cleaners import normalize_logs  # noqa: E402

DEFAULT_INTERVAL = 10.0
OPENAPI_TIMEOUT_SECONDS = 180
# 现场出现过第 194 秒才送达校验的只读调查。只增加接收回执的等待时间，动作时效仍由执行器核验。
INVESTIGATION_TIMEOUT_SECONDS = 240
# 仅常驻巡检可在超时后继续接收原连接。迟到结论由巡检端单独核查，不能提交动作。
LATE_RECEIVE_SECONDS = 90
DEFAULT_ASSET_ID = "web-prod-01"
DEFAULT_DEST_IP = "10.0.0.15"
#: 规则命中里属于"高可疑"的攻击类型；扫描/注入/上传/外连等单条即触发告警。
HIGH_SIGNAL_TYPES = frozenset(
    {
        "sql_injection",
        "xss",
        "path_traversal",
        "path_traversal_privilege",
        "malicious_upload",
        "webshell_access",
        "scanning_probe",
        "c2_exfiltration",
        "c2_callback",
        "suspicious_outbound",
        "data_exfiltration",
        "brute_force",
        "credential_stuffing",
    }
)
ACTION_BY_TYPE = {
    "sql_injection": "block_ip",
    "xss": "block_ip",
    "path_traversal": "block_ip",
    "malicious_upload": "block_ip_short_term",
    "webshell_access": "block_ip",
    "scanning_probe": "block_ip_short_term",
    "c2_exfiltration": "block_ip_short_term",
    "c2_callback": "block_ip_short_term",
    "suspicious_outbound": "block_ip_short_term",
    "data_exfiltration": "block_ip_short_term",
    "brute_force": "block_ip_short_term",
    "credential_stuffing": "block_ip_short_term",
}


def _utc_iso(moment: Optional[datetime] = None) -> str:
    return (moment or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat(timespec="seconds")


def mask_external_ip(value: str) -> str:
    """仅对外部可路由 IP 脱敏末段（IPv4 -> /24，IPv6 -> /64）；内网/回环保留原值。"""
    text = str(value or "").strip()
    if not text:
        return text
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return text
    if not addr.is_global:
        return text
    prefix = 24 if addr.version == 4 else 64
    return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False).network_address)


def mask_records_for_ingest(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """返回脱敏副本用于 ClickHouse 入库（不改动供检测与告警使用的原始记录）。"""
    masked: list[dict[str, Any]] = []
    for record in records:
        item = dict(record)
        for field in ("src_ip", "dest_ip"):
            if item.get(field):
                item[field] = mask_external_ip(str(item[field]))
        masked.append(item)
    return masked


def _extract_query(line: str) -> str:
    request = ""
    if line.startswith("{"):
        try:
            obj = json.loads(line)
            request = str(obj.get("request") or obj.get("request_uri") or obj.get("uri") or "")
        except json.JSONDecodeError:
            request = ""
    else:
        parts = line.split('"')
        request = parts[1] if len(parts) > 1 else ""
    target = request.split(" ")[1] if len(request.split(" ")) > 1 else request
    if "?" not in target:
        return ""
    return unquote(target.split("?", 1)[1])[:500]


def normalize_lines(
    lines: list[str],
    *,
    state: dict[str, Any],
    trace_id: str = "LAB-TARGET",
    asset_id: str = DEFAULT_ASSET_ID,
    dest_ip: str = DEFAULT_DEST_IP,
    dest_port: int = 80,
) -> tuple[list[dict[str, Any]], int]:
    """复用 normalize_logs 把靶机原始访问日志洗成 18 字段并通过 Schema 校验。"""
    records: list[dict[str, Any]] = []
    skipped = 0
    serials = state.setdefault("serials", {})
    for line in lines:
        record = normalize_logs.parse_nginx_line(
            line, trace_id, asset_id, dest_ip=dest_ip, dest_port=dest_port
        )
        if record is None:
            skipped += 1
            continue
        query = _extract_query(line)
        if query and not record.get("payload_summary"):
            record["payload_summary"] = redact_text(query)
        elif record.get("payload_summary"):
            record["payload_summary"] = redact_text(str(record["payload_summary"]))
        date_key = str(record.get("timestamp") or "")[:10].replace("-", "") or datetime.now(
            timezone.utc
        ).strftime("%Y%m%d")
        number = int(serials.get(date_key, 0)) + 1
        serials[date_key] = number
        record["log_id"] = f"LOG-{date_key}-{number:04d}"
        # 查询串是在 parse 之后补进 payload_summary 的，这里结合 payload 重新推断攻击阶段；
        # ingest_clickhouse 要求 18 字段中的 attack_stage_hint 非空，弱特征未命中时按规范记为 unknown
        hint = record.get("attack_stage_hint") or normalize_logs.infer_stage_hint(
            "nginx_access",
            record.get("action_or_method"),
            record.get("uri_or_target"),
            record.get("payload_summary"),
            record.get("user_agent"),
            record.get("src_ip"),
            record.get("dest_ip"),
            record.get("status_code"),
        )
        record["attack_stage_hint"] = hint or "unknown"
        if normalize_logs.validate_record(record):
            skipped += 1
            continue
        records.append(record)
    return records, skipped


def read_new_lines(path: Path, offset: int) -> tuple[list[str], int]:
    """按字节偏移读取完整新增行；半行留待下一轮，文件截断则从头读。"""
    if not path.exists():
        return [], 0
    if path.stat().st_size < offset:
        offset = 0
    with path.open("rb") as handle:
        handle.seek(offset)
        chunk = handle.read()
    if not chunk:
        return [], offset
    last_newline = chunk.rfind(b"\n")
    if last_newline < 0:
        return [], offset
    data = chunk[: last_newline + 1]
    lines = data.decode("utf-8", "replace").splitlines()
    return [line for line in lines if line.strip()], offset + len(data)


def _load_state(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"offset": 0, "serials": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("offset", 0)
            data.setdefault("serials", {})
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {"offset": 0, "serials": {}}


def _save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(temp, path)


def _run_clickhouse_ingest(records: list[dict[str, Any]], project_root: Path) -> None:
    if not records:
        return
    script = project_root / "scripts" / "ingest_clickhouse.py"
    with tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", suffix=".jsonl", delete=False, prefix="lab_target_batch_"
    ) as handle:
        temp_path = Path(handle.name)
        for record in mask_records_for_ingest(records):
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    try:
        completed = subprocess.run(
            [
                sys.executable,
                str(script),
                "--input",
                str(temp_path),
                "--batch-note",
                "realtime_watch_trigger 靶机实时监听",
            ],
            cwd=str(project_root),
            capture_output=True,
            encoding="utf-8",
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            timeout=120,
        )
        if completed.returncode != 0:
            raise RuntimeError(
                f"ClickHouse 入库失败（exit={completed.returncode}）："
                f"{(completed.stderr or completed.stdout)[-500:]}"
            )
    finally:
        try:
            temp_path.unlink()
        except OSError:
            pass


def run_detection(records: list[dict[str, Any]], project_root: Path, *, history=None) -> list[dict[str, Any]]:
    if not records:
        return []
    # 实时巡检显式传入独立历史（可以为空）。检测整个窗口，避免离线命令的默认条数截掉最新日志。
    if history is not None and project_root.resolve() == ROOT:
        from scripts.ops.stream_detection import detector

        return detector.run(records, history)
    script = project_root / "scripts" / "detect_clues.py"
    with tempfile.TemporaryDirectory(prefix="lab_target_detect_") as temp_dir:
        current_dir = Path(temp_dir) / "current"
        current_dir.mkdir()
        batch = current_dir / "batch.jsonl"
        history_args = []
        if history is not None:
            # 不让历史日志和本轮告警混在同一个递归读取目录中。
            previous = Path(temp_dir) / "previous.json"
            previous.write_text(json.dumps(history, ensure_ascii=False), encoding="utf-8")
            history_args = ["--history-file", str(previous)]
        output = Path(temp_dir) / "clues.json"
        batch.write_text(
            "\n".join(json.dumps(record, ensure_ascii=False) for record in records) + "\n",
            encoding="utf-8",
        )
        completed = subprocess.run(
            [
                sys.executable,
                str(script),
                "--from-files",
                str(current_dir),
                "--limit",
                "0",
                *history_args,
                "--output",
                str(output),
            ],
            cwd=str(project_root),
            capture_output=True,
            encoding="utf-8",
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            timeout=120,
        )
        if completed.returncode != 0:
            raise RuntimeError(
                f"detect_clues 初筛失败（exit={completed.returncode}）："
                f"{(completed.stderr or completed.stdout)[-500:]}"
            )
        try:
            payload = json.loads(output.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"detect_clues 输出不可解析：{exc}") from exc
        return [item for item in payload if isinstance(item, dict)]


def is_high_suspicion(anomaly: dict[str, Any]) -> bool:
    risk_level = str(anomaly.get("risk_level") or "").lower()
    try:
        score = float(anomaly.get("risk_score") or 0)
    except (TypeError, ValueError):
        score = 0.0
    attack_type = str(anomaly.get("attack_type") or "").lower()
    return risk_level in {"high", "critical"} or score >= 60 or attack_type in HIGH_SIGNAL_TYPES


def build_alert(
    anomalies: list[dict[str, Any]],
    records: list[dict[str, Any]],
    *,
    asset_id: str,
    now: Optional[datetime] = None,
) -> dict[str, Any]:
    """把高可疑异常整理成与调查/邮件/开放服务兼容的 11 字段标准告警 JSON。"""
    moment = now or datetime.now(timezone.utc)
    ordered = sorted(
        anomalies,
        key=lambda item: (
            {"low": 1, "medium": 2, "high": 3, "critical": 4}.get(
                str(item.get("risk_level") or "").lower(), 0
            ),
            float(item.get("risk_score") or 0),
        ),
        reverse=True,
    )
    primary = ordered[0]
    attack_type = str(primary.get("attack_type") or "unknown")
    known_log_ids = {str(record.get("log_id") or "") for record in records}
    evidence_ids: list[str] = []
    for item in ordered:
        for log_id in item.get("related_event_ids") or []:
            text = str(log_id)
            if text in known_log_ids and text not in evidence_ids:
                evidence_ids.append(text)
        event_id = str(item.get("event_id") or "")
        if event_id and event_id not in evidence_ids and event_id in known_log_ids:
            evidence_ids.append(event_id)
    if not evidence_ids:
        evidence_ids = [str(record.get("log_id") or "") for record in records if record.get("log_id")][:5]
    attacker_ip = str(
        primary.get("src_ip")
        or (primary.get("evidence") or {}).get("src_ip")
        or (evidence_ids and next((r.get("src_ip") for r in records if r.get("log_id") == evidence_ids[0]), ""))
        or ""
    )
    recommended = ACTION_BY_TYPE.get(attack_type.lower(), "block_ip_short_term")
    rules = "；".join(primary.get("rule_hits") or []) or "规则初筛"
    summary = (
        f"靶机实时监听于 {moment.strftime('%Y-%m-%dT%H:%M:%SZ')} 发现 {attack_type} 高可疑线索"
        f"（命中 {len(ordered)} 条，规则：{rules}），涉及 {len(records)} 条新增访问日志，"
        f"证据日志 {', '.join(evidence_ids[:6])}。"
    )
    return {
        "case_id": f"LAB-TARGET-{moment.strftime('%Y%m%d%H%M%S')}",
        "is_malicious": True,
        "attack_type": attack_type,
        "risk_level": str(primary.get("risk_level") or "HIGH").upper(),
        "attacker_ip": attacker_ip,
        "victim_asset": asset_id,
        "evidence_log_ids": evidence_ids,
        "attack_chain_summary": summary,
        "recommended_action": recommended,
        "requires_human_approval": True,
        "unknown_items": "靶机实时监听仅完成规则/基线初筛，攻击定性与处置须经人工或恒脑工作流进一步核验。",
    }


def investigation_input(alert: dict[str, Any], records: list[dict[str, Any]]) -> dict[str, Any]:
    """按入库后的来源与事件时间组装恒脑只读输入，不把规则初筛结论当作模型答案。"""
    stamps = [
        datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
        for row in records if row["log_id"] in alert["evidence_log_ids"]
    ]
    if not stamps:
        raise ValueError("告警缺少对应日志时间")
    return {
        "case_id": alert["case_id"],
        "src_ip": mask_external_ip(alert["attacker_ip"]),
        "asset_id": alert["victim_asset"],
        "time_start": _utc_iso(min(stamps) - timedelta(minutes=15)),
        "time_end": _utc_iso(max(stamps) + timedelta(minutes=15)),
        "run_mode": "evaluation",
        "evidence_log_ids": alert["evidence_log_ids"],
        "alert_summary": "靶机访问异常。来源按入库规则脱敏，请按证据编号核对，避免混入同网段其他访客。",
    }


def openapi_config(env: Optional[dict[str, str]] = None) -> Optional[dict[str, str]]:
    values = env if env is not None else os.environ
    base = str(
        values.get("HENGNAO_OPENAPI_BASE_URL") or values.get("HENGNAO_OPENAPI_URL") or ""
    ).strip().rstrip("/")
    app_key = str(values.get("HENGNAO_APP_KEY") or "").strip()
    app_secret = str(values.get("HENGNAO_APP_SECRET") or "").strip()
    agent_id = str(values.get("HENGNAO_AGENT_ID") or "").strip()
    if not (base and app_key and app_secret and agent_id):
        return None
    return {
        "base_url": base,
        "app_key": app_key,
        "app_secret": app_secret,
        "agent_id": agent_id,
    }


def _hengnao_sign(app_key: str, app_secret: str, timestamp_ms: str) -> str:
    data = f"{timestamp_ms}\n{app_secret}\n{app_key}"
    digest = hmac.new(app_secret.encode("utf-8"), data.encode("utf-8"), hashlib.sha256).digest()
    return timestamp_ms + base64.b64encode(digest).decode("ascii")


def _read_investigation_result(payload: dict[str, Any], case_id: str) -> dict[str, Any]:
    """开放服务封装结束节点输出，当前画布的 result_key 是 JSON 字符串。"""
    data = payload.get("data")
    output = data.get("results") if isinstance(data, dict) else None
    if isinstance(output, dict) and "result_key" in output:
        output = output["result_key"]
    if isinstance(output, str):
        output = json.loads(output)
    result = AgentResults.model_validate(output)
    if result.case_id != case_id:
        raise ValueError("回执属于其他调查")
    return result.model_dump()


def _platform_error(payload):
    """仅透传白名单中的错误分类，丢弃可能包含调查输入和运行堆栈的原始报错。"""
    detail = str(payload.get("message") or payload.get("msg") or "")
    lower = detail.lower()
    if "原始引用不属于本次查询" in detail or "引用缺少初始来源与目标资产的关联" in detail:
        return "evidence_scope"
    if "代码执行失败" in detail:
        return "workflow_code"
    # 仅凭平台 -504 无法判断上游原因，必须匹配具体服务返回的余额错误。
    if ("deepseek" in lower and "upstream" in lower
            and ("insufficient balance" in lower or "余额不足" in detail)):
        return "provider_balance"
    if "超时" in detail or "timeout" in lower:
        return "remote_timeout"
    if "调用失败" in detail and "内部" in detail and "服务" in detail:
        return "platform_internal"
    return None


class _StreamResult:
    """只拼接结束节点的输出。忽略中间节点和心跳，拒绝跨消息拼接或截断结果。"""

    def __init__(self):
        self.chunks = []
        self.structured = None
        self.message_id = None
        self.finished = False
        self.size = 0

    def feed(self, line):
        text = line.decode("utf-8").strip()
        if not text.startswith("data:"):
            return None
        value = text[5:].strip()
        if not value:
            return None
        if value == "[DONE]":
            self.finished = True
            return self.finish()
        event = json.loads(value)
        if not isinstance(event, dict):
            raise TypeError("流式回执格式错误")
        if str(event.get("code")) not in {"0", "200"}:
            reason = _platform_error(event)
            return {"code": event.get("code"), **({"category": reason} if reason else {})}
        data = event.get("data")
        if not isinstance(data, dict) or data.get("from") != "execute_result":
            return None
        current_id = data.get("message_id")
        if not current_id or (self.message_id and self.message_id != current_id):
            raise ValueError("结束消息编号不一致")
        self.message_id = current_id
        content = data.get("content")
        # 开放服务接口手册第 9 页将展示文本与执行参数分开。平台可能重复发送同一份
        # 结束参数；矛盾时拒绝整份回执，不能从展示文本猜测或改写已返回的结构化结果。
        results = data.get("results")
        if results is not None:
            if not isinstance(results, dict) or not results:
                raise ValueError("结束节点结果格式错误")
            if self.structured is not None and self.structured != results:
                raise ValueError("结束节点结果不一致")
            self.structured = results
            self.chunks.clear()
            if not content:
                self.finished = True
                return None
        if data.get("reasoning_content") is not None and not content:
            return None
        if content is None:
            self.finished = True
            return None
        if not isinstance(content, str) or self.finished:
            raise ValueError("无效的结束节点片段")
        self.size += len(content)
        if self.size > 128_000:
            raise ValueError("结束节点输出超长")
        self.chunks.append(content)
        return None

    def finish(self):
        if not self.finished:
            raise ValueError("流式回执不完整")
        if self.structured is not None:
            return {"code": 0, "data": {"results": self.structured}}
        # 兼容只输出 JSON 文本的旧节点。只接受完整 JSON，后续仍校验字段和本案编号。
        if not self.chunks:
            raise ValueError("流式回执没有结果")
        return {"code": 0, "data": {"results": json.loads("".join(self.chunks))}}


def _stream_results(response):
    decoder = _StreamResult()
    for line in response:
        result = decoder.feed(line)
        if result is not None:
            return result
    return decoder.finish()


def post_to_hengnao(
    alert: dict[str, Any],
    config: dict[str, str],
    *,
    opener: Callable[..., Any] | None = None,
    stream: bool = False,
    receive_late: bool = False,
    send_by: float | None = None,
) -> dict[str, Any]:
    timeout = INVESTIGATION_TIMEOUT_SECONDS if alert.get("run_mode") == "evaluation" else OPENAPI_TIMEOUT_SECONDS
    cutoff = time.monotonic() + timeout
    if send_by is not None:
        cutoff = min(cutoff, send_by)
    if receive_late and (stream or alert.get("run_mode") != "evaluation"
                         or not re.fullmatch(r"INV-(?:STREAM-[a-f0-9]{18}|[a-f0-9]{16})", alert.get("case_id") or "")):
        raise ValueError("仅允许在原始只读调查连接上接收迟到回执")
    if stream and alert.get("run_mode") != "evaluation":
        raise ValueError("流式复查仅允许只读模式")
    if os.getenv("SECLOG_SCOPE_DATABASE"):
        import sqlite3

        from src import investigation_scope

        try:
            investigation_scope.bind(alert)
        except (OSError, sqlite3.Error, KeyError, TypeError, ValueError):
            return {"status": "failed", "error": "scope_unavailable"}
    # 单来源约束在服务端强制执行，不作为模型可修改的输入。
    if "subject_only" in alert or "network_support" in alert or "upload_followup" in alert:
        alert = {k: v for k, v in alert.items() if k not in {"subject_only", "network_support", "upload_followup"}}
    timestamp = str(int(time.time() * 1000))
    headers = {
        "appKey": config["app_key"],
        "sign": _hengnao_sign(config["app_key"], config["app_secret"], timestamp),
        "Content-Type": "application/json",
    }
    if stream:
        headers["Accept"] = "text/event-stream"
        headers["ext"] = "reason:1"
    body = json.dumps(
        {
            "sid": str(uuid.uuid4()),
            "id": config["agent_id"],
            "inputs": {"input": json.dumps(alert, ensure_ascii=False)},
            "stream": stream,
        },
        ensure_ascii=False,
    ).encode("utf-8")
    request = urllib.request.Request(
        f"{config['base_url']}/open/api/v2/agent/execute",
        data=body,
        headers=headers,
        method="POST",
    )
    try:
        grace = LATE_RECEIVE_SECONDS if receive_late else 0
        if time.monotonic() >= cutoff:
            raise TimeoutError
        if opener is None:
            from scripts.ops import hengnao_transport

            payload = hengnao_transport.receive(
                request, decoder=_StreamResult() if stream else None, send_by=cutoff, deadline=cutoff + grace,
            )
        else:
            # 显式注入的回放适配器保留同步接口。
            with opener(request, timeout=timeout + grace) as response:
                if stream and "text/event-stream" in response.headers.get("Content-Type", ""):
                    payload = _stream_results(response)
                else:
                    payload = json.loads(response.read().decode("utf-8", "replace"))
        if time.monotonic() >= cutoff + grace:
            raise TimeoutError
    except urllib.error.HTTPError as exc:
        return {"status": "failed", "error": "http_error", "http_status": exc.code}
    except urllib.error.URLError as exc:
        # 连接阶段的超时可能被 urllib 包裹。避免把它与 HTTP 504 或平台业务码 -504 混记。
        return {"status": "failed", "error": "TimeoutError" if isinstance(exc.reason, TimeoutError) else "URLError"}
    except (OSError, ValueError, TypeError) as exc:
        return {"status": "failed", "error": type(exc).__name__}
    code = payload.get("code") if isinstance(payload, dict) else None
    if str(code) not in {"0", "200"}:
        numeric = str(code)
        valid_code = len(numeric) <= 7 and numeric.isascii() and numeric.removeprefix("-").isdigit()
        reason = _platform_error(payload) if isinstance(payload, dict) else None
        if not reason and isinstance(payload, dict) and payload.get("category") in (
            "evidence_scope", "workflow_code", "remote_timeout", "platform_internal", "provider_balance",
        ):
            reason = payload["category"]
        return {"status": "failed", "error": "platform_rejected", "code": int(numeric) if valid_code else None,
                **({"category": reason} if reason else {})}
    if alert.get("run_mode") != "evaluation":
        return {"status": "sent"}
    try:
        return {"status": "sent", "result": _read_investigation_result(payload, alert["case_id"])}
    except (ValueError, KeyError):
        return {"status": "failed", "error": "invalid_investigation_result"}


def write_pending_ticket(
    alert: dict[str, Any],
    *,
    investigation: Optional[dict[str, Any]] = None,
    state_dir: Optional[Path] = None,
    now: Optional[datetime] = None,
) -> dict[str, Any]:
    moment = now or datetime.now(timezone.utc)
    directory = Path(state_dir) if state_dir is not None else response_executor.state_dir()
    directory.mkdir(parents=True, exist_ok=True)
    record = {
        "ticket_id": f"TKT-{moment.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}",
        "created_at": _utc_iso(moment),
        "status": "pending",
        "source": "realtime_watch_trigger",
        "alert": alert,
        "investigation": investigation,
    }
    path = directory / "pending_tickets.jsonl"
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
    return record


def send_alert_notification(alert: dict[str, Any]) -> dict[str, Any]:
    """复用现有 notify_bridge / email_notifier；无 SMTP 凭据时自动进 outbox。"""
    payload = {
        "case_id": alert["case_id"],
        "action": alert["recommended_action"],
        "target": alert["attacker_ip"],
        "target_ip": alert["attacker_ip"],
        "target_type": "web",
        "evidence_log_ids": alert["evidence_log_ids"],
        "risk_level": alert["risk_level"],
        "attack_type": alert["attack_type"],
        "detail": alert["attack_chain_summary"],
        "unknown_items": alert["unknown_items"],
    }
    return notify_bridge.notify_response_event("approval_required", payload)


def print_highlighted_alert(alert: dict[str, Any], stream: Any = None) -> None:
    target = stream if stream is not None else sys.stdout
    target.write("\033[1;31m[ALERT]\033[0m " + json.dumps(alert, ensure_ascii=False) + "\n")
    target.flush()


def dispatch_alert(
    alert: dict[str, Any],
    *,
    investigation: Optional[dict[str, Any]] = None,
    env: Optional[dict[str, str]] = None,
    state_dir: Optional[Path] = None,
    now: Optional[datetime] = None,
    opener: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """优先 OpenAPI；未配置或调用失败则走工单 + 邮件/outbox + 终端高亮回退。"""
    config = openapi_config(env)
    openapi_error = ""
    if config is not None:
        result = post_to_hengnao(investigation or alert, config, opener=opener)
        if result["status"] == "sent":
            if investigation and "result" in result:
                # 只存结构化结论，供后续核对和生成待审案例。
                directory = Path(state_dir) if state_dir is not None else response_executor.state_dir()
                directory.mkdir(parents=True, exist_ok=True)
                record = {"observed_at": _utc_iso(now), "input": investigation, "result": result["result"]}
                with (directory / "hengnao_investigations.jsonl").open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            return {"route": "openapi", "openapi": result}
        openapi_error = json.dumps(result, ensure_ascii=False)[:300]

    ticket = write_pending_ticket(alert, investigation=investigation, state_dir=state_dir, now=now)
    notification = send_alert_notification(alert)
    print_highlighted_alert(alert)
    output: dict[str, Any] = {
        "route": "fallback",
        "ticket_id": ticket["ticket_id"],
        "notification_status": notification.get("status"),
        "notification": notification,
    }
    if openapi_error:
        output["openapi_error"] = openapi_error
    return output


def process_once(
    *,
    log_file: Path,
    state_file: Path,
    project_root: Path = ROOT,
    asset_id: str = DEFAULT_ASSET_ID,
    dest_ip: str = DEFAULT_DEST_IP,
    trace_id: str = "LAB-TARGET",
    skip_clickhouse: bool = False,
    env: Optional[dict[str, str]] = None,
    now: Optional[datetime] = None,
    detector: Optional[Callable[[list[dict[str, Any]]], list[dict[str, Any]]]] = None,
) -> dict[str, Any]:
    state = _load_state(state_file)
    offset = int(state.get("offset") or 0)
    lines, new_offset = read_new_lines(Path(log_file), offset)
    summary: dict[str, Any] = {
        "log_file": str(log_file),
        "offset": offset,
        "new_lines": len(lines),
        "normalized": 0,
        "skipped": 0,
        "anomalies": 0,
        "high_suspicion": 0,
        "alert": None,
        "dispatch": None,
        "checked_at": _utc_iso(now),
    }
    if not lines:
        state["offset"] = new_offset
        state["last_polled_at"] = summary["checked_at"]
        _save_state(state_file, state)
        summary["offset"] = new_offset
        return summary

    records, skipped = normalize_lines(
        lines,
        state=state,
        trace_id=trace_id,
        asset_id=asset_id,
        dest_ip=dest_ip,
    )
    summary.update(normalized=len(records), skipped=skipped)
    if records and not skip_clickhouse:
        _run_clickhouse_ingest(records, project_root)
    anomalies = detector(records) if detector is not None else run_detection(records, project_root)
    high = [item for item in anomalies if is_high_suspicion(item)]
    summary.update(anomalies=len(anomalies), high_suspicion=len(high))
    # 同轮可能有多个来源。各自保留独立案件和证据，避免正常访客被归入最高风险事件。
    grouped: dict[str, list[dict[str, Any]]] = {}
    by_id = {row["log_id"]: row["src_ip"] for row in records}
    for item in high:
        source = item.get("src_ip") or (item.get("evidence") or {}).get("src_ip")
        if not source:
            sources = {by_id[k] for k in item.get("related_event_ids", []) if k in by_id}
            if len(sources) == 1:
                source = sources.pop()
        if not source or source not in by_id.values():
            raise ValueError("高风险线索缺少可关联的来源地址")
        grouped.setdefault(source, []).append(item)
    summary["investigations"] = []
    for source, findings in grouped.items():
        related = [row for row in records if row["src_ip"] == source]
        alert = build_alert(findings, related, asset_id=asset_id, now=now)
        alert["case_id"] += "-" + uuid.uuid4().hex[:8]
        investigation = investigation_input(alert, related)
        dispatch = dispatch_alert(
            alert, investigation=investigation, env=env, state_dir=state_file.parent, now=now
        )
        summary["investigations"].append({"input": investigation, "dispatch": dispatch})
        if summary["alert"] is None:
            summary.update(alert=alert, dispatch=dispatch)
    state["offset"] = new_offset
    state["last_polled_at"] = summary["checked_at"]
    _save_state(state_file, state)
    summary["offset"] = new_offset
    return summary


def openapi_smoke() -> int:
    """用已有正常运维开发场景验证 OpenAPI 认证与结构化回执。"""
    config = openapi_config()
    if config is None:
        print("缺少恒脑开放服务配置", file=sys.stderr)
        return 1
    result = post_to_hengnao(
        {
            "case_id": f"INV-OPENAPI-{uuid.uuid4().hex[:12]}",
            "src_ip": "10.0.0.66",
            "asset_id": "web-prod-01",
            "time_start": "2026-10-29T17:45:05Z",
            "time_end": "2026-10-29T19:15:01Z",
            "run_mode": "evaluation",
            "alert_summary": "同一来源多次访问该资产，请跨源核实行为与影响。",
        },
        config,
    )
    print(json.dumps(result, ensure_ascii=False))
    return int(result["status"] != "sent")


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="靶机实时日志监听与自动告警触发")
    parser.add_argument("--log-file", type=Path, default=lab_target.log_path())
    parser.add_argument(
        "--state-file",
        type=Path,
        default=response_executor.state_dir() / "realtime_watch_cursor.json",
    )
    parser.add_argument("--interval", type=float, default=DEFAULT_INTERVAL)
    parser.add_argument("--once", action="store_true", help="只轮询处理一轮后退出（测试/演练）")
    parser.add_argument("--skip-clickhouse", action="store_true", help="跳过入库（离线测试/演练）")
    parser.add_argument("--openapi-smoke", action="store_true", help="仅调用恒脑调查已归档的正常运维场景")
    parser.add_argument("--project-root", type=Path, default=ROOT)
    parser.add_argument("--asset-id", default=DEFAULT_ASSET_ID)
    parser.add_argument("--dest-ip", default=DEFAULT_DEST_IP)
    parser.add_argument("--trace-id", default="LAB-TARGET")
    args = parser.parse_args(argv)
    if args.openapi_smoke:
        return openapi_smoke()

    print(
        f"[watch] log={args.log_file} interval={args.interval}s "
        f"state={args.state_file} clickhouse={'skip' if args.skip_clickhouse else 'on'}",
        flush=True,
    )
    while True:
        try:
            summary = process_once(
                log_file=args.log_file,
                state_file=args.state_file,
                project_root=args.project_root.resolve(),
                asset_id=args.asset_id,
                dest_ip=args.dest_ip,
                trace_id=args.trace_id,
                skip_clickhouse=args.skip_clickhouse,
            )
            if args.once:
                print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)
                return 0
            if summary.get("new_lines"):
                print(
                    f"[watch] +{summary['new_lines']} lines, normalized={summary['normalized']}, "
                    f"high={summary['high_suspicion']} route={(summary.get('dispatch') or {}).get('route', '-')}",
                    flush=True,
                )
        except Exception as exc:  # 单轮失败不退出持续监听，游标未推进会自动重试
            print(f"[watch] ERROR {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            if args.once:
                return 1
        time.sleep(max(0.0, float(args.interval)))


if __name__ == "__main__":
    raise SystemExit(main())
