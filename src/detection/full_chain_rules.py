"""针对统一 Schema 的补充检测规则（Issue #16 任务 3）。

## 为什么要在老规则之外再写一层

老项目 `src/detection/rules.py` 面向的是「账号 + 资源 + 结果」这类 OA/VPN 日志，
它覆盖的是爆破、敏感资源、API 高频、下载外带、权限变更、横向移动。
但本项目接入的是 **Web 访问 + 认证 + Zeek 网络日志**，首期要求的 7 类场景里，
扫描探测、SQL 注入、XSS、路径遍历、恶意上传、可疑外连这 6 类它都不判。

所以这层的职责是：**只补老规则不覆盖的场景，不改老规则本身**。
两层结果由 `scripts/detect_clues.py` 合并输出，事件结构完全一致（都用 `AnomalyEventBuilder`）。

## 设计约束

1. 只读 `NormalizedLog`，不查库、不依赖网络，方便单测与离线回放。
2. 每条规则给出**可解释的证据**（命中的字段与片段），Agent 后续要用它做多轮调查。
3. 风险定级用 `risk_component_overrides`，不改共享的 `config/risk-scoring-v1.json`——
   配置是团队共享资产，加码要评审。
4. `attack_stage_hint` 只作为参考写进证据，不参与判定，避免标注数据反向污染检测。
"""

from __future__ import annotations

import itertools
import re
from collections import defaultdict
from datetime import timedelta
from urllib.parse import unquote

from src.ai_engine.behavior_rules import originator_bytes, outbound_peer
from src.detection.anomaly_builder import AnomalyEventBuilder
from src.schemas import AnomalyEvent, NormalizedLog
from src.web_signals import (
    PHP_OR_JSP_PAYLOAD,
    SQLI_PATTERN,
    TRAVERSAL_PATTERN,
    XSS_PATTERN,
    object_evidence,
    object_windows,
    probe_subject,
    probe_windows,
    upload_key,
)
from src.web_signals import read as read_web_signals

# --- 特征（大小写不敏感，%XX 已解码前的原文也要覆盖）---------------------------

WEBSHELL_NS = re.compile(r"(shell|cmd|backdoor|webshell|behinder|godzilla)", re.IGNORECASE)
UPLOAD_EXT = re.compile(r"\.(php\d?|jspx?|asp|aspx|exe|sh|py)$", re.IGNORECASE)

# 常见 C2 / 反弹 shell 端口，命中即提高可疑度
C2_PORTS = {4444, 4445, 1337, 31337, 6667, 6666, 8888, 9001, 12345}

# 连续枚举业务对象 ID（IDOR）特征：/api/<resource>?...&id=123
IDOR_DISTINCT_THRESHOLD = 5

PRIVATE_PREFIX = ("10.", "192.168.", "127.")


def _is_private(ip: str) -> bool:
    if not ip:
        return False
    if ip.startswith(PRIVATE_PREFIX):
        return True
    if ip.startswith("172."):
        try:
            second = int(ip.split(".")[1])
            return 16 <= second <= 31
        except (IndexError, ValueError):
            return False
    return False


def _text_of(log: NormalizedLog) -> tuple[str, str]:
    """返回 (URI, payload) 的小写文本，供特征匹配。

    **先做一次 URL 解码再匹配**：绕过 WAF/规则最常用的手法就是把关键字编码成
    ``%XX``，``UNION%20SELECT``、``%27%20OR%20%271%27%3D%271`` 在原文里长得
    完全不像注入。CASE-12 的时间盲注正是因为这个原因此前零线索。

    原始 URI 一起拼进去，保证未编码与已编码两种形态都能命中。
    """
    uri = str(getattr(log, "resource", "") or "")
    extra = str(getattr(log, "object_id", "") or "")
    raw = f"{uri} {extra}".strip()
    decoded = unquote(raw)
    payload = str(getattr(log, "payload_summary", "") or "")
    return f"{decoded} {raw}".strip(), payload


#: 周期性外连判定：同一 (src,dst,uri) 至少这么多次才可能是心跳
BEACON_MIN_BEATS = 3
#: 心跳间隔的变异系数上限（标准差/均值）。真实业务请求不会这么规整。
BEACON_MAX_CV = 0.25
#: 单次由资产发出的数据超过阈值时触发复核，传输规模本身不能证明泄露。
EXFIL_BYTES_THRESHOLD = 100_000


def _outbound_signals(logs: list[NormalizedLog]) -> dict[str, tuple[str, dict[str, object]]]:
    """批量识别两类出向异常，返回 ``{event_id: (kind, evidence)}``。

    * ``beacon``：内网 → 外网、同一 URI 的等间隔重复请求（C2 心跳）；
    * ``exfil`` ：内网 → 外网单次出向字节超过阈值（数据外传）。

    为什么必须批量算：单条日志看不出"每 5 分钟一次"这种节律，只有把同一
    (源, 目的, URI) 的整串请求放在一起比较间隔才能识别。CASE-08 的 C2
    走 443 端口伪装成正常 HTTPS，端口规则永远抓不到，只能靠行为特征。

    只在**命中的那几条日志**上出线索，而不是整段流量都报，
    否则一次心跳会把几十条正常日志全变成告警。
    """
    buckets = defaultdict(list)
    for log in logs:
        if not str(getattr(log, "log_source", "") or "").startswith("zeek"):
            continue
        src = log.src_ip or ""
        dst = log.dst_ip or ""
        if not (_is_private(src) and dst and not _is_private(dst)):
            continue
        uri = str(getattr(log, "resource", "") or "")
        peer = outbound_peer(log.trace_id, dst, log.log_type, getattr(log, "payload_summary", None))
        buckets[(log.host, src, dst, log.dst_port, log.log_type, uri, peer)].append(log)

    signals: dict[str, tuple[str, dict[str, object]]] = {}
    for (_, src, dst, _, source, uri, peer), items in buckets.items():
        # 接收大响应不能证明上传。旧日志缺少发送字节时，保留其他行为规则。
        for log in items:
            nbytes = originator_bytes(log.log_type, getattr(log, "payload_summary", None))
            if nbytes is not None and nbytes >= EXFIL_BYTES_THRESHOLD:
                signals[log.event_id] = (
                    "exfil",
                    {"internal_ip": src, "external_ip": dst, "originator_bytes": nbytes},
                )

        # beacon：URI 非空、次数足够、且间隔足够规整
        if not uri or peer is None or len(items) < BEACON_MIN_BEATS:
            continue
        if source == "zeek_conn":
            # 连接层只按建立成功的独立会话计算周期，重复采集不能增加次数。
            sessions = {}
            for row in sorted(items, key=lambda r: (r.event_time, r.event_id)):
                if "conn_state=SF" in (getattr(row, "payload_summary", "") or "").split(";"):
                    sessions.setdefault(row.session_id or row.event_time, row)
            items = list(sessions.values())
        times = sorted(log.event_time for log in items)
        gaps = [
            (later - earlier).total_seconds()
            for earlier, later in itertools.pairwise(times)
        ]
        gaps = [gap for gap in gaps if gap > 0]
        if len(gaps) < BEACON_MIN_BEATS - 1:
            continue
        mean = sum(gaps) / len(gaps)
        if mean <= 0:
            continue
        variance = sum((gap - mean) ** 2 for gap in gaps) / len(gaps)
        if (variance ** 0.5) / mean > BEACON_MAX_CV:
            continue
        for log in items:
            signals.setdefault(
                log.event_id,
                (
                    "beacon",
                    {
                        "internal_ip": src,
                        "external_ip": dst,
                        "uri": uri,
                        "beats": len(items),
                        "interval_seconds": round(mean, 1),
                    },
                ),
            )
    return signals


def detect_supplementary(
    logs: list[NormalizedLog],
    *,
    builder: AnomalyEventBuilder | None = None,
    scan_window_minutes: int = 5,
    scan_error_threshold: int = 5,
) -> list[AnomalyEvent]:
    """跑全部补充规则，返回异常事件列表。

    `logs` 需要按时间升序传入，扫描规则的滑动窗口依赖顺序。
    """
    builder = builder or AnomalyEventBuilder()
    events: list[AnomalyEvent] = []
    outbound = _outbound_signals(logs)

    probes = probe_windows((
        (log.event_time, log.host or "", probe_subject({
            "src_ip": log.src_ip, "dest_ip": log.dst_ip, "dest_port": log.dst_port,
            "log_source": log.log_type, "trace_id": log.trace_id, "user": log.user_id,
            "session_id": log.session_id, "payload_summary": getattr(log, "payload_summary", None),
        }), log.resource or "", log.event_id)
        for log in logs if log.log_type in {"nginx_access", "zeek_http"}
        and str(getattr(log, "status_code", "")) in {"403", "404"}
    ), timedelta(minutes=scan_window_minutes), scan_error_threshold)
    windows = object_windows((
        (log.event_time, {
            "log_id": log.event_id, "asset_id": log.host, "src_ip": log.src_ip, "log_source": log.log_type,
            "dest_ip": log.dst_ip, "dest_port": log.dst_port,
            "user": log.user_id, "session_id": log.session_id, "uri_or_target": log.resource,
            "status_code": getattr(log, "status_code", None), "trace_id": log.trace_id,
            "payload_summary": getattr(log, "payload_summary", None),
            "action_or_method": getattr(log, "action_or_method", None),
        }) for log in logs if log.log_type == "nginx_access"
    ), timedelta(minutes=scan_window_minutes), IDOR_DISTINCT_THRESHOLD)
    # 以最后一条关联记录的时间生成汇总告警，避免较早的告警引用未来证据。
    stamps = {log.event_id: log.event_time for log in logs}
    objects = {max(object_evidence(item), key=stamps.__getitem__): item
               for item in windows.values()}

    for log in logs:
        uri, payload = _text_of(log)
        signals, _ = read_web_signals(log.trace_id, payload)
        haystack = f"{uri} {payload}"
        status = getattr(log, "status_code", None)
        try:
            status_int = int(status) if status not in (None, "") else None
        except (TypeError, ValueError):
            status_int = None

        # ---- 1. 同一来源连续访问多个被拒或不存在的路径 ----
        if log.event_id in probes:
            events.append(builder.build(
                log=log,
                rule_hits=["同一来源短时间访问多个失败路径"],
                reason_codes=["scanning_probe"],
                related_event_ids=probes[log.event_id],
                evidence={
                    "src_ip": log.src_ip,
                    "distinct_paths": len(probes[log.event_id]),
                    "window_minutes": scan_window_minutes,
                },
                attack_type="Scanning_Probe",
                risk_component_overrides={"rule_strength": 20},
            ))

        # 这里只记录访问事实，授权需结合对象归属和应用审计判定。
        if batch := objects.get(log.event_id):
            events.append(builder.build(
                log=log,
                rule_hits=["批量访问后提交了已访问对象" if batch.get("operation_ids") else "同一接口短时间内成功请求多个不同业务对象"],
                related_event_ids=object_evidence(batch),
                reason_codes=["idor_enumeration"],
                evidence={
                    "src_ip": log.src_ip, "api_path": batch["path"], "param": batch["parameter"],
                    "distinct_ids_in_window": IDOR_DISTINCT_THRESHOLD, "window_minutes": scan_window_minutes,
                    "distinct_ids_observed": len(batch["log_ids"]),
                    "subsequent_operations": len(batch.get("operation_ids", [])),
                    "related_reads": len(batch.get("followups", [])),
                },
                attack_type="Path_Traversal_Privilege",
                risk_component_overrides={"rule_strength": 20},
            ))

        # ---- 2. SQL 注入 ----
        sql = SQLI_PATTERN.search(haystack)
        if sql or "SQL 语句结构" in signals:
            events.append(builder.build(
                log=log,
                rule_hits=["URI/载荷包含SQL注入特征"],
                reason_codes=["sql_injection"],
                evidence={
                    "src_ip": log.src_ip,
                    "uri": uri,
                    "payload": payload[:200],
                    "matched": sql.group(0) if sql else "SQL 语句结构",
                    "status_code": status_int,
                },
                attack_type="SQL_Injection",
                risk_component_overrides={"rule_strength": 35, "behavior_sensitivity": 20},
            ))

        # ---- 3. XSS ----
        script = XSS_PATTERN.search(haystack)
        if script or "浏览器脚本或事件属性" in signals:
            events.append(builder.build(
                log=log,
                rule_hits=["URI/载荷包含XSS特征"],
                reason_codes=["xss_attempt"],
                evidence={
                    "src_ip": log.src_ip,
                    "uri": uri,
                    "payload": payload[:200],
                    "matched": script.group(0) if script else "浏览器脚本或事件属性",
                },
                attack_type="XSS",
                risk_component_overrides={"rule_strength": 30, "behavior_sensitivity": 15},
            ))

        # ---- 4. 路径遍历 ----
        traversal = TRAVERSAL_PATTERN.search(haystack)
        if traversal or "上级目录或系统文件引用" in signals:
            events.append(builder.build(
                log=log,
                rule_hits=["URI包含路径遍历特征"],
                reason_codes=["path_traversal"],
                evidence={
                    "src_ip": log.src_ip,
                    "uri": uri,
                    "matched": traversal.group(0) if traversal else "上级目录或系统文件引用",
                },
                attack_type="Path_Traversal",
                risk_component_overrides={"rule_strength": 30, "behavior_sensitivity": 20},
            ))

        # ---- 5. 恶意文件上传 / webshell ----
        # 上传表单本身也可能是 PHP 页面。用原始 HTTP 方法核对写入，再检查提交的文件或正文。
        method = str(getattr(log, "action_or_method", "") or "").upper()
        writing = log.log_type in {"nginx_access", "zeek_http"} and method in {"POST", "PUT", "PATCH"}
        script_file = writing and upload_key({
            "log_source": log.log_type, "action_or_method": method, "asset_id": log.host,
            "trace_id": log.trace_id, "payload_summary": getattr(log, "payload_summary", None),
        })
        path = unquote((log.resource or "").partition("?")[0])
        direct_upload = re.search(r"/uploads?/", path, re.IGNORECASE) and UPLOAD_EXT.search(path)
        if writing and (script_file or direct_upload or PHP_OR_JSP_PAYLOAD.search(payload) or "服务端脚本结构" in signals):
            events.append(builder.build(
                log=log,
                rule_hits=["检测到可执行脚本上传特征"],
                reason_codes=["malicious_upload"],
                evidence={
                    "src_ip": log.src_ip,
                    "uri": uri,
                    "payload": payload[:200],
                    "status_code": status_int,
                },
                attack_type="Malicious_Upload",
                risk_component_overrides={"rule_strength": 35, "behavior_sensitivity": 20},
            ))

        # webshell 访问：URI 像 shell 且带执行参数
        if WEBSHELL_NS.search(uri) and UPLOAD_EXT.search(uri):
            events.append(builder.build(
                log=log,
                rule_hits=["访问疑似webshell脚本"],
                reason_codes=["webshell_access"],
                evidence={
                    "src_ip": log.src_ip,
                    "uri": uri,
                    "status_code": status_int,
                    "user_agent": getattr(log, "user_agent", None),
                },
                attack_type="Webshell_Access",
                risk_component_overrides={"rule_strength": 35, "event_correlation": 10},
            ))

        # ---- 6. 可疑外连：内网资产 → 外部 IP 的异常端口 ----
        if (
            str(getattr(log, "log_source", "") or "").startswith("zeek")
            and _is_private(log.src_ip or "")
            and log.dst_ip
            and not _is_private(log.dst_ip)
            and log.dst_port in C2_PORTS
        ):
            events.append(builder.build(
                log=log,
                rule_hits=["内网资产向外部非常用端口发起连接"],
                reason_codes=["suspicious_outbound"],
                evidence={
                    "internal_ip": log.src_ip,
                    "external_ip": log.dst_ip,
                    "external_port": log.dst_port,
                    "conn_state": payload[:80],
                },
                attack_type="Suspicious_Outbound",
                risk_component_overrides={"rule_strength": 30, "event_correlation": 10},
            ))

        # ---- 7. 行为型出向异常：C2 心跳 / 大流量外传 ----
        # 与第 6 条互补：第 6 条看端口，这一条看节律与字节数，
        # 专门覆盖"伪装成 443 正常 HTTPS"的 C2（CASE-08）。
        signal = outbound.get(log.event_id)
        if signal:
            kind, detail = signal
            if kind == "beacon":
                events.append(builder.build(
                    log=log,
                    rule_hits=["内网资产对外部地址呈现等间隔心跳"],
                    reason_codes=["beacon_pattern"],
                    evidence=dict(detail),
                    attack_type="Suspicious_Outbound",
                    risk_component_overrides={"rule_strength": 30, "event_correlation": 20},
                ))
            else:
                events.append(builder.build(
                    log=log,
                    rule_hits=["内网资产向外部地址单次传输大流量"],
                    reason_codes=["outbound_volume_spike"],
                    evidence=dict(detail),
                    attack_type="Data_Exfiltration",
                    risk_component_overrides={"rule_strength": 30, "behavior_sensitivity": 20},
                ))

    return events
