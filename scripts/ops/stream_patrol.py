"""为恒脑挑选未触发告警的近期活动。按授权资产、来源和时间限制抽查范围。"""

from __future__ import annotations

import hashlib
import json
import os
import re
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from statistics import median

from scripts.ops import patrol_queue as queue
from scripts.ops import realtime_watch_trigger as watch
from scripts.ops import stream_evidence, stream_recheck, stream_response
from scripts.ops.stream_ingest import asset_registry
from src.web_signals import export_path

# 轮询每十秒运行。抽查使用独立的时间预算，规则和画像触发的调查不受该预算影响。
INTERVAL = 600
WINDOW = 1800
SAMPLE_SIZE = 12

# 只识别值得核对的自动化行为。十次成功登录不能证明口令爆破或账号失陷。
SSH_SAMPLE = 10


def ssh_samples(rows, asset, host, now):
    """按同一天的来源代号和账号核对成功登录，要求每次登录都能唯一匹配一条入站连接。"""
    if not asset or not host or asset == "unknown":
        return
    connections, successes = defaultdict(list), []
    used = Counter()
    seen = set()
    for row in rows:
        if (row.get("asset_id") != asset or row.get("dest_ip") != host or row.get("capture_id")
                or row.get("log_source") not in {"zeek_conn", "auth_log"}):
            continue
        stamp = stream_evidence.parse_ts(row.get("timestamp"))
        port = row.get("src_port")
        if (not stamp or not 0 <= (now - stamp).total_seconds() < WINDOW or type(port) is not int
                or not 0 < port <= 65535 or not re.fullmatch(r"LOG-[0-9]{8}-[0-9]{4}", row.get("log_id") or "")):
            continue
        origin = stream_evidence.ssh_origin(row)
        if not origin or not row.get("src_ip"):
            continue
        if row["log_id"] in seen:
            return
        seen.add(row["log_id"])
        key = (row["src_ip"], origin, port)
        if row["log_source"] == "zeek_conn":
            if (row.get("dest_port") == 22 and str(row.get("action_or_method")).lower() == "tcp"
                    and "conn_state=S1" in (row.get("payload_summary") or "").split(";")):
                connections[key].append((stamp, row))
        elif (row.get("action_or_method") == "login_success" and row.get("dest_port") in (None, 22)
              and re.fullmatch(r"acct-[0-9a-f]{24}", row.get("user") or "")):
            successes.append((key, stamp, row))

    for events in connections.values():
        events.sort(key=lambda item: item[0])
    # 一条连接对应多个成功回执时无法区分重投和不同账号，整对排除。
    pairs = defaultdict(list)
    for key, stamp, row in successes:
        events = connections.get(key, ())
        lo = bisect_left(events, stamp - timedelta(seconds=10), key=lambda item: item[0])
        hi = bisect_right(events, stamp, key=lambda item: item[0])
        if hi - lo == 1:
            flow = events[lo][1]
            used[flow["log_id"]] += 1
            pairs[key[0], key[1], row["user"]].append((stamp, row, flow))

    for (source, origin, user), group in pairs.items():
        ordered = sorted((p for p in group if used[p[2]["log_id"]] == 1), key=lambda p: p[0])
        # 只抽查最近一个稳定片段。样本内允许一次节奏偏离，短时并发和零散重连不算周期。
        for end in range(len(ordered), SSH_SAMPLE - 1, -1):
            window = ordered[end - SSH_SAMPLE:end]
            span = (window[-1][0] - window[0][0]).total_seconds()
            if not 30 <= span <= 120 or len({r["src_port"] for _, r, _ in window}) != SSH_SAMPLE:
                continue
            gaps = [(b[0] - a[0]).total_seconds() for a, b in pairwise(window)]
            interval = median(gaps)
            if min(gaps) <= 0 or sum(abs(g - interval) <= max(1, interval * 0.25) for g in gaps) < len(gaps) - 1:
                continue
            sample = [entry for _, login, flow in window for entry in (flow, login)]
            if len({f.get("session_id") for _, _, f in window if f.get("session_id")}) != SSH_SAMPLE:
                continue
            # 同资产、同账号、同来源代号在 UTC 日内只登记一次，滚动窗口和进程重启不重置预算。
            signature = json.dumps(["ssh-cadence", asset, source, str(origin[1]), origin[2], user]).encode()
            seed = {
                "case_id": "INV-STREAM-" + hashlib.sha256(signature).hexdigest()[:18],
                "run_mode": "evaluation", "patrol": True, "subject_only": True,
                "asset_id": asset, "src_ip": source, "dest_ip": host,
                "time_start": min(stream_evidence.parse_ts(r["timestamp"]) for r in sample).isoformat(),
                "time_end": (window[-1][0] + timedelta(seconds=1)).isoformat(),
                "evidence_log_ids": [r["log_id"] for r in sample],
                "ssh_cadence": {"pairs": SSH_SAMPLE, "seconds": span, "interval": interval},
                "alert_summary": (
                    f"只读抽查。{span:g} 秒内同一账号有 {SSH_SAMPLE} 次 SSH 成功登录，间隔中位数 {interval:g} 秒。"
                    "窗口仅覆盖样本。先按给定来源、目标、时间用 log_source=all、limit=100 查回日志。"
                    "两类记录均已查全时无需重复分源查询。核对账号、来源代号、源端口和时间。"
                    "evidence_log_ids 按时间列出开头、中间和末尾各一对连接及成功认证的完整 log_id。"
                    "核对运维任务和登录授权。成功登录频繁不能单独证明爆破或失陷。"
                    "缺少授权依据时填 insufficient_evidence、requires_human_approval=true，动作填 none。"
                ),
            }
            yield seed, sample
            break


def same_ssh_sample(seed, records, registry):
    """派发前重算抽样。拒绝混入同网段其他账号或新出现的失败记录，常规告警仍检查完整窗口。"""
    asset, host = seed["asset_id"], registry.get(seed["asset_id"])
    start, end = (stream_evidence.parse_ts(seed[k]) for k in ("time_start", "time_end"))
    if not start or not end or not host or not seed.get("subject_only") or not seed.get("patrol"):
        return False
    window = [r for r in records if r["asset_id"] == asset and r.get("src_ip") == seed["src_ip"]
              and (stamp := stream_evidence.parse_ts(r.get("timestamp"))) and start <= stamp < end]
    if len(window) != SSH_SAMPLE * 2:
        return False
    return any(all(current[k] == seed.get(k) for k in (
        "case_id", "ssh_cadence", "evidence_log_ids", "time_start", "time_end", "dest_ip",
    )) for current, _ in ssh_samples(window, asset, host, end))


def schedule_ssh(directory, rows, excluded, registry, *, now=None):
    """仅空闲时抽查指定主机。已有攻击线索优先，成功登录不会挤占其调查。"""
    asset = os.getenv("SECLOG_SSH_PATROL_ASSET", "").strip()
    if not asset or not registry.get(asset) or not rows:
        return
    moment = now or datetime.now(UTC)
    with queue.connect(directory) as db:
        if not _has_capacity(db, False):
            return
        if db.execute("SELECT 1 FROM investigations WHERE started>=? AND json_extract(result,'$.input.ssh_cadence') "
                      "IS NOT NULL LIMIT 1", (moment.timestamp() - INTERVAL,)).fetchone():
            return
        for seed, sample in ssh_samples(rows, asset, registry[asset], moment):
            case = seed["case_id"]
            if (asset, seed["src_ip"]) in excluded or db.execute(
                "SELECT 1 FROM investigations WHERE case_id=?", (case,)
            ).fetchone():
                continue
            if not same_ssh_sample(seed, rows, registry):
                continue
            queue.register(directory, {"case_id": case, "source": seed["src_ip"], "diagnosis": "unknown"},
                           sample, job={"phase": "ready", "input": seed, "attempts": 0, "lead": "ssh_cadence"})
            return


def _select(rows):
    """先保留各日志来源最近一条，再补齐近期时间线，避免 Web 流量淹没认证或网络证据。"""
    ordered = sorted(rows, key=lambda r: (r["timestamp"], r["log_id"]), reverse=True)
    by_kind = {}
    for row in ordered:
        by_kind.setdefault(row["log_source"], row)
    picked = {r["log_id"]: r for r in by_kind.values()}
    for row in ordered:
        if len(picked) >= SAMPLE_SIZE:
            break
        picked.setdefault(row["log_id"], row)
    return sorted(picked.values(), key=lambda r: (r["timestamp"], r["log_id"]))


def single_icon(seed, records):
    """仅对登记主机上的一次小图标读取补充调查提示。"""
    if len(records) != 1 or seed.get("related_asset_count"):
        return False
    row = records[0]
    size, port = row.get("bytes_out"), row.get("dest_port")
    return (
        row.get("uri_or_target") == "/favicon.ico" and row.get("log_source") == "nginx_access"
        and row.get("action_or_method") == "GET" and row.get("status_code") == 200
        and type(size) is int and 0 < size <= 64 * 1024 and type(port) is int and 0 < port <= 65535
        and not any(row.get(k) for k in ("payload_summary", "user", "session_id", "capture_id", "user_agent"))
        and row.get("attack_stage_hint") in (None, "", "unknown")
        and row.get("asset_id") == seed["asset_id"] and row.get("src_ip") == seed["src_ip"]
        and bool(row.get("dest_ip")) and row["dest_ip"] == asset_registry().get(seed["asset_id"])
    )


def bound_web_sample(seed, records):
    """以最后一条已采集访问的下一秒为开区间端点，保留原有历史窗口。"""
    if (not seed.get("patrol") or not records or seed.get("related_asset_count")
            or any(r.get("log_source") != "nginx_access" or stream_evidence.audit_fact(r)
                   or r.get("src_ip") != seed["src_ip"] or r.get("asset_id") != seed["asset_id"] for r in records)):
        return
    last = max(datetime.fromisoformat(r["timestamp"]) for r in records)
    upper = last.replace(microsecond=0) + timedelta(seconds=1)
    seed["time_end"] = min(datetime.fromisoformat(seed["time_end"]), upper).isoformat()
    seed["subject_only"] = True
    # 只统计本次抽查的成功读取。多路径访问可能是服务发现，也可能来自正常客户端。
    # 任何失败、写操作或载荷线索都沿用完整调查，避免用成功请求掩盖不同活动。
    if any(r.get("action_or_method") != "GET" or r.get("status_code") != 200
           or r.get("payload_summary") or not r.get("uri_or_target") for r in records):
        return
    samples = [r for r in records if r["log_id"] in seed["evidence_log_ids"]]
    paths = {r["uri_or_target"].partition("?")[0].rstrip("/") or "/" for r in samples}
    if len(paths) >= 2:
        seed["alert_summary"] += (
            f"样本含{len(samples)}次 GET，去除参数和末尾斜杠后共{len(paths)}条路径，均返回200。"
            "核查是否为客户端自动发现服务、站点统一返回首页或未授权探测。"
            "仅凭短时多路径成功访问无法确认恶意扫描。缺少失败探测、异常载荷或越权等旁证时，"
            "保留可疑行为和待查项，填 insufficient_evidence，建议 none，避免重复查询。"
        )


def _session_note(sample):
    """提醒核对提交后的同会话访问。只提供计数，不把网页响应当成认证成功。"""
    web = [r for r in sample if r.get("log_source") == "nginx_access" and r.get("session_id")
           and r.get("user") and r.get("dest_ip") and r.get("dest_port") and 200 <= (r.get("status_code") or 0) < 300]
    posts = [r for r in web if r.get("action_or_method") == "POST"]
    if len(posts) != 1:
        return ""
    post = posts[0]
    identity = ("asset_id", "src_ip", "dest_ip", "dest_port", "session_id", "user")
    after = [r for r in web if r.get("action_or_method") == "GET"
             and all(r[k] == post[k] for k in identity)
             and datetime.fromisoformat(r["timestamp"]) > datetime.fromisoformat(post["timestamp"])]
    if not after:
        return ""
    return (
        f"抽样中一次网页 POST 返回成功后，同账号、服务和会话还有{len(after)}条成功 GET。"
        "请逐条引用后续操作，核实其用途。网站会话与其他端口的登录分开判断。"
    )


def _has_capacity(db, disconnected):
    """失联时，只让已经完成本地核验、尚未发出的任务让出抽查机会。"""
    if not disconnected:
        return not db.execute("SELECT 1 FROM investigations WHERE state='investigating' LIMIT 1").fetchone()
    waiting = 0
    for job in db.execute("SELECT result,action_id FROM investigations WHERE state='investigating'"):
        state = json.loads(job["result"] or "{}")
        review = state.get("local_review") or {}
        if (job["action_id"] or state.get("phase") != "ready" or state.get("attempts") != 0 or state.get("early")
                or review.get("verified") is not True or review.get("failures") or review.get("retrieval") != "ok"):
            return False
        if state.get("input", {}).get("patrol"):
            waiting += 1
            # 断网期间最多保留一个采集窗口的抽查，避免恢复后集中补发。
            if waiting * INTERVAL >= WINDOW:
                return False
    return True


def _recovery_visits(db, asset, instant):
    """仅识别已经独立核验的限速解除回访。旧单据或时间相同本身不能排除新活动。"""
    visits = set()
    # 原案可能已离开采集窗口，解除和后置核验则发生得更晚，因此按回执写回时间查询。
    receipts = db.execute(
        """SELECT i.case_id,i.source,i.action_id,i.result,e.result AS effect
           FROM investigations i JOIN effect_checks e USING(case_id)
           WHERE i.updated>=? AND i.state!='investigating' AND i.action_id IS NOT NULL
             AND e.result IS NOT NULL AND json_extract(i.result,'$.input.asset_id')=?""",
        (instant - WINDOW, asset),
    )
    for item in receipts:
        record = json.loads(item["result"])
        effect = json.loads(item["effect"])
        seed = record.get("input") or {}
        action = record.get("action") or {}
        check = record.get("post_check") or {}
        recovery = check.get("recovery") or {}
        target = recovery.get("target") or {}
        if (not isinstance(effect, dict) or effect.get("verified") is not True
                or effect.get("registry_verified") is not True or effect.get("status") != "effective"
                or effect.get("judgement") != "EFFECT_OK" or effect.get("missing_count") != 0
                or effect.get("outside_count") != 0 or not effect.get("case_id")
                or effect["case_id"] == item["case_id"] or record.get("case_id") != item["case_id"]
                or record.get("registry_verified") is not True or seed.get("case_id") != item["case_id"]
                or not item["action_id"] or action.get("action_id") != item["action_id"]
                or action != record.get("disposition") or action.get("action") != "rate_limit"
                or action.get("status") != "revoked" or action.get("asset_id") != asset
                or action.get("target") != item["source"] or seed.get("src_ip") != item["source"]
                or action.get("post_check") != check or check.get("passed") is not True
                or recovery.get("state") != "restored" or target.get("status") != 200
                or (recovery.get("control") or {}).get("status") != 200):
            continue
        ended = stream_evidence.parse_ts(recovery.get("ended_at"))
        stamp = stream_evidence.parse_ts(target.get("at"))
        if not ended or not stamp or not ended < stamp <= ended + timedelta(minutes=5):
            continue
        original = seed.get("evidence_log_ids")
        cited = effect.get("evidence_log_ids")
        if not all(isinstance(ids, list) and ids and all(isinstance(k, str) and k for k in ids)
                   and len(ids) == len(set(ids)) for ids in (original, cited)):
            continue
        # 原案以外只能有处置中、解除后各一对目标和对照记录。引用额外日志时不猜哪条是回访。
        if set(original) <= set(cited) and len(cited) == len(original) + 4:
            visits.update((item["source"], key, stamp) for key in set(cited) - set(original))
    return visits


def schedule(directory, rows, excluded, *, now=None, disconnected=False):
    """每轮最多抽查一个来源。重启后从调查台账读取上次时间，不重置调用预算。"""
    asset = os.getenv("SECLOG_STREAM_PATROL_ASSET", "").strip()
    if not rows or not asset or asset == "unknown":
        return
    instant = (now or datetime.now(UTC)).timestamp()
    skip = set(excluded)
    with queue.connect(directory) as db:
        if not _has_capacity(db, disconnected):
            return
        previous = db.execute(
            """SELECT source,started,json_extract(result,'$.input.patrol') AS patrol
               FROM investigations WHERE started>=? AND json_extract(result,'$.input.asset_id')=?""",
            (instant - WINDOW, asset),
        )
        for item in previous:
            if item["patrol"] and instant - item["started"] < INTERVAL:
                return
            skip.add((asset, item["source"]))
        recovery_visits = _recovery_visits(db, asset, instant)

    groups = defaultdict(list)
    for row in rows:
        source = row.get("src_ip")
        if row.get("asset_id") != asset or not source or (asset, source) in skip:
            continue
        stamp = datetime.fromisoformat(row["timestamp"])
        if not 0 <= instant - stamp.timestamp() < WINDOW:
            continue
        # 只从定时抽样中剔除核验过的读取。初筛仍检查全量日志，其他编号仍可触发同源新调查。
        if ((source, row["log_id"], stamp) in recovery_visits and row["log_source"] == "nginx_access"
                and row.get("action_or_method") == "GET" and row.get("status_code") == 200
                and not any(row.get(k) for k in ("user", "session_id", "payload_summary", "capture_id", "user_agent"))):
            continue
        groups[source].append(row)
    if not groups:
        return

    # 按可关联的信息量挑选，不指定攻击类型，也允许仅有正常访问的来源进入抽查。
    def rank(source):
        records = groups[source]
        return (len({r["log_source"] for r in records}),
                len({(r.get("action_or_method"), r.get("status_code")) for r in records}),
                max(r["timestamp"] for r in records), source)

    source = max(groups, key=rank)
    sample = _select(groups[source])
    ids = [r["log_id"] for r in sample]
    fingerprint = json.dumps(["patrol", asset, source, ids]).encode()
    case = "INV-STREAM-" + hashlib.sha256(fingerprint).hexdigest()[:18]
    seed = watch.investigation_input({
        "case_id": case, "attacker_ip": source, "victim_asset": asset, "evidence_log_ids": ids,
    }, sample)
    seed.update(patrol=True, alert_summary=(
        "定时抽查本来源在给定时段对该资产的活动。先调用 query_logs，"
        "传入 case_id、src_ip、time_start、time_end，一次查询全部日志源。"
        "按时间核对行为与资产用途。记录完整且行为有正常解释时填 none。"
        "证据不足时填 insufficient_evidence，说明还缺哪项记录。脱敏网段内可能有多名访客。"
    ))
    # 若整次抽查来自同一份抓包，围绕采集时段查证，避免引入前后半小时内其他访客的请求。
    # 相邻一秒用于兼容秒级时间戳与查询结束边界。混合来源沿用完整调查时间窗。
    capture = sample[0].get("capture_id")
    if capture and all(row.get("capture_id") == capture for row in sample):
        stamps = [datetime.fromisoformat(row["timestamp"]) for row in sample]
        seed["time_start"] = (min(stamps) - timedelta(seconds=1)).isoformat()
        seed["time_end"] = (max(stamps) + timedelta(seconds=1)).isoformat()
        seed["alert_summary"] = (
            "定时抽查同一份网络抓包。使用本案 case_id、src_ip 和给定时间窗查询网络日志，"
            "以返回的日志编号作为 capture_log_id 补查 zeek_conn，按会话关联，避免重复计数。"
            "核对资产用途和授权，判断是否异常，证据不足时说明缺口。仅引用本来源、本时段的查询结果。"
        )
    if any(row["log_source"] == "zeek_dns" for row in sample):
        seed["alert_summary"] += "查询 zeek_dns，结合查询类型、返回码、应答数量和频次判断。"
    if any(row["log_source"] == "auth_log" for row in sample):
        seed["alert_summary"] += (
            "查询认证日志后，使用本案 case_id 和 login_log_id 补查登录历史。"
            "按账号、服务、时间核对失败和成功记录。同一次登录的网页与认证回执只计一次。"
            "少量失败后同源同账号成功且会话内只有常规操作，可判正常重试。权限变更和导出须另核授权。"
        )
        seed["alert_summary"] += _session_note(sample)
    if any(row["log_source"] == "nginx_access" and export_path(row.get("uri_or_target"))
           and 200 <= (row.get("status_code") or 0) < 300 for row in sample):
        seed["alert_summary"] += (
            "区分访客下载和主机主动外连。nginx_access 中导出请求的 bytes_out 是网站发给访客的响应量。"
            "核对账号权限、导出范围和操作时段。仅有大响应时，记录导出事实和授权缺口。"
            "判断主机发起的控制通信须引用主机为源、外部对端为目的的连接及异常通信证据。"
        )
    if any(stream_evidence.audit_fact(row) for row in sample):
        seed["alert_summary"] += stream_evidence.AUDIT_PROMPT
    if any(stream_evidence.pending_config_write(row) for row in sample):
        seed["alert_summary"] += (
            "抽样包含管理配置写请求。分别核对账号访问权限和本次变更的授权、执行结果。"
            "缺少变更授权依据时保留待核实，单凭 HTTP 成功响应不判定已修改配置。"
        )
    stream_evidence.bind_scope(seed, rows)
    bound_web_sample(seed, groups[source])
    stream_recheck.focus_audit(seed, rows)
    # 定时抽查核验只接受同一来源，混合日志也应在查询阶段匹配这一条件。效果复核使用独立入口。
    seed["subject_only"] = True
    seed["alert_summary"] += (
        "get_context 使用本案 asset_id。仅在查询截断、遗漏样本或需要旁证时补查。"
        "只输出一份完整结果，evidence_log_ids 按时间列出实际查回的关键日志和样本编号。"
        "正常或证据不足时也在 attacker_ip 原样填写输入的 src_ip。"
    )
    # 单条首页访问仅调整查询顺序。完整时间窗里可能还有其他记录，不能预判正常或省略核查。
    first = sample[0]
    if (len(groups[source]) == 1 and not seed.get("related_asset_count")
            and first.get("log_source") == "nginx_access" and first.get("action_or_method") == "GET"
            and first.get("status_code") == 200 and first.get("uri_or_target") == "/"
            and not any(first.get(k) for k in ("payload_summary", "user", "session_id", "capture_id"))):
        if first.get("user_agent"):
            seed["alert_summary"] += "客户端标识仅供核查，若有探测或自动化迹象须核对其用途和其他请求。"
        else:
            seed["alert_summary"] += "首查覆盖全部日志源，若已完整查回样本且无其他活动，避免重复查询。"
        seed["alert_summary"] += (
            "若结果完整且仅有公开首页 GET 200，无异常特征，引用编号说明本次访问正常，填 none，"
            "无需用登录或外连日志证明一次公开读取。出现其他活动或结果截断时继续调查。"
        )
    seed["alert_summary"] += stream_response.source_policy_note(seed, sample)
    if single_icon(seed, groups[source]):
        seed["single_icon"] = True
        seed["alert_summary"] += (
            "本次抽样是网站图标路径的一次 GET 200。先按给定来源和时间窗查询 all，核对资产用途和同源其他活动。"
            "访问图标本身不能确认扫描。若结果完整且只有这一次普通读取，无异常特征，引用该条实际 log_id，"
            "按未发现攻击填 none，动作 none。出现探测工具、异常载荷、其他路径、认证或结果截断时继续取证，"
            "不据图标路径排除攻击。"
        )
    queue.register(directory, {"case_id": case, "source": source, "diagnosis": "unknown"}, sample,
                   job={"phase": "ready", "input": seed, "attempts": 0})
