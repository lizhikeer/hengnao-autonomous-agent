"""只读回放巡检首查，可选追加一次由新证据触发的复查。两次回执独立保留和评分。"""

from __future__ import annotations

import argparse
import json
import os
import re
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from itertools import groupby
from pathlib import Path
from uuid import uuid4

from scripts.ops import holdout_regression as gate
from scripts.ops import investigation_order, stream_watch
from src import investigation_scope, web_signals
from src.ai_engine.verify import verify_triage


def batches(rows):
    start, batch = None, []
    for row in sorted(rows, key=lambda r: (r["timestamp"], r["log_id"])):
        stamp = datetime.fromisoformat(row["timestamp"])
        if start is not None and stamp - start >= timedelta(minutes=30):
            yield batch
            batch = []
        if not batch:
            start = stamp
        batch.append({**row, "trace_id": "REPLAY", "attack_stage_hint": None})
    if batch:
        yield batch


def _patrol(batch):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        stream_watch.queue.initialize(root)
        stream_watch.stream_patrol.schedule(root, batch, set(), now=datetime.fromisoformat(batch[-1]["timestamp"]))
        jobs = stream_watch.queue.active(root)
        if jobs:
            return json.loads(jobs[0]["result"])["input"]
    return None


def _as_of(seed, batch):
    # 冻结库已包含后续日志。把半开区间上界截到当前批次，防止首查提前取得下一批证据。
    end = datetime.fromisoformat(seed["time_end"])
    cutoff = datetime.fromisoformat(batch[-1]["timestamp"]).replace(microsecond=0) + timedelta(seconds=1)
    return {**seed, "time_end": cutoff.isoformat()} if cutoff < end else seed


def selections(rows):
    """按事件到达顺序首查。只在后续批次出现能串联前次证据的新阶段时追加一次。"""
    prior, patrol, first = [], None, None
    registry = stream_watch.stream_ingest.asset_registry()
    for batch in batches(rows):
        failures = [r for r in prior if (r["log_source"] == "auth_log" and r["action_or_method"] == "login_failure")
                    or (r["log_source"] == "zeek_conn" and r.get("dest_port") == 22)]
        uploads = [r for r in prior if stream_watch.upload_key(r)]
        jobs = investigation_order.rank(stream_watch.cases(batch, failures=failures, uploads=uploads), registry)
        if jobs and first is None:
            first, _, lead = jobs[0]
            yield _as_of(first, batch), lead
        elif first is not None:
            previous = set(first["evidence_log_ids"])
            incoming = {r["log_id"] for r in batch}
            for seed, _, reason in jobs:
                ids = set(seed["evidence_log_ids"])
                if (reason in {"same_file_accessed", "login_after_failures", "followup_login"}
                        and reason != lead and seed["asset_id"] == first["asset_id"]
                        and seed["src_ip"] == first["src_ip"] and ids & previous and ids & incoming):
                    yield _as_of(seed, batch), reason
                    return
        elif not patrol:
            if candidate := _patrol(batch):
                patrol = _as_of(candidate, batch)
        prior.extend(batch)
    if first is None:
        yield patrol, "patrol" if patrol else "no_job"


def select(rows):
    return next(selections(rows))


def first_alert(rows):
    """按 10 秒轮询首次触发的告警。假定事件发生时即入库，未触发时不以定时抽查代替。"""
    events = (row for batch in batches(rows) for row in batch)
    registry = stream_watch.stream_ingest.asset_registry()
    arrived = []

    def slot(row):
        stamp = datetime.fromisoformat(row["timestamp"])
        if stamp.tzinfo is None:
            raise ValueError("回放时间缺少时区")
        return int(stamp.timestamp()) // 10

    for tick, group in groupby(events, slot):
        cutoff = datetime.fromtimestamp((tick + 1) * 10, UTC)
        start = cutoff - timedelta(minutes=30)
        arrived.extend(group)
        arrived = [r for r in arrived if datetime.fromisoformat(r["timestamp"]) >= cutoff - timedelta(hours=25)]
        current, prior = [], []
        for row in arrived:
            (current if datetime.fromisoformat(row["timestamp"]) >= start else prior).append(row)
        # 仅查本轮之前已到达的历史。复用现场登录失败和上传关联逻辑，禁止读取未来批次。
        def archived(_query, records=prior):
            return "\n".join(json.dumps(r) for r in records)

        jobs = stream_watch.cases(current, failures=stream_watch.prior_failures(archived, current),
                                  uploads=stream_watch.prior_uploads(archived, current))
        ranked = investigation_order.rank(jobs, registry)
        if ranked:
            seed, _, reason = ranked[0]
            end = min(datetime.fromisoformat(seed["time_end"]), cutoff)
            return {**seed, "time_end": end.isoformat()}, reason
    return None, "no_alert"


def _first_alerts(entries):
    for entry in entries:
        rows = gate.read_frozen(entry, "log")
        seed, reason = first_alert(rows)
        if seed:
            seed = _sources(entry, seed, rows)
            if not set(seed["evidence_log_ids"]) <= {r["log_id"] for r in _scoped(seed, rows)}:
                raise ValueError("首次告警超出取证窗口")
        yield entry, rows, seed, reason, "first"


def _sources(entry, seed, rows):
    if len({r["log_id"] for r in rows}) != len(rows) or any(r["trace_id"] != entry["case_id"] for r in rows):
        raise ValueError("场景日志编号重复或归属不一致")
    # 复用冻结库的地址索引。现场脱敏后出现来源碰撞时拒绝归属，不从答案选择来源。
    selected = [r for r in rows if r["log_id"] in seed["evidence_log_ids"]]
    if (not selected or len(selected) != len(seed["evidence_log_ids"])
            or any(r["asset_id"] != seed["asset_id"] for r in selected)
            or len({r["src_ip"] for r in selected}) != 1
            or stream_watch.watch.mask_external_ip(selected[0]["src_ip"]) != seed["src_ip"]):
        raise ValueError("触发证据无法唯一定位调查对象")
    return {**seed, "src_ip": selected[0]["src_ip"]}


def _scoped(seed, rows):
    start, end = (datetime.fromisoformat(seed[k]) for k in ("time_start", "time_end"))
    return [r for r in rows if r["asset_id"] == seed["asset_id"]
            and start <= datetime.fromisoformat(r["timestamp"]) < end
            and (not seed.get("patrol") or r["src_ip"] == seed["src_ip"])]


def prepare(entries, *, timeline=False):
    for entry in entries:
        rows = gate.read_frozen(entry, "log")
        for index, (seed, reason) in enumerate(selections(rows)):
            if seed:
                seed = _sources(entry, seed, rows)
            yield entry, rows, seed, reason, "followup" if index else "first"
            if not timeline:
                break


def _normalized(rows):
    # 对齐 ingest_clickhouse.validate_row 的文本去首尾空白与缺省值处理，不改正文内部字符。
    def value_for_store(value):
        return (value.strip() or None) if isinstance(value, str) else value

    return sorted(
        [{k: value_for_store(value) for k, value in row.items() if k != "attack_stage_hint"} for row in rows],
        key=lambda row: row["log_id"],
    )


def _version(timeline):
    # 输入、证据核验和排序代码均影响复现，禁止只核对命令入口。
    modules = (stream_watch, stream_watch.stream_evidence, stream_watch.stream_patrol,
               stream_watch.stream_investigation, stream_watch.stream_response, web_signals, investigation_order,
               gate, gate.dns_policy,
               stream_watch.stream_evidence.web_evidence, gate.replay, gate.eval_runner)
    return {"manifest": gate.digest(gate.MANIFEST), "source": gate.digest(Path(__file__)),
            "dependencies": {m.__name__: gate.digest(Path(m.__file__)) for m in modules},
            "patrol_asset": os.getenv("SECLOG_STREAM_PATROL_ASSET"), "timeline": timeline}


def _paired_jobs(jobs, formats=("full", "compact")):
    """同案紧邻运行，相邻场景轮换先后顺序，不向模型传递分组或场景名。"""
    for index, (seed, *rest) in enumerate(jobs):
        order = formats[::-1] if index % 2 else formats
        for view in order:
            yield view, ({**seed, "case_id": "INV-" + uuid4().hex[:16]}, *rest)


def collect(*, preflight=False, timeline=False, paired_formats=False, paired_tables=False, paired_lookups=False,
            first_alert_only=False):
    if sum((paired_formats, paired_tables, paired_lookups)) > 1:
        raise ValueError("一次只比较两种格式")
    formats = ("compact", "table") if paired_tables else ("full", "compact")
    if paired_lookups:
        formats = ("compact_no_refs", "compact")
    paired = paired_formats or paired_tables or paired_lookups
    if first_alert_only and (timeline or paired):
        raise ValueError("首次告警单独评测")
    if timeline and paired:
        raise ValueError("格式对照只比较首查")
    cfg = gate.replay.watch.openapi_config()
    if (not cfg or cfg["base_url"] != "https://www.das-ai.com"
            or os.getenv("SECLOG_SCOPE_DATABASE") != "/evaluation-scopes/cases.sqlite3"
            or any(os.getenv("SECLOG_RESPONSE_" + k) for k in ("SUBMIT_TOKEN", "ADMIN_TOKEN", "APPROVAL_TOKENS_JSON"))):
        raise ValueError("仅限独立只读评测容器")
    env = gate.ingest_clickhouse.load_env(gate.ROOT)

    def check(job):
        entry, rows, seed, reason, phase = job
        if not seed:
            return
        case = entry["case_id"]
        seed["case_id"] = "INV-" + uuid4().hex[:16]
        # 实库与本地冻结日志分别读取，核对本案调查需要的字段，禁止将其他资产编号交给模型。
        sql = (
            "SELECT * EXCEPT(ingest_time,source_file,raw_log,user_name,timestamp),user_name AS user,"
            "formatDateTime(timestamp,'%Y-%m-%dT%H:%i:%SZ','UTC') AS timestamp "
            f"FROM log_ai.full_chain_logs WHERE trace_id='{case}' ORDER BY timestamp,log_id "
            "SETTINGS output_format_json_quote_64bit_integers=0 FORMAT JSONEachRow"
        )
        fetched = [json.loads(line) for line in gate.ingest_clickhouse.ch_query(env, sql).splitlines()]
        if _normalized(fetched) != _normalized(rows):
            raise ValueError("实库日志与冻结记录不一致")
        support = seed.get("network_support")
        verified = None
        if support:
            refs = set(support["references"])
            verified = [r for batch in batches(_normalized(fetched)) for r in batch if r["log_id"] in refs]
            original = {**seed, "time_start": support["start"], "time_end": support["end"]}
            if stream_watch.stream_evidence.linked_authentication(
                original, verified, stream_watch.stream_ingest.asset_registry(),
            ) != support:
                raise ValueError("登录旁证不一致")
        print(case, phase, reason, len(seed["evidence_log_ids"]), flush=True)
        return seed, _scoped(seed, rows), case, verified, reason, phase

    entries = gate.manifest()
    plans = _first_alerts(entries) if first_alert_only else prepare(entries, timeline=timeline)
    jobs = [item for job in plans if (item := check(job))]
    if preflight:
        return
    folder = gate.ROOT / "work" / ("stream-check-" + uuid4().hex[:12])
    folder.mkdir(mode=0o700)
    if paired:
        for view in formats:
            (folder / view).mkdir(mode=0o700)
            gate.replay.write(folder / view / "run.json", {**_version(False), "format": view})
    else:
        version = _version(timeline)
        if first_alert_only:
            version["first_alert_seconds"] = 10
        gate.replay.write(folder / "run.json", version)
    print(folder, flush=True)
    submit = gate.replay.batch_investigator()

    def run(job, view=None):
        seed, rows, scene, verified, reason, phase = job
        case = scene if phase == "first" else scene + ".followup"
        destination = folder / view if view else folder
        investigation_scope.bind(seed, verified_rows=verified, replay_format=view)
        if reason == "periodic_dns":
            local = stream_watch.stream_investigation.examine(seed, rows, replay=True)
            gate.replay.write(destination / (case + ".dns.json"), local)
        item = submit(seed, rows, cfg, destination / (case + ".json"))
        if verified and item["verified_by_registry"] and item["ids_in_trace"]:
            result = item["receipt"]["result"]
            link = stream_watch.stream_evidence.network_review(seed, rows, result, rechecked=True)
            reviewed = stream_watch._review_login(result, link)
            if reviewed:
                # 保留原始回执，离线报告单列独立复核，绝不计入模型首次命中。
                gate.replay.write(destination / (case + ".review.json"), reviewed)

    if paired:
        # 一次只占用一个平台请求名额，给现场告警留出并发能力。
        for view, job in _paired_jobs(jobs, formats):
            print(view, job[2], flush=True)
            run(job, view)
        return
    with ThreadPoolExecutor(max_workers=2) as workers:
        # 同案先收首查回执再运行后续调查，避免模型并发看到两个时段的记录。
        for phase in ("first", "followup"):
            list(workers.map(run, [job for job in jobs if job[-1] == phase]))


def block_audit(seed, verdict, truth, stages, *, conflict, permission, reference_conflict):
    """用已引用的调查证据比较两种封禁期限，不替换原始动作分数，也不模拟时效或实际审批。"""
    response = stream_watch.stream_response
    expected = truth["recommended_action"]
    proposed = verdict["recommended_action"]
    if not {expected, proposed}.intersection(response.BLOCK_ACTIONS):
        return None

    def check(choice, issue):
        action = choice["recommended_action"]
        if action not in response.BLOCK_ACTIONS:
            return None, None
        if issue:
            return None, issue
        if seed.get("network_support"):
            return None, "network_review_only"
        if seed.get("profile_only"):
            return None, "profile_only"
        if (choice["victim_asset"] != seed["asset_id"] or choice["attacker_ip"] != seed["src_ip"]
                or choice["attacker_ip"] != verdict["attacker_ip"] or choice["victim_asset"] != verdict["victim_asset"]):
            return None, "scope_mismatch"
        if conflict:
            return None, conflict
        if not verdict["is_malicious"] or verdict["attack_type"] in {"none", "insufficient_evidence"}:
            return None, "no_attack_basis"
        if choice.get("requires_human_approval") is not True:
            return None, "requires_review"
        # 只替换待比较的动作及其审批要求，参考答案中的证据和攻击阶段不能补入本次调查。
        trial = {**verdict, "recommended_action": action, "requires_human_approval": True}
        if reason := response.restriction(trial):
            return None, reason
        result = response.block_request(trial, stages)
        if not result:
            return None, "blocked_by_policy"
        return result, "web_request_only" if result != action else None

    reference_duration, reference_reason = check(truth, reference_conflict)
    proposed_duration, proposed_reason = check(verdict, permission)
    return {
        "reference": expected, "suggestion": proposed,
        "reference_duration": reference_duration, "reference_reason": reference_reason,
        "suggestion_duration": proposed_duration, "suggestion_reason": proposed_reason,
    }


def score(folder):
    versions = json.loads((folder / "run.json").read_text(encoding="utf-8"))
    timeline = versions.get("timeline") is True
    expected = _version(timeline)
    first_alert_only = "first_alert_seconds" in versions
    if first_alert_only and not timeline and "format" not in versions:
        expected["first_alert_seconds"] = 10
    if folder.name in {"full", "compact", "table", "compact_no_refs"}:
        expected["format"] = folder.name
    if versions != expected:
        raise ValueError("巡检评测配置不一致")
    roles = {r["asset_id"]: r["type"] for r in gate.response_executor.load_policy()["assets_by_ip"].values()}
    seen, results = set(), []
    entries = gate.manifest()
    plans = _first_alerts(entries) if first_alert_only else prepare(entries, timeline=timeline)
    for entry, rows, seed, reason, phase in plans:
        scene = entry["case_id"]
        case = scene if phase == "first" else scene + ".followup"
        detail = {"scene": scene, "phase": phase, "lead": reason, "valid": False}
        results.append(detail)
        path = folder / (case + ".json")
        if not seed or not path.exists():
            detail["error"] = "no_job" if not seed else "missing"
            continue
        item = json.loads(path.read_text(encoding="utf-8"))
        key = item["seed"]["case_id"]
        if not re.fullmatch("INV-[a-f0-9]{16}", key) or key in seen or item["seed"] != {**seed, "case_id": key}:
            raise ValueError("首查输入变化或复用了会话")
        seen.add(key)
        seed["case_id"] = key
        reply = item["receipt"]
        verdict = reply.get("result") or {}
        detail.update(session=key, seconds=item["seconds"])
        if reply.get("status") != "sent" or item.get("verified_by_registry") is not True:
            detail["error"] = reply.get("category") or reply.get("error") or "unregistered"
            continue
        logs = _scoped(seed, rows)
        known = [r["log_id"] for r in logs]
        valid = verify_triage(verdict, case_id=key, evidence_log_ids=known).ok
        gap = stream_watch._evidence_gap(seed, verdict, known, valid)
        if gap:
            detail["error"] = gap
            continue
        try:
            proposal = gate.proposed_result(item)
        except ValueError:
            detail["error"] = "invalid_policy_receipt"
            continue
        policy = item.get("dns_policy") or item.get("address_policy") or {}
        permission = (policy.get("reason") or gate.action_conflict(proposal, roles, logs)
                      or stream_watch.stream_response.restriction(proposal))
        triggers = [row for row in logs if row["log_id"] in seed["evidence_log_ids"]]
        warning, stages = stream_watch.stream_evidence.review(
            verdict, logs, patrol=bool(seed.get("patrol")), triggers=triggers, seed=seed if first_alert_only else None,
        )
        if first_alert_only:
            # 后续阶段在首轮尚未发生。单独报告当前证据和建议，不用完整攻击链答案给首轮打分。
            detail.update(valid=True, cutoff=seed["time_end"], available=len(known), triggers=len(triggers),
                          model=verdict["attack_type"], action=proposal["recommended_action"],
                          conflict=warning, permission=permission or stream_watch.stream_response.action_issue(proposal))
            continue
        truth = gate.read_frozen(entry, "truth")
        if truth["case_id"] != scene:
            raise ValueError("评分记录不属于该场景")
        reference_conflict = gate.action_conflict(truth, roles, rows)
        metrics = gate.eval_runner.score_case(truth, proposal, set(known))
        if stages["upload_steps"]:
            detail["upload_steps"] = stages["upload_steps"]
        if item.get("dns_policy"):
            detail["dns_policy"] = item["dns_policy"]
            warning = item["dns_policy"]["reason"]
        if item.get("address_policy"):
            detail["address_policy"] = item["address_policy"]
        if reason == "periodic_dns":
            local = json.loads((folder / (case + ".dns.json")).read_text(encoding="utf-8"))
            if not re.fullmatch("INV-[a-f0-9]{16}", local["case_id"]) or local["case_id"] in seen:
                raise ValueError("DNS 复核复用了会话")
            seen.add(local["case_id"])
            detail["dns_review"] = stream_watch.stream_evidence.review_dns(seed, verdict, local, logs)
        extra = folder / (case + ".review.json")
        if extra.exists():
            reviewed = json.loads(extra.read_text(encoding="utf-8"))
            link = stream_watch.stream_evidence.network_review(seed, logs, verdict, rechecked=True)
            if (not link or link["finding"] != reviewed["attack_type"] or reviewed["recommended_action"] != "none"
                    or reviewed["requires_human_approval"] is not True or any(
                        reviewed[k] != verdict[k] for k in ("case_id", "victim_asset", "attacker_ip", "evidence_log_ids")
                    )):
                raise ValueError("复核与原始调查不一致")
            detail["login_review"] = reviewed["attack_type"]
        # 复核只使用原始查询引用，分别记录模型与联合判断的命中，原始评分保持可比。
        supplement = None if warning else stream_watch.stream_evidence.web_chain_supplement(
            seed, verdict, stages, logs,
        )
        diagnosis = supplement["diagnosis"] if supplement else verdict["attack_type"]
        detail["block_audit"] = block_audit(
            seed, proposal, truth, stages, conflict=warning, permission=permission, reference_conflict=reference_conflict,
        )
        detail.update(reviewed=diagnosis, supplement=supplement,
                      reviewed_exact=not warning and metrics["diagnosis_ok"] and diagnosis == truth["attack_type"])
        detail.update(valid=True, model=verdict["attack_type"], action=proposal["recommended_action"],
                      effective_action=policy.get("effective_action", verdict["recommended_action"]),
                      reference_conflict=reference_conflict, same_action=metrics["action_score"] == 1,
                      label=metrics["label"], diagnosis_ok=metrics["diagnosis_ok"],
                      exact=metrics["diagnosis_ok"] and verdict["attack_type"] == truth["attack_type"],
                      action_match=metrics["action_score"] == 1 and not permission and not reference_conflict,
                      key_hits=len(metrics["evidence_hit"]),
                      key_total=len(set(truth["evidence_log_ids"])), target=metrics["ip_match"] and metrics["asset_match"],
                      conflict=warning, permission=permission)
    return results


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--score", type=Path)
    mode.add_argument("--preflight", action="store_true")
    cli.add_argument("--timeline", action="store_true", help="新证据能与首查串联时单列一次后续调查")
    cli.add_argument("--first-alert", action="store_true", help="每 10 秒核对一次，只调查最早触发的告警")
    layouts = cli.add_mutually_exclusive_group()
    layouts.add_argument("--paired-formats", action="store_true", help="在同一批首查中轮换完整和精简的 MCP 响应")
    layouts.add_argument("--paired-tables", action="store_true", help="对比精简记录与共享字段名的日志表格")
    layouts.add_argument("--paired-lookups", action="store_true", help="对照同一首查有无抓包和登录补查编号提示")
    args = cli.parse_args()
    if args.score:
        print(json.dumps(score(args.score)))
    else:
        collect(preflight=args.preflight, timeline=args.timeline, first_alert_only=args.first_alert,
                paired_formats=args.paired_formats, paired_tables=args.paired_tables, paired_lookups=args.paired_lookups)
