"""审批工作台。审批身份仅来自服务端验证的凭据，巡检任务只读展示。"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from operations import approval_ledger, case_feedback, mail_queue
from operations import response_executor as executor

from . import response_http, tool_history

router = APIRouter()
bearer = HTTPBearer(auto_error=False)
STATIC = Path(__file__).with_name("console")
HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "frame-ancestors 'none'; form-action 'none'; base-uri 'none'"
    ),
}


def reviewer(auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
    if response_http.mode() != "enforced" or response_http.auth_mode() != "token":
        raise HTTPException(503, "审批工作台需要启用审批人身份验证")
    name, error = response_http.verify_enforced_approve(auth.credentials if auth else "")
    if error or not name:
        raise HTTPException(error[0] if error else 401, "审批凭据无效")
    return name


def _readonly_url(location):
    path = Path(location).resolve()
    url = path.as_uri() + "?mode=ro"
    # 只读挂载不能重建 WAL 的共享内存文件。无未合并日志时按只读快照打开，每次刷新重连。
    if not path.with_name(path.name + "-wal").exists():
        url += "&immutable=1"
    return url


def _link_flow_cases(group):
    """同一组连接只能关联至一份来源明确的上传调查，避免并发上传时推断因果。"""
    uploads = [(item, step) for item, step in group.get("upload", []) if item.get("registry_verified") is True]
    if len(uploads) != 1:
        return
    origin, access = uploads[0]
    for host, flow in group.get("egress", []):
        if (host.get("registry_verified") is not True or host["case_id"] == origin["case_id"]
                or not host["asset_id"] or host["asset_id"] != origin["asset_id"] or host["source"] == origin["source"]
                or flow["count"] < 3 or any(flow[k] != access[k] for k in ("count", "port", "masked"))):
            continue
        gap = (datetime.fromisoformat(flow["time"]) - datetime.fromisoformat(access["time"])).total_seconds()
        if not 0 < gap <= 900:
            continue
        for current, other, step in ((origin, host, flow), (host, origin, access)):
            current.setdefault("related_cases", {})[other["case_id"]] = {
                "asset": other["asset_id"], "stage": step["kind"], "time": step["time"],
                "diagnosis": other["diagnosis"], "verified_count": step["count"], "port": step["port"],
                "masked": step["masked"], "hypothesis": "upload_then_egress",
            }


def _link_investigations(recent, signals):
    """展示两份调查的共同线索。原始证据、结论和审批状态保持独立。"""
    by_key = {}
    for item in recent:
        for signal in signals.get(item["case_id"], []):
            by_key.setdefault(signal["endpoint"], {}).setdefault(signal["kind"], []).append((item, signal))
    for group in by_key.values():
        _link_flow_cases(group)
        for scan, probe in group.get("probe", []):
            for login, failure in group.get("login_failure", []):
                if scan["asset_id"] == login["asset_id"] or scan["source"] != login["source"]:
                    continue
                first, second = probe["time"], failure["time"]
                elapsed = (datetime.fromisoformat(second) - datetime.fromisoformat(first)).total_seconds()
                if not 0 < elapsed <= 1800:
                    continue
                for current, other, stage, stamp in (
                    (scan, login, "login_failure", second), (login, scan, "probe", first),
                ):
                    links = current.setdefault("related_cases", {})
                    # 关联摘要只显示对方核验状态及条数。原始引用和审批范围始终留在各自案件。
                    links[other["case_id"]] = {
                        "asset": other["asset_id"], "stage": stage, "time": stamp,
                        "diagnosis": other.get("diagnosis"),
                        "verified_count": len(set(other.get("cited_log_ids", []))) if other.get("registry_verified") else None,
                    }
                    count = failure.get("accounts_in_five_minutes", 0)
                    if count >= 3 and probe.get("completed") and (
                        datetime.fromisoformat(probe["completed"]) < datetime.fromisoformat(second)
                    ):
                        links[other["case_id"]].update(
                            hypothesis="Brute_Force_After_Scan", affected_asset=login["asset_id"], accounts=count,
                        )


def _case_page(db, page, feedback):
    """先从全部实时调查中筛待审项，再分页。先看纠错和处置，组内按最早登记顺序处理。"""
    closed = [key for key, value in feedback.items() if value["state"] != "recheck"]
    size = 25
    query = """
        FROM investigations i
        WHERE i.state IN ('needs_review','patrol_clear')
          AND (json_extract(i.result,'$.candidate') IS NOT NULL
               OR json_extract(i.result,'$.correction_digest') IS NOT NULL)
          AND i.case_id NOT IN (SELECT value FROM json_each(?))
    """
    params = (json.dumps(closed),)
    total = db.execute("SELECT count(*) " + query, params).fetchone()[0]
    pages = max(1, (total + size - 1) // size)
    page = min(page, pages)
    rows = db.execute("""
        SELECT i.case_id,i.source,i.diagnosis,i.state,i.started,i.updated,i.action_id,i.evidence,i.result
        """ + query + """
        ORDER BY json_extract(i.result,'$.correction_digest') IS NOT NULL DESC,
                 i.action_id IS NOT NULL DESC, i.started, i.case_id LIMIT ? OFFSET ?
    """, (*params, size, (page - 1) * size)).fetchall()
    return {"total": total, "page": page, "pages": pages}, rows


def investigations(*, stream=False, case_page=0):
    location = os.getenv("SECLOG_STREAM_DATABASE" if stream else "SECLOG_PATROL_DATABASE")
    if not location or not Path(location).is_file():
        return None
    try:
        feedback = case_feedback.statuses()
    except (OSError, sqlite3.Error):
        # 审核状态不可用时保留调查记录，避免重复提交审核。
        feedback = None
    if case_page and (not stream or feedback is None or not case_feedback.location()):
        return None
    with closing(sqlite3.connect(_readonly_url(location), uri=True, timeout=2)) as db:
        db.row_factory = sqlite3.Row
        tables = {r["name"] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")} if stream else set()
        has_receipts = {"object_visits", "object_receipts"} <= tables
        # 晚到的授权和独立补查都能让旧案回到最近列表。只在排序时合并时间，原案更新时间参与重试调度。
        joins, stamps = [], ["i.updated"]
        if has_receipts:
            joins.append("""LEFT JOIN (
                SELECT v.case_id,max(r.received) AS received
                FROM object_visits v JOIN object_receipts r USING(binding) GROUP BY v.case_id
            ) a ON i.case_id=a.case_id""")
            stamps.append("coalesce(a.received,0)")
        if "timeout_reviews" in tables:
            joins.append("LEFT JOIN timeout_reviews t ON t.case_id=i.case_id")
            stamps.append("coalesce(json_extract(t.result,'$.finished'),t.started,0)")
        latest = "max(" + ",".join(stamps) + ")" if joins else "i.updated"
        if case_page:
            # 计数和当前页共用一次只读快照，防止新案件插入时页码与总数不一致。
            db.execute("BEGIN")
            paging, rows = _case_page(db, case_page, feedback)
        else:
            rows = db.execute(f"""
                SELECT i.case_id,i.source,i.diagnosis,i.state,i.started,i.updated,i.action_id,i.evidence,i.result
                FROM investigations i {" ".join(joins)}
                ORDER BY {latest} DESC,i.updated DESC,i.case_id LIMIT 60"""
            ).fetchall()
        ids = [row["case_id"] for row in rows]
        if not ids:
            return {**paging, "items": []} if case_page else []
        markers = ",".join("?" for _ in ids)
        checks = {}
        rechecks = {}
        late_checks = {}
        object_checks = case_feedback.object_checks(db, ids) if has_receipts else {}
        if "late_checks" in tables:
            for r in db.execute(
                f"SELECT case_id,attempt,kind,finished,result FROM late_checks WHERE case_id IN ({markers})", ids
            ):
                late_checks.setdefault((r["case_id"], r["attempt"]), {})[r["kind"]] = {
                    **json.loads(r["result"]), "finished": r["finished"],
                }
        if "timeout_reviews" in tables:
            rechecks = {r["case_id"]: (
                (json.loads(r["result"]) if r["result"] else {"status": "running"})
                | {"case_id": r["review_id"], "started": r["started"]}
            ) for r in db.execute(
                f"SELECT case_id,review_id,started,result FROM timeout_reviews WHERE case_id IN ({markers})", ids
            )}
        if "effect_checks" in tables:
            checks = {r["case_id"]: json.loads(r["result"]) if r["result"] else {"status": "running"}
                      for r in db.execute(f"SELECT case_id,result FROM effect_checks WHERE case_id IN ({markers})", ids)}
    recent = []
    signals = {}
    # 补查使用独立编号。只读本次补查时段内的实际调用，避免把原案拒收或后续诊断算入补查。
    calls = tool_history.recent([*ids, *(r["case_id"] for r in rechecks.values())]) if stream else {}
    for review in rechecks.values():
        review.pop("tool_timing", None)
        started, finished = review["started"], review.get("finished")
        if review["case_id"] in ids or type(started) not in (float, int):
            continue
        # 旧记录只有调度开始和实测耗时。限定在可确认的时间内，避免把之后的补充查询混入统计。
        if finished is None and review.get("status") != "running":
            duration = review.get("seconds")
            if type(duration) not in (float, int) or not 0 < duration <= datetime.now(UTC).timestamp() - started + 1:
                continue
            finished = started + duration
        if finished is not None and (type(finished) not in (float, int) or finished < started):
            continue
        interval = {"started": started, "ended": finished}
        timing = tool_history.summarize(calls.get(review["case_id"], ()), interval)
        if timing:
            review["tool_timing"] = timing
    for row in rows:
        item = dict(row)
        result = json.loads(item.pop("result") or "{}")
        timing = result.get("model_timing") or {}
        if stream:
            item["queue_seconds"] = timing.get("queue_seconds")
            item["tool_timing"] = tool_history.summarize(calls.get(item["case_id"], ()), timing)
        if stream and result.get("link_signals"):
            signals[item["case_id"]] = result["link_signals"]
        model = (result.get("result") if stream else (result.get("hengnao") or {}).get("result")) or {}
        disposition = result.get("disposition") or result.get("early") or {}
        local = result.get("local_review") or {}
        effect = checks.get(item["case_id"]) or result.get("effect_review") or {}
        unavailable = stream and disposition.get("status") in {"stale", "no_direct_evidence", "no_block_trigger"}
        item.update(
            evidence_log_ids=json.loads(item.pop("evidence")),
            candidate=result.get("candidate"),
            correction_only=stream and bool(result.get("correction_digest")),
            effect=(result.get("post_check") or {}).get("passed"),
            effect_reason=(result.get("post_check") or {}).get("reason"),
            recovery=(result.get("post_check") or {}).get("recovery"),
            model_effect=effect.get("verified"), effect_status=effect.get("status") if stream else None,
            effect_error=effect.get("error") if stream else None,
            effect_judgement=effect.get("judgement"), effect_evidence=effect.get("evidence_log_ids", []),
            original_recommendation=model.get("recommended_action"),
            recommendation="none" if (result.get("dns_policy") or result.get("address_policy") or unavailable
                                      or (stream and result.get("policy_restriction"))) else model.get("recommended_action"),
            expired_at_stage=disposition.get("expired_at_stage") if unavailable else None,
            evidence_age_seconds=disposition.get("evidence_age_seconds") if unavailable else None,
            address_policy=result.get("address_policy") if stream else None,
            dns_policy=result.get("dns_policy") if stream else None,
            model_diagnosis=model.get("attack_type") if stream else None,
            model_malicious=model.get("is_malicious") if stream and isinstance(model.get("is_malicious"), bool) else None,
            stage_review=result.get("stage_review") if stream else None,
            network_review=result.get("network_review") if stream else None,
            dns_review=result.get("dns_review") if stream else None,
            audit_violation_ids=result.get("audit_violation_ids") if stream else None,
            audit_risk=case_feedback.audit_risk(result, object_checks.get(item["case_id"], ())) if stream else None,
            model_risk=model.get("risk_level") if stream and result.get("registry_verified") is True else None,
            object_checks=object_checks.get(item["case_id"], []),
            audit_attempt_ids=result.get("audit_attempt_ids") if stream else None,
            audit_exercise=result.get("audit_exercise") if stream else None,
            disposition=disposition.get("status"),
            receipt_recovered=disposition.get("recovered") is True,
            receipt_lookup=disposition.get("status") == "unknown" and bool(disposition.get("request_ref")),
            receipt_conflict=disposition.get("lookup_conflict") is True,
            local_action_case=disposition.get("local_case_id"),
            local_login_pairs=local.get("paired_failures") if stream else None,
            early_agreement=result.get("early_agreement") if result.get("registry_verified") else None,
            supplemental_ids=result.get("supplemental_ids", []),
            approval_id=disposition.get("approval_id"),
            action=disposition.get("action"),
            shortened=disposition.get("shortened"),
            duration_minutes=disposition.get("duration_minutes"),
            requested_duration_minutes=disposition.get("requested_duration_minutes"),
            revoked_at=disposition.get("revoked_at"),
            stream_error=result.get("error") if stream else None,
            evidence_gap=result.get("evidence_gap") if stream else None,
            phase=result.get("phase"), platform_code=result.get("platform_code"),
            merged_into=result.get("merged_into") if stream else None,
            platform_category=result.get("platform_category"), http_status=result.get("http_status"),
            transport=result.get("transport") if stream else None,
            model_attempts=result.get("attempts"), retry_at=result.get("retry_at"),
            model_wait_seconds=result.get("model_wait_seconds"), local_ready_seconds=local.get("prepared_seconds"),
            review_status=result.get("review_status") if stream else None,
            late_checks=late_checks.get((item["case_id"], result.get("attempts"))),
            local_verified=local.get("verified"), local_diagnosis=local.get("diagnosis"),
            local_original=local.get("original_recommendation") if stream else None,
            local_alert=result.get("local_alert") if stream else None,
            diagnosis_source=result.get("diagnosis_source") if stream else None,
            local_before_dispatch=local.get("before_dispatch", False),
            timeout_review=rechecks.get(item["case_id"]),
            late_review=result.get("late_review") if stream else None,
            local_evidence_gap=local.get("evidence_gap"), local_recommendation=local.get("recommendation"),
            local_evidence=local.get("evidence_log_ids", []),
            local_cards=[item["card_id"] for item in local.get("cards", [])],
            local_tools=local.get("tools", []),
            asset_id=(result.get("input") or {}).get("asset_id"),
            related_asset_count=(result.get("input") or {}).get("related_asset_count"),
            scope_destination=(result.get("input") or {}).get("dest_ip"),
            scheduled_patrol=bool((result.get("input") or {}).get("patrol")),
            ssh_cadence=((result.get("input") or {}).get("ssh_cadence")
                         if stream and result.get("error") != "ssh_sample_changed" else None),
            ssh_cited_pairs=result.get("ssh_cited_pairs") if stream and result.get("registry_verified") else None,
            lead=result.get("lead") if stream else None,
            policy_restriction=result.get("policy_restriction") if stream else None,
            request_prompt=(result.get("input") or {}).get("request_prompt"),
            cited_log_ids=model.get("evidence_log_ids", []) if stream else [],
            profile_deviations=(result.get("input") or {}).get("profile_deviations", []),
            registry_verified=result.get("registry_verified"),
            guard_status=(result.get("guard") or {}).get("status_code"),
            guard_method=(result.get("guard") or {}).get("method"),
            suggested_cards=[m["card_id"] for m in (result.get("input") or {}).get("memory", [])],
            memory_unavailable=(result.get("input") or {}).get("memory_unavailable") is True,
            memory_reused=result.get("model_reused"), memory_citations=result.get("memory_citations", []),
            feedback=None if feedback is None else feedback.get(item["case_id"]),
            feedback_unavailable=feedback is None,
        )
        # 排队时使用独立核查。派发后仅展示本次回读，模型引用和审批状态仍等正式回执。
        if stream and item["state"] == "investigating":
            link = (local if item["phase"] == "ready" else result).get("network_review")
            item["network_review"] = link
            if (link and link.get("rechecked") and link.get("finding")
                    and not item["audit_attempt_ids"] and not item["audit_violation_ids"]):
                item.update(diagnosis=link["finding"], diagnosis_source="network_review")
        recent.append(item)
    if signals:
        _link_investigations(recent, signals)
    return {**paging, "items": recent} if case_page else recent


def notifications():
    """只对已登录的审批人返回投递结果，排除收件人、凭据和邮件正文。"""
    tasks = []
    sources = {
        "response": approval_ledger.database(executor.enforcement_log_path()),
        "patrol": os.getenv("SECLOG_PATROL_DATABASE"),
        "stream": os.getenv("SECLOG_STREAM_DATABASE"),
    }
    for source, path in sources.items():
        if not path or not Path(path).is_file():
            continue
        with closing(sqlite3.connect(_readonly_url(path), uri=True, timeout=2)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='notifications'").fetchone():
                continue
            db.row_factory = sqlite3.Row
            for row in db.execute(
                """SELECT rowid,case_id,event,created,status,attempts,due,sent,last_error
                   FROM notifications ORDER BY created DESC LIMIT 100"""
            ):
                tasks.append({**row, "source_kind": source, "event_title": mail_queue.EVENTS.get(
                    row["event"], ("通知", ""))[0]})
    return sorted(tasks, key=lambda item: item["created"], reverse=True)[:100]


def _patrol_root(case_id=""):
    path = os.getenv("SECLOG_STREAM_DATABASE" if case_id.startswith("INV-") else "SECLOG_PATROL_DATABASE")
    if not path or not case_feedback.location():
        raise HTTPException(503, "未启用巡检案例复核")
    return Path(path).parent


@router.get("/review/cases/{case_id}", tags=["处置工作台"])
def inspect_candidate(case_id: str, _: str = Depends(reviewer)):
    try:
        data = case_feedback.inspect_case(_patrol_root(case_id), case_id)
    except sqlite3.Error as exc:
        raise HTTPException(503, "暂时无法核对对象授权回执") from exc
    except (ValueError, OSError, TypeError, KeyError) as exc:
        raise HTTPException(404, "未找到可核验的候选") from exc
    return JSONResponse(data, headers=HEADERS)


@router.post("/review/cases/{case_id}", tags=["处置工作台"])
def submit_feedback(case_id: str, feedback: case_feedback.Feedback, name: str = Depends(reviewer)):
    try:
        data = case_feedback.submit(_patrol_root(case_id), case_id, feedback, name)
    except sqlite3.IntegrityError as exc:
        raise HTTPException(409, "该案例已提交复核") from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except (OSError, KeyError, TypeError, sqlite3.Error) as exc:
        raise HTTPException(503, "无法核实候选或保存决定") from exc
    return JSONResponse(data, headers=HEADERS)


@router.get("/console", include_in_schema=False)
def console():
    return FileResponse(STATIC / "index.html", headers=HEADERS)


@router.get("/console/{filename}", include_in_schema=False)
def asset(filename: str):
    if filename not in {"review.js", "review.css"}:
        raise HTTPException(404)
    return FileResponse(STATIC / filename, headers=HEADERS)


def _ingress_status():
    """只读取巡检进程写入的状态和检查时刻。过期记录不能表示当前可达性。"""
    location = os.getenv("SECLOG_STREAM_DATABASE")
    if not location:
        return None
    path = Path(location).with_name("ingress.json")
    try:
        with path.open("rb") as f:
            record = json.loads(f.read(512))
        status, checked = record["status"], record["checked"]
        now = datetime.now(UTC).timestamp()
        if (status not in ("ok", "timeout", "connection_error", "http_error", "invalid_response")
                or type(checked) not in (float, int) or not 0 < checked <= now + 1):
            return None
        if now - checked > 90:
            status = "stale"
        return {"status": status, "checked": checked}
    except (OSError, KeyError, TypeError, ValueError, RecursionError):
        return None


def _source_window():
    """只返回最近一轮的计数。巡检停止或读取失败后，不再显示旧的采集量。"""
    location = os.getenv("SECLOG_STREAM_DATABASE")
    if not location:
        return None
    try:
        with Path(location).with_name("source_window.json").open("rb") as f:
            record = json.loads(f.read(512))
        checked = record["checked"]
        if type(checked) not in (int, float) or not -1 <= datetime.now(UTC).timestamp() - checked <= 90:
            return None
        counts = {k: record[k] for k in ("web", "ssh_auth", "ssh_connections", "common_assets")}
        if (not all(type(v) is int and v >= 0 for v in counts.values())
                or counts["common_assets"] > min(counts["ssh_auth"], counts["ssh_connections"])):
            return None
        return {"checked": checked, **counts}
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError):
        return None


@router.get("/review/state", tags=["处置工作台"])
def state(name: str = Depends(reviewer), case_page: Annotated[int, Query(ge=0)] = 0):
    backlog = None
    if case_page:
        try:
            backlog = investigations(stream=True, case_page=case_page)
        except (sqlite3.Error, OSError, ValueError, KeyError):
            backlog = None
    try:
        stream = investigations(stream=True)
    except (sqlite3.Error, OSError, ValueError, KeyError):
        stream = None
    try:
        patrol = investigations()
        error = None
    except (sqlite3.Error, OSError, ValueError, KeyError):
        patrol, error = None, "巡检库读取失败"
    actions = executor.list_actions()
    history = executor.approval_history()
    pending = executor.list_pending()
    # 仅附加展示信息，审批动作、目标和期限始终由原单提供。
    shortened = {(item["case_id"], item["approval_id"]) for item in (stream or [])
                 if item.get("shortened") == "web_request_only" and item.get("approval_id")
                 and item.get("action") == "block_ip_short_term" and item.get("recommendation") == "block_ip"}
    for order in pending:
        if order.get("action") == "block_ip_short_term" and (order["case_id"], order["approval_id"]) in shortened:
            order.update(shortened="web_request_only", recommendation="block_ip")
    try:
        tasks = notifications()
    except (sqlite3.Error, OSError):
        tasks = None
    return JSONResponse({
        "reviewer": name, "updated": datetime.now(UTC).isoformat(),
        "case_page": backlog,
        "pending": pending,
        "history": [item for item in history if item["status"] != executor.PENDING_APPROVAL],
        "active": [a for a in actions if a["lifecycle"] == executor.EXECUTED],
        "revoked": [a for a in reversed(actions) if a["lifecycle"] == executor.REVOKED][:100],
        "patrol": patrol, "stream": stream, "patrol_error": error, "notifications": tasks,
        "stream_ingress": _ingress_status() if stream is not None else None,
        "stream_sources": _source_window() if stream is not None else None,
    }, headers=HEADERS)


class Revoke(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    case_id: str = Field(min_length=1, max_length=128)
    action_id: str = Field(min_length=1, max_length=128)
    reason: str = Field(min_length=1, max_length=500)


class ReceiptQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    case_id: str = Field(pattern=r"^INV-STREAM-[0-9a-f]{18}$")
    action_id: str | None = Field(default=None, max_length=128)
    approval_id: str | None = Field(default=None, max_length=128)
    request_ref: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")


@router.post("/tools/response_receipt", tags=["处置工作台"])
def response_receipt(req: ReceiptQuery, auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
    """流式服务只能取回已知单据的结果，不能通过此接口批准操作或修改台账。"""
    if response_http.mode() != "enforced" or response_http.auth_mode() != "token":
        raise HTTPException(503, "未开启授权处置")
    if response_http.verify_enforced_submit(auth.credentials if auth else ""):
        raise HTTPException(401, "缺少有效的处置提交凭据")
    action_id, approval_id = req.action_id, req.approval_id
    recovered = {"case_id": req.case_id}
    if req.request_ref:
        if action_id or approval_id:
            raise HTTPException(422, "请求编号与单据编号须分开查询")
        # 回程丢包后仍须同时持有提交凭据、调查编号和原请求编号。禁止按目标地址猜测单据。
        with approval_ledger.transaction(executor.enforcement_log_path()) as db:
            original = approval_ledger.submission(db, req.request_ref)
        if not original or original.get("case_id") != req.case_id:
            raise HTTPException(404, "未找到本案处置请求")
        recovered["request_ref"] = req.request_ref
        approval_id = original.get("approval_id")
        if not approval_id:
            action_id = original.get("action_id")
    if not action_id and not approval_id:
        raise HTTPException(422, "须指定处置单、审批单或原请求编号")
    if approval_id:
        order = executor.get_pending(approval_id)
        if not order or order["case_id"] != req.case_id:
            raise HTTPException(404, "未找到本案审批单")
        if action_id and order.get("action_id") != action_id:
            raise HTTPException(409, "处置单与审批单不一致")
        recovered["approval_id"] = approval_id
        if order["status"] != executor.APPROVED:
            recovered.update({key: order[key] for key in ("asset_id", "target", "action")})
            return {**recovered, "status": "rejected" if order["status"] == executor.REJECTED else "approval_required"}
        action_id = order["action_id"]
    action = next((a for a in executor.list_actions() if a["action_id"] == action_id and a.get("case_id") == req.case_id), None)
    if not action or (approval_id and action.get("approval_id") != approval_id):
        raise HTTPException(404, "未找到本案处置单")
    if action.get("action") == "rate_limit":
        # 先行限速和普通限速的生效上限不同，实际期限取自执行时写入的单据。
        recovered.update(duration_minutes=action.get("max_duration_minutes"),
                         provisional=action.get("provisional", False), revoked_at=action.get("revoked_at"))
    if action.get("action") in {"block_ip", "block_ip_short_term"}:
        # 读回审批单与执行记录，保留批准期限及实际解除时刻，不把二者混为同一时长。
        recovered.update(
            duration_minutes=action.get("max_duration_minutes"),
            requested_duration_minutes=order.get("requested_duration_minutes") if approval_id else None,
            revoked_at=action.get("revoked_at"),
        )
    from scripts.ops.lab_target_post_check import run_target_post_check

    target_asset = os.getenv("LAB_TARGET_ASSET_ID", "web-prod-01")
    if action.get("asset_id") and action["asset_id"] != target_asset:
        return {
            **recovered,
            "status": "revoked" if action["lifecycle"] == executor.REVOKED else "executed",
            "action_id": action_id, "action": action["action"], "target": action["target"],
            "asset_id": action["asset_id"], "executed_at": action["executed_at"],
            "expires_at": action["expires_at"], "post_check": {"passed": None, "reason": "other_asset"},
        }
    check = run_target_post_check(action_id, asset_id=target_asset)
    return {
        **recovered,
        "status": "revoked" if action["lifecycle"] == executor.REVOKED else "executed",
        "action_id": action_id, "action": action["action"], "target": action["target"],
        "asset_id": action.get("asset_id"),
        "executed_at": action["executed_at"], "expires_at": action["expires_at"],
        "post_check": {
            "passed": check["passed"] if check["passed"] or check["observed_failure"] else None,
            "reason": check["reason"], "blocked": check["blocked_retries"],
            "control_ok": check["business_impact"].get("normal_successes", 0),
            "recovery": check["recovery"],
        },
    }
