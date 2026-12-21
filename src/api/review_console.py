"""审批工作台。审批身份仅来自服务端验证的凭据，巡检任务只读展示。"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from operations import approval_ledger, case_feedback, mail_queue
from operations import response_executor as executor

from . import response_http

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


def investigations():
    location = os.getenv("SECLOG_PATROL_DATABASE")
    if not location:
        return None
    with closing(sqlite3.connect(_readonly_url(location), uri=True, timeout=2)) as db:
        db.row_factory = sqlite3.Row
        rows = db.execute(
            """SELECT case_id,source,diagnosis,state,started,updated,action_id,evidence,result
               FROM investigations ORDER BY updated DESC LIMIT 60"""
        ).fetchall()
    recent = []
    feedback = case_feedback.statuses()
    for row in rows:
        item = dict(row)
        result = json.loads(item.pop("result") or "{}")
        model = (result.get("hengnao") or {}).get("result") or {}
        item.update(
            evidence_log_ids=json.loads(item.pop("evidence")),
            candidate=result.get("candidate"),
            effect=(result.get("post_check") or {}).get("passed"),
            model_effect=(result.get("effect_review") or {}).get("verified"),
            recommendation=model.get("recommended_action"),
            memory_reused=result.get("model_reused"),
            feedback=feedback.get(item["case_id"]),
        )
        recent.append(item)
    return recent


def notifications():
    """只对已登录的审批人返回投递结果，排除收件人、凭据和邮件正文。"""
    tasks = []
    sources = {
        "response": approval_ledger.database(executor.enforcement_log_path()),
        "patrol": os.getenv("SECLOG_PATROL_DATABASE"),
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


def _patrol_root():
    path = os.getenv("SECLOG_PATROL_DATABASE")
    if not path or not case_feedback.location():
        raise HTTPException(503, "未启用巡检案例复核")
    return Path(path).parent


@router.get("/review/cases/{case_id}", tags=["处置工作台"])
def inspect_candidate(case_id: str, _: str = Depends(reviewer)):
    try:
        data = case_feedback.inspect_case(_patrol_root(), case_id)
    except (ValueError, OSError, TypeError, KeyError) as exc:
        raise HTTPException(404, "未找到可核验的候选") from exc
    return JSONResponse(data, headers=HEADERS)


@router.post("/review/cases/{case_id}", tags=["处置工作台"])
def submit_feedback(case_id: str, feedback: case_feedback.Feedback, name: str = Depends(reviewer)):
    try:
        data = case_feedback.submit(_patrol_root(), case_id, feedback, name)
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


@router.get("/review/state", tags=["处置工作台"])
def state(name: str = Depends(reviewer)):
    try:
        patrol = investigations()
        error = None
    except (sqlite3.Error, OSError, ValueError, KeyError):
        patrol, error = None, "巡检库读取失败"
    actions = executor.list_actions()
    history = executor.approval_history()
    try:
        tasks = notifications()
    except (sqlite3.Error, OSError):
        tasks = None
    return JSONResponse({
        "reviewer": name, "updated": datetime.now(UTC).isoformat(),
        "pending": executor.list_pending(),
        "history": [item for item in history if item["status"] != executor.PENDING_APPROVAL],
        "active": [a for a in actions if a["lifecycle"] == executor.EXECUTED],
        "revoked": [a for a in reversed(actions) if a["lifecycle"] == executor.REVOKED][:100],
        "patrol": patrol, "patrol_error": error, "notifications": tasks,
    }, headers=HEADERS)


class Revoke(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    case_id: str = Field(min_length=1, max_length=128)
    action_id: str = Field(min_length=1, max_length=128)
    reason: str = Field(min_length=1, max_length=500)
