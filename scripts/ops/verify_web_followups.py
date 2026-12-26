"""在临时表中验证应用会话签名、脱敏来源、换源访问与导出证据。只回放合成日志。"""

from __future__ import annotations

import json
import os
import secrets
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from scripts.ops import object_audit, stream_evidence, stream_ingest, stream_watch
from src.ai_engine.investigation import InvestigationSession

START = datetime(2026, 12, 27, 8, tzinfo=UTC)
ASSET = "web-prod-01"
SOURCE = "8.8.8.11"
OTHER = "8.8.8.22"


def message(key, n, source, path, **overrides):
    fields = {
        "asset": ASSET, "at": START + timedelta(seconds=n), "source": source, "port": 443,
        "actor": "fixture-person", "session": "fixture-session", "method": "GET",
        "path": path, "status": 200, "bytes_out": 800,
    }
    return object_audit.encode_web_visit(key, **{**fields, **overrides})


def parse(line, n):
    return stream_ingest.parse_event({
        "fields": {"asset_id": ASSET, "asset_ip": "10.0.0.15"},
        "log": {"file": {"path": "/logs/access.log"}, "offset": n}, "message": line,
    })


def samples(key):
    # 在本地日志中使用空脚本标签验证结构识别，无执行内容，不发出网络请求。
    yield parse(json.dumps({
        "time_iso8601": START.isoformat(), "remote_addr": SOURCE, "server_port": 443,
        "request": "POST /comment HTTP/1.1", "status": 200, "request_body": "<script></script>",
    }), 0)
    yield parse(message(key, 3, OTHER, "/comment"), 1)
    yield parse(message(key, 5, SOURCE, "/profile"), 2)
    yield parse(message(key, 7, SOURCE, "/reports/export", bytes_out=85_000), 3)


def investigate(rows):
    session = InvestigationSession(case_id="INV-REPLAY-01", tools={}, seed_asset_id=ASSET)
    session.logs = rows
    session.evidence_ids = [r["log_id"] for r in rows]
    return session.build_results().model_dump(), session._behavior_facts()


def check():
    table = "log_ai.stream_check_" + uuid4().hex
    env = stream_ingest.ch.load_env(Path(__file__).resolve().parents[2])

    def query(sql):
        return stream_ingest.ch.ch_query(env, sql.replace("log_ai.full_chain_logs", table, 1))

    stream_ingest.ch.ch_query(env, f"CREATE TABLE {table} AS log_ai.full_chain_logs ENGINE=Memory")
    try:
        with tempfile.TemporaryDirectory() as folder:
            key = secrets.token_bytes(32)
            path = Path(folder) / "test.key"
            path.write_bytes(key)
            config = {"SECLOG_OBJECT_KEY": str(path), "SECLOG_WEB_FOLLOWUP_SINCE": START.isoformat(),
                      "SECLOG_WEB_PORT_SINCE": START.isoformat()}
            with patch.dict(os.environ, config):
                events = list(samples(key))
                ids = [stream_ingest.store_event(event, query) for event in events]
                assert ids == [stream_ingest.store_event(event, query) for event in samples(key)]
        rows = stream_watch.recent(query)
        assert len(rows) == len(set(ids)) == 4 and {r["src_ip"] for r in rows} == {"8.8.8.0"}
        assert all(raw not in json.dumps(rows) for raw in (SOURCE, OTHER, "fixture-person", "fixture-session"))
        verdict, facts = investigate(rows)
        assert verdict["recommended_action"] == "none"
        timeline = stream_evidence.stage_review(verdict, rows)
        followups = timeline["web_followups"]
        assert facts["web_followups"] == followups
        assert followups["sessions"] == [{"script_id": ids[0], "view_id": ids[1], "reuse_ids": ids[2:]}]
        assert followups["exports"] == [{"request_id": ids[2], "export_id": ids[3],
                                         "bytes_out": 85_000, "same_session": True}]
        partial = {**verdict, "evidence_log_ids": [ids[0], *ids[2:]]}
        assert not any(stream_evidence.stage_review(partial, rows)["web_followups"].values())
        return {"stored": len(rows), "replayed": len(ids), "masked": True, "attack": verdict["attack_type"],
                "sessions": len(followups["sessions"]), "exports": len(followups["exports"]),
                "missing_view_excluded": True, "recommendation": verdict["recommended_action"]}
    finally:
        query(f"DROP TABLE {table} SYNC")


if __name__ == "__main__":
    print(json.dumps(check()))
