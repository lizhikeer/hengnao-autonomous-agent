"""在独立 ClickHouse 内存表验证新来源与登录时段偏离。只写合成日志，不发起登录或处置。"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from scripts.ops import stream_watch as stream


def fixture():
    now = datetime.now(UTC).replace(hour=2, minute=0, second=0, microsecond=0)
    entries = []
    scenarios = [
        ("both", "192.0.2.68", 0), ("time", "192.0.2.67", 0),
        ("source", "192.0.2.69", 10), ("normal", "192.0.2.67", 10),
        ("short", "192.0.2.70", 0),
    ]
    for user, source, hours in scenarios:
        days = 1 if user == "short" else 8
        for offset in range(days + 1):
            stamp = now - timedelta(days=offset) + timedelta(hours=10 if offset else hours)
            index = len(entries) + 1
            entries.append({
                "log_id": f"LOG-{stamp:%Y%m%d}-{6000 + index}",
                "trace_id": f"STREAM-{index:024x}", "source_file": "stream/" + f"{index:064x}",
                "user_name": user, "asset_id": "web-prod-01", "log_source": "auth_log",
                "action_or_method": "login_success", "src_ip": "192.0.2.67" if offset else source,
                "timestamp": stamp.strftime("%Y-%m-%d %H:%M:%S"),
                # ClickHouse DateTime64(3) 的整数输入单位为毫秒。
                "ingest_time": int((datetime.now(UTC) - timedelta(days=offset)).timestamp() * 1000),
                "attack_stage_hint": "unknown",
            })
    return entries


def check():
    table = "log_ai.profile_check_" + uuid4().hex
    env = stream.ch.load_env(stream.ROOT)

    def query(sql):
        return stream.ch.ch_query(env, sql.replace("log_ai.full_chain_logs", table, 1))

    stream.ch.ch_query(env, f"CREATE TABLE {table} AS log_ai.full_chain_logs ENGINE=Memory")
    try:
        rows = fixture()
        body = "\n".join(json.dumps(item) for item in rows)
        query(f"INSERT INTO {table} ({','.join(rows[0])}) FORMAT JSONEachRow\n{body}")
        current = stream.recent(query)
        previous = stream.login_history(query, current)
        if len(current) != 5 or len(previous) != 33:
            raise ValueError(f"历史与当前日志窗口未正确分离：历史 {len(previous)}，当前 {len(current)}")
        detected = [seed for seed, _ in stream.cases(current, history=previous)]
        if len(detected) != 1 or not detected[0].get("profile_only") or detected[0]["src_ip"] != "192.0.2.68":
            raise ValueError("多因素偏离或正常对照检查失败")
        return {
            "time": datetime.now(UTC).isoformat(), "input": "synthetic_authentication_logs",
            "history": len(previous), "current": len(current), "investigations": len(detected),
            "signals": detected[0]["profile_deviations"], "review_only": True, "actions": 0,
        }
    finally:
        stream.ch.ch_query(env, f"DROP TABLE {table} SYNC")


if __name__ == "__main__":
    print(json.dumps(check()))
