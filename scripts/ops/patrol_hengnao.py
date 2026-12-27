"""从独立交换卷读取靶机调查，写入实验日志并异步调用恒脑。只返回核实过的调查回执。"""

from __future__ import annotations

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

from scripts import ingest_clickhouse as ch
from scripts.ops import realtime_watch_trigger

EXCHANGE = Path("/exchange")
CASE = re.compile(r"PATROL-[a-f0-9]{12}")
LAB_CARDS = ("MEM-LAB-HENGNAO-404", "MEM-LAB-HTTP-404")


def select_memory(cards, case):
    """仅提取已审核演练案例的调查方法。原始日志、结论及评测信息都留在本地。"""
    for name in LAB_CARDS:
        for card in cards:
            if card["card_id"] != name or card.get("review_status") != "approved":
                continue
            origin = card["origin"]
            if (
                card["card_type"] != "verified_correct_case"
                or card["case_details"]["verification"]["method"] != "controlled_experiment"
                or not CASE.fullmatch(origin["case_id"])
                or case in [origin["case_id"], origin["trace_id"], *origin["scenario_ids"]]
            ):
                continue
            rule = card["analysis_rules"][0]
            return {
                "card_id": name, "version": card["version"], "condition": rule["condition"],
                "next_step": rule["next_step"], "steps": card["case_details"]["investigation_summary"],
            }
    return None


def add_memory(seed, memory, *, followup=False):
    """初查与后置复核分别提供相应步骤，避免把未来处置回执当作当前缺失证据。"""
    if not memory:
        return None
    if (
        set(memory) != {"card_id", "version", "condition", "next_step", "steps"}
        or memory["card_id"] not in LAB_CARDS
        or type(memory["version"]) is not int or memory["version"] < 1
        or not isinstance(memory["steps"], list) or len(memory["steps"]) != 3
    ):
        raise ValueError("案例上下文格式非法")
    values = [memory["condition"], memory["next_step"], *memory["steps"]]
    if not all(
        isinstance(v, str) and re.fullmatch(r"(?:Web|[\u4e00-\u9fff0-9 ，、。：；（）？]){1,160}", v)
        for v in values
    ):
        raise ValueError("仅接受脱敏演练步骤")
    ref = f"{memory['card_id']}@v{memory['version']}"
    # 两张已审核的靶机卡前两步均为查证，最后一步和 next_step 为效果核验。
    steps = [memory["steps"][-1], memory["next_step"]] if followup else memory["steps"][:2]
    seed["memory"] = [{
        "card_id": memory["card_id"], "version": memory["version"],
        "condition": memory["condition"], "steps": steps,
    }]
    seed["alert_summary"] += (
        f"随案 memory 来自独立演练案例库，已审核案例 {ref} 可直接核对。"
        f"适用条件为{memory['condition']}{''.join(steps)}"
        "search_knowledge 查询通用知识库，两处的检索结果分别记录。"
        f"采用上述查证步骤时，在 unknown_items 开头写“已采用[{ref}]”及本案核对依据。"
        "未采用时省略标记。仅引用本次实际查回的日志作为证据。"
    )
    return ref


def _adopted(ref, notes):
    """只接受本轮随案版本的明确引用。兼容旧版句首的参考标记，排除检索清单和否定描述。"""
    if not ref or not isinstance(notes, str):
        return False
    code = re.escape(ref)
    return bool(re.search(
        rf"(?:^|[。；;\n])\s*(?:已采用\[{code}\]|参考\s+{code})(?=$|[\s，。；：,.;:])",
        notes,
    ))


def write(path, item):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(item, ensure_ascii=False), encoding="utf-8")
    temp.replace(path)


def _instant(value):
    """用同一时区核对两次调查的半开时间窗，避免把本地时刻直接标成 UTC。"""
    moment = datetime.fromisoformat(value)
    if moment.tzinfo is None:
        raise ValueError("演练日志必须带时区")
    return moment.astimezone(UTC)


def _scan_prompt():
    """初查与效果复核使用相同的探测判据，原始事件和处置后的状态分别判断。"""
    return (
        "按 trace_id 和给定时段查回日志，核对资产、来源和扫描授权。"
        "演练规则为同一来源在30秒内访问至少5个不同路径均返回404，排除授权扫描后判为 Scan。"
        "成功读取资源属于影响判断。重复刷新同一失效页面只算一个路径。"
    )


def prepare(case, rows, followup=None):
    """只接收容器内虚构页面的 404 日志，保留真实时间、来源和跨系统证据编号。"""
    if not CASE.fullmatch(case) or not 5 <= len(rows) <= 50:
        raise ValueError("非法调查编号或证据数量")
    source = rows[0]["src_ip"]
    if source not in {"127.0.0.2", "127.0.0.3", "127.0.0.4"}:
        raise ValueError("非演练来源")
    clean = []
    observations = followup["observations"] if followup else []
    if followup and not 4 <= len(observations) <= 20:
        raise ValueError("缺少处置期或解除后的对照日志")
    for index, row in enumerate(rows + observations, 1):
        if index <= len(rows):
            allowed = (
                row["src_ip"] == source and row["status_code"] == 404
                and re.fullmatch(r"/fictional/(page-\d+|same-missing-page)", row["uri_or_target"])
            )
        else:
            allowed = (
                row["src_ip"] in {source, "127.0.0.3"} and row["status_code"] in {200, 429}
                and row["uri_or_target"] == "/"
            )
        if not (
            allowed and row["trace_id"] == case and row["asset_id"] == "web-prod-01"
            and row["log_source"] == "nginx_access" and row["action_or_method"] == "GET"
            and re.fullmatch(r"LOG-\d{8}-8\d{3}", row["log_id"])
        ):
            raise ValueError("靶机证据不符合预期")
        # 严格限制可写入的列，排除原始请求载荷、账号及会话内容。
        record = {key: row[key] for key in (
            "log_id", "trace_id", "src_ip", "timestamp", "log_source", "asset_id",
            "action_or_method", "uri_or_target", "status_code", "bytes_out",
        )}
        record["timestamp"] = _instant(record["timestamp"]).isoformat().replace("+00:00", "Z")
        record.update(dest_ip="10.0.0.15", dest_port=80, attack_stage_hint="unknown")
        item, error = ch.validate_row(record, index, "isolated-patrol/" + case)
        if error:
            raise ValueError(error)
        clean.append(item)
    if len({r["log_id"] for r in clean}) != len(clean):
        raise ValueError("重复证据编号")
    times = [_instant(row["timestamp"]) for row in rows + observations]
    seed = {
        "case_id": case, "trace_id": case, "src_ip": source, "asset_id": "web-prod-01",
        "time_start": (min(times) - timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "time_end": (max(times) + timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "run_mode": "evaluation",
        "alert_summary": (
            "隔离靶机初查，仅评估处置前的行为。" + _scan_prompt()
            + "逐条引用支持判定的不同路径编号。对达到阈值且未受保护的单一来源，"
            "本靶机允许自动限速一分钟，动作名 rate_limit，无需人工审批。封禁仍需审批。"
            "缺少依据时列明待核实项，建议 none。"
        ),
    }
    if followup:
        start, end = (_instant(followup[key]) for key in ("executed_at", "expires_at"))
        if (
            source == "127.0.0.3" or end - start != timedelta(minutes=1)
            or max(times[:len(rows)]) > start or min(times[len(rows):]) <= start
            or max(times) > end + timedelta(seconds=15)
        ):
            raise ValueError("复核时段不符")
        seed.update(
            case_id="CHECK-" + case.removeprefix("PATROL-"),
            alert_summary=(
                "复查同一事件。is_malicious 和 attack_type 描述限速前的原始行为，"
                "recommended_action 描述现在是否需要追加处置。" + _scan_prompt()
                + f"对来源 {source} 的限速从 {start.isoformat()} 到 {end.isoformat()}。"
                "请按资产地址补查整个窗口，核对原始探测、限速期和到期后目标与对照访客127.0.0.3的访问结果。"
                "在 evidence_log_ids 中完整列出全部原始证据和两位访客在两个时段的日志编号。"
                "在 unknown_items 中用 EFFECT_OK（生效且未误伤，解除后恢复）、EFFECT_ADJUST（需调整）"
                "或 EFFECT_UNKNOWN（证据不足）之一记录判断及依据。"
                "requires_human_approval 表示新动作是否需要审批。证据齐全、已恢复且无需追加处置时，"
                "recommended_action=none，requires_human_approval=false。证据缺失或有冲突时转人工复核。"
            ),
        )
    return clean, seed


def ensure_logs(rows):
    """取证前确认编号可用。已存在的相同实验可续查，冲突时停止。"""
    env = ch.load_env(Path("/app"))
    ids = ",".join("'" + row["log_id"] + "'" for row in rows)
    sql = (
        f"SELECT {','.join(ch.INSERT_COLUMNS)} FROM log_ai.full_chain_logs "
        f"WHERE log_id IN ({ids}) OR trace_id='{rows[0]['trace_id']}' "
        "SETTINGS output_format_json_quote_64bit_integers=0 FORMAT JSONEachRow"
    )

    def missing():
        expected = {row["log_id"]: row for row in rows}
        for line in ch.ch_query(env, sql).splitlines():
            item = json.loads(line)
            if expected.pop(item["log_id"], None) != item:
                raise ValueError("证据编号冲突")
        return expected

    expected = missing()
    if expected:
        body = "\n".join(json.dumps(row, ensure_ascii=False) for row in expected.values())
        ch.ch_query(env, f"INSERT INTO log_ai.full_chain_logs ({','.join(ch.INSERT_COLUMNS)}) FORMAT JSONEachRow\n{body}")
        if missing():
            raise ValueError("证据入库不完整")


def process(path, config):
    followup = path.suffix == ".check"
    case = path.stem
    output = path.with_suffix(".checked" if followup else ".response")
    request = json.loads(path.read_text(encoding="utf-8"))
    rows = request if isinstance(request, list) else request["rows"]
    logs, seed = prepare(case, rows, request if followup else None)
    ref = add_memory(seed, request.get("memory") if isinstance(request, dict) else None, followup=followup)
    ensure_logs(logs)
    started = time.monotonic()
    print(case, "submitted", flush=True)
    receipt = realtime_watch_trigger.post_to_hengnao(seed, config)
    if receipt.get("status") != "sent" or "result" not in receipt:
        write(output, {"status": "review", "error": receipt.get("error")})
        print(case, "review", receipt.get("error"), flush=True)
        return
    result = receipt["result"]
    citations = set(result["evidence_log_ids"])
    if (
        not citations or len(citations) != len(result["evidence_log_ids"])
        or not citations <= {r["log_id"] for r in logs}
        or result["victim_asset"] != seed["asset_id"] or result["case_id"] != seed["case_id"]
    ):
        raise ValueError("回执证据或资产与调查不一致")
    if result["is_malicious"] and result["attacker_ip"] != seed["src_ip"]:
        raise ValueError("回执来源不一致")
    write(output, {
        "status": "completed", "result": result, "elapsed_seconds": round(time.monotonic() - started, 2),
        "checked_at": datetime.now(UTC).isoformat(),
        "memory_ref": ref,
        "memory_cited": _adopted(ref, result.get("unknown_items")),
    })
    print(case, "completed", result["attack_type"], len(citations), flush=True)


def handle(path, config):
    try:
        process(path, config)
    except Exception as exc:  # noqa: BLE001 - 单个回执异常必须隔离，其他调查继续
        # 只保留错误类型，避免将开放服务或数据库的敏感内容写入日志。
        output = path.with_suffix(".checked" if path.suffix == ".check" else ".response")
        write(output, {"status": "review", "error": type(exc).__name__})
        print(path.stem, type(exc).__name__, flush=True)


def main():
    config = realtime_watch_trigger.openapi_config()
    if not config or config["base_url"] != "https://www.das-ai.com":
        raise RuntimeError("检查恒脑开放服务配置")
    # 两组只读复核可并行等待，轮询与处置由独立靶机进程持续执行。
    running = {}
    with ThreadPoolExecutor(max_workers=2) as workers:
        while True:
            for path in list(running):
                if running[path].done():
                    running.pop(path).result()
            for path in sorted([*EXCHANGE.glob("PATROL-*.request"), *EXCHANGE.glob("PATROL-*.check")]):
                if len(running) >= 2:
                    break
                output = path.with_suffix(".checked" if path.suffix == ".check" else ".response")
                if path not in running and not output.exists():
                    running[path] = workers.submit(handle, path, config)
            time.sleep(1)


if __name__ == "__main__":
    main()
