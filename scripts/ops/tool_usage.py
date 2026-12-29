"""按调查回执核对恒脑 MCP 调用。读取 docker logs --timestamps，输出计数，不输出查询内容。"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

MARKER = "INVESTIGATION_TOOL "
VIEW_MARKER = "INVESTIGATION_VIEW "
OUTPUT_MARKER = "MODEL_OUTPUT "
QUERY_STATES = {"matched", "different", "malformed", "missing", "invalid"}
TOOL_KINDS = {"query_logs", "search_knowledge", "get_context", "other"}


def _output_event(data):
    """只接受中转端定义的枚举，工具调用的空正文不作为最终结果。"""
    if not isinstance(data, dict) or data.get("shape") not in (
        "empty", "object", "wrapped", "invalid_json", "plain_text", "missing_fields",
        "multiple", "unreadable", "over_limit", "duplicate_key", "not_object", "summary_from_evidence",
    ):
        return None
    item = {"case": data.get("case"), "channel": "model", "shape": data["shape"]}
    elapsed, first = data.get("request_ms"), data.get("first_byte_ms")
    if type(elapsed) is int and type(first) is int and 0 <= first <= elapsed:
        item.update(request_ms=elapsed, first_byte_ms=first)
    item["guided"] = data.get("guidance") == "applied"
    item["first_query"] = data.get("guidance") == "first_query"
    item["tool_retry"] = data.get("guidance") == "tool_retry"
    if data.get("guidance") in ("round_limit", "time_limit", "unknown_tool_limit"):
        item["limit"] = data["guidance"]
    if item["shape"] in ("over_limit", "unreadable"):
        return item
    finish = data.get("finish")
    if finish not in ("unknown", "stop", "length", "function_call", "tool_calls", "content_filter"):
        return None
    tool, count = data.get("tool"), data.get("citations")
    if type(tool) is not bool or (count is not None and (type(count) is not int or count < -1)):
        return None
    item.update(finish=finish, tool=tool or finish in ("function_call", "tool_calls"), citations=count)
    kinds = data.get("tool_kinds")
    if (item["tool"] and isinstance(kinds, list) and 0 < len(kinds) <= 64
            and all(isinstance(kind, str) and kind in TOOL_KINDS for kind in kinds)):
        item["tool_kinds"] = kinds
    queries = data.get("query_cases")
    if (item["tool"] and isinstance(queries, list) and 0 < len(queries) <= 64
            and all(isinstance(state, str) and state in QUERY_STATES for state in queries)):
        item["query_cases"] = queries
    return item


def _events(lines):
    for line in lines:
        marker = OUTPUT_MARKER if OUTPUT_MARKER in line else MARKER if MARKER in line else VIEW_MARKER
        if marker not in line:
            continue
        prefix, _, raw = line.partition(marker)
        try:
            event = json.loads(raw)
            if marker == OUTPUT_MARKER:
                item = _output_event(event)
                stamp = datetime.fromisoformat(prefix.split()[0])
                if item and stamp.tzinfo and isinstance(item["case"], str):
                    yield stamp.timestamp(), item
                continue
            if marker == VIEW_MARKER:
                if event["tool"] not in {"query_logs", "search_knowledge"}:
                    continue
                event["channel"] = "view"
            elif not isinstance(event, dict) or event.get("channel") not in {"mcp", "api"}:
                continue
            if not event.get("case"):
                continue
            if event.get("tool") not in {"query_logs", "search_knowledge", "get_context", "verify_results"}:
                continue
            stamp = datetime.fromisoformat(prefix.split()[0])
            if not stamp.tzinfo:
                raise ValueError("缺少日志时区")
            yield stamp.timestamp(), event
        except (ValueError, TypeError, IndexError, KeyError):
            # 容器日志还可能包含异常栈和其他进程的输出，不能把它们计作工具事件。
            continue


def _measure(receipt, events, *, view=None):
    seconds = receipt["seconds"]
    # 旧回执只有本地核验结束时间。新版独立记录恒脑返回时刻，不能把本地验单计入平台耗时。
    checked = datetime.fromisoformat(receipt["checked_at"])
    end = datetime.fromisoformat(receipt.get("received_at", receipt["checked_at"]))
    if (not checked.tzinfo or not end.tzinfo or end > checked or type(seconds) not in (int, float)
            or not math.isfinite(seconds) or seconds < 0):
        raise ValueError("无效的调用时间")
    start = end.timestamp() - seconds
    # 只统计这次平台等待期间的调用，排除单独复查。回执时间按百分之一秒取整。
    selected = sorted(((t, e) for t, e in events if start - 0.01 <= t <= end.timestamp()), key=lambda x: x[0])
    calls = [(t, e) for t, e in selected if e["channel"] == "mcp"]
    # 同一会话的 REST 调用单列。工作流的引用核验与补查不能当成模型反复选择工具。
    api = [e for _, e in selected if e["channel"] == "api"]
    metrics = {"model_seconds": seconds, "calls": len(calls), "log_calls": 0, "repeat_log_calls": 0,
               "returned_rows": 0, "new_log_ids": 0, "empty_log_calls": 0, "truncated": 0, "knowledge_calls": 0,
               "repeat_card_calls": 0, "failed": 0, "unmeasured": 0,
               "partial_log_calls": 0, "known_rows": 0,
               "lookup_notes": 0, "login_examples": 0, "capture_unavailable": 0, "login_rejected": 0,
               "login_attempts": 0, "login_successes": 0, "login_id_only": 0,
               "login_subject_errors": 0, "login_retry_hints": 0, "login_retry_matched": 0}
    outputs = [e for _, e in selected if e["channel"] == "model"]
    if outputs:
        last = outputs[-1]
        metrics["model_calls"] = len(outputs)
        metrics["model_tool_rounds"] = sum(e.get("tool") is True for e in outputs)
        metrics["multi_tool_rounds"] = sum(len(e.get("tool_kinds", ())) > 1 for e in outputs)
        # 首字节等待已经包含在模型请求耗时中。只累计带计时的完整回执，不从总耗时反推平台开销。
        measured = [e for e in outputs if "request_ms" in e and "first_byte_ms" in e]
        metrics["timed_model_calls"] = len(measured)
        if len(measured) == len(outputs):
            metrics["model_request_ms"] = sum(e["request_ms"] for e in measured)
            metrics["model_first_byte_ms"] = sum(e["first_byte_ms"] for e in measured)
            metrics["model_slowest_ms"] = max(e["request_ms"] for e in measured)
        metrics["first_query_requested"] = outputs[0].get("first_query") is True
        metrics["first_tool_result"] = calls[0][1]["tool"] if calls else None
        metrics["guided_rounds"] = sum(e.get("guided") is True for e in outputs)
        metrics["tool_retry_rounds"] = sum(e.get("tool_retry") is True for e in outputs)
        metrics["last_round_guided"] = last.get("guided") is True
        if "limit" in last:
            metrics["finalization_reason"] = last["limit"]
        kinds = Counter(kind for e in outputs for kind in e.get("tool_kinds", ()))
        if kinds:
            metrics["generated_tools"] = dict(kinds)
        metrics["last_model_output"] = "tool_call" if last.get("tool") else last["shape"]
        if not last.get("tool") and "finish" in last:
            metrics["last_finish"] = last["finish"]
            if last["citations"] is not None:
                metrics["last_citations"] = last["citations"]
    total_ms = 0
    for _, event in calls:
        ms = event["ms"]
        if not math.isfinite(ms) or ms < 0:
            raise ValueError("工具耗时无效")
        total_ms += ms
        kind = event["tool"]
        if kind == "get_context":
            # fields 只列参数名，不含始终绑定的 case_id。旧记录缺少字段时只能按明确的拒绝原因计数。
            fields = event.get("fields")
            has_login = isinstance(fields, list) and "login_log_id" in fields
            rejected = event["status"] == 422 and event.get("parameter_issue") in (
                "login_scope", "login_history", "login_subject", "login_evidence",
            )
            if has_login or rejected:
                metrics["login_attempts"] += 1
                metrics["login_successes"] += int(event["status"] == 200)
                metrics["login_id_only"] += int(fields == ["login_log_id"])
                metrics["login_rejected"] += int(rejected)
                metrics["login_subject_errors"] += int(rejected and event["parameter_issue"] == "login_subject")
                metrics["login_retry_hints"] += int(rejected and event.get("login_retry_hint") is True)
                metrics["login_retry_matched"] += int(event["status"] == 200 and event.get("login_retry_matched") is True)
        if event["status"] != 200:
            metrics["failed"] += 1
            if event["status"] == 422:
                issue = event.get("parameter_issue")
                if kind == "query_logs" and issue == "capture_missing":
                    metrics["capture_unavailable"] += 1
            continue
        if kind == "get_context":
            continue
        count = event.get("returned")
        field = "new_log_ids" if kind == "query_logs" else "new_card_versions"
        new = event.get(field)
        if kind == "query_logs":
            metrics["log_calls"] += 1
            # 根据工具实际提供的编号统计，不能用预设分组推断模型是否收到了提示。
            if event.get("capture_replay") is True:
                options = event.get("login_options")
                if view == "compact_no_refs" or type(options) is not int or not 0 <= options <= 2:
                    raise ValueError("补查提示与分组或数量不一致")
                metrics["lookup_notes"] += 1
                metrics["login_examples"] += options
        else:
            metrics["knowledge_calls"] += 1
        if type(count) is not int or count < 0 or (count and new is None):
            metrics["unmeasured"] += 1
            continue
        if not count:
            metrics["empty_log_calls"] += int(kind == "query_logs")
            continue
        if type(new) is not int or not 0 <= new <= count:
            raise ValueError("新增计数与返回数量不一致")
        if kind == "query_logs":
            metrics["returned_rows"] += count
            metrics["new_log_ids"] += new
            metrics["known_rows"] += count - new
            metrics["partial_log_calls"] += int(0 < new < count)
            metrics["truncated"] += int(event["remaining"] > 0)
            metrics["repeat_log_calls"] += int(new == 0)
        else:
            # 仅与上次成功的卡片版本集合比较。零命中、缺测和降级不算重复。
            metrics["repeat_card_calls"] += int(new == 0)
    # log_calls 沿用成功查询的口径。只对本案记录做差，不把未带编号的工具请求分摊给并发中的案件。
    queries = [e for _, e in calls if e["tool"] == "query_logs"]
    metrics["log_attempts"] = len(queries)
    metrics["log_input_rejected"] = sum(e.get("phase") == "input" and e["status"] == 422 for e in queries)
    metrics["log_other_failures"] = len(queries) - metrics["log_calls"] - metrics["log_input_rejected"]
    states = Counter(state for output in outputs for state in output.get("query_cases", []))
    if states:
        metrics["generated_queries"] = sum(states.values())
        metrics["query_cases"] = dict(states)
        # 正数表示模型生成的同案请求更多，负数则服务端记录更多。两端仅按数量核对。
        metrics["query_count_delta"] = states["matched"] - len(queries)
    metrics["tool_ms"] = round(total_ms, 2)
    if view:
        sizes = [e for _, e in selected if e["channel"] == "view"]
        for item in sizes:
            if (item.get("format") != view
                    or (view == "table" and type(item.get("table")) is not bool)
                    or (item.get("table") and (view != "table" or item["tool"] != "query_logs"))
                    or type(item.get("original")) is not int
                    or type(item.get("returned")) is not int or not 0 < item["returned"] <= item["original"]
                    or (view == "full" and item["returned"] != item["original"])):
                raise ValueError("实际返回格式或字符数与评测组不符")
        complete = all(sum(item["tool"] == tool for item in sizes) == metrics[key] for tool, key in (
            ("query_logs", "log_calls"), ("search_knowledge", "knowledge_calls"),
        ))
        # 缺少送达记录时仍保留失败和耗时，避免把未执行的工具算成节省了上下文。
        metrics["view_verified"] = bool(sizes) and complete and metrics["log_calls"] > 0
        metrics["table_calls"] = sum(item.get("table") is True for item in sizes if item["tool"] == "query_logs")
        if metrics["view_verified"]:
            metrics["original_chars"] = sum(e["original"] for e in sizes)
            metrics["returned_chars"] = sum(e["returned"] for e in sizes)
    metrics["api_log_calls"] = sum(e["tool"] == "query_logs" for e in api)
    metrics["api_verifications"] = sum(e["tool"] == "verify_results" for e in api)
    metrics["api_verification_failures"] = sum(
        e["tool"] == "verify_results" and e.get("verified") is False for e in api
    )
    metrics["api_repeat_logs"] = sum(e["tool"] == "query_logs" and e.get("status") == 200
                                     and bool(e.get("returned")) and e.get("new_log_ids") == 0 for e in api)
    # 客户端超时后平台可能仍在调查。单列已观察到的后续调用，不能计入原等待时间或当作已有回执。
    if receipt.get("receipt", {}).get("status") == "failed":
        late = [t for t, e in events if e["channel"] == "mcp" and t > end.timestamp()]
        metrics["later_mcp_calls"] = len(late)
        if late:
            metrics["last_later_mcp_s"] = round(max(late) - end.timestamp(), 2)
        validated = [t for t, e in events if t > end.timestamp() and e["channel"] == "api"
                     and e["tool"] == "verify_results" and e.get("verified") is True]
        if validated:
            metrics["first_late_verification_s"] = round(min(validated) - end.timestamp(), 2)
    if calls:
        metrics["first_result_s"] = round(calls[0][0] - start, 2)
        metrics["after_last_s"] = round(end.timestamp() - calls[-1][0], 2)
        metrics["between_tools_s"] = round(calls[-1][0] - calls[0][0], 2)
        # 按实际可见的事件划段。核验前的空档也可能包含排队和网络等待，不推算模型推理时长。
        if "received_at" in receipt:
            checks = [t for t, e in selected if e["channel"] == "api" and t >= calls[-1][0]]
            if checks:
                metrics["before_workflow_check_s"] = round(checks[0] - calls[-1][0], 2)
                metrics["workflow_tail_s"] = round(end.timestamp() - checks[0], 2)
    if "received_at" in receipt:
        metrics["local_check_s"] = round((checked - end).total_seconds(), 3)
    return metrics


def report(folder, lines):
    meta = folder / "run.json"
    view = json.loads(meta.read_text(encoding="utf-8")).get("format") if meta.is_file() else None
    if view is not None and (view not in {"compact", "full", "table", "compact_no_refs"} or view != folder.name):
        raise ValueError("评测格式与目录不一致")
    by_case = defaultdict(list)
    cases = set()
    for path in sorted(folder.glob("CHAIN-CASE-*.json")):
        if not re.fullmatch(r"CHAIN-CASE-\d{2}(?:\.followup)?", path.stem):
            continue
        item = json.loads(path.read_text(encoding="utf-8"))
        case = item["seed"]["case_id"]
        if not re.fullmatch(r"INV-[0-9a-f]{16}", case) or case in cases:
            raise ValueError("调查编号无效或重复")
        cases.add(case)
        key = hashlib.sha256(case.encode()).hexdigest()[:16]
        by_case[key].append((path.stem, item))
    if not cases or any(len(group) != 1 for group in by_case.values()):
        raise ValueError("缺少回执或编号摘要冲突")
    calls = defaultdict(list)
    for stamp, event in _events(lines):
        key = event["case"]
        if isinstance(key, str) and key in by_case:
            calls[key].append((stamp, event))
    results = []
    for key, group in by_case.items():
        scene, item = group[0]
        results.append(dict(scene=scene, session=item["seed"]["case_id"], **_measure(item, calls[key], view=view)))
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(json.dumps(report(parser.parse_args().folder, sys.stdin)))
