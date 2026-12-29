"""检查调查耗时统计只纳入本会话等待期内的模型工具，不把缺测、分页或空响应当成有效新证据。"""

import hashlib
import json

import pytest

from scripts.ops import tool_usage

SESSION = "INV-" + "a" * 16
RECEIPT = {"seed": {"case_id": SESSION}, "seconds": 60, "checked_at": "2026-12-26T06:05:00+00:00"}


def line(second, **fields):
    event = {"tool": "query_logs", "ms": 15, "case": hashlib.sha256(SESSION.encode()).hexdigest()[:16],
             "channel": "mcp", "returned": 3, "new_log_ids": 3, "remaining": 0, "status": 200, **fields}
    return f"2026-12-26T06:04:{second:02}.000000000Z INFO: INVESTIGATION_TOOL " + json.dumps(event)


def test_report_counts_distinct_ids_and_keeps_http_checks_out(tmp_path):
    (tmp_path / "CHAIN-CASE-01.json").write_text(json.dumps(RECEIPT), encoding="utf-8")
    events = [
        line(2), line(15, new_log_ids=0), line(16, new_log_ids=1, remaining=5),
        line(20, returned=0, new_log_ids=0), line(22, status=422),
        line(30, tool="search_knowledge", new_card_versions=0),
        line(31, tool="search_knowledge"), line(32, channel="api"),
        line(40, case=None), line(45, case="another"), line(58).replace("06:04:", "06:05:"),
        "not a measurement", "bad time INVESTIGATION_TOOL {}",
    ]
    item, = tool_usage.report(tmp_path, reversed(events))
    assert item["first_result_s"] == 2 and item["after_last_s"] == 29
    assert item["calls"] == 7 and item["failed"] == item["unmeasured"] == 1
    assert item["repeat_log_calls"] == 1 and item["returned_rows"] == 9 and item["new_log_ids"] == 4
    assert item["partial_log_calls"] == 1 and item["known_rows"] == 5
    assert item["empty_log_calls"] == 1
    assert item["api_log_calls"] == 1 and not item["api_repeat_logs"]
    assert item["truncated"] == 1 and item["repeat_card_calls"] == 1
    assert item["tool_ms"] == 105


def test_relay_and_api_events_do_not_inflate_each_others_counts(tmp_path):
    (tmp_path / "CHAIN-CASE-01.json").write_text(json.dumps(RECEIPT), encoding="utf-8")

    def output(second, **extra):
        return line(second, **extra).replace(tool_usage.MARKER, tool_usage.OUTPUT_MARKER)

    call = output(2, shape="empty", finish="tool_calls", tool=True, guidance="first_query")
    end = output(50, shape="object", finish="stop", tool=False, citations=4, guidance="applied")
    events = [
        line(4), call, end, output(51, shape="invalid_json", finish="stop", tool=False, case="other"),
        output(52, shape="private", finish="stop", tool=False), call.replace("06:04:", "06:05:"),
    ]
    item, = tool_usage.report(tmp_path, reversed(events))
    assert item["model_calls"] == 2 and item["model_tool_rounds"] == 1 and item["calls"] == 1
    assert item["last_model_output"] == "object" and item["last_citations"] == 4
    assert item["guided_rounds"] == 1 and item["last_round_guided"]
    assert item["first_query_requested"] and item["first_tool_result"] == "query_logs"
    assert item["last_finish"] == "stop" and "private" not in str(item)
    partial, = tool_usage.report(tmp_path, [call])
    assert partial["last_model_output"] == "tool_call" and "last_citations" not in partial
    assert partial["guided_rounds"] == 0 and not partial["last_round_guided"]
    assert partial["first_query_requested"] and partial["first_tool_result"] is None
    assert "generated_queries" not in partial and "query_count_delta" not in partial


def test_model_time_bound_to_replay_not_adjacent_log_lines(tmp_path):
    (tmp_path / "CHAIN-CASE-01.json").write_text(json.dumps(RECEIPT), encoding="utf-8")
    call = line(5, shape="empty", finish="tool_calls", tool=True, request_ms=1200, first_byte_ms=470,
                tool_kinds=["get_context", "search_knowledge"]).replace(tool_usage.MARKER, tool_usage.OUTPUT_MARKER)
    end = line(20, shape="object", finish="stop", tool=False, request_ms=2500, first_byte_ms=525).replace(
        tool_usage.MARKER, tool_usage.OUTPUT_MARKER)
    other = end.replace(hashlib.sha256(SESSION.encode()).hexdigest()[:16], "a" * 16)
    entry, = tool_usage.report(tmp_path, [end, line(10), other, call, end.replace("06:04:", "06:05:")])
    assert entry["model_calls"] == entry["timed_model_calls"] == 2
    assert entry["model_tool_rounds"] == entry["multi_tool_rounds"] == 1
    assert entry["model_request_ms"] == 3700 and entry["model_first_byte_ms"] == 995
    assert entry["model_slowest_ms"] == 2500 and entry["tool_ms"] == 15


@pytest.mark.parametrize("values", [{}, {"request_ms": True, "first_byte_ms": 0},
                                    {"request_ms": 123, "first_byte_ms": -3}, {"request_ms": 5, "first_byte_ms": 6}])
def test_partial_timing_keeps_calls_without_reporting_a_false_speedup(values):
    def event(second, **timing):
        return line(second, shape="object", finish="stop", tool=False, **timing).replace(
            tool_usage.MARKER, tool_usage.OUTPUT_MARKER)

    logs = [event(3, request_ms=15, first_byte_ms=2), event(8, **values)]
    item = tool_usage._measure(RECEIPT, list(tool_usage._events(logs)))
    assert item["model_calls"] == 2 and item["timed_model_calls"] == 1
    assert "model_request_ms" not in item and "model_first_byte_ms" not in item


@pytest.mark.parametrize("reason", ["round_limit", "time_limit", "unknown_tool_limit"])
def test_budget_stop_and_parallel_tools_do_not_inflate_received_calls(tmp_path, reason):
    (tmp_path / "CHAIN-CASE-01.json").write_text(json.dumps(RECEIPT), encoding="utf-8")
    call = line(1, shape="empty", finish="tool_calls", tool=True, guidance="tool_retry",
                tool_kinds=["query_logs", "get_context", "query_logs"]).replace(
        tool_usage.MARKER, tool_usage.OUTPUT_MARKER)
    end = line(5, shape="object", finish="stop", tool=False, guidance=reason).replace(
        tool_usage.MARKER, tool_usage.OUTPUT_MARKER)
    item, = tool_usage.report(tmp_path, [call, line(2), end])
    assert item["model_tool_rounds"] == 1 and item["calls"] == 1
    assert item["tool_retry_rounds"] == 1
    assert item["generated_tools"] == {"query_logs": 2, "get_context": 1}
    assert item["finalization_reason"] == reason and item["last_finish"] == "stop"
    unknown, = tool_usage.report(tmp_path, [call.replace("get_context", "private"), end.replace(reason, "private")])
    assert "generated_tools" not in unknown and "finalization_reason" not in unknown


def test_query_accounting_separates_model_output_input_rejection_and_service_result(tmp_path):
    (tmp_path / "CHAIN-CASE-01.json").write_text(json.dumps(RECEIPT), encoding="utf-8")
    states = ["matched"] * 4 + ["different", "missing", "invalid"]
    model = line(1, shape="empty", finish="tool_calls", tool=True, query_cases=states).replace(
        tool_usage.MARKER, tool_usage.OUTPUT_MARKER)
    events = [
        model, line(2), line(3, status=422, phase="input", parameter_issue="invalid_limit"),
        line(4, status=422, parameter_issue="missing_filter"), line(5, channel="api"),
        line(6, case=None, status=422, phase="input"), line(7, tool="get_context", status=422, phase="input"),
        model.replace("06:04:", "06:05:"), model.replace("different", "private-value"),
    ]
    item, = tool_usage.report(tmp_path, events)
    assert item["generated_queries"] == 7 and item["query_cases"]["matched"] == 4
    assert item["log_attempts"] == 3 and item["log_calls"] == 1
    assert item["log_input_rejected"] == 1 and item["log_other_failures"] == 1
    assert item["query_count_delta"] == 1 and "private-value" not in str(item)
    extra, = tool_usage.report(tmp_path, [model, *(line(i) for i in range(2, 7))])
    assert extra["query_count_delta"] == -1


def test_lookup_notes_exclude_other_channels_and_reject_mixed_controls(tmp_path):
    folder = tmp_path / "compact_no_refs"
    folder.mkdir()
    (folder / "run.json").write_text(json.dumps({"format": folder.name}), encoding="utf-8")
    (folder / "CHAIN-CASE-01.json").write_text(json.dumps(RECEIPT), encoding="utf-8")
    events = [line(1), line(2, status=422, parameter_issue="capture_missing"),
              line(3, status=422, parameter_issue="login_scope", tool="get_context"),
              line(4, channel="api", status=422, parameter_issue="capture_missing")]
    original, = tool_usage.report(folder, events)
    assert original["capture_unavailable"] == original["login_rejected"] == 1
    assert original["lookup_notes"] == original["login_examples"] == 0
    events.append(line(5, capture_replay=True, login_options=2))
    with pytest.raises(ValueError, match="分组"):
        tool_usage.report(folder, events)
    with pytest.raises(ValueError, match="数量"):
        tool_usage._measure(RECEIPT, list(tool_usage._events([line(5, capture_replay=True, login_options=True)])))
    trial = tool_usage._measure(RECEIPT, list(tool_usage._events(events)))
    assert trial["lookup_notes"] == 1 and trial["login_examples"] == 2


def test_login_lookup_counts_distinguish_failures_omissions_and_other_channels(tmp_path):
    (tmp_path / "CHAIN-CASE-01.json").write_text(json.dumps(RECEIPT), encoding="utf-8")

    def context(i, fields, **values):
        return line(i, tool="get_context", fields=fields, **values)

    events = [
        context(1, ["asset_id", "at_time"]),
        context(2, ["login_log_id"]),
        context(3, ["user", "asset_id", "login_log_id"], status=422, parameter_issue="login_subject", login_retry_hint=True),
        context(4, ["login_log_id"], status=503),
        context(5, ["user", "login_log_id"], login_retry_matched=True),
        context(6, ["login_log_id"], channel="api"),
        context(7, ["login_log_id"], case="different"),
        line(8, tool="get_context", status=422, parameter_issue="login_evidence"),
        line(9, tool="get_context"),
        context(10, "login_log_id"),
    ]
    metrics, = tool_usage.report(tmp_path, events)
    assert metrics["login_attempts"] == 5 and metrics["login_successes"] == 2
    assert metrics["login_id_only"] == 2 and metrics["login_rejected"] == 2
    assert metrics["login_subject_errors"] == metrics["login_retry_hints"] == 1 and metrics["failed"] == 3
    assert metrics["login_retry_matched"] == 1


def test_slow_local_verification_cannot_shift_the_platform_window():
    receipt = {**RECEIPT, "received_at": RECEIPT["checked_at"], "checked_at": "2026-12-26T06:05:04+00:00"}
    events = [
        line(1), line(5, channel="api"), line(12, tool="get_context"),
        line(47, channel="api"), line(59, channel="api", tool="verify_results"),
        line(3, channel="api", tool="verify_results").replace("06:04:", "06:05:"),
    ]
    row = tool_usage._measure(receipt, list(tool_usage._events(events)))
    assert row["first_result_s"] == 1 and row["between_tools_s"] == 11
    assert row["after_last_s"] == 48 and row["before_workflow_check_s"] == 35
    assert row["workflow_tail_s"] == 13 and row["local_check_s"] == 4
    assert row["api_verifications"] == 1 and row["api_log_calls"] == 2
    assert "before_workflow_check_s" not in tool_usage._measure(RECEIPT, list(tool_usage._events(events)))
    assert "workflow_tail_s" not in tool_usage._measure(receipt, list(tool_usage._events(events[:3])))


@pytest.mark.parametrize("change", [
    {"seconds": True}, {"seconds": float("nan")}, {"received_at": "2026-12-26T06:05:01+00:00"},
    {"received_at": "2026-12-26T06:04:59"}, {"checked_at": "2026-12-26T06:05:00"},
])
def test_report_rejects_inconsistent_call_boundaries(change):
    with pytest.raises(ValueError, match="调用时间"):
        tool_usage._measure({**RECEIPT, **change}, [])


def test_late_mcp_calls_never_count_as_on_time_results(tmp_path):
    item = {**RECEIPT, "receipt": {"status": "failed", "error": "TimeoutError"}}
    (tmp_path / "CHAIN-CASE-01.json").write_text(json.dumps(item), encoding="utf-8")
    late = line(11).replace("06:04:", "06:05:")
    validated = line(45, tool="verify_results", channel="api", verified=True).replace("06:04:", "06:05:")
    stats, = tool_usage.report(tmp_path, [line(2), late, late.replace('"mcp"', '"api"'), validated])
    assert stats["calls"] == 1 and stats["later_mcp_calls"] == 1 and stats["last_later_mcp_s"] == 11
    assert stats["first_late_verification_s"] == 45


def test_format_metrics_require_matching_log_and_knowledge_receipts(tmp_path):
    folder = tmp_path / "compact"
    folder.mkdir()
    (folder / "run.json").write_text('{"format":"compact"}', encoding="utf-8")
    (folder / "CHAIN-CASE-01.json").write_text(json.dumps(RECEIPT), encoding="utf-8")
    logs = line(1, format="compact", original=310, returned=250).replace(tool_usage.MARKER, tool_usage.VIEW_MARKER)
    cards = line(4, tool="search_knowledge", format="compact", original=870, returned=807).replace(
        tool_usage.MARKER, tool_usage.VIEW_MARKER,
    )
    events = [line(1), line(4, tool="search_knowledge", new_card_versions=3), logs]
    incomplete, = tool_usage.report(folder, events)
    assert not incomplete["view_verified"] and "returned_chars" not in incomplete
    item, = tool_usage.report(folder, [*events, cards])
    assert item["view_verified"] and item["original_chars"] == 1180 and item["returned_chars"] == 1057
    assert item["calls"] == 2 and item["tool_ms"] == 30
    with pytest.raises(ValueError, match="评测组"):
        tool_usage.report(folder, [*events, cards.replace("compact", "full")])


def test_table_report_requires_a_layout_receipt_for_each_query(tmp_path):
    folder = tmp_path / "table"
    folder.mkdir()
    (folder / "run.json").write_text('{"format":"table"}', encoding="utf-8")
    (folder / "CHAIN-CASE-01.json").write_text(json.dumps(RECEIPT), encoding="utf-8")
    view = line(1, format="table", original=710, returned=415, table=True).replace(
        tool_usage.MARKER, tool_usage.VIEW_MARKER,
    )
    events = [line(1), view, line(2), view.replace("true", "false")]
    result, = tool_usage.report(folder, events)
    assert result["view_verified"] and result["log_calls"] == 2 and result["table_calls"] == 1
    with pytest.raises(ValueError, match="评测组"):
        tool_usage.report(folder, [line(1), view.replace('"table": true', '"table": 1')])
    with pytest.raises(ValueError, match="评测组"):
        tool_usage.report(folder, [line(1), view.replace("query_logs", "search_knowledge")])


def test_report_rejects_session_reuse_and_impossible_totals(tmp_path):
    for n in (1, 2):
        (tmp_path / f"CHAIN-CASE-{n:02}.json").write_text(json.dumps(RECEIPT), encoding="utf-8")
        with pytest.raises(ValueError, match="计数" if n == 1 else "重复"):
            tool_usage.report(tmp_path, [line(5, new_log_ids=4)])
