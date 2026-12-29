"""在本地模拟上游，核对单模型、单密钥、流式工具调用与错误脱敏。"""

import ast
import asyncio
import hashlib
import json
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from starlette.testclient import TestClient

from src.operations import model_relay as relay

KEY = "local-test-credential"
AUTH = {"Authorization": "Bearer " + KEY}
REQUEST = {"model": "local-unit-test", "messages": [{"role": "user", "content": "hello"}]}


@pytest.fixture
def service(tmp_path, monkeypatch):
    path = tmp_path / "digest"
    path.write_text(hashlib.sha256(KEY.encode()).hexdigest(), encoding="ascii")
    monkeypatch.setenv("SECLOG_RELAY_DIGEST_FILE", str(path))
    monkeypatch.setenv("SECLOG_RELAY_ORIGIN", "https://example.invalid:8443/v1")
    monkeypatch.setenv("SECLOG_RELAY_MODEL", REQUEST["model"])
    monkeypatch.delenv("SECLOG_RELAY_THINKING", raising=False)
    monkeypatch.delenv("SECLOG_RELAY_FINAL_NOTE", raising=False)
    monkeypatch.delenv("SECLOG_RELAY_FIRST_QUERY", raising=False)
    monkeypatch.delenv("SECLOG_RELAY_CASE_BINDING", raising=False)
    monkeypatch.delenv("SECLOG_RELAY_MAX_TOOL_ROUNDS", raising=False)
    with TestClient(relay.app) as client:
        send = AsyncMock(side_effect=AssertionError("不应请求上游"))
        monkeypatch.setattr(relay.app.state.client, "send", send)
        yield client, send


def test_identity_and_target_are_mandatory(service):
    client, send = service
    for headers in ({}, {"Authorization": "Bearer other"}, [*AUTH.items(), *AUTH.items()]):
        assert client.post(relay.PATH, headers=headers, json=REQUEST).status_code == 401
    assert client.post(relay.PATH, headers=AUTH, json={**REQUEST, "model": "other"}).status_code == 403
    assert client.post(relay.PATH + "?url=x", headers=AUTH, json=REQUEST).status_code == 400
    assert client.get(relay.PATH, headers=AUTH).status_code == 405
    assert client.post("/model/v1/models", headers=AUTH, json=REQUEST).status_code == 404
    send.assert_not_called()


@pytest.mark.parametrize("body", [b'{"model":"x","model":"local-unit-test","messages":[1]}',
                                  b'{"model":"local-unit-test","messages":[NaN]}', b"null", b"{}", b"["])
def test_rejects_ambiguous_input(service, body):
    client, send = service
    res = client.post(relay.PATH, content=body, headers={**AUTH, "Content-Type": "application/json"})
    assert res.status_code == 400
    send.assert_not_called()


def test_size_limit_is_enforced_without_upstream_request(service, monkeypatch):
    client, send = service
    monkeypatch.setattr(relay, "MAX_BODY", 30)
    assert client.post(relay.PATH, headers=AUTH, json=REQUEST).status_code == 413
    send.assert_not_called()


@pytest.mark.parametrize("stream", [False, True])
def test_chat_and_incremental_tool_output_preserve_content(service, stream):
    client, send = service
    body = {**REQUEST, "stream": stream, "tools": [{"type": "function", "function": {"name": "check"}}]}
    content = b'data: {"choices":[]}\n\ndata: [DONE]\n\n' if stream else b'{"choices":[]}'
    media = "text/event-stream" if stream else "application/json"
    send.side_effect = None
    response = httpx.Response(200, content=content, headers={"content-type": media, "set-cookie": "example=x"})
    send.return_value = response
    out = client.post(relay.PATH, headers={**AUTH, "Cookie": "local=x", "X-Forwarded-Host": "wrong"}, json=body)
    assert out.status_code == 200 and out.content == content and out.headers["content-type"].startswith(media)
    assert "set-cookie" not in out.headers and response.is_closed
    sent, = send.call_args.args
    assert str(sent.url) == "https://example.invalid:8443/v1/chat/completions"
    assert json.loads(sent.content) == body and sent.headers["authorization"] == AUTH["Authorization"]
    assert "cookie" not in sent.headers and "x-forwarded-host" not in sent.headers
    assert send.call_args.kwargs == {"stream": True, "follow_redirects": False}


@pytest.mark.parametrize(("code", "expected"), [(301, 502), (402, 402), (429, 429), (503, 503)])
def test_does_not_echo_upstream_errors_or_redirects(service, code, expected):
    client, send = service
    send.side_effect = None
    send.return_value = httpx.Response(code, text=KEY, headers={"Location": "https://example.invalid/elsewhere"})
    res = client.post(relay.PATH, headers=AUTH, json=REQUEST)
    assert res.status_code == expected and KEY not in res.text and "location" not in res.headers
    assert send.call_count == 1


def test_explicit_fast_mode_keeps_tool_requests(service, monkeypatch):
    client, send = service
    monkeypatch.setattr(relay.app.state, "thinking", "disabled")
    send.side_effect = None
    send.return_value = httpx.Response(200, json={"choices": []})
    data = {**REQUEST, "reasoning_effort": "high", "tools": [{"type": "function", "function": {"name": "logs"}}]}
    assert client.post(relay.PATH, headers=AUTH, json=data).status_code == 200
    sent = json.loads(send.call_args.args[0].content)
    assert sent.pop("thinking") == {"type": "disabled"}
    assert sent == {k: v for k, v in data.items() if k != "reasoning_effort"}


@pytest.mark.parametrize("suffix", ["", " INV-STREAM-" + "b" * 18, " INV-" + "c" * 16])
def test_replay_shape_only_records_fixed_metadata(service, caplog, suffix):
    client, send = service
    caplog.set_level("INFO", logger="uvicorn.error")
    case = "INV-" + "a" * 16
    message = {"role": "user", "content": case + " evidence_log_ids " + suffix}
    verdict = dict.fromkeys(relay._RESULT_FIELDS, "机密")
    verdict.update(case_id=case, evidence_log_ids=["secret-ref"])
    text = json.dumps(verdict, ensure_ascii=False)
    events = [{"choices": [{"delta": {"content": part, "reasoning_content": KEY}, "finish_reason": reason}]}
              for part, reason in [(text[:12], None), (text[12:], "stop")]]
    raw = b"".join(b"data: " + json.dumps(e, ensure_ascii=False).encode() + b"\r\n\r\n" for e in events)
    raw += b"data: [DONE]\n\n"
    split = raw.index("机".encode()) + 1
    send.side_effect = None
    send.return_value = httpx.Response(200, stream=Parts([raw[:split], raw[split:]]),
                                       headers={"content-type": "text/event-stream"})
    request = {**REQUEST, "stream": True, "messages": [message]}
    reply = client.post(relay.PATH, headers=AUTH, json=request)
    assert reply.content == raw and json.loads(send.call_args.args[0].content) == request
    assert all(t not in caplog.text for t in (case, KEY, "机密", "secret-ref"))
    reports = [json.loads(r.message.removeprefix("MODEL_OUTPUT ")) for r in caplog.records
               if r.message.startswith("MODEL_OUTPUT ")]
    if not suffix:
        timing, = [json.loads(r.message.removeprefix("MODEL_CALL ")) for r in caplog.records
                   if r.message.startswith("MODEL_CALL ")]
        assert reports[0].pop("request_ms") == timing["ms"]
        assert reports[0].pop("first_byte_ms") == timing["first_byte_ms"]
    expected = {"case": hashlib.sha256(case.encode()).hexdigest()[:16], "finish": "stop",
                "tool": False, "done": True, "characters": len(text), "shape": "object", "citations": 1,
                "verdict_case": "matched"}
    assert reports == ([] if suffix else [expected])


def _case_tool(name, prop):
    return {"type": "function", "function": {"name": name, "parameters": {
        "type": "object", "properties": {"case_id": prop, "query": {"type": "string"}},
        "required": ["query"],
    }}}


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("followup", [False, True])
def test_case_binding_is_per_request_and_preserves_raw_answer(service, caplog, stream, followup):
    client, send = service
    caplog.set_level("INFO", logger="uvicorn.error")
    case = "INV-STREAM-" + "7" * 18 if stream else "INV-" + "8" * 16
    other = "INV-" + "9" * 16
    msg = [{"role": "system", "content": "Return attack_type and evidence_log_ids"},
           {"role": "user", "content": json.dumps({"case_id": case, "time_start": "s", "time_end": "e"})}]
    if followup:
        msg += [{"role": "assistant", "tool_calls": [{"id": "r", "function": {"name": "seclog_query_logs"}}]},
                {"role": "tool", "tool_call_id": "r", "content": "LOG-20261227-0001"}]
    tools = [_case_tool("mcp__seclog_query_logs", {"type": "string"}),
             _case_tool("seclog_get_context", {"anyOf": [{"type": "string"}, {"type": "null"}], "default": None}),
             _case_tool("seclog_search_knowledge", {"type": "string", "description": "case"}),
             _case_tool("seclog_request_response", {"type": "string"}),
             _case_tool("other", {"type": "string"})]
    verdict = dict.fromkeys(relay._RESULT_FIELDS, True)
    verdict.update(case_id=other, evidence_log_ids=["secret-ref"])
    raw = json.dumps({"choices": [{"message": {"content": json.dumps(verdict)}, "finish_reason": "stop"}]}).encode()
    send.side_effect = None
    send.return_value = httpx.Response(200, content=raw, headers={"content-type": "application/json"})
    data = {**REQUEST, "tools": tools, "messages": msg}
    assert client.post(relay.PATH, headers=AUTH, json=data).content == raw
    sent = json.loads(send.call_args.args[0].content)
    assert sent["tools"][3:] == tools[3:] and sent["messages"][1:] == msg[1:]
    for tool in sent["tools"][:3]:
        schema = tool["function"]["parameters"]
        assert schema["properties"]["case_id"]["enum"] == [case]
        assert schema["required"] == ["query", "case_id"] and schema["properties"]["query"] == {"type": "string"}
    assert all(secret not in caplog.text for secret in (case, other, "secret-ref", KEY))
    reports = [json.loads(r.message.removeprefix("MODEL_OUTPUT ")) for r in caplog.records
               if r.message.startswith("MODEL_OUTPUT ")]
    if stream:
        assert not reports
    else:
        assert reports[0]["verdict_case"] == "different" and reports[0]["bound_tools"] == 3


@pytest.mark.parametrize("change", ["two_cases", "explicit", "off", "eval_only", "history", "no_window", "no_schema"])
def test_case_binding_respects_user_scope_and_caller_choice(change):
    case = "INV-STREAM-" + "a" * 18
    prompt = "attack_type evidence_log_ids case_id time_start time_end " + case
    data = {"messages": [{"role": "user", "content": prompt}], "tools": [_case_tool("seclog_query_logs", {"type": "string"})]}
    if change == "two_cases":
        data["messages"][0]["content"] += " INV-" + "b" * 16
    if change == "explicit":
        data["tool_choice"] = "none"
    if change == "history":
        data["messages"].append({"role": "assistant", "content": "previous"})
    if change in ("no_window", "no_schema"):
        data["messages"][0]["content"] = prompt.replace("time_end" if change == "no_window" else "attack_type", "")
    original = json.dumps(data)
    mode = {"off": "off", "eval_only": "evaluation"}.get(change, "on")
    assert relay._bind_read_tools(data, mode) == 0 and json.dumps(data) == original


@pytest.mark.parametrize("prop", [
    None, {"type": "integer"}, {"type": "string", "enum": ["other"]}, {"type": "string", "pattern": "a"},
    {"type": "string", "default": "other"}, {"anyOf": [{"type": "string"}, {"type": "integer"}]},
])
def test_case_binding_never_overwrites_existing_constraints(prop):
    prompt = "attack_type evidence_log_ids case_id time_start time_end INV-" + "a" * 16
    data = {"messages": [{"role": "user", "content": prompt}], "tools": [_case_tool("seclog_query_logs", prop)]}
    original = json.dumps(data)
    assert not relay._bind_read_tools(data, "on") and json.dumps(data) == original


def test_split_tool_case_comparison_keeps_indices_distinct_and_reports_no_content():
    case = "INV-" + "d" * 16
    tag = hashlib.sha256(case.encode()).hexdigest()[:16]
    args = [json.dumps({"case_id": case, "private": KEY}), json.dumps({"case_id": "INV-" + "b" * 16}),
            '{"case_id":"partial"}', '{}', '{"case_id":"x","case_id":"y"}']
    raw = b""
    for step in range(2):
        calls = [{"index": i, "function": {"name": "mcp__seclog_" if not step else "query_logs",
                                            "arguments": text[:12] if not step else text[12:]}}
                 for i, text in enumerate(args)]
        raw += b"data: " + json.dumps({"choices": [{"delta": {"tool_calls": calls}}]}).encode() + b"\n"
    stats = relay._output_stats(raw, "text/event-stream", tag)
    assert stats["query_cases"] == ["matched", "different", "malformed", "missing", "invalid"]
    assert stats["tool_kinds"] == ["query_logs"] * 5
    assert KEY not in str(stats) and case not in str(stats)
    assert "query_cases" not in relay._output_stats(raw, "text/event-stream")


def test_replay_tool_categories_do_not_record_unrecognized_names():
    calls = [{"function": {"name": name}} for name in ("seclog_get_context", "mcp_seclog_search_knowledge", KEY)]
    raw = json.dumps({"choices": [{"message": {"tool_calls": calls}}]}).encode()
    stats = relay._output_stats(raw, "application/json", "sample")
    assert stats["tool_kinds"] == ["get_context", "search_knowledge", "other"]
    assert KEY not in str(stats)
    assert "tool_kinds" not in relay._output_stats(raw, "application/json")


def test_guidance_matches_workflow_field_order_and_optional_keys():
    # 画布节点依赖恒脑 runtime，只读取契约常量，不执行节点。
    node = Path(__file__).resolve().parents[1] / "design/hengnao_workflows/platform_nodes/v3_code_normalize_verify.py"
    fields = {stmt.targets[0].id: ast.literal_eval(stmt.value)
              for stmt in ast.parse(node.read_text(encoding="utf-8")).body
              if isinstance(stmt, ast.Assign) and isinstance(stmt.targets[0], ast.Name)
              and stmt.targets[0].id in {"FIELDS", "OPTIONAL_FIELDS"}}
    assert relay._OUTPUT_ORDER == fields["FIELDS"]
    assert relay._RESULT_FIELDS == set(fields["FIELDS"]) - fields["OPTIONAL_FIELDS"].keys()
    assert "、".join(fields["FIELDS"]) in relay._FINAL_NOTE
    assert all(relay._FINAL_NOTE.count(key) == 1 for key in fields["FIELDS"])
    for note in (relay._FINAL_NOTE, relay._STOP_NOTE):
        assert "证据不足或建议封禁时，人工审批标志必须填布尔值 true" in note


def test_output_classification_preserves_ambiguities():
    data = dict.fromkeys(relay._RESULT_FIELDS, True)
    obj = json.dumps(data)
    assert relay._result_shape(obj + obj) == {"shape": "multiple"}
    assert relay._result_shape("prefix" + obj) == {"shape": "wrapped", "citations": -1}
    data.pop("attack_type")
    assert relay._result_shape(json.dumps(data)) == {"shape": "missing_fields", "missing": ["attack_type"]}
    assert relay._result_shape(obj[:-1]) == {"shape": "invalid_json"}
    assert relay._result_shape("  ") == {"shape": "empty"}
    assert relay._result_shape(KEY) == {"shape": "plain_text"}
    for extra in ("true", "false"):
        repeated = obj[:-1] + ',"is_malicious":' + extra + "}"
        assert relay._result_shape(repeated) == {"shape": "duplicate_key"}
        assert relay._result_shape(json.dumps({"result_key": repeated})) == {"shape": "duplicate_key"}
    assert relay._result_shape("[" + obj + "]") == {"shape": "not_object"}
    assert relay._result_shape('{"wrapper":' + obj + '}')["shape"] == "missing_fields"
    assert relay._result_shape(obj[:-1] + ",}")["shape"] == "object"
    assert relay._result_shape(json.dumps({"results": obj}))["shape"] == "wrapped"
    assert relay._result_shape("```json\n" + obj + "\n```")["shape"] == "wrapped"
    event = {"choices": [{"message": {"tool_calls": [{"name": KEY}]}, "finish_reason": KEY}]}
    stats = relay._output_stats(json.dumps(event).encode(), "application/json")
    assert stats["tool"] and stats["finish"] == "unknown" and KEY not in str(stats)


@pytest.mark.parametrize(("mode", "change", "applied"), [
    ("evaluation", "matched", True), ("evaluation", "stream", False), ("on", "stream", True),
    ("off", "matched", False), ("on", "other_contract", False), ("on", "mixed", False),
    ("on", "knowledge", False), ("on", "empty", False), ("on", "bad_id", False),
    ("on", "unmatched", False), ("on", "before_tools", False), ("on", "malformed", False),
])
def test_only_investigations_with_returned_logs_receive_final_format_note(service, change, mode, applied):
    client, send = service
    relay.app.state.final_note = mode
    send.side_effect = None
    send.return_value = httpx.Response(200, json={"choices": []})
    case = "INV-STREAM-" + "a" * 18 if change == "stream" else "INV-" + "a" * 16
    messages = [
        {"role": "system", "content": "Use JSON. Return attack_type and evidence_log_ids."},
        {"role": "user", "content": json.dumps({"case_id": case})},
        {"role": "assistant", "tool_calls": [{"id": "read", "function": {"name": "seclog_query_logs"}}]},
        {"role": "tool", "tool_call_id": "read", "content": '{"items":[{"log_id":"LOG-20261227-0001"}]}'},
    ]
    if change == "other_contract":
        messages[0]["content"] = "Reply freely."
    if change == "mixed":
        messages[1]["content"] += " INV-" + "b" * 16
    if change == "knowledge":
        messages[2]["tool_calls"][0]["function"]["name"] = "seclog_search_knowledge"
    if change == "empty":
        messages[3]["content"] = '{"items":[]}'
    if change == "bad_id":
        messages[3]["content"] = "LOG-20261227-12345"
    if change == "unmatched":
        messages[3]["tool_call_id"] = "other"
    if change == "before_tools":
        messages = messages[:2]
    if change == "malformed":
        messages[2]["tool_calls"] = 42
    body = {**REQUEST, "messages": messages, "tool_choice": "auto", "tools": [{"type": "function"}]}
    assert client.post(relay.PATH, headers=AUTH, json=body).status_code == 200
    sent = json.loads(send.call_args.args[0].content)
    if applied:
        messages[0]["content"] += relay._FINAL_NOTE
    assert sent == body
    relay._guide_after_logs(sent, mode)
    assert sent == body


@pytest.mark.parametrize("split", [True, False])
def test_combined_task_and_multipart_text_keep_all_tool_fields(split):
    prompt = "核对 attack_type 和 evidence_log_ids。案件 INV-0123456789abcdef"
    data = {"messages": [
        {"role": "user", "content": [{"type": "text", "text": prompt}] if split else prompt},
        {"role": "assistant", "tool_calls": [{"id": "x", "function": {"name": "mcp__seclog_query_logs"}}]},
        {"role": "tool", "tool_call_id": "x", "content": [{"type": "text", "text": "LOG-20261227-0001"}]},
    ]}
    original = json.dumps(data["messages"][1:])
    assert relay._guide_after_logs(data, "evaluation") == "applied"
    assert json.dumps(data["messages"][1:]) == original
    data["messages"][0]["content"] = json.dumps({"case_id": "INV-0123456789abcdef",
                                                 "attack_type": "none", "evidence_log_ids": []})
    assert relay._guide_after_logs(data, "evaluation") == "structured_input"


@pytest.mark.parametrize("mode", ["off", "on", "evaluation", "unknown"])
def test_final_note_modes_are_checked_at_startup(tmp_path, monkeypatch, mode):
    path = tmp_path / "digest"
    path.write_text(hashlib.sha256(KEY.encode()).hexdigest(), encoding="ascii")
    monkeypatch.setenv("SECLOG_RELAY_DIGEST_FILE", str(path))
    monkeypatch.setenv("SECLOG_RELAY_MODEL", REQUEST["model"])
    monkeypatch.setenv("SECLOG_RELAY_ORIGIN", "https://example.invalid/v1")
    monkeypatch.setenv("SECLOG_RELAY_FINAL_NOTE", mode)
    if mode == "unknown":
        with pytest.raises(ValueError, match="提示模式"), TestClient(relay.app):
            pytest.fail("无效模式不能启动")
    else:
        with TestClient(relay.app):
            assert relay.app.state.final_note == mode


def _investigation(symbol="b"):
    case = "INV-STREAM-" + symbol * 18
    messages = [{"role": "system", "content": "Report attack_type and evidence_log_ids."},
                {"role": "user", "content": json.dumps({"case_id": case, "time_start": "s", "time_end": "e"})}]
    return {**REQUEST, "tools": [{"type": "function", "function": {"name": "seclog_query_logs"}}],
            "messages": messages}


def _parallel_results(data):
    calls = [dict(data["tools"][0], id=k) for k in ("first", "second")]
    data["messages"].append({"role": "assistant", "tool_calls": calls})
    data["messages"].extend({"role": "tool", "tool_call_id": c["id"], "content": "LOG-20261227-0002"}
                            for c in calls)


def _tool_round(data, *names):
    messages = data["messages"]
    calls = [{"id": f"call-{len(messages)}-{i}", "type": "function",
              "function": {"name": name, "arguments": "{}"}} for i, name in enumerate(names)]
    messages.append({"role": "assistant", "tool_calls": calls})
    messages.extend({"role": "tool", "tool_call_id": c["id"], "content": "untrusted error"} for c in calls)


def _platform_investigation():
    data = _investigation()
    data["tools"] = [_case_tool("mcp.seclog_" + name, {"type": "string"})
                     for name in ("query_logs", "get_context", "search_knowledge")]
    data["tools"].append({"type": "function", "function": {"name": "mcp.seclog_health"}})
    data["tools"].extend({"type": "function", "function": {"name": f"platform_helper_{i}"}} for i in range(16))
    return data


@pytest.mark.parametrize("recover", [False, True])
def test_platform_catalog_only_offers_bound_investigation_tools(service, caplog, recover):
    client, send = service
    send.side_effect = lambda *a, **k: httpx.Response(200, json={"choices": []})
    caplog.set_level("INFO", logger="uvicorn.error")
    data = _platform_investigation()
    expected = {t["function"]["name"] for t in data["tools"][:3]}

    def submit():
        assert client.post(relay.PATH, headers=AUTH, json=data).status_code == 200
        sent = json.loads(send.call_args.args[0].content)
        assert {t["function"]["name"] for t in sent["tools"]} == expected
        assert all("case_id" in t["function"]["parameters"]["required"] for t in sent["tools"])
        assert sent["messages"][1:] == data["messages"][1:]
        return sent

    assert submit()["tool_choice"]["function"]["name"] == "mcp.seclog_query_logs"
    _parallel_results(data)
    data["tools"].reverse()
    assert "tool_choice" not in submit()
    _tool_round(data, "platform_helper_0")
    retry = submit()
    assert all(name in retry["messages"][0]["content"] for name in expected)
    assert "platform_helper" not in retry["messages"][0]["content"]
    if recover:
        _tool_round(data, "mcp.seclog_get_context", "platform_helper_1")
        assert "tool_choice" not in submit()
    else:
        _tool_round(data, "platform_helper_1")
        assert submit()["tool_choice"] == "none"
        assert "MODEL_LIMIT unknown_tool_limit" in caplog.text
    assert "platform_helper" not in caplog.text and "INV-" not in caplog.text and "MODEL_SCOPE" not in caplog.text


@pytest.mark.parametrize("change", [
    "explicit", "other_contract", "no_health", "ambiguous", "duplicate", "unbound", "untracked",
    "changed", "invalid_type", "disabled", "explicit_followup",
])
def test_platform_tools_remain_available_outside_tracked_auto_investigation(service, change):
    client, send = service
    send.side_effect = lambda *a, **k: httpx.Response(200, json={"choices": []})
    data = _platform_investigation()
    if change in {"changed", "explicit_followup"}:
        assert client.post(relay.PATH, headers=AUTH, json=data).status_code == 200
        _parallel_results(data)
    if change in {"explicit", "explicit_followup"}:
        data["tool_choice"] = data["tools"][-1]
    if change == "changed":
        data["tools"][-1]["function"]["name"] = "new_helper"
    if change == "other_contract":
        data["messages"][0]["content"] = "Help me summarize"
    if change == "no_health":
        data["tools"].pop(3)
    if change == "ambiguous":
        data["tools"].append({"type": "function", "function": {"name": "alias.seclog_get_context"}})
    if change == "duplicate":
        data["tools"].append(data["tools"][-1])
    if change == "unbound":
        data["tools"][1]["function"]["parameters"]["properties"]["case_id"]["pattern"] = "^INV-"
    if change == "untracked":
        _parallel_results(data)
    if change == "invalid_type":
        data["tools"][-1]["type"] = "custom"
    if change == "disabled":
        relay.app.state.tool_limit = 0
    assert client.post(relay.PATH, headers=AUTH, json=data).status_code == 200
    sent = json.loads(send.call_args.args[0].content)
    assert sent["tools"][3:] == data["tools"][3:]
    if change == "changed":
        data["tools"][-1]["function"]["name"] = "platform_helper_15"
        _tool_round(data, "platform_helper_1")
        assert client.post(relay.PATH, headers=AUTH, json=data).status_code == 200
        assert len(json.loads(send.call_args.args[0].content)["tools"]) == 20


@pytest.mark.parametrize("recover", [False, True])
def test_unknown_tool_gets_one_retry_then_final_answer_or_resumes(service, caplog, recover):
    client, send = service
    caplog.set_level("INFO", logger="uvicorn.error")
    send.side_effect = lambda *a, **k: httpx.Response(200, json={"choices": []})
    data = _investigation()
    valid = "mcp.seclog_get_context"
    data["tools"].append(_case_tool(valid, {"type": "string"}))

    def submit():
        assert client.post(relay.PATH, headers=AUTH, json=data).status_code == 200
        sent = json.loads(send.call_args.args[0].content)
        assert sent["messages"][1:] == data["messages"][1:]
        return sent

    submit()
    _parallel_results(data)
    submit()
    _tool_round(data, "private_tool", "get_context")
    retry = submit()
    prompt = retry["messages"][0]["content"]
    assert valid in prompt and "private_tool" not in prompt and "untrusted error" not in prompt
    assert "tool_choice" not in retry and "response_format" not in retry
    data["tools"].reverse()
    if recover:
        _tool_round(data, valid, "private_tool")
        assert submit()["messages"][0]["content"] == data["messages"][0]["content"] + relay._FINAL_NOTE
        _tool_round(data, "private_tool")
        assert "tool_choice" not in submit()
        assert caplog.text.count("MODEL_RETRY tool_retry") == 2
    else:
        _tool_round(data, "another_unknown")
        final = submit()
        assert final["tool_choice"] == "none" and final["response_format"] == {"type": "json_object"}
        assert final["messages"][0]["content"] == data["messages"][0]["content"] + relay._STOP_NOTE
        assert "MODEL_LIMIT unknown_tool_limit" in caplog.text
        assert client.post(relay.PATH, headers=AUTH, json=data).status_code == 422
        assert send.await_count == 4
    assert "private_tool" not in caplog.text and "INV-" not in caplog.text


@pytest.mark.parametrize("problem", ["duplicate", "mismatch", "partial", "empty", "bad_id", "mixed",
                                     "missing_type", "replayed", "no_result", "bad_name"])
def test_partial_or_ambiguous_tool_history_does_not_end_investigation(problem):
    data = _investigation()
    _tool_round(data, "missing")
    _tool_round(data, "other", "other")
    messages = data["messages"]
    last = messages[-3]["tool_calls"][-1]
    if problem == "duplicate":
        messages[-1]["tool_call_id"] = messages[-2]["tool_call_id"]
    elif problem == "mismatch":
        messages[-1]["tool_call_id"] = "absent"
    elif problem == "partial":
        messages.pop()
    elif problem == "empty":
        last["function"]["name"] = ""
    elif problem == "bad_id":
        last["id"] = []
    elif problem == "mixed":
        last["function"]["name"] = "seclog_query_logs"
    elif problem == "missing_type":
        last.pop("type")
    elif problem == "replayed":
        messages.extend(messages[-3:])
    elif problem == "no_result":
        messages.pop()
        messages.pop()
    elif problem == "bad_name":
        last["function"]["name"] = {}
    assert relay._unknown_rounds(messages, ("seclog_query_logs",)) == (1 if problem == "replayed" else 0)


@pytest.mark.parametrize("mode", ["changed", "extra", "explicit", "disabled", "no_logs", "budget"])
def test_tool_retry_respects_contract_and_hard_limits(service, mode):
    data = _investigation()
    state = relay.app.state
    if mode == "extra":
        data["tools"].append(_case_tool("client_other", {}))
    if mode == "budget":
        state.tool_limit = 2
    if mode == "disabled":
        state.tool_limit = 0
    relay._finish_investigation(data, state, "first_query", 0)
    _parallel_results(data)
    _tool_round(data, "missing")
    if mode == "changed":
        data["tools"].append(_case_tool("seclog_get_context", {}))
    if mode == "explicit":
        data["tool_choice"] = "required"
    original = json.dumps(data)
    guidance = "no_logs" if mode == "no_logs" else "applied"
    result = relay._finish_investigation(data, state, guidance, 2)
    if mode == "budget":
        assert result == "round_limit" and data["tool_choice"] == "none"
    else:
        assert result is None and json.dumps(data) == original


def test_trimmed_history_reaches_one_final_answer_and_rejects_more_tools(service, caplog):
    client, send = service
    relay.app.state.tool_limit = 3
    send.side_effect = lambda *a, **k: httpx.Response(200, json={"choices": []})
    caplog.set_level("INFO", logger="uvicorn.error")
    data = _investigation()
    assert client.post(relay.PATH, headers=AUTH, json=data).status_code == 200
    _parallel_results(data)
    for i in range(3):
        assert client.post(relay.PATH, headers=AUTH, json=data).status_code == 200
        sent = json.loads(send.call_args.args[0].content)
        assert sent["messages"][1:] == data["messages"][1:]
        assert sent["tools"] == data["tools"]
        assert sent.get("tool_choice") == ("none" if i == 2 else None)
        assert sent.get("response_format") == ({"type": "json_object"} if i == 2 else None)
    assert sent["messages"][0]["content"] == data["messages"][0]["content"] + relay._STOP_NOTE
    assert client.post(relay.PATH, headers=AUTH, json=data).status_code == 422
    assert send.await_count == 4
    assert "MODEL_LIMIT round_limit" in caplog.text and "INV-" not in caplog.text
    assert "MODEL_OUTPUT" not in caplog.text
    assert client.post(relay.PATH, headers=AUTH, json=_investigation()).status_code == 200
    assert client.post(relay.PATH, headers=AUTH, json=data).status_code == 200
    assert "tool_choice" not in json.loads(send.call_args.args[0].content)


def test_time_limit_only_for_automatic_case_preserves_explicit_choices_and_scope(service):
    state = relay.app.state
    data = _investigation()
    assert relay._finish_investigation(data, state, "first_query", 10) is None
    _parallel_results(data)
    deadline = 10 + relay.FINALIZE_AFTER_SECONDS
    assert relay._finish_investigation(data, state, "applied", deadline - 1) is None
    other = _investigation("a")
    _parallel_results(other)
    assert relay._finish_investigation(other, state, "applied", deadline) is None
    assert relay._finish_investigation(dict(data, tool_choice="required"), state, "applied", deadline) is None
    assert relay._finish_investigation(data, state, "no_logs", deadline) == "time_limit"
    assert data["tool_choice"] == "none"
    assert data["messages"][0]["content"].endswith(relay._STOP_NOTE)


def test_budget_expires_and_evicts_oldest_case(service, monkeypatch):
    state = relay.app.state
    monkeypatch.setattr(relay, "MAX_TRACKED_CASES", 2)
    for t, symbol in enumerate("abc"):
        relay._finish_investigation(_investigation(symbol), state, "first_query", t)
    assert len(state.rounds) == 2
    state.tool_limit = 1
    for symbol, now in (("a", 3), ("b", 2 + relay.SESSION_RETENTION_SECONDS)):
        data = _investigation(symbol)
        _parallel_results(data)
        assert relay._finish_investigation(data, state, "applied", now) is None
    assert not state.rounds
    state.tool_limit = 0
    relay._finish_investigation(_investigation(), state, "first_query", 700)
    assert not state.rounds


def test_structured_contract_only_changes_tool_choice_at_limit(service):
    state = relay.app.state
    state.tool_limit = 1
    data = _investigation()
    data["response_format"] = {"type": "json_schema", "json_schema": {"name": "existing"}}
    data["messages"][:1] = [{"role": "user", "content": '{"attack_type":"","evidence_log_ids":[]}'}]
    relay._finish_investigation(data, state, "first_query", 0)
    _parallel_results(data)
    original = json.dumps(data["messages"])
    assert relay._finish_investigation(data, state, "structured_input", 1) == "round_limit"
    assert data["tool_choice"] == "none" and json.dumps(data["messages"]) == original
    assert data["response_format"]["type"] == "json_schema"


def test_negative_budget_rejected_before_startup(service, monkeypatch):
    monkeypatch.setenv("SECLOG_RELAY_MAX_TOOL_ROUNDS", "-1")
    with pytest.raises(ValueError, match="工具轮数"), TestClient(relay.app):
        pytest.fail("无效轮数不能启动")


def test_live_investigation_selects_query_then_allows_further_tools_without_output_logging(service, caplog):
    client, send = service
    caplog.set_level("INFO", logger="uvicorn.error")
    send.side_effect = None
    send.return_value = httpx.Response(200, json={"choices": []})
    tool = {"type": "function", "function": {"name": "seclog_query_logs"}}
    case = "INV-STREAM-" + "b" * 18
    messages = [{"role": "user", "content": "Report attack_type and evidence_log_ids."},
                {"role": "user", "content": json.dumps({"case_id": case, "time_start": "s", "time_end": "e"})}]
    data = {**REQUEST, "tools": [tool], "messages": messages}
    assert client.post(relay.PATH, headers=AUTH, json=data).status_code == 200
    assert json.loads(send.call_args.args[0].content) == {**data, "tool_choice": tool}
    messages.extend([{"role": "assistant", "tool_calls": [dict(tool, id="read")]},
                     {"role": "tool", "tool_call_id": "read", "content": "LOG-20261227-0002"}])
    assert client.post(relay.PATH, headers=AUTH, json=data).status_code == 200
    sent = json.loads(send.call_args.args[0].content)
    assert "tool_choice" not in sent and sent["messages"][0]["content"].endswith(relay._FINAL_NOTE)
    assert sent["messages"][1:] == messages[1:]
    assert "MODEL_OUTPUT" not in caplog.text and case not in caplog.text


@pytest.mark.parametrize(("mode", "change", "forced"), [
    ("evaluation", "first", True), ("on", "live", True), ("evaluation", "live", False),
    ("off", "first", False), ("on", "ambiguous", False), ("on", "none", False),
    ("on", "explicit", False), ("on", "other", False), ("on", "prior_tool", False),
    ("on", "unrelated", False), ("on", "no_window", False), ("on", "mixed", False),
    ("on", "task_and_alert", True), ("on", "two_alerts", False), ("on", "prefilled", False),
])
def test_first_tool_selection_preserves_user_choice_and_tool_arguments(service, mode, change, forced):
    client, send = service
    relay.app.state.first_query = mode
    send.side_effect = None
    send.return_value = httpx.Response(200, json={"choices": []})
    case = "INV-STREAM-" + "a" * 18 if change == "live" else "INV-" + "a" * 16
    name = "mcp__seclog_query_logs"
    tool = {"type": "function", "function": {"name": name, "parameters": {"type": "object"}}}
    messages = [{"role": "system", "content": "Return attack_type and evidence_log_ids"},
                {"role": "user", "content": json.dumps({"case_id": case, "time_start": "s", "time_end": "e"})}]
    data = {**REQUEST, "tools": [tool], "tool_choice": "auto", "messages": messages}
    if change == "ambiguous":
        data["tools"].append(tool)
    if change == "none":
        data["tool_choice"] = "none"
    if change == "explicit":
        data["tool_choice"] = {"type": "function", "function": {"name": "seclog_get_context"}}
    if change == "other":
        tool["function"]["name"] = "seclog_query_logs_write"
    if change == "prior_tool":
        messages.append({"role": "tool", "tool_call_id": "call", "content": "not found"})
    if change == "unrelated":
        messages[0]["content"] = "Summarize"
    if change == "no_window":
        messages[1]["content"] = case
    if change == "mixed":
        messages[1]["content"] += " INV-" + "c" * 16
    if change in ("task_and_alert", "two_alerts"):
        messages[0]["role"] = "user"
        if change == "two_alerts":
            messages[0]["content"] += " INV-" + "c" * 16
    if change == "prefilled":
        messages.append({"role": "assistant", "content": "partial"})
    assert client.post(relay.PATH, headers=AUTH, json=data).status_code == 200
    sent = json.loads(send.call_args.args[0].content)
    if forced:
        data["tool_choice"] = {"type": "function", "function": {"name": name}}
    assert sent == data and "response_format" not in sent


@pytest.mark.parametrize("limit,shape", [(4, "over_limit"), (100, "unreadable")])
def test_output_diagnostics_cannot_break_forwarding(service, caplog, monkeypatch, limit, shape):
    client, send = service
    caplog.set_level("INFO", logger="uvicorn.error")
    monkeypatch.setattr(relay, "OBSERVATION_LIMIT", limit)
    send.side_effect = None
    send.return_value = httpx.Response(200, headers={"content-type": "application/json"}, content=KEY.encode())
    request = dict(REQUEST, messages=[{"role": "user", "content": "INV-0123456789abcdef evidence_log_ids"}])
    assert client.post(relay.PATH, headers=AUTH, json=request).content == KEY.encode()
    assert shape in caplog.text and KEY not in caplog.text


@pytest.mark.parametrize("url", ["http://example.invalid/v1", "https://secret@host/v1",
                                  "https://example.invalid/v1?x=y", "https://example.invalid/v1/not-chat"])
def test_target_must_be_a_fixed_https_base(url):
    with pytest.raises(ValueError):
        relay._target(url)


class Parts(httpx.AsyncByteStream):
    def __init__(self, steps):
        self.steps = steps
        self.closed = False

    async def __aiter__(self):
        for step in self.steps:
            if step is None:
                await asyncio.sleep(2)
            elif isinstance(step, Exception):
                raise step
            else:
                yield step

    async def aclose(self):
        self.closed = True


@pytest.mark.parametrize(("steps", "status", "outcome"), [
    ([], 502, "empty"), ([None], 504, "first_byte_timeout"),
    ([httpx.ReadTimeout(KEY)], 504, "first_byte_timeout"),
    ([httpx.ReadError(KEY)], 502, "connection_error"),
    ([b"data: first\n\n", b"data: [DONE]\n\n"], 200, "complete"),
])
def test_relay_checks_first_chunk_and_only_logs_timing(service, monkeypatch, caplog, steps, status, outcome):
    client, send = service
    caplog.set_level("INFO", logger="uvicorn.error")
    monkeypatch.setattr(relay, "MODEL_WAIT_SECONDS", 0.25)
    stream = Parts(steps)
    send.side_effect = None
    send.return_value = httpx.Response(200, stream=stream, headers={"content-type": "text/event-stream"})
    r = client.post(relay.PATH, headers=AUTH, json={**REQUEST, "stream": True})
    assert r.status_code == status and stream.closed and send.call_count == 1
    if status == 200:
        assert r.content == b"".join(steps)
    metric, = [json.loads(m.message.removeprefix("MODEL_CALL ")) for m in caplog.records
               if m.message.startswith("MODEL_CALL ")]
    assert metric["status"] == status and metric["outcome"] == outcome and metric["headers_ms"] is not None
    assert (metric["first_byte_ms"] is not None) == (status == 200)
    assert metric["bytes"] == (len(r.content) if status == 200 else 0)
    assert KEY not in r.text and all(x not in caplog.text for x in [KEY, "hello", "data: first"])


def test_headers_share_a_single_deadline_with_the_first_chunk(service, monkeypatch, caplog):
    client, send = service
    caplog.set_level("INFO", logger="uvicorn.error")
    monkeypatch.setattr(relay, "MODEL_WAIT_SECONDS", 0.1)

    async def delayed(*args, **kwargs):
        await asyncio.sleep(2)
        pytest.fail("请求应提前结束")

    send.side_effect = delayed
    r = client.post(relay.PATH, headers=AUTH, json=REQUEST)
    assert r.status_code == 504 and "headers_timeout" in caplog.text
    assert send.call_count == 1 and KEY not in caplog.text


def test_body_failure_closes_response_and_does_not_report_success(service, caplog):
    client, send = service
    caplog.set_level("INFO", logger="uvicorn.error")
    stream = Parts([b"data: part\n\n", httpx.ReadTimeout(KEY)])
    send.side_effect = None
    send.return_value = httpx.Response(200, stream=stream, headers={"content-type": "text/event-stream"})
    with pytest.raises((RuntimeError, ExceptionGroup)):
        client.post(relay.PATH, headers=AUTH, json={**REQUEST, "stream": True})
    assert stream.closed and "body_timeout" in caplog.text and KEY not in caplog.text


def test_stream_heartbeats_cannot_extend_total_deadline(service, caplog, monkeypatch):
    client, send = service
    caplog.set_level("INFO", logger="uvicorn.error")
    monkeypatch.setattr(relay, "MODEL_TOTAL_SECONDS", 0.15)

    class Heartbeats(Parts):
        async def __aiter__(self):
            for _ in range(100):
                yield b": keepalive\n\n"
                await asyncio.sleep(0.02)

    stream = Heartbeats([])
    send.side_effect = None
    send.return_value = httpx.Response(200, stream=stream, headers={"content-type": "text/event-stream"})
    with pytest.raises(RuntimeError, match="exceeded deadline"):
        client.post(relay.PATH, headers=AUTH, json={**REQUEST, "stream": True})
    assert stream.closed and "body_deadline" in caplog.text and send.call_count == 1
