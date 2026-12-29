"""为只能访问 IPv4 的恒脑转发单个模型的对话请求。仅在 NAS 回环地址提供服务。"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import time
from collections import OrderedDict
from contextlib import asynccontextmanager
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlsplit

import httpx
from starlette.applications import Starlette
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse, StreamingResponse
from starlette.routing import Route

MAX_BODY = 4 * 1024 * 1024
PATH = "/model/v1/chat/completions"
# 一次调查会调用多次模型。为工具查询、输出核验和平台回传保留时间，不由中转重复提交请求。
MODEL_WAIT_SECONDS = 90
MODEL_TOTAL_SECONDS = 120
# 现场首查等待 240 秒。提前结束工具循环，为最终判断、证据核验和平台回传留出时间。
FINALIZE_AFTER_SECONDS = 180
SESSION_RETENTION_SECONDS = 600
MAX_TRACKED_CASES = 1024
# 只对冻结回放检查结构。限制每次请求的观察量，超过上限仍按原样转发。
OBSERVATION_LIMIT = 512 * 1024
# 与恒脑结构化节点的顺序一致。提示要求完整填写，观测仍允许节点可补齐的两个可选字段。
_OUTPUT_ORDER = (
    "case_id", "is_malicious", "attack_type", "risk_level", "attacker_ip",
    "victim_asset", "evidence_log_ids", "attack_chain_summary",
    "recommended_action", "requires_human_approval", "unknown_items",
)
_RESULT_FIELDS = set(_OUTPUT_ORDER) - {"attacker_ip", "unknown_items"}
_CASE = re.compile(r"(?<![A-Za-z0-9_-])INV-(?:STREAM-[0-9a-f]{18}|[0-9a-f]{16})(?![A-Za-z0-9_-])")
_LOG_TOOL = re.compile(r"(?:^|[.:_-])seclog_query_logs$")
_READ_TOOL = re.compile(r"(?:^|[.:_-])seclog_(query_logs|get_context|search_knowledge)$")
_HEALTH_TOOL = re.compile(r"(?:^|[.:_-])seclog_health$")
_FINAL_FORMAT = (
    "最后只输出一个完整 JSON 对象，直接以 { 开始、以 } 结束，不加代码块和额外说明。"
    f"按原类型依次写入以下键，每个键只写一次，最后一个键写完立即闭合对象。{'、'.join(_OUTPUT_ORDER)}。"
    "从本案查回的日志逐条复制完整 log_id，按阶段选取、去重，禁止补号。"
    "每个阶段须有对应的行为证据。知识卡、历史案例或错误响应码本身不能证明发生攻击。"
    "多阶段类型按从晚到早用 _After_ 连接。"
    "区分攻击尝试和待核实的影响。类型为 none 或 insufficient_evidence 时，恶意标志填 false，动作填 none。"
    "证据不足或建议封禁时，人工审批标志必须填布尔值 true，并说明待核实事项。"
    "摘要按从早到晚写事件和影响，待查项合并到最后一个字段，两项各限 200 字。"
)
_FINAL_NOTE = "\n完成必要取证再作答。需要补查时继续调用工具，避免重复相同查询。" + _FINAL_FORMAT
_STOP_NOTE = (
    "\n本次取证已结束。停止调用工具，立即按原约定返回一个 JSON 对象。仅使用本案已查回的记录。"
    "证据不足时用 insufficient_evidence，恶意标志填 false，建议 none，转人工核查，列出缺失证据。"
) + _FINAL_FORMAT
_log = logging.getLogger("uvicorn.error")


def _error(code, reason):
    return JSONResponse({"error": {"message": reason}}, status_code=code, headers={"Cache-Control": "no-store"})


class DuplicateKey(ValueError):
    """区分字段重复与其他 JSON 错误，不携带字段名和内容。"""


def _unique(items):
    record = dict(items)
    if len(record) != len(items):
        raise DuplicateKey("JSON 含重复字段")
    return record


def _target(base):
    url = urlsplit(base)
    if (url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None
            or url.path.rstrip("/") != "/v1" or url.query or url.fragment):
        raise ValueError("需配置固定的 HTTPS 模型地址，路径为 /v1")
    return base.rstrip("/") + "/chat/completions"


@asynccontextmanager
async def lifespan(app):
    # 只挂载高熵令牌的摘要。上游凭据由通过校验的请求提供，不从日志、URL 或其他请求头读取。
    digest = Path(os.environ["SECLOG_RELAY_DIGEST_FILE"]).read_text(encoding="ascii").strip()
    model = os.environ["SECLOG_RELAY_MODEL"].strip()
    if not re.fullmatch("[0-9a-f]{64}", digest) or not model:
        raise ValueError("缺少模型或密钥摘要")
    app.state.digest = digest
    app.state.model = model
    app.state.target = _target(os.environ["SECLOG_RELAY_ORIGIN"])
    app.state.thinking = os.getenv("SECLOG_RELAY_THINKING", "inherit")
    if app.state.thinking not in {"inherit", "disabled"}:
        raise ValueError("中转思考模式应为 inherit 或 disabled")
    app.state.final_note = os.getenv("SECLOG_RELAY_FINAL_NOTE", "on")
    app.state.first_query = os.getenv("SECLOG_RELAY_FIRST_QUERY", "on")
    app.state.case_binding = os.getenv("SECLOG_RELAY_CASE_BINDING", "on")
    app.state.tool_limit = int(os.getenv("SECLOG_RELAY_MAX_TOOL_ROUNDS", "16"))
    if app.state.tool_limit < 0:
        raise ValueError("工具轮数不能为负数")
    app.state.rounds = OrderedDict()
    if not {app.state.final_note, app.state.first_query, app.state.case_binding} <= {"off", "evaluation", "on"}:
        raise ValueError("取证与结果提示模式应为 off、evaluation 或 on")
    async with httpx.AsyncClient(timeout=httpx.Timeout(MODEL_WAIT_SECONDS, connect=10), trust_env=False, follow_redirects=False) as client:
        app.state.client = client
        yield


def _report(started, stats, status, outcome):
    # 只输出计时、字节数和固定枚举。错误响应、异常正文、模型输入与身份信息不进入诊断日志。
    elapsed = round((time.monotonic() - started) * 1000)
    _log.info("MODEL_CALL %s", json.dumps({
        **stats, "status": status, "outcome": outcome, "ms": elapsed,
    }))
    return elapsed


def _evaluation_tag(payload):
    """与查询工具沿用同一案件摘要。现场调查、无编号和多案请求不观察正文。"""
    if b"INV-STREAM-" in payload or b"evidence_log_ids" not in payload:
        return None
    found = re.finditer(rb"(?<![A-Za-z0-9_-])INV-[0-9a-f]{16}(?![A-Za-z0-9_-])", payload)
    first = next(found, None)
    if first and all(m[0] == first[0] for m in found):
        return hashlib.sha256(first[0]).hexdigest()[:16]
    return None


def _text_parts(message):
    """兼容字符串与 OpenAI 文本分段，忽略图片、工具参数和其他非文本项。"""
    content = message.get("content")
    if isinstance(content, str):
        yield message, "content"
    elif isinstance(content, list):
        for part in content:
            if isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str):
                yield part, "text"


def _contract(messages, mode):
    """只识别单案 SecLog 任务。工具返回内容不参与识别。"""
    # 恒脑也会把任务说明与告警放在同一条用户消息，仅读取首轮已存在的任务字段。
    parts = []
    for message in messages:
        if message.get("role") not in ("system", "user", "developer"):
            break
        parts.extend(_text_parts(message))
    prompt = "\n".join(obj[key] for obj, key in parts)
    if "attack_type" not in prompt:
        return [], "other_contract"
    if "evidence_log_ids" not in prompt:
        return [], "no_schema"
    case_ids = set(_CASE.findall(prompt))
    if len(case_ids) != 1 or (mode == "evaluation" and next(iter(case_ids)).startswith("INV-STREAM-")):
        return [], "other_scope"
    return parts, None


def _bind_read_tools(data, mode):
    """单案调查沿用输入中的唯一编号。只约束已有的只读工具定义，不修改工具调用记录和模型回执。"""
    messages = data["messages"]
    tools = data.get("tools")
    if (mode == "off" or not isinstance(tools, list) or not all(isinstance(m, dict) for m in messages)
            or not any(m.get("role") == "user" for m in messages)
            or messages[-1].get("role") not in {"user", "tool"}
            or data.get("tool_choice") not in (None, "auto") or data.get("function_call") is not None):
        return 0
    parts, skip = _contract(messages, mode)
    if skip:
        return 0
    prompt = "\n".join(obj[key] for obj, key in parts)
    if not all(key in prompt for key in ("case_id", "time_start", "time_end")):
        return 0
    case = _CASE.search(prompt)[0]
    bound = 0
    for tool in tools:
        if not isinstance(tool, dict) or tool.get("type") != "function":
            continue
        fn = tool.get("function")
        if not isinstance(fn, dict) or not _READ_TOOL.search(str(fn.get("name") or "")):
            continue
        schema = fn.get("parameters")
        if not isinstance(schema, dict) or not isinstance(schema.get("properties"), dict):
            continue
        prop = schema["properties"].get("case_id")
        required = schema.get("required", [])
        if (not isinstance(prop, dict) or not isinstance(required, list)
                or not set(prop) <= {"type", "anyOf", "description", "title", "default"}
                or prop.get("default") not in (None, case)):
            continue
        # 兼容可空字符串定义。调用方已有枚举、格式或其他约束时保留原样。
        options = prop.get("anyOf")
        if options is None:
            if prop.get("type") != "string":
                continue
        elif ("type" in prop or not isinstance(options, list) or {"type": "string"} not in options
              or any(option not in ({"type": "string"}, {"type": "null"}) for option in options)):
            continue
        schema["properties"]["case_id"] = {
            "type": "string", "enum": [case], "description": "本案唯一 case_id，逐字沿用，最终结果也使用同一编号。",
        }
        if "case_id" not in required:
            schema["required"] = [*required, "case_id"]
        bound += 1
    return bound


def _first_query(data, mode):
    """仅首轮选用客户端已声明的只读查询工具，参数仍由模型按告警和工具定义生成。"""
    tools, messages = data.get("tools"), data["messages"]
    if mode == "off" or not all(isinstance(m, dict) for m in messages):
        return None
    if any(m.get("role") not in ("user", "system", "developer") for m in messages):
        return None if messages[-1].get("role") == "tool" else "prefilled"
    if not isinstance(tools, list) or not tools:
        return None
    if data.get("tool_choice") not in (None, "auto") or data.get("function_call") is not None:
        return "explicit_choice"
    # 自规划节点可将任务说明和告警拆成多条 user 消息。只要没有历史工具轮次且只指向一个案件，
    # 就按一次调查处理；多案与调用方已经明确指定工具的请求均保持原样。
    if not any(m.get("role") == "user" for m in messages):
        return "system_only"
    parts, skip = _contract(messages, mode)
    if skip:
        return skip
    prompt = "\n".join(o[f] for o, f in parts)
    if not all(k in prompt for k in ("case_id", "time_start", "time_end")):
        return "no_window"
    names = [tool["function"].get("name") for tool in tools if isinstance(tool, dict)
             and tool.get("type") == "function" and isinstance(tool.get("function"), dict)]
    queries = [n for n in names if isinstance(n, str) and _LOG_TOOL.search(n)]
    if len(queries) != 1:
        return "query_count"
    data["tool_choice"] = {"type": "function", "function": {"name": queries[0]}}
    return "first_query"


def _guide_after_logs(data, mode):
    """仅在调查已收到日志后追加输出要求，保留工具选择、查询结果及原有输出协议。"""
    messages = data["messages"]
    if mode == "off" or not all(isinstance(m, dict) for m in messages):
        return "off"
    if messages[-1].get("role") != "tool":
        return "no_tool"
    parts, skip = _contract(messages, mode)
    if skip:
        return skip
    # 首次取证和仅返回知识卡的请求都不改变，避免将卡片中的示例当成本案证据。
    calls = {call["id"] for m in messages if m.get("role") == "assistant" and isinstance(m.get("tool_calls"), list)
             for call in m["tool_calls"] if isinstance(call, dict) and isinstance(call.get("id"), str)
             and call["id"] and isinstance(call.get("function"), dict)
             and _LOG_TOOL.search(str(call["function"].get("name") or ""))}
    if not calls:
        return "no_query"
    if not any(m.get("role") == "tool" and isinstance(m.get("tool_call_id"), str)
               and m["tool_call_id"] in calls and re.search(r"LOG-[0-9]{8}-[0-9]{4}(?![0-9])", obj[key])
               for m in messages for obj, key in _text_parts(m)):
        return "no_logs"
    # 将提示放在输出契约所在的文本片段，不把它拼进作为参数传递的告警 JSON。
    obj, key = next((o, k) for o, k in parts if "attack_type" in o[k])
    if obj[key].lstrip().startswith(("{", "[")):
        return "structured_input"
    if not obj[key].endswith(_FINAL_NOTE):
        obj[key] += _FINAL_NOTE
    return "applied"


def _read_names(tools):
    """仅为纯只读调查识别完整工具名，保留平台添加的前缀。"""
    if not 1 <= len(tools) <= 3:
        return ()
    names = []
    for tool in tools:
        if not isinstance(tool, dict) or tool.get("type") != "function":
            return ()
        fn = tool.get("function")
        name = fn.get("name") if isinstance(fn, dict) else None
        if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", name)
                or not _READ_TOOL.search(name) or name in names):
            return ()
        names.append(name)
    return tuple(sorted(names))


def _investigation_tools(tools, bound):
    """识别恒脑调查节点完整的只读工具集。平台还会附带健康检查和与本案无关的通用工具。"""
    if bound != 3 or len(tools) < 4:
        return None, tools
    names, readers = set(), {}
    health = 0
    for tool in tools:
        if not isinstance(tool, dict) or tool.get("type") != "function":
            return None, tools
        fn = tool.get("function")
        name = fn.get("name") if isinstance(fn, dict) else None
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", name) or name in names:
            return None, tools
        names.add(name)
        if match := _READ_TOOL.search(name):
            if match[1] in readers:
                return None, tools
            readers[match[1]] = tool
        elif _HEALTH_TOOL.search(name):
            health += 1
    if health != 1 or len(readers) != 3:
        return None, tools
    # 只保留工具清单摘要用于跨轮比对。顺序变化不影响可用工具，名称改变后不再沿用首轮约束。
    signature = hashlib.sha256("\n".join(sorted(names)).encode()).digest()
    return signature, list(readers.values())


def _unknown_rounds(messages, names):
    """倒查至多两轮完整回执。并行调用只要有一个已声明的工具，就允许继续取证。"""
    end = len(messages)
    seen = set()
    for count in range(2):
        start = end
        while start and messages[start - 1].get("role") == "tool":
            start -= 1
        if not start or start == end or messages[start - 1].get("role") != "assistant":
            return count
        calls = messages[start - 1].get("tool_calls")
        if not isinstance(calls, list) or len(calls) != end - start:
            return count
        pending = set()
        for call in calls:
            if not isinstance(call, dict) or call.get("type") != "function":
                return count
            key, fn = call.get("id"), call.get("function")
            name = fn.get("name") if isinstance(fn, dict) else None
            if (not isinstance(key, str) or not key or key in seen
                    or not isinstance(name, str) or not name.strip() or name in names):
                return count
            pending.add(key)
            seen.add(key)
        for result in messages[start:end]:
            key = result.get("tool_call_id")
            if not isinstance(key, str) or key not in pending:
                return count
            pending.remove(key)
        end = start - 1
    return 2


class _Investigation(NamedTuple):
    started: float
    updated: float
    completed: int
    closed: bool
    names: tuple[str, ...]
    catalog: bytes | None


def _finish_investigation(data, state, guidance, now, *, bound=0):
    """只限制本服务发起的单案自动取证。平台裁剪历史时，仍按同一调查的请求数计时。"""
    if not state.tool_limit or guidance not in {"first_query", "applied", "no_logs", "no_query", "structured_input"}:
        return None
    messages = data["messages"]
    if (data.get("function_call") is not None or not isinstance(data.get("tools"), list)
            or not data["tools"] or (guidance != "first_query" and data.get("tool_choice") not in (None, "auto"))):
        return None
    parts, skip = _contract(messages, "on")
    if skip:
        return None
    prompt = "\n".join(obj[key] for obj, key in parts)
    if not all(k in prompt for k in ("case_id", "time_start", "time_end")):
        return None
    case = _CASE.search(prompt)[0]
    key = hashlib.sha256(case.encode()).digest()
    cases = state.rounds
    # 不持有消息、工具结果或明文编号。读取与更新之间不让出事件循环。
    while cases and now - next(iter(cases.values())).updated >= SESSION_RETENTION_SECONDS:
        cases.popitem(last=False)
    # 仅本中转主动发起首查、三个取证工具都已绑定同一案号时收窄选择。
    # 显式工具选择、非调查请求、未跟踪的历史对话都沿用调用方声明。
    first = guidance == "first_query"
    if not first and key not in cases:
        return None
    signature, readers = _investigation_tools(data["tools"], bound)
    if signature and (first or signature == cases[key].catalog):
        if not case.startswith("INV-STREAM-"):
            _log.info("MODEL_SCOPE %s", json.dumps({
                "case": key.hex()[:16], "offered": len(data["tools"]), "selected": len(readers),
            }))
        data["tools"] = readers
    else:
        signature = None
    if first:
        cases.pop(key, None)
        if len(cases) >= MAX_TRACKED_CASES:
            cases.popitem(last=False)
        cases[key] = _Investigation(now, now, 0, False, _read_names(data["tools"]), signature)
        return None
    # 只跟踪已经由本服务选择首查的任务。并行返回多条工具结果也只算一轮。
    history = sum(m.get("role") == "tool" and messages[i - 1].get("role") == "assistant"
                  for i, m in enumerate(messages) if i)
    start, _, completed, closed, names, previous = cases.pop(key)
    count = max(completed + 1, history)
    # 工具清单发生变化时无法断定旧调用无效。仅依据平台回传的调用结构，不解析日志里的报错文字。
    if previous != signature or (names and names != _read_names(data["tools"])):
        names = ()
    unknown = _unknown_rounds(messages, names) if names and guidance == "applied" else 0
    reason = None
    if count >= state.tool_limit:
        reason = "round_limit"
    elif now - start >= FINALIZE_AFTER_SECONDS:
        reason = "time_limit"
    elif unknown == 2:
        reason = "unknown_tool_limit"
    cases[key] = _Investigation(start, now, count, closed or bool(reason), names, signature)
    if closed:
        return "exhausted"
    if not reason:
        if unknown:
            obj, field = next((o, k) for o, k in parts if "attack_type" in o[k])
            obj[field] += "\n上一轮工具名无效。如需补查，请逐字选用以下完整名称之一：" + "、".join(names) + "。"
            return "tool_retry"
        return None
    # 工具轮次用尽后仅允许一次正常作答。历史消息原样保留，不补造模型回执。
    data["tool_choice"] = "none"
    data.setdefault("response_format", {"type": "json_object"})
    obj, field = next((o, k) for o, k in parts if "attack_type" in o[k])
    if not obj[field].lstrip().startswith(("{", "[")):
        obj[field] = obj[field].removesuffix(_FINAL_NOTE) + _STOP_NOTE
    return reason


def _decode_result(text):
    """对齐私有画布 node2 的 _decode_output。仅检查，不改写转发内容或补造证据。"""
    text = text.strip()
    bare = text.startswith("{")
    fence = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", text, re.IGNORECASE | re.DOTALL)
    if fence:
        text = fence[1].strip()
    if not text.startswith(('"', '[', '{')) and "{" in text:
        text = text[text.index("{"):]
    decoder = json.JSONDecoder(object_pairs_hook=_unique)
    try:
        value, end = decoder.raw_decode(text)
    except json.JSONDecodeError:
        # 只忽略引号外的末尾逗号，字符串内部原样保留。
        fixed = re.sub(r'"(?:[^"\\]|\\.)*"|,(?=\s*[\]}])',
                       lambda m: "" if m[0] == "," else m[0], text)
        if fixed == text:
            raise
        text = fixed
        value, end = decoder.raw_decode(text)
    if any(c in text[end:] for c in "{}[]"):
        return "multiple", None
    wrapped = not bare or end != len(text)
    if isinstance(value, dict) and set(value) in ({"result_key"}, {"results"}):
        value = next(iter(value.values()))
        wrapped = True
    if isinstance(value, str):
        value = decoder.decode(value)
        wrapped = True
    return "wrapped" if wrapped else "object", value


def _case_status(value, tag):
    """只输出比对状态。编号本身和错误值均不进入遥测。"""
    if not isinstance(value, str) or not value:
        return "missing"
    if not _CASE.fullmatch(value):
        return "malformed"
    return "matched" if hashlib.sha256(value.encode()).hexdigest()[:16] == tag else "different"


def _result_shape(text, tag=None):
    """只记录结构类别、缺失的标准字段及引用数。重复字段必须先于普通字典解码识别。"""
    if not text.strip():
        return {"shape": "empty"}
    try:
        shape, value = _decode_result(text)
    except json.JSONDecodeError:
        return {"shape": "invalid_json" if "{" in text else "plain_text"}
    except DuplicateKey:
        return {"shape": "duplicate_key"}
    if shape == "multiple":
        return {"shape": shape}
    if not isinstance(value, dict):
        return {"shape": "not_object"}
    missing = _RESULT_FIELDS.difference(value)
    if missing:
        if missing == {"attack_chain_summary"} and value.get("evidence_log_ids"):
            return {"shape": "summary_from_evidence"}
        return {"shape": "missing_fields", "missing": sorted(missing)}
    refs = value["evidence_log_ids"]
    stats = {"shape": shape, "citations": len(refs) if isinstance(refs, list) else -1}
    if tag:
        stats["verdict_case"] = _case_status(value.get("case_id"), tag)
    return stats


def _query_cases(calls, tag):
    """按流内工具序号拼接分片，只保留各次日志查询的编号比对状态。"""
    states = []
    for names, args in calls.values():
        if not _LOG_TOOL.search("".join(names)):
            continue
        try:
            values = json.loads("".join(args), object_pairs_hook=_unique)
        except (ValueError, RecursionError):
            states.append("invalid")
            continue
        states.append(_case_status(values.get("case_id"), tag) if isinstance(values, dict) else "invalid")
    return states


def _output_stats(raw, media, tag=None):
    """转发完毕后检查冻结回放。只记录结构和编号匹配状态，不记原文、参数或推理内容。"""
    events = [raw] if media == "application/json" else [
        line[5:].strip() for line in raw.splitlines() if line.startswith(b"data:")
    ]
    parts = []
    calls = {}
    finish, tool, done = "unknown", False, False
    for event in events:
        if event == b"[DONE]":
            done = True
            break
        if not event:
            continue
        for choice in json.loads(event).get("choices", []):
            if choice.get("index", 0) != 0:
                continue
            delta = choice.get("delta") or choice.get("message") or {}
            tool |= bool(delta.get("tool_calls") or delta.get("function_call"))
            if tag and isinstance(delta.get("tool_calls"), list):
                for i, call in enumerate(delta["tool_calls"]):
                    if not isinstance(call, dict) or not isinstance(call.get("function"), dict):
                        continue
                    index = call.get("index", i)
                    if type(index) is not int or not 0 <= index < 64:
                        continue
                    names, args = calls.setdefault(index, ([], []))
                    for key, dest in (("name", names), ("arguments", args)):
                        part = call["function"].get(key)
                        if isinstance(part, str):
                            dest.append(part)
            if isinstance(delta.get("content"), str):
                parts.append(delta["content"])
            reason = choice.get("finish_reason")
            if reason in ("stop", "tool_calls", "function_call", "length", "content_filter"):
                finish = reason
    text = "".join(parts)
    stats = {"finish": finish, "done": done, "tool": tool, "characters": len(text), **_result_shape(text, tag)}
    if calls:
        stats["tool_kinds"] = [
            match[1] if (match := _READ_TOOL.search("".join(names))) else "other" for names, _ in calls.values()
        ]
    if states := _query_cases(calls, tag):
        stats["query_cases"] = states
    return stats


class Completion(StreamingResponse):
    """客户端提前断开或上游中断时，均归还上游连接。"""

    def __init__(self, upstream, media, first, chunks, started, stats, tag=None, guidance=None, bound=0):
        self.upstream = upstream
        self.started = started
        self.stats = stats
        self.tag = tag
        self.guidance = guidance
        self.bound = bound
        self.sample = bytearray() if tag else None
        self.outcome = "disconnected"
        super().__init__(self._chunks(first, chunks), media_type=media, headers={"Cache-Control": "no-store"})

    def _count(self, part):
        self.stats["bytes"] += len(part)
        if self.sample is not None:
            if self.stats["bytes"] > OBSERVATION_LIMIT:
                self.sample = None
            else:
                self.sample.extend(part)

    async def _chunks(self, first, chunks):
        self._count(first)
        yield first
        try:
            async for part in chunks:
                self._count(part)
                yield part
            self.outcome = "complete"
        except httpx.HTTPError as exc:
            # HTTP 状态已发出，保留断流事实，不能把半截工具调用包装成完整回答。
            self.outcome = "body_timeout" if isinstance(exc, httpx.TimeoutException) else "body_error"
            raise RuntimeError("Upstream stream interrupted") from None

    async def __call__(self, scope, receive, send):
        try:
            # 按整次模型调用计时。上游定期发心跳时，单次读取超时不会触发。
            left = self.started + MODEL_TOTAL_SECONDS - time.monotonic()
            async with asyncio.timeout(max(0, left)):
                await super().__call__(scope, receive, send)
        except TimeoutError:
            self.outcome = "body_deadline"
            raise RuntimeError("Upstream response exceeded deadline") from None
        finally:
            await self.upstream.aclose()
            elapsed = _report(self.started, self.stats, 200, self.outcome)
            if self.tag and self.outcome == "complete":
                try:
                    info = (_output_stats(self.sample, self.media_type, self.tag) if self.sample is not None
                            else {"shape": "over_limit"})
                except (AttributeError, TypeError, ValueError, RecursionError):
                    info = {"shape": "unreadable"}
                if self.guidance not in (None, "off", "no_tool"):
                    info["guidance"] = self.guidance
                if self.bound:
                    info["bound_tools"] = self.bound
                # 并发调查不能依赖相邻日志行配对。只在冻结回放摘要中关联本次请求的两段计时。
                _log.info("MODEL_OUTPUT %s", json.dumps({
                    "case": self.tag, "request_ms": elapsed, "first_byte_ms": self.stats["first_byte_ms"], **info,
                }))
            self.sample = None


async def chat(request: Request):
    state = request.app.state
    credentials = request.headers.getlist("authorization")
    auth = credentials[0] if len(credentials) == 1 else ""
    scheme, _, key = auth.partition(" ")
    if (scheme.lower() != "bearer" or not key or not key.isascii()
            or not hmac.compare_digest(hashlib.sha256(key.encode()).hexdigest(), state.digest)):
        return _error(401, "Unauthorized")
    if request.url.query or request.headers.get("content-type", "").partition(";")[0].strip().lower() != "application/json":
        return _error(400, "Expected JSON body without query parameters")
    body = bytearray()
    try:
        async for chunk in request.stream():
            if len(body) + len(chunk) > MAX_BODY:
                return _error(413, "Request too large")
            body.extend(chunk)
        data = json.loads(body.decode("utf-8"), object_pairs_hook=_unique)
        if not isinstance(data, dict) or not isinstance(data.get("messages"), list) or not data["messages"]:
            return _error(400, "Missing messages")
        if data.get("model") != state.model:
            return _error(403, "Model not allowed")
        bound = _bind_read_tools(data, state.case_binding)
        guidance = _first_query(data, state.first_query) or _guide_after_logs(data, state.final_note)
        decision = _finish_investigation(data, state, guidance, time.monotonic(), bound=bound)
        if decision == "exhausted":
            _log.warning("MODEL_LIMIT exhausted")
            return _error(422, "Investigation tool budget exhausted")
        if decision:
            if decision == "tool_retry":
                _log.info("MODEL_RETRY tool_retry")
            else:
                _log.info("MODEL_LIMIT %s", decision)
            guidance = decision
        # 仅在配置为普通模式时显式关闭上游默认思考，保留工具定义和完整消息。
        if state.thinking == "disabled":
            data["thinking"] = {"type": "disabled"}
            data.pop("reasoning_effort", None)
        # 重新编码校验后的对象，禁止重复 model 键造成前后端解析结果不一致。
        payload = json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    except (ClientDisconnect, ValueError, RecursionError):
        return _error(400, "Invalid JSON")

    # 明确构造新请求，不继承客户端 Host、Cookie、代理地址或重定向目标。
    upstream = httpx.Request("POST", state.target, content=payload, headers={
        "Authorization": "Bearer " + key, "Content-Type": "application/json",
        "Accept": "text/event-stream" if data.get("stream") else "application/json",
    })
    return await _forward(state.client, upstream, bool(data.get("stream")), guidance, bound)


async def _forward(client, upstream, stream, guidance=None, bound=0):
    started = time.monotonic()
    stats = {"stream": stream, "headers_ms": None, "first_byte_ms": None, "bytes": 0}
    response = None
    handed_off = False
    try:
        # 先读到首段内容再向平台返回 200。响应头与首段正文共用截止时间，避免分别耗尽两次预算。
        async with asyncio.timeout(MODEL_WAIT_SECONDS):
            response = await client.send(upstream, stream=True, follow_redirects=False)
            stats["headers_ms"] = round((time.monotonic() - started) * 1000)
            media = response.headers.get("content-type", "").partition(";")[0].strip().lower()
            if response.status_code != 200 or media not in {"application/json", "text/event-stream"}:
                code = response.status_code if 400 <= response.status_code < 600 else 502
                _report(started, stats, code, "rejected")
                return _error(code, "Insufficient Balance" if code == 402 else "Upstream request failed")
            chunks = response.aiter_bytes()
            first = await anext(chunks, None)
            if not first:
                _report(started, stats, 502, "empty")
                return _error(502, "Empty upstream response")
            stats["first_byte_ms"] = round((time.monotonic() - started) * 1000)
        tag = _evaluation_tag(upstream.content)
        reply = Completion(response, media, first, chunks, started, stats, tag, guidance, bound)
        handed_off = True
        return reply
    except (TimeoutError, httpx.TimeoutException):
        _report(started, stats, 504, "headers_timeout" if response is None else "first_byte_timeout")
        return _error(504, "Upstream timeout")
    except httpx.HTTPError:
        _report(started, stats, 502, "connection_error")
        return _error(502, "Upstream connection failed")
    finally:
        if response is not None and not handed_off:
            await response.aclose()


app = Starlette(routes=[Route(PATH, chat, methods=["POST"])], lifespan=lifespan)
app.router.redirect_slashes = False
