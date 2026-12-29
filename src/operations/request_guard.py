"""隔离 HTTP 靶机入口策略。路由明确限定用途，命中时只拒绝当前请求。"""

from __future__ import annotations

import re
from urllib.parse import parse_qs, parse_qsl, unquote, unquote_plus

from src.web_signals import (
    PHP_OR_JSP_PAYLOAD,
    SQLI_PATTERN,
    STRUCTURES,
    TRAVERSAL_PATTERN,
    XSS_PATTERN,
    _delay_attempt,
    _image_declaration,
    _submitted_file,
    protected_config_path,
)

MAX_BODY = 1024 * 1024


def _parameter_rule(raw):
    """按字段匹配已确认的攻击结构。不能把多个普通字段拼成一个攻击表达式。"""
    if not raw or "=" not in raw:
        return None
    try:
        fields = parse_qsl(raw, keep_blank_values=True, max_num_fields=64)
    except ValueError:
        return "format"
    if _delay_attempt(raw):
        return "query"
    for key, value in fields:
        if not key or not value:
            continue
        if STRUCTURES["SQL 语句结构"].search(value):
            return "query"
        if STRUCTURES["浏览器脚本或事件属性"].search(value):
            return "script"
        if STRUCTURES["上级目录或系统文件引用"].search(value):
            return "path"
    return None


def _structured_rule(method, query, headers, body):
    """通用接口只核对明确的参数结构和脚本文件伪装。弱关键词留给日志巡检。"""
    if rule := _parameter_rule(query):
        return rule
    if not body or method not in {"POST", "PUT", "PATCH"}:
        return None
    mime = headers.get("content-type", "").partition(";")[0].strip().lower()
    if mime == "multipart/form-data":
        # 仅检查文本文件头，不解析或保存文件内容。
        text = body[:65536].decode("latin-1")
        if _image_declaration(text) and _submitted_file("guard", text):
            return "upload"
    if mime == "application/x-www-form-urlencoded":
        try:
            return _parameter_rule(body.decode("utf-8"))
        except UnicodeError:
            return "format"
    return None


def check(method, target, headers, body):
    """返回命中的规则编号。上传演示入口只接收 UTF-8 文本，不写盘、不执行。"""
    if len(body) > MAX_BODY:
        return "size"
    path, _, query = target.partition("?")
    path = unquote(path).lower()
    if TRAVERSAL_PATTERN.search(path) or "\x00" in path or protected_config_path(path):
        return "path"
    # 上传区只提供静态文件。即使外部写入了脚本，也不允许经 Web 入口访问。
    if re.search(r"/uploads?/.*\.(?:php\d*|phtml|aspx?|jspx?|cgi|sh)(?:$|[;/])", path):
        return "upload"
    if path not in {"/search", "/comment", "/download", "/upload"}:
        return _structured_rule(method, query, headers, body)
    try:
        text = body.decode("utf-8")
        values = parse_qs(query, keep_blank_values=True, max_num_fields=64)
    except (ValueError, UnicodeError):
        return "format"
    if path == "/download":
        names = values.get("name", [])
        if len(names) != 1 or not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}\.(?:txt|pdf)", names[0]):
            return "path"
    if path == "/upload" and method not in {"GET", "HEAD"}:
        mime = headers.get("content-type", "").partition(";")[0].strip().lower()
        if (
            method != "POST" or mime != "text/plain" or not body or "\x00" in text
            or PHP_OR_JSP_PAYLOAD.search(text)
        ):
            return "upload"
    data = unquote_plus(query) + "\n" + unquote_plus(text)
    if path == "/search" and SQLI_PATTERN.search(data):
        return "query"
    if path == "/comment" and XSS_PATTERN.search(data):
        return "script"
    return _structured_rule(method, query, headers, body)
