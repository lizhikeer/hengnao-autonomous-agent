"""隔离 HTTP 靶机入口策略。路由明确限定用途，命中时只拒绝当前请求。"""

from __future__ import annotations

import re
from urllib.parse import parse_qs, unquote, unquote_plus

from src.web_signals import (
    PHP_OR_JSP_PAYLOAD,
    SQLI_PATTERN,
    TRAVERSAL_PATTERN,
    XSS_PATTERN,
    protected_config_path,
)

MAX_BODY = 1024 * 1024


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
        return None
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
    return None
