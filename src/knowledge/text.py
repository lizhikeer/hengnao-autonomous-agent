"""检索文本组织：恢复完整规则所需定位，并统一中文分词、术语别名及 MATCH 转义。"""

from __future__ import annotations

import json
import re
import unicodedata
from functools import lru_cache
from typing import Any

import jieba

# 可在这里扩展本站术语；索引 profile 中的 lex 版本应随分词规则一起升级。
ALIASES = {
    "sqli": ("sql injection", "sql注入", "sql 注入"),
    "xss": ("跨站脚本",),
    "brute_force": ("brute force", "密码爆破", "暴力破解"),
    "path_traversal": ("路径遍历", "目录遍历"),
    "webshell": ("恶意上传", "网页后门"),
}


@lru_cache(maxsize=1)
def _tokenizer() -> jieba.Tokenizer:
    tokenizer = jieba.Tokenizer()
    for words in ALIASES.values():
        for word in words:
            tokenizer.add_word(word)
    return tokenizer


def terms(text: str) -> list[str]:
    """同样的入库/查询分词逻辑；编号原值以短语保留，不丢掉中间的连接符。"""
    normalized = unicodedata.normalize("NFC", text).casefold()
    words = [word.strip() for word in _tokenizer().cut(normalized) if re.search(r"\w", word)]
    words.extend(re.findall(r"[a-z0-9]+(?:[-_./:][a-z0-9]+)+", normalized))
    for canonical, aliases in ALIASES.items():
        if canonical in normalized or any(alias in normalized for alias in aliases):
            words.extend((canonical, *aliases))
    return list(dict.fromkeys(words))


def match_query(text: str) -> str:
    """仅从词项构造 OR 表达式，用户引号和运算符只能作为文字参与匹配。"""
    return " OR ".join('"' + term.replace('"', '""') + '"' for term in terms(text)[:64])


def expand_query(text: str, *, category: str | None = None) -> str:
    """把调查人员的网络现象描述映射到索引术语，保留原问题及不确定性。"""
    lowered = text.lower()
    # 查询扩展只帮助检索，不写入调查证据。先区分多个来源与同源多个账号，再考虑成功登录。
    if category in (None, "", "Brute_Force") and any(
        word in text for word in ("登录", "登入", "认证", "失败", "口令", "密码")
    ):
        accounts = any(word in text for word in ("账号", "账户", "用户名", "登录名"))
        distributed = re.search(
            r"(?:多[个处]?|不同|多个不同|很多|大量)(?:来源|地址|源地址|ip)", lowered
        )
        if (
            accounts
            and distributed
            and any(
                word in text for word in ("同一批", "相同", "同一组", "分别", "每个来源", "分散")
            )
        ):
            return text + " 口令喷洒 分布式爆破 多来源 账户维度聚合 低频"
        if (
            accounts
            and any(word in text for word in ("同一来源", "同一地址", "同源", "同一个地址"))
            and re.search(r"(?:多个|多名|不同|大量)(?:账号|账户|用户名|登录名)", text)
            and "失败" in text
            and "成功" in text
        ):
            return text + " 多账号登录失败 异常成功登录 凭据复用 账户撞库"
    if (
        category in (None, "", "SQL_Injection")
        and any(word in text for word in ("参数", "表单", "请求体", "请求正文"))
        and ("数据库语句" in text or "sql语句" in lowered.replace(" ", ""))
    ):
        if not any(word in text for word in ("耗时", "时间盲注", "延迟", "响应时间")):
            return text + " SQL 注入 SQLi 异常请求 数据库审计"
    if category in (None, "", "C2_Exfiltration") and ("dns" in lowered or "txt" in lowered):
        if any(word in text for word in ("长标签", "长子域", "不同子域", "子域变化")):
            return text + " DNS 隧道 TXT 唯一子域数 变化的长子域"
    if category == "Brute_Force":
        if any(word in text for word in ("成功", "本人", "接管", "失陷")):
            return text + " 账户接管 有效账户 成功认证 会话行为"
        if any(word in text for word in ("低频", "零散", "多小时", "间隔", "阈值")):
            return text + " 低频口令猜测 长窗口 SSH 认证失败 聚合 多账号"
    if category == "SQL_Injection" and any(
        word in text for word in ("耗时", "延迟", "时间盲注", "响应时间")
    ):
        return text + " 时间盲注 请求耗时 数据库审计 响应延迟基线"
    periodic = any(word in text for word in ("定期", "周期", "等间隔", "固定间隔"))
    outbound = any(word in text for word in ("外部", "外连", "出站", "外联", "公网"))
    if periodic and outbound:
        return text + " 周期外连 Zeek 信标 Beacon"
    if periodic and any(word in text for word in ("联系", "通信", "连接", "联络")):
        return text + " 周期通信 Zeek 连接间隔 信标"
    # 多个页面不存在是扫描排查线索。单次失效链接或登录失败不扩展为目录枚举。
    if category in (None, "", "Scan"):
        missing_page = any(
            word in text
            for word in (
                "不存在的页面",
                "不存在的路径",
                "页面不存在",
                "路径不存在",
                "找不到页面",
                "无效页面",
                "404",
            )
        )
        if missing_page and any(word in text for word in ("很多", "多个", "不同", "大量", "多条")):
            return text + " 404 同源访问 不同路径 目录扫描 目录枚举 正常访问 限速"
    return text


def sections(card: dict[str, Any]) -> list[tuple[str, str]]:
    """每条规则包含标题与调查目标；定位标识用于命中后恢复未截断的原文。"""
    header = card["title"] + "\n" + card.get("investigation_goal", "")
    result = []
    for rule in card.get("analysis_rules", []):
        result.append(
            (
                "analysis_rules." + rule["rule_id"],
                header + "\n" + json.dumps(rule, ensure_ascii=False),
            )
        )
    if not result:
        body = "\n".join(card["key_indicators"] + card["investigation_steps"])
        result.append(("investigation_steps", header + "\n" + body))
    if card["card_type"] == "verified_error_revision":
        details = card.get("case_details", {})
        result.append(
            (
                "error_revision",
                header
                + "\n"
                + card["error_revision_note"]
                + "\n"
                + "\n".join(details.get("corrected_steps", [])),
            )
        )
    return result
