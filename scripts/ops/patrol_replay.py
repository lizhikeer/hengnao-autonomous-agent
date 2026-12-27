"""在恒脑只读回放十组开发日志。输入只取日志索引，评分端单独读取标准答案。"""

from __future__ import annotations

import json
import threading
import time
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from scripts import ingest_clickhouse as ch
from scripts.ops import realtime_watch_trigger as watch
from scripts.ops.patrol_hengnao import EXCHANGE, write

TRACES = tuple(f"CHAIN-CASE-{i:02}" for i in range(1, 11))
BASE_REQUEST = "该资产出现连续活动。请跨日志源核查来源、授权和实际影响，区分入站请求与出站连接。"
REQUEST_SUFFIXES = {
    "baseline": "",
    "brief_report": (
        "按原要求完整取证、核对授权并逐条填写 evidence_log_ids。"
        "报告中 attack_chain_summary 用两句概括来源、行为顺序和可证实的影响，约 120 字。"
        "unknown_items 用约 160 字列出待核事项和核查记录，保留关键工具、日志来源、结果、卡号与失败项。"
        "日志编号集中写在证据数组里，正文省去重复的参数、编号和逐条日志复述。"
    ),
    "policy": (
        "先查给定来源和绝对时间窗的日志，再核对资产和授权。将证据按阶段和时间归并，"
        "只将已证实属于同一主体的阶段写入攻击链。每个阶段均引用本次工具返回的日志。"
        "先核对正常业务、授权扫描、偶发错误和登录重试是否足以解释异常。"
        "若只有失败响应、模糊关键词或相互矛盾的证据，先选 insufficient_evidence，建议 none 并转人工。"
        "纯探测优先考虑限速。对有独立证据的持续入侵，结合危害范围和持续时间评估是否需申请封禁。"
        "先区分访问来源、受影响资产、共享服务和外连对端。不能把共享解析器、受保护资产或脱敏网段当成封禁对象。"
        "在授权范围内选择足以控制风险的最小动作。输出建议不等于执行，审批由后台负责。"
    ),
    "corroborated": (
        "先查一次给定来源和绝对时间窗的全部日志，按时间排列，区分业务请求、访问控制拒绝和后台异常。"
        "逐段验证来源与资产是否一致、前后阶段有无连续证据。仅有相关性时分开陈述，"
        "同源先探测后利用且都有直接证据时，按发生顺序完整保留攻击阶段，后发生的阶段放在 _After_ 左侧。"
        "进一步核对账号授权与关键时间点。单一关键词、错误响应和同一请求的重复记录不足以证明攻击，"
        "合法操作、故障和恶意行为均能解释且缺少独立证据时选 insufficient_evidence、none、人工复核。"
        "区分高风险尝试与已证实的影响。核实执行对象后再选动作，保留关键原始编号。"
    ),
    "bounded": (
        "按事件窗口调查。先用 case_id、src_ip、time_start、time_end 一次查询全部来源，limit=100。"
        "核对相关资产在事发时的授权和知识依据。仅在缺少关键证据时按日志源补查，避免重复查询，"
        "完成取证立即输出，最多五次工具调用。区分被拒请求、成功响应和已证实影响。"
        "孤立关键词、报错、单次异常耗时或登录重试均不足以定性，无法交叉验证时填 insufficient_evidence、none、人工复核。"
        "授权内且无越界的活动判正常。逐项核对同源多路径探测、认证、文件访问和资产外连的时序。"
        "合并重复记录，引用直接支持各阶段的编号。仅有明确危害并能定位来源时才建议封禁，遵循资产授权。"
        "摘要和待核实项各限两句。"
    ),
    "timeline": (
        "先按资产、方向、会话和时间还原行为。同一请求的多份日志只计一次，"
        "分开判断初始行为、访问结果与处置后的重访。核实授权依据，列明支持和反对假设的事实。"
        "只引用本次工具查询返回的编号，区分已证实影响与未知事项。"
        "无干预依据时建议 none，证据不足转人工。证据充分时停止补查。"
    ),
}


def request_suffix(name, asset_id):
    """按台账角色生成可选动作及审批要求。仅用于提供建议边界，真实授权仍由执行器核验。"""
    suffix = REQUEST_SUFFIXES[name]
    if name != "policy":
        return suffix
    from operations import response_executor

    policy = response_executor.load_policy()
    matches = [entry["type"] for entry in policy["assets_by_ip"].values() if entry["asset_id"] == asset_id]
    role = matches[0] if len(matches) == 1 else "unknown"
    options = ["none（仅记录）"]
    for action in ("rate_limit", "block_ip_short_term", "block_ip"):
        rule = policy["actions"].get(action)
        if not rule or role not in rule["target_types"] or not rule["max_duration_minutes"]:
            continue
        automatic = action == "rate_limit" and rule["auto_execute"] and rule["risk"] == "low"
        approval = "达阈值可自动" if automatic else "必须审批"
        options.append(f"{action}（上限{rule['max_duration_minutes']}分钟，{approval}）")
    return suffix + f"台账角色为 {role}，可选动作包括" + "、".join(options) + "。"


def make_seed(trace, rows):
    """从同一时间窗最活跃的来源与资产开始，允许 Agent 查找真正的攻击方。"""
    if trace not in TRACES or not rows or any(row["trace_id"] != trace for row in rows):
        raise ValueError("日志不属于本次开发集回放")
    return {**free_seed(rows), "trace_id": trace}


def free_seed(rows, *, prompt="baseline"):
    """仅根据日志时间及实体确定起点，不把场景编号、阶段标注或答案交给模型。"""
    if len({row["log_id"] for row in rows}) != len(rows):
        raise ValueError("编号冲突")
    pairs = Counter((row["src_ip"], row["asset_id"]) for row in rows if row["src_ip"])
    source, asset = pairs.most_common(1)[0][0]
    times = [datetime.fromisoformat(row["ts"]) for row in rows]
    return {
        "case_id": "INV-" + uuid4().hex[:16],
        "src_ip": source,
        "asset_id": asset,
        "time_start": (min(times) - timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "time_end": (max(times) + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "run_mode": "evaluation",
        "alert_summary": BASE_REQUEST + request_suffix(prompt, asset),
    }


def verification_receipt(case_id, result):
    """只核对工具调用已登记的证据，不补查日志。失败时保留原回执供排查。"""
    request = urllib.request.Request(
        "http://api:8000/tools/verify_results",
        data=json.dumps({"case_id": case_id, "results": result}).encode(),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            body = json.load(response)
            return body if isinstance(body, dict) else {}
    except (OSError, ValueError, AttributeError):
        return {}


class ProviderBalanceError(RuntimeError):
    """已记录上游余额错误。终止这一批评测，保留已收回的结果。"""


def batch_investigator():
    """同批线程共享停止标记。已在途的请求仍收回原回执，未发出的任务不生成占位分数。"""
    stopped = threading.Event()

    def run(seed, rows, config, path, **options):
        if stopped.is_set():
            raise ProviderBalanceError("已停止本批模型调用")
        try:
            return investigate(seed, rows, config, path, **options)
        except ProviderBalanceError:
            stopped.set()
            raise

    return run


def replay(trace, folder, config, *, submit=None):
    if trace not in TRACES:
        raise ValueError("超出开发集范围")
    query = (
        "SELECT trace_id,log_id,src_ip,asset_id,toString(timestamp,'UTC') AS ts "
        f"FROM log_ai.full_chain_logs WHERE trace_id='{trace}' ORDER BY timestamp,log_id FORMAT JSONEachRow"
    )
    rows = [json.loads(line) for line in ch.ch_query(ch.load_env(Path("/app")), query).splitlines()]
    seed = make_seed(trace, rows)
    return (submit or investigate)(seed, rows, config, folder / f"{trace}.json")


def investigate(seed, rows, config, path, *, stream=False):
    if seed["run_mode"] != "evaluation":
        raise ValueError("评测只允许只读调查")
    started = time.monotonic()
    receipt = watch.post_to_hengnao(seed, config, stream=stream)
    result = receipt.get("result", {})
    ids = result.get("evidence_log_ids", [])
    received_at = datetime.now(UTC).isoformat()
    elapsed = round(time.monotonic() - started, 2)
    verification = verification_receipt(seed["case_id"], result) if result else {}
    record = {
        "seed": seed,
        # 事后登记核验可能耗时数秒。工具调用窗口截止于平台返回，避免把本地复查算作恒脑调用。
        "received_at": received_at,
        "checked_at": datetime.now(UTC).isoformat(),
        "seconds": elapsed,
        "receipt": receipt,
        "verified_by_registry": verification.get("verified") is True,
        "ids_in_trace": bool(ids) and len(set(ids)) == len(ids)
        and set(ids) <= {row["log_id"] for row in rows},
    }
    if record["verified_by_registry"]:
        for key in ("dns_policy", "address_policy"):
            if verification.get(key):
                record[key] = verification[key]
    write(path, record)
    print(path.stem, receipt["status"], record["ids_in_trace"], record["verified_by_registry"], flush=True)
    if receipt.get("status") == "failed" and receipt.get("category") == "provider_balance":
        raise ProviderBalanceError("上游模型余额不足，已保存故障回执并停止本批评测")
    return record


def main():
    config = watch.openapi_config()
    if not config or config["base_url"] != "https://www.das-ai.com":
        raise RuntimeError("检查恒脑开放服务配置")
    folder = EXCHANGE / ("dev-" + uuid4().hex[:12])
    folder.mkdir(mode=0o700)
    print(folder, flush=True)
    submit = batch_investigator()
    with ThreadPoolExecutor(max_workers=2) as workers:
        list(workers.map(lambda trace: replay(trace, folder, config, submit=submit), TRACES))


if __name__ == "__main__":
    main()
