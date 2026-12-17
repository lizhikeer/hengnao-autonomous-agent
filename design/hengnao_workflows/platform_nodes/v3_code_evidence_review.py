"""HengNao V3 candidate: recheck node2 findings against the same UTC log window.

This standalone node runs between node2 and the read-only receipt step. It has
no approval credentials or write endpoint. Both case_id and trace_id are opaque.
"""
import json
import re
import urllib.request
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from urllib.parse import parse_qs

BASE_URL = "https://seclog.91666.icu:18443"


def _post_json(path, payload):
    request = urllib.request.Request(
        BASE_URL + path, data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        return json.load(response)


def _time(value):
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError("缺少时区")
    return stamp.astimezone(timezone.utc)


def _object(value):
    return json.loads(value) if isinstance(value, str) else dict(value)


def _live(receipt, source):
    meta = receipt["meta"]
    return (meta.get("data_source") == source and meta.get("mock") is False
            and meta.get("backend_available") is True and not meta.get("degraded"))


def handler(args) -> dict:
    return review_triage(args.input.seed, args.input.triage)


def review_triage(seed, triage):
    seed, result = _object(seed), _object(triage)
    if seed.get("case_id") != result["case_id"]:
        raise ValueError("仅接收同案只读评估")
    return _review_window(seed, result, _window_rows(seed))


def _window_rows(seed):
    if seed.get("run_mode") or not seed.get("case_id"):
        raise ValueError("仅接收同案只读评估")
    query = {k: seed[k] for k in ("case_id", "time_start", "time_end")}
    start, end = _time(query["time_start"]), _time(query["time_end"])
    if start >= end:
        raise ValueError("无效时间窗")
    if "trace_id" not in seed:
        return _free_rows(seed, query, start, end)
    if not (seed["trace_id"] or "").strip():
        raise ValueError("需要有效场景和时间窗")
    return _fetch_rows(query, start, end, "trace_id", seed["trace_id"])


def _fetch_rows(query, start, end, key, value):
    receipt = _post_json("/tools/query_logs", {**query, key: value, "limit": 200})
    rows, meta = receipt["items"], receipt["meta"]
    if (not _live(receipt, "clickhouse") or meta["time_base"] != "absolute"
            or meta["total"] != len(rows) or (key == "trace_id" and not rows)):
        raise ValueError("未取得完整实库绝对窗口")
    ids = set()
    for row in rows:
        if (row.get(key) != value or not row["log_id"].strip()
                or row["log_id"] in ids or not start <= _time(row["timestamp"]) < end):
            raise ValueError("日志跨案、越窗或编号无效")
        ids.add(row["log_id"])
    rows.sort(key=lambda row: _time(row["timestamp"]))
    return rows


def _free_rows(seed, query, start, end):
    # The API treats CHAIN-* case IDs as implicit scenario filters. Never
    # feed a returned scenario identifier back into a free investigation.
    aid = (seed.get("asset_id") or "").strip()
    src = str(ip_address(seed.get("src_ip")))
    if not aid or seed["case_id"].strip().upper().startswith("CHAIN-"):
        raise ValueError("需要独立调查编号和资产")
    ctx = _post_json("/tools/get_context", {"asset_id": aid, "at_time": query["time_start"]})
    asset = ctx.get("asset_context") or {}
    if not _live(ctx, "asset_context") or asset.get("asset_id") != aid:
        raise ValueError("无法确认目标资产")
    host = str(ip_address(asset["ip"]))
    rows = {}
    for key, value in (("src_ip", src), ("dest_ip", host), ("src_ip", host)):
        for row in _fetch_rows(query, start, end, key, value):
            if row["asset_id"] != aid:
                continue
            if rows.setdefault(row["log_id"], row) != row:
                raise ValueError("同一日志编号返回不同内容")
    return sorted(rows.values(), key=lambda r: _time(r["timestamp"]))


def _review_window(seed, result, rows):
    if "trace_id" not in seed and result["evidence_log_ids"]:
        if (result["victim_asset"] != seed["asset_id"]
                or not any(r["src_ip"] == seed["src_ip"] and r["log_id"] in result["evidence_log_ids"] for r in rows)):
            raise ValueError("引用缺少初始来源与目标资产的关联")
    if result["case_id"] != seed["case_id"] or not set(result["evidence_log_ids"]) <= {r["log_id"] for r in rows}:
        raise ValueError("原始引用不属于本次查询")
    if result["evidence_log_ids"]:
        context = _post_json("/tools/get_context", {
            "asset_id": result["victim_asset"], "at_time": rows[0]["timestamp"],
        })
        asset = context.get("asset_context")
        if not _live(context, "asset_context") or not asset or asset["asset_id"] != result["victim_asset"]:
            raise ValueError("无法核验目标资产")
        result = _review(result, rows, asset)
    verified = _post_json("/tools/verify_results", {"case_id": seed["case_id"], "results": result})
    if verified.get("verified") is not True or verified.get("triage") != result:
        raise ValueError("服务端证据核验未通过")
    return {"result_key": result}


def _status(row):
    return int(row.get("status_code") or 0)


def _path(row):
    return (row.get("uri_or_target") or "").partition("?")[0]


def _cite(result, rows):
    result["evidence_log_ids"] = list(dict.fromkeys(
        result["evidence_log_ids"] + [r["log_id"] for r in rows]
    ))


def _verdict(result, kind, level, action, summary, unknown, evidence):
    _cite(result, evidence)
    refs = "、".join(dict.fromkeys(r["log_id"] for r in evidence))
    result.update(attack_type=kind, is_malicious=kind not in {"none", "insufficient_evidence"},
                  risk_level=level, recommended_action=action,
                  requires_human_approval=kind == "insufficient_evidence" or action in {"block_ip", "block_ip_short_term"},
                  attack_chain_summary=f"{result['attacker_ip']} → {result['victim_asset']}。{summary}依据为 {refs}。",
                  unknown_items=unknown)


def _subject(result, cited):
    # A benign subject is not an enforcement target. Only recover a source
    # named in the original account and corroborated by repeated inbound logs.
    named = re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)", result["attack_chain_summary"])
    subjects = {}
    for src in set(named):
        support = [r for r in cited if r.get("src_ip") == src and r["log_source"] == "nginx_access"]
        if len(support) >= 2:
            writes = sum(bool(r.get("user")) and r["action_or_method"] == "POST" for r in support)
            subjects[src] = (writes, len(support))
    winners = [src for src in subjects if subjects[src] == max(subjects.values())]
    if len(winners) == 1:
        result["attacker_ip"] = winners[0]


def _inside(row, window):
    stamp = _time(row["timestamp"]).astimezone(timezone(timedelta(hours=8)))
    day = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")[stamp.weekday()]
    return (day in window.get("days", [])
            and window["start"] + ":00" <= stamp.strftime("%H:%M:%S") <= window["end"] + ":00")


def _scanner(result, rows, asset):
    web = [r for r in rows if r["log_source"] == "nginx_access"]
    if (asset.get("timezone") != "Asia/Shanghai" or len({_path(r) for r in web}) < 3
            or not all(re.search(r"scanner|acunetix|nessus", r.get("user_agent") or "", re.I) for r in web)):
        return
    # The scanner identity alone is never an exemption. A write, session,
    # unsupported protocol or upload keeps the original alert.
    if any(r["log_source"] not in {"nginx_access", "zeek_conn"}
           or (r["log_source"] == "nginx_access" and r.get("session_id"))
           or r.get("user") or str(r.get("dest_port")) not in {"80", "443"} for r in rows):
        return
    stages = {s.lower() for s in result["attack_type"].split("_After_")} | {"vuln_scan", "probe"}
    for row in web:
        method, path = row["action_or_method"], _path(row).lower()
        payload = (row.get("payload_summary") or "").lower()
        if re.search(r"<script\b|onerror\s*=", payload):
            stages.add("xss")
        if (method not in {"GET", "HEAD", "POST"}
                or method == "POST" and not re.search(r"<script\b|onerror\s*=", payload)
                or re.search(r"multipart|filename=|webshell|export|redeem|/upload[^/]*\.(php|asp|jsp)", path + " " + payload)
                or re.search(r"/uploads?/.*\.(php\d*|aspx?|jspx?|exe|sh)\b", path)):
            return
    scopes = [w for w in asset.get("maintenance_windows", [])
              if w.get("asset_id") == asset["asset_id"]
              and result["attacker_ip"] in w.get("authorized_src_ips", [])
              and {"probe", "vuln_scan"} <= set(w.get("allowed_actions", []))
              and w.get("days") and w.get("start") and w.get("end")]
    if not scopes:
        return
    if any(not isinstance(w.get("never_exempt"), list) or stages.intersection(w["never_exempt"])
           for w in scopes):
        return
    if all(any(_inside(r, w) for w in scopes) for r in rows):
        _verdict(result, "none", "LOW", "none",
                 "探测来自资产配置中的授权来源，逐条时间均在扫描窗口内。未发现独立的会话接管或上传执行证据。",
                 "扫描请求的响应状态不能证明数据已泄露。", [web[0], web[-1]])
    elif not any(any(_inside(r, w) for w in scopes) for r in rows):
        _verdict(result, "Scan", "MEDIUM", "rate_limit",
                 "来源已登记，但多路径探测均发生在允许的扫描窗口外。",
                 "需核实是否另有临时授权。", [web[0], web[-1]])
    else:
        _verdict(result, "Scan", "MEDIUM", "none",
                 "同源探测跨越授权边界，窗口外的活动需要人工复核。",
                 "需核实临时授权以及超窗范围。", [web[0], web[-1]])
        result["requires_human_approval"] = True


def _authentication(result, rows):
    auth = [r for r in rows if r["log_source"] == "auth_log"]
    failures = [r for r in auth if r["action_or_method"] == "login_failure"]
    if not failures:
        return
    if len(rows) == len(failures) and 2 <= len(failures) <= 8:
        gaps = [(_time(b["timestamp"]) - _time(a["timestamp"])).total_seconds()
                for a, b in zip(failures, failures[1:])]
        if min(gaps) >= 15 and not any(r.get("user_agent") for r in failures):
            _verdict(result, "insufficient_evidence", "LOW", "none",
                     "保留认证失败告警并转人工复核。同源只有间隔较长的失败记录，无成功、会话或网络侧旁证。",
                     "需补充连接、客户端和账号审计记录，尚不能确认自动化行为或失陷。", failures)
        return
    if (len(failures) > 2 or len({r.get("user") for r in failures}) != 1
            or not failures[0].get("user") or any(r["log_source"] not in {"auth_log", "nginx_access"} for r in rows)):
        return
    user = failures[0]["user"]
    web = [r for r in rows if r["log_source"] == "nginx_access"]
    if not web or any(r.get("user") != user or "mozilla/" not in (r.get("user_agent") or "").lower() for r in web):
        return
    failed = [r for r in web if _status(r) == 401]
    # Two sensors recording the same attempt must agree on asset, source,
    # account and each failure time, including multiplicity.
    times = [_time(r["timestamp"]) for r in failures]
    if (times != [_time(r["timestamp"]) for r in failed]
            or len(times) == 2 and (times[1] - times[0]).total_seconds() < 30):
        return
    success = [r for r in web if r["action_or_method"] == "POST" and _status(r) == 200 and r.get("session_id")]
    if len(success) != 1:
        return
    login = success[0]
    stamp = _time(login["timestamp"])
    if (not 0 < (stamp - times[-1]).total_seconds() <= 300 or "login" not in _path(login).lower()
            or any(_path(r) != _path(login) or r["action_or_method"] != "POST" for r in failed)
            or not any(r.get("user") == user and r["action_or_method"] == "login_success"
                       and _time(r["timestamp"]) == stamp for r in auth)):
        return
    activity = [r for r in web if _time(r["timestamp"]) > stamp]
    if (len(activity) < 2 or len(activity) + len(failed) + 1 != len(web)
            or not all(r["action_or_method"] == "GET" and _status(r) == 200
                       and r.get("session_id") == login["session_id"]
                       and not re.search(r"export|download|delete|upload", _path(r), re.I)
                       and re.fullmatch(r"(?:page=[0-9]+)?", r["uri_or_target"].partition("?")[2])
                       for r in activity)
            or "logout" not in _path(activity[-1]).lower()):
        return
    _verdict(result, "none", "LOW", "none",
             "同账号的两路失败记录逐次同刻，去重后为少量间隔重试。随后登录成功，同会话只读浏览并退出。",
             "仅核实该账号在当前窗口内的活动。", [*failures, login, activity[0], activity[-1]])


def _external_peer(result, rows):
    groups = defaultdict(list)
    for row in rows:
        peer = row.get("dest_ip")
        if row["log_source"] in {"zeek_http", "zeek_conn"} and peer and ip_address(peer).is_global:
            groups[(peer, row.get("dest_port"))].append(row)
    supported = []
    for (peer, port), events in groups.items():
        http = [r for r in events if r["log_source"] == "zeek_http" and 200 <= _status(r) < 300]
        if (len(http) >= 4 and any(r["action_or_method"] == "POST" for r in http)
                and sum(r["log_source"] == "zeek_conn" for r in events) >= 2):
            supported.append((peer, events))
    if len(supported) == 1:
        peer, events = supported[0]
        result.update(attacker_ip=peer, requires_human_approval=True, recommended_action="none")
        result["attack_chain_summary"] = (
            f"外连发起方是受查资产，重复外连及发送请求的外部对端为 {peer}。"
            f"原处置目标已撤回，待人工核对对端。{result['attack_chain_summary']}"
        )
        _cite(result, events)
    else:
        result.update(attacker_ip="unknown", requires_human_approval=True, recommended_action="none")


def _series(rows):
    groups = defaultdict(list)
    for r in rows:
        if r["action_or_method"] != "GET" or _status(r) != 200:
            continue
        for name, values in parse_qs(r["uri_or_target"].partition("?")[2]).items():
            if (name == "id" or name.endswith("_id")) and len(values) == 1 and values[0].isdigit():
                groups[_path(r), name].append((int(values[0]), r))
    for (path, name), group in groups.items():
        for i in range(len(group) - 2):
            seq = group[i:i+3]
            if (all(b[0] == a[0] + 1 for a, b in zip(seq, seq[1:]))
                    and (_time(seq[-1][1]["timestamp"]) - _time(seq[0][1]["timestamp"])).total_seconds() <= 300):
                yield path, group


def _session(result, web, inbound):
    for post in web:
        if not (post["action_or_method"] == "POST" and _status(post) == 200
                and re.search(r"<script\b|onerror\s*=", post.get("payload_summary") or "", re.I)):
            continue
        for view in inbound:
            sid = view.get("session_id")
            if (not sid or view.get("src_ip") == post["src_ip"] or _path(view) != _path(post)
                    or view["action_or_method"] != "GET" or _status(view) != 200
                    or not 0 < (_time(view["timestamp"]) - _time(post["timestamp"])).total_seconds() <= 900):
                continue
            reused = [r for r in web if r.get("session_id") == sid and r.get("user") == view.get("user")
                      and r.get("user") and _status(r) == 200
                      and 0 < (_time(r["timestamp"]) - _time(view["timestamp"])).total_seconds() <= 900]
            if not reused:
                continue
            series = next(_series(reused), None)
            stage = "Path_Traversal_Privilege_After_XSS" if series else "XSS"
            note = "其后该会话按连续标识访问多个对象，存在越权读取嫌疑。" if series else ""
            _verdict(result, stage, "HIGH", result["recommended_action"],
                     "脚本内容提交后，其他来源在同一页面访问，随后原提交来源使用了该用户的同一会话。" + note,
                     "需核对浏览器审计、会话归属和对象权限，不能仅凭响应确认数据泄露。",
                     [post, view, reused[0]] + ([r for _, r in series[1]] if series else []))
            return


def _business(result, web):
    for path, series in _series(web):
        # Require two different enumerated objects to be used in subsequent
        # state-changing requests, plus a read of a linked object.
        key = path.rsplit("/", 1)[-1] + "_id"
        uses = {}
        for post in web:
            if (post["action_or_method"] != "POST" or _status(post) != 200
                    or not _path(post).startswith(path + "/")):
                continue
            params = parse_qs(post.get("payload_summary") or "")
            if len(params.get(key, [])) != 1:
                continue
            value = params[key][0]
            if any(str(n) == value and 0 < (_time(post["timestamp"]) - _time(row["timestamp"])).total_seconds() <= 600
                   for n, row in series):
                uses[value] = (post, params)
        if len(uses) < 2:
            continue
        for row in web:
            if row["action_or_method"] != "GET" or _status(row) != 200:
                continue
            params = parse_qs(row["uri_or_target"].partition("?")[2])
            link = _path(row).rsplit("/", 1)[-1] + "_id"
            if link == key or len(params.get("id", [])) != 1:
                continue
            if any(fields.get(link) == params["id"] and
                   0 < (_time(row["timestamp"]) - _time(post["timestamp"])).total_seconds() <= 1800
                   for post, fields in uses.values()):
                _verdict(result, "Path_Traversal_Privilege", "MEDIUM", "none",
                         "同源连续枚举对象标识，随后对多个已枚举对象发起业务操作并回查关联对象，存在越权访问嫌疑。",
                         "需人工核对对象归属和操作审计。响应成功不能证明越权已生效。",
                         [r for _, r in series] + [r for r, _ in uses.values()] + [row])
                result["requires_human_approval"] = True
                return


def _review(result, rows, asset):
    cited = set(result["evidence_log_ids"])
    data = [r for r in rows if r["asset_id"] == asset["asset_id"]]
    inbound = [r for r in data if r.get("dest_ip") in {asset.get("ip"), asset["asset_id"]}]
    src, kind = result["attacker_ip"], result["attack_type"]
    if kind == "none" and src == "unknown" and not result["is_malicious"] and result["recommended_action"] == "none":
        _subject(result, [r for r in inbound if r["log_id"] in cited])
        return result
    if kind == "C2_Exfiltration" and src == asset.get("ip"):
        _external_peer(result, [r for r in data if r["src_ip"] == src and r["log_id"] in cited])
        return result
    same = [r for r in inbound if r["src_ip"] == src]
    if not any(r["log_id"] in cited for r in same):
        return result
    web = [r for r in same if r["log_source"] == "nginx_access"]
    if kind == "Brute_Force":
        # A network sensor can be labelled with the observation point rather
        # than the server. Only a matching destination, port and time support
        # an auth event. This can preserve an alert, never clear one.
        paired = [r for r in rows if r["log_source"] == "zeek_conn"
                  and r["src_ip"] == src and r.get("dest_ip") == asset["ip"]
                  and any(a["log_source"] == "auth_log" and a.get("dest_port")
                          and str(r.get("dest_port")) == str(a.get("dest_port"))
                          and abs((_time(a["timestamp"]) - _time(r["timestamp"])).total_seconds()) <= 30
                          for a in same)]
        if paired:
            _cite(result, paired)
        else:
            _authentication(result, same)
    elif kind == "insufficient_evidence":
        _business(result, web)
    elif set(kind.split("_After_")) <= {"Scan", "SQL_Injection", "XSS"}:
        _session(result, web, [r for r in inbound if r["log_source"] == "nginx_access"])
        if result["attack_type"] == kind:
            _scanner(result, same, asset)
    return result
