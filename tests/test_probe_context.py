"""独立合成访问记录，核对工具标识、请求证据、失败响应和有时间顺序的探测阶段。"""

import json
from datetime import UTC, datetime, timedelta

import pytest

from scripts.ops import stream_evidence as evidence
from src.ai_engine.investigation import InvestigationSession
from src.web_signals import web_probe_context


def request(i, path="/catalog", status=200, **changes):
    return {"log_id": f"LOG-20261227-{i:04d}", "trace_id": f"STREAM-{i:024x}", "asset_id": "web-prod-01",
            "timestamp": (datetime(2026, 12, 27, tzinfo=UTC) + timedelta(seconds=i)).isoformat(),
            "src_ip": "192.0.2.44", "dest_ip": "10.0.0.15", "dest_port": 443, "log_source": "nginx_access",
            "action_or_method": "GET", "user_agent": "sqlmap", "uri_or_target": path,
            "payload_summary": None, "status_code": status, **changes}


def signal(i, status=200):
    data = {"参数": ["SQL 语句结构"], "结构": ["SQL 语句结构"]}
    return request(i, status=status, payload_summary=json.dumps({"web_v1": data}, separators=(",", ":")))


def analyze(rows):
    session = InvestigationSession(case_id="INV-fixture", tools={}, seed_asset_id="web-prod-01")
    session.logs = rows
    session.evidence_ids = [r["log_id"] for r in rows]
    return session.build_results().model_dump(), session.findings["conclusion_basis"]


@pytest.mark.parametrize("ua", ["sqlmap", "sqlmap/8.0", "Mozilla webshell", "<script>", "alert("])
def test_user_agent_does_not_establish_a_request_payload(ua):
    rows = [request(i, user_agent=ua) for i in range(3)]
    result, _ = analyze(rows)
    assert not result["is_malicious"] and result["recommended_action"] == "none"


def test_only_matching_request_counts_as_injection():
    rows = [request(1, "/"), request(5, "/help"), signal(20)]
    result, basis = analyze(rows)
    assert result["attack_type"] == "SQL_Injection"
    assert basis["attack_type"]["segments"] == [{"code": "SQL_Injection", "log_ids": [rows[-1]["log_id"]]}]
    assert result["evidence_log_ids"] == [rows[-1]["log_id"]]


def test_errors_without_confirmation_are_not_sufficient_for_intervention():
    rows = [signal(1, 500), signal(2, 503), request(3, "/healthy")]
    result, _ = analyze(rows)
    assert result["attack_type"] == "insufficient_evidence" and result["recommended_action"] == "none"
    assert set(result["evidence_log_ids"]) == {r["log_id"] for r in rows[:2]}
    assert "执行审计" in result["unknown_items"]
    later, basis = analyze([*rows, signal(8)])
    assert later["attack_type"] == "SQL_Injection"
    assert basis["attack_type"]["segments"][0]["log_ids"] == [signal(8)["log_id"]]


def sequence():
    return [request(0, "/"), request(11, "/.env", 404), request(21), signal(55)]


def test_contextual_probe_requires_all_references_and_cannot_authorize_a_scan():
    rows = sequence()
    result, _ = analyze(rows[::-1])
    assert result["attack_type"] == "SQL_Injection_After_Scan"
    assert set(result["evidence_log_ids"]) == {r["log_id"] for r in rows}
    reason, stage = evidence.review(result, rows)
    assert not reason and not stage["order_conflict"]
    assert stage["stages"][0]["observation"] == "protected_path_probe"
    assert evidence.conflict({**result, "attack_type": "Scan"}, rows) == "unconfirmed_scan"
    for removed in rows[:3]:
        partial = [key for key in result["evidence_log_ids"] if key != removed["log_id"]]
        assert evidence.review({**result, "evidence_log_ids": partial}, rows)[0] == "unverified_chain"


@pytest.mark.parametrize("index,change", [
    (0, {"timestamp": request(11)["timestamp"]}), (0, {"timestamp": request(58)["timestamp"]}),
    (1, {"uri_or_target": "/missing"}), (1, {"src_ip": "192.0.2.70"}), (1, {"asset_id": "other"}),
    (1, {"dest_ip": "10.0.0.122"}), (2, {"session_id": "new"}), (2, {"user": "other"}),
    (2, {"uri_or_target": "/different"}), (2, {"user_agent": "browser"}),
    (3, {"timestamp": request(400)["timestamp"]}), (3, {"payload_summary": None}), (3, {"status_code": 500}),
])
def test_unrelated_context_cannot_confirm_a_scan(index, change):
    rows = sequence()
    rows[index].update(change)
    assert not any(step["probe_ids"] for step in web_probe_context(rows))
    result, _ = analyze(rows)
    assert "Scan" not in result["attack_type"]


def test_masked_addresses_do_not_join_visitor_actions():
    rows = [{**row, "src_ip": "8.8.8.0"} for row in sequence()]
    assert not web_probe_context(rows)
    assert analyze(rows)[0]["attack_type"] == "SQL_Injection"


def stage_note(rows):
    seed = {**rows[-1], "time_start": request(0)["timestamp"], "time_end": request(900)["timestamp"],
            "evidence_log_ids": [rows[-1]["log_id"]]}
    return evidence.web_stage_note(rows, seed)


def test_distinct_probe_and_isolated_reference_receive_different_prompts():
    rows = sequence()
    assert "3条不同路径" in stage_note(rows)
    assert "仅有1条不同路径" in stage_note(rows[1:])
    assert not web_probe_context([{**r, "dest_port": None} for r in rows])


def test_prior_references_are_bounded_and_require_three_different_times():
    rows = [request(i, f"/page/{i}") for i in range(10)]
    rows += [request(11, "/.env", 403), request(12), signal(22)]
    context, = web_probe_context(rows)
    assert len(context["context_ids"]) == 3
    assert {r["log_id"] for r in rows[-3:-1]}.issubset(context["context_ids"])
    rows[-2]["timestamp"] = rows[-3]["timestamp"]
    assert not web_probe_context(rows)[0]["probe_ids"]


def login_rows():
    return [request(i, "/account/login.php", 401, action_or_method="POST", user="demo-user")
            for i in range(10, 60, 10)]


@pytest.mark.parametrize("condition", ["matched", "different_service", "unrelated", "missing", "early"])
def test_login_followed_by_query_and_upload_only_mentions_confirmed_sequence(condition):
    upload = request(60 if condition == "early" else 80, "/submit", action_or_method="POST",
                     trace_id="historical", payload_summary="filename=sample.jsp")
    access = request(90, "/uploads/sample.jsp", log_source="zeek_http", session_id="connection")
    if condition == "different_service":
        upload["dest_port"] = access["dest_port"] = 8443
    if condition == "unrelated":
        access["uri_or_target"] = "/uploads/different.jsp"
    rows = [*login_rows(), signal(70), upload, access]
    ids = [r["log_id"] for r in rows]
    seed = {**rows[0], "time_start": request(0)["timestamp"], "time_end": request(900)["timestamp"],
            "evidence_log_ids": ids[:-1] if condition == "missing" else ids}
    note = evidence.web_stage_note(rows, seed)
    assert ("上传前的查询" in note) == (condition == "matched")
    assert "demo-user" not in note and "sample.jsp" not in note


def test_prior_login_and_probe_counts_are_separate():
    rows = [request(2, "/.env", 404), *login_rows(), signal(70)]
    note = stage_note(rows)
    assert "5次认证请求" in note and "仅有1条不同路径" in note
    assert "5分钟内至少5个不同路径" in note and "401只计认证失败" in note
    probes = [request(i, f"/missing/{i}", 404) for i in range(3, 7)]
    with_probes = stage_note([*probes, *rows])
    assert "5次认证请求" in with_probes and "不加入 Scan" not in with_probes
    assert "demo-user" not in note and "/account" not in note
    assert "认证请求" not in stage_note([*rows[:-1], signal(360)])
    assert not stage_note([*login_rows(), signal(9)])


@pytest.mark.parametrize("change", [
    {"uri_or_target": "/api/report?next=/login"}, {"action_or_method": "GET"},
    {"dest_port": 8443}, {"dest_ip": "10.0.0.22"}, {"src_ip": "192.0.2.77"},
    {"asset_id": "web-prod-02"}, {"status_code": 200},
])
def test_unrelated_401_responses_do_not_add_login_evidence(change):
    rows = login_rows()
    rows[0].update(change)
    assert not stage_note([*rows, signal(70)])
    assert not stage_note([{**r, **change} for r in rows] + [signal(70)])


def supplement(rows, *, actor="192.0.2.44", refs=None):
    seed = {"asset_id": "web-prod-01", "src_ip": actor, "evidence_log_ids": [rows[-1]["log_id"]]}
    result = {"attacker_ip": actor, "victim_asset": seed["asset_id"], "is_malicious": True,
              "attack_type": "SQL_Injection", "evidence_log_ids": refs or [r["log_id"] for r in rows]}
    reason, timeline = evidence.review(result, rows)
    return None if reason else evidence.web_chain_supplement(seed, result, timeline, rows)


@pytest.mark.parametrize("kind", ["Scan", "Brute_Force"])
def test_supplement_only_uses_cited_prior_stage(kind):
    rows = sequence() if kind == "Scan" else [*login_rows(), signal(70)]
    ids = [r["log_id"] for r in rows]
    expected = {"added": kind, "diagnosis": "SQL_Injection_After_" + kind, "log_ids": ids}
    assert supplement([*rows[:-1][::-1], rows[-1]]) == expected
    for key in ids:
        assert not supplement(rows, refs=[i for i in ids if i != key])
    assert not supplement([rows[0], *rows])
    assert not supplement([*rows[:-1], signal(70, 403)])


@pytest.mark.parametrize("change", [
    {"action_or_method": "GET"}, {"status_code": 403}, {"uri_or_target": "/profile"},
    {"user": None}, {"user": "unrelated"}, {"dest_ip": "10.0.0.99"},
    {"timestamp": request(20)["timestamp"]},
    {"timestamp": request(70)["timestamp"]}, {"timestamp": request(90)["timestamp"]},
    {"asset_id": "web-prod-02"}, {"src_ip": "192.0.2.111"}, {"dest_port": 8443},
])
def test_supplement_requires_coherent_login_window(change):
    rows = [*login_rows(), signal(70)]
    rows[0].update(change)
    assert not supplement(rows)


def test_supplement_excludes_shared_sources_masked_networks_and_ambiguous_sessions(monkeypatch):
    rows = [*login_rows(), signal(70)]
    assert not supplement([dict(r, user="-") for r in rows])
    for actor in ("8.8.8.0", "2606:4700:4700::"):
        assert not supplement([{**r, "src_ip": actor} for r in rows], actor=actor)
    assert not supplement([{**r, "session_id": "first"} for r in rows[:-1]] + [dict(rows[-1], session_id="second")])
    assert not supplement([*login_rows(), signal(400)])
    monkeypatch.setenv("SECLOG_SHARED_SOURCES", "192.0.2.44")
    assert not supplement(rows)


@pytest.mark.parametrize("change", [
    "valid", "other_user", "other_session", "missing_local", "missing_trigger", "missing_port",
    "other_source", "overlap", "expired", "other_service", "repeated_id", "authorized", "duplicate_stage",
    "same_second", "unrelated_upload", "failed_request", "profile_only", "other_chain",
    "unconfirmed_egress", "unrelated_egress", "missing_middle", "upload_gap",
    "wrong_order", "wrong_order_missing", "wrong_order_overlap", "wrong_order_repeated", "wrong_order_disagree",
    "misplaced_outbound", "missing_request", "two_outbound_claims", "corroborated_outbound", "outbound_order",
    "independent_outbound",
])
def test_shared_chain_requires_a_single_visitor_across_all_stages(change):
    # 中间的请求没有会话编号。即使相邻两段都能配对，也要核对首尾的身份。
    rows = [*login_rows(), signal(70),
            request(80, "/submit", action_or_method="POST", trace_id="historical", payload_summary="filename=sample.jsp"),
            request(90, "/uploads/sample.jsp", log_source="zeek_http", session_id="connection")]
    rows[0]["session_id"] = "account-session"
    ids = [r["log_id"] for r in rows]
    chain = "Malicious_Upload_After_SQL_Injection_After_Brute_Force"
    seed = {"src_ip": rows[0]["src_ip"], "asset_id": "web-prod-01", "evidence_log_ids": ids[-1:]}
    local = {"diagnosis": chain, "log_ids": ids}
    result = {"attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"], "is_malicious": True,
              "attack_type": chain + "_After_Scan", "evidence_log_ids": ids}
    if change == "other_user":
        rows[-2]["user"] = "other"
    elif change == "other_session":
        rows[-2]["session_id"] = "foreign"
    elif change == "missing_local":
        local["log_ids"] = ids[1:]
    elif change == "missing_trigger":
        seed["evidence_log_ids"] = ["unrelated"]
    elif change == "missing_port":
        for row in rows:
            row["dest_port"] = None
    elif change == "other_source":
        seed["src_ip"] = "192.0.2.6"
    elif change == "overlap":
        rows[4]["timestamp"] = rows[5]["timestamp"]
    elif change == "expired":
        rows[-1]["timestamp"] = request(1000)["timestamp"]
    elif change == "other_service":
        rows[2]["dest_port"] = 8080
    elif change == "repeated_id":
        rows.append(rows[0])
    elif change == "same_second":
        rows[1]["timestamp"] = rows[0]["timestamp"]
    elif change == "unrelated_upload":
        rows[-1]["uri_or_target"] = "/uploads/other.jsp"
    elif change == "failed_request":
        rows[5]["status_code"] = 403
    elif change == "profile_only":
        seed["profile_only"] = True
    elif change == "other_chain":
        local["diagnosis"] = "Malicious_Upload_After_SQL_Injection"
    elif change in {"unconfirmed_egress", "unrelated_egress", "upload_gap"}:
        result["attack_type"] = "C2_Exfiltration_After_Malicious_Upload_After_SQL_Injection"
    elif change == "missing_middle":
        result["attack_type"] = "Malicious_Upload_After_Scan_After_SQL_Injection_After_Brute_Force"
    elif change in {"misplaced_outbound", "missing_request", "two_outbound_claims", "corroborated_outbound",
                    "outbound_order", "independent_outbound"}:
        result["attack_type"] = "Malicious_Upload_After_C2_Exfiltration_After_SQL_Injection_After_Brute_Force"
        if change == "independent_outbound":
            # 即使恒脑没有引用连接，现场另有能独立成案的周期外连，也不能把这个阶段当作误报去掉。
            rows.extend(request(i, status=None, src_ip="10.0.0.15", dest_ip="192.0.2.85", dest_port=9443,
                                action_or_method="TCP", log_source="zeek_conn", payload_summary="conn_state=SF;duration=180")
                        for i in (100, 190, 280, 370))
            assert any(group.corroborated for group in evidence.assess_outbound(rows))
        if change == "missing_request":
            result["evidence_log_ids"] = ids[:5] + ids[6:]
        if change == "two_outbound_claims":
            result["attack_type"] += "_After_C2_Exfiltration"
        if change == "outbound_order":
            result["attack_type"] = "Malicious_Upload_After_C2_Exfiltration_After_Brute_Force_After_SQL_Injection"
    elif change.startswith("wrong_order"):
        result["attack_type"] = "SQL_Injection_After_Malicious_Upload"
        if change == "wrong_order_missing":
            result["evidence_log_ids"] = ids[1:]
        elif change == "wrong_order_overlap":
            rows[4]["timestamp"] = rows[5]["timestamp"]
        elif change == "wrong_order_repeated":
            result["attack_type"] += "_After_SQL_Injection"
        elif change == "wrong_order_disagree":
            local["diagnosis"] = result["attack_type"]
    reason, timeline = evidence.review(result, rows)
    if change == "authorized":
        timeline["authorized_scan_ids"] = ids[:1]
    elif change in {"unrelated_egress", "corroborated_outbound"}:
        timeline["upload_outbound"] = [{"flow_ids": ["other"]}]
    elif change == "upload_gap":
        timeline["upload_steps"][0]["gap"] = "upload_identity_conflict"
    elif change == "duplicate_stage":
        timeline["stages"].append(timeline["stages"][-1])
    shared = evidence.shared_web_chain(seed, result, timeline, local, rows)
    assert shared == (ids if change in {"valid", "unconfirmed_egress", "wrong_order", "misplaced_outbound"} else [])
    if change == "wrong_order":
        assert reason == "unverified_chain" and timeline["order_conflict"]


@pytest.mark.parametrize("change", ["paired", "local_missing", "model_missing", "not_triggered", "other_source",
                                    "identity_gap", "two_uploads", "outbound"])
def test_shared_upload_never_restores_uncited_middle_stage(change):
    upload = request(80, "/submit", action_or_method="POST", trace_id="historical", payload_summary="filename=sample.jsp")
    visit = request(90, "/uploads/sample.jsp")
    rows = [*login_rows(), upload, visit]
    ids = [r["log_id"] for r in rows]
    seed = {"src_ip": upload["src_ip"], "asset_id": upload["asset_id"], "evidence_log_ids": ids[-2:]}
    local = {"diagnosis": "Malicious_Upload_After_SQL_Injection_After_Brute_Force", "log_ids": ids}
    verdict = {"attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"], "is_malicious": True,
               "attack_type": "SQL_Injection_After_Brute_Force", "evidence_log_ids": ids}
    reason, timeline = evidence.review(verdict, rows)
    assert reason == "unconfirmed_web_signal" and timeline["unsupported"] == ["SQL_Injection"]
    if change == "local_missing":
        local["log_ids"] = ids[:-1]
    elif change == "model_missing":
        verdict["evidence_log_ids"] = ids[:-1]
    elif change == "not_triggered":
        seed["evidence_log_ids"] = ids[:-2]
    elif change == "other_source":
        seed["src_ip"] = "192.0.2.6"
    elif change == "identity_gap":
        timeline["upload_steps"][0]["gap"] = "upload_identity_unknown"
    elif change == "two_uploads":
        timeline["upload_steps"].append({**timeline["upload_steps"][0], "upload": ids[0]})
    elif change == "outbound":
        timeline["upload_outbound"] = [{"flow_ids": ["other"]}]
    assert evidence.shared_upload(seed, verdict, timeline, local) == (ids[-2:] if change == "paired" else [])


def paired_rows():
    rows = [request(i, f"/not-found/{i}", 404) for i in range(5)]
    for i in range(10, 60, 10):
        post = request(i, "/signin", action_or_method="POST", user="member")
        receipt = request(i + 1, "/signin", None, action_or_method="login_failure", log_source="auth_log",
                          timestamp=post["timestamp"], user="member")
        rows.extend([post, receipt])
    rows.append({**signal(480), "uri_or_target": "/signin", "user": "member", "action_or_method": "POST"})
    return rows


def review_pairs(rows, *, attack="SQL_Injection_After_Scan", refs=None, **scope):
    seed = {"asset_id": "web-prod-01", "src_ip": "192.0.2.44", "evidence_log_ids": [rows[-1]["log_id"]], **scope}
    result = {"attacker_ip": seed["src_ip"], "victim_asset": seed["asset_id"], "is_malicious": True,
              "attack_type": attack, "evidence_log_ids": refs or [r["log_id"] for r in rows]}
    reason, timeline = evidence.review(result, rows)
    return None if reason else evidence.web_chain_supplement(seed, result, timeline, rows)


@pytest.mark.parametrize("attack,added", [
    ("SQL_Injection_After_Scan", "Brute_Force"), ("SQL_Injection_After_Brute_Force", "Scan"),
])
def test_pairs_rebuild_one_missing_stage_from_registered_ids(attack, added):
    rows = paired_rows()
    ids = [r["log_id"] for r in rows]
    item = review_pairs([*rows[:-1][::-1], rows[-1]], attack=attack)
    assert item["diagnosis"] == "SQL_Injection_After_Brute_Force_After_Scan" and item["added"] == added
    assert item["log_ids"] == ids
    assert item["login_pairs"] == [{"request_id": ids[i], "failure_id": ids[i + 1]} for i in range(5, 15, 2)]
    for missing in ids:
        assert not review_pairs(rows, attack=attack, refs=[k for k in ids if k != missing])
    assert not review_pairs(rows, attack=item["diagnosis"])
    assert not review_pairs(rows, attack="SQL_Injection")


@pytest.mark.parametrize("position,change", [
    (0, {"dest_port": 8080}), (0, {"status_code": 200}), (0, {"action_or_method": "POST"}),
    (1, {"timestamp": request(12)["timestamp"]}), (1, {"uri_or_target": "/not-found/0"}),
    (5, {"user": "other"}), (5, {"src_ip": "192.0.2.45"}), (5, {"dest_port": 8443}),
    (5, {"asset_id": "other"}), (5, {"action_or_method": "GET"}), (5, {"status_code": 503}),
    (5, {"timestamp": request(11)["timestamp"]}), (5, {"uri_or_target": "/profile"}),
    (6, {"action_or_method": "login_success"}), (6, {"user": ""}), (6, {"dest_ip": "10.0.0.71"}),
    (-1, {"timestamp": request(50)["timestamp"]}), (-1, {"timestamp": request(901)["timestamp"]}),
    (-1, {"uri_or_target": "/other"}), (-1, {"user": "other"}), (-1, {"status_code": 403}),
])
def test_ambiguous_or_unrelated_evidence_cannot_insert_stage(position, change):
    rows = paired_rows()
    rows[position].update(change)
    assert not review_pairs(rows)


def test_unquoted_rows_can_prevent_but_never_supply_supplement(monkeypatch):
    rows = paired_rows()
    refs = [r["log_id"] for r in rows]
    for index in (5, 6):
        extra = {**rows[index], "log_id": "unrelated"}
        assert not review_pairs([extra, *rows], refs=refs)
    success = request(75, "/signin", None, log_source="auth_log", action_or_method="login_success", user="member")
    assert not review_pairs([success, *rows], refs=refs)
    assert not review_pairs(rows, network_support={"pairs": 5})
    assert not review_pairs(rows, evidence_log_ids=["unrelated"])
    rows[5].update(session_id="one")
    rows[6].update(session_id="other")
    assert not review_pairs(rows)
    monkeypatch.setenv("SECLOG_SHARED_SOURCES", "192.0.2.44")
    assert not review_pairs(paired_rows())
    assert not review_pairs([{**r, "src_ip": "8.8.8.0"} for r in paired_rows()], src_ip="8.8.8.0")


def test_401_and_authentication_failure_are_one_attempt():
    rows = paired_rows()
    for i in range(5, 15, 2):
        rows[i]["status_code"] = 401
    item = review_pairs(rows)
    assert item and len(item["login_pairs"]) == 5
    assert not review_pairs(rows[:5] + rows[7:])
    rows[5]["timestamp"] = rows[6]["timestamp"] = rows[7]["timestamp"]
    assert not review_pairs(rows)
    rows = paired_rows()
    rows[13]["timestamp"] = rows[14]["timestamp"] = request(311)["timestamp"]
    assert not review_pairs(rows)
