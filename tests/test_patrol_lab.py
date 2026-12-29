"""隔离靶机的跨轮巡检、来源归属、授权边界与实际回执校验。"""

from datetime import datetime, timedelta

import pytest

from scripts.ops import patrol_lab as lab
from scripts.ops.patrol_hengnao import prepare
from src.knowledge.text import expand_query


class RetrievalFixture:
    def search(self, query, *, top_k, filters):
        assert filters["exclude_scenario_ids"]
        return [{"card_id": "test-only", "investigation_steps": []}]


def test_missing_page_terms_only_expand_relevant_queries():
    question = "同一 IP 请求很多不存在的页面"
    assert "目录扫描" in expand_query(question)
    assert expand_query(question, category="Brute_Force") == question
    for text in ("单个页面不存在", "大量登录失败", "偶发 404"):
        assert expand_query(text) == text


def test_same_error_count_different_behavior(tmp_path, monkeypatch):
    monkeypatch.setattr(lab, "DATA", tmp_path)
    # configure 会重写这三个变量。预先登记原值，测试结束后恢复主项目的 30 分钟策略。
    for key in ("SECLOG_STATE_DIR", "SECLOG_RESPONSE_DB", "SECLOG_CONFIG_DIR"):
        monkeypatch.setenv(key, "")
    lab.configure()
    path = tmp_path / "access.log"
    target = lab.lab_target.TargetApp(access_log=path, missing_prefix="/fictional/")
    source = "127.0.0.9"
    control = "127.0.0.8"
    state = {}
    for i in range(5):
        assert target.handle("GET", f"/fictional/{i}", source)[0] == 404
        assert target.handle("GET", "/fictional/reload", control)[0] == 404
        if i == 2:
            lab.patrol(RetrievalFixture(), state, path)
            assert not lab.executor.list_actions()
    lab.patrol(RetrievalFixture(), state, path)
    report = lab.read(tmp_path / f"{source}.json")
    assert report["diagnosis"] == "Scan"
    trace = lab.read(tmp_path / report["case_id"] / "trace.json")
    assert "部分分类同时命中" not in trace["unknown_items"]
    observation = lab.read(tmp_path / f"{control}.json")
    assert "action" not in observation and observation["rule"] == "repeated_not_found"
    assert observation["distinct_paths"] == 1 and len(observation["evidence_log_ids"]) == 5
    assert target.handle("GET", "/", source)[0] == 429
    assert target.handle("GET", "/", control)[0] == 200
    lab.patrol(RetrievalFixture(), state, path)
    assert len(lab.executor.list_actions()) == 1
    record = report["action"]["record"]
    assert len(record["evidence_log_ids"]) == 5
    end = datetime.fromisoformat(record["expires_at"])
    assert end - datetime.fromisoformat(record["executed_at"]) == timedelta(minutes=1)
    assert lab.executor.sweep_expired_actions(now=end)
    assert target.handle("GET", "/", source)[0] == 200
    lab.executor.reset_cache()


def test_approval_and_evidence_cannot_be_skipped():
    rows = [
        {"uri_or_target": f"/fictional/{i}", "status_code": 404, "src_ip": "127.0.0.7",
         "log_source": "nginx_access", "dest_ip": "10.0.0.15", "dest_port": 80,
         "timestamp": f"2026-12-27T01:00:0{i}Z", "asset_id": lab.ASSET, "log_id": str(i)} for i in range(5)
    ]
    result = {
        "evidence_log_ids": [str(i) for i in range(5)], "attacker_ip": "127.0.0.7",
        "victim_asset": lab.ASSET, "is_malicious": True, "attack_type": "Scan",
        "recommended_action": "rate_limit", "requires_human_approval": False,
    }
    assert lab.eligible(result, rows)
    assert not lab.eligible({**result, "requires_human_approval": True}, rows)
    assert not lab.eligible({**result, "attacker_ip": "192.0.2.1"}, rows)
    assert not lab.eligible({**result, "recommended_action": "block_ip"}, rows)
    assert not lab.eligible(result, rows[:-1])
    assert not lab.eligible({**result, "evidence_log_ids": result["evidence_log_ids"] + ["0"]}, rows)
    assert not lab.eligible(result, [rows[0], *rows[:-1]])
    for change in ({"dest_port": 443}, {"user": "another"}, {"session_id": "not-shared"},
                   {"timestamp": "2026-12-27T01:00:31Z"}, {"timestamp": "2026-12-27T01:00:01"},
                   {"timestamp": "invalid"}, {"uri_or_target": "/fictional/2?different=1"}):
        assert not lab.eligible(result, [*rows[:-1], {**rows[-1], **change}])
    assert lab.eligible(result, [{**rows[-1], "timestamp": "2026-12-27T01:00:30Z"}, *rows[:-1]])
    rows[0]["src_ip"] = "127.0.0.8"
    assert not lab.eligible(result, rows)


@pytest.mark.parametrize("change", [
    {"after": [429, 200]}, {"during": [429, 429]}, {"action_id": "other"},
    {"recovered_at": "2026-12-27T09:01:59+08:00"}, {"recovered_at": "invalid"},
    {"recovered_at": "2026-12-27T10:00:00"},
])
def test_failed_experiments_are_not_published(change):
    now = "2026-12-27T01:02:00Z"
    action = {"action_id": "A", "expires_at": now, "record": {"case_id": "C", "target": "127.0.0.9"}}
    report = {"case_id": "C", "source": "127.0.0.9", "action": action}
    visits = {
        "action_id": "A", "source": "127.0.0.9", "case": "C", "before": [200, 200],
        "misses": [404] * 5, "during": [429, 200], "after": [200, 200], "recovered_at": now,
    }
    check = {
        "action_id": "A", "lifecycle": lab.executor.REVOKED, "passed": True,
        "blocked_retries": 1, "business_impact": {"normal_successes": 1},
    }
    assert lab.audit_closure(report, visits, check)
    assert not lab.audit_closure(report, {**visits, **change}, check)


@pytest.mark.parametrize("fault", ["none", "control", "missing", "other", "adjust", "timeout", "approval"])
def test_followup_rechecks_all_observations(tmp_path, fault):
    """用真实实验归档核对四组访问、同案绑定及模型复核，不能靠模型自报通过。"""
    archive = lab.read(lab.ROOT / "docs/iterations/patrol_lab/effect.json")
    scan = archive["scan"]
    case = scan["case_id"]
    report = {"case_id": case, "source": scan["action"]["target"], "action": {"record": scan["action"]}}
    lab.save(tmp_path / "decision.json", report)
    data = archive["inputs"]
    if fault == "control":
        data["observations"][1]["status_code"] = 429
    lab.save(tmp_path / "evidence.json", data["rows"])
    state = {"observations": data["observations"]}
    assert lab.review_effect(tmp_path, tmp_path, state) is None
    path = tmp_path / (case + ".check")
    assert lab.read(path) == data
    logs, seed = prepare(case, data["rows"], data)
    assert len(logs) == 9 and seed["trace_id"] == case and seed["run_mode"] == "evaluation"
    assert seed["case_id"] != case
    if fault == "timeout":
        import os

        os.utime(path, (1, 1))
        assert lab.review_effect(tmp_path, tmp_path, state) == {"status": "timeout", "verified": False}
        return
    result = scan["effect_review"]["result"]
    if fault == "missing":
        result["evidence_log_ids"].pop()
    if fault == "other":
        result["case_id"] = case
    if fault == "adjust":
        result["unknown_items"] = "EFFECT_ADJUST"
    if fault == "approval":
        result["requires_human_approval"] = True
    lab.save(path.with_suffix(".checked"), scan["effect_review"])
    assert lab.review_effect(tmp_path, tmp_path, state)["verified"] == (fault == "none")
