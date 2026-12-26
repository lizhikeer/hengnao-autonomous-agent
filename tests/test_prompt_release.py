"""固定评测数据和提示词，验证逐案对照、版本登记、失败保留与回退。"""

import json
import sqlite3
from contextlib import closing

import pytest

from scripts.ops import holdout_regression as gate
from scripts.ops import patrol_replay as replay
from scripts.ops import prompt_release as release

CONFIG = {"agent_id": "fixture"}


@pytest.mark.parametrize(("asset", "allowed"), [
    ("web-prod-01", {"rate_limit", "block_ip_short_term", "block_ip"}),
    ("nas-host-01", {"rate_limit", "block_ip_short_term"}),
    ("db-core-01", set()), ("unknown", set()),
])
def test_policy_variant_is_derived_from_registered_role(asset, allowed, monkeypatch):
    import re

    suffix = replay.request_suffix("policy", asset)
    assert set(re.findall(r"(\w+)（上限", suffix)) == allowed
    seed = {"asset_id": asset, "alert_summary": "检查日志。"}
    monkeypatch.setattr(release, "current", lambda _: "policy")
    release.bind(seed, CONFIG)
    assert seed["alert_summary"] == "检查日志。" + suffix
    assert not any(k in suffix for k in ("LOG-", "CHAIN-", "10.0.0.", "1440分钟，达阈值可自动"))


def test_partial_detection_cannot_hide_a_regression_in_complete_chains(tmp_path):
    gate.collect_pairs(tmp_path, [], CONFIG, challenger="corroborated")
    before = gate.score(tmp_path / "baseline")
    after = gate.score(tmp_path / "corroborated")
    for arm in (before, after):
        arm["summary"].update(missing=0, invalid=0, detected=4, diagnosis=4, full_attack_chain=3)
    after["summary"]["full_attack_chain"] = 2
    assert gate.compare(after, before)["reasons"] == ["full_attack_chain"]


def test_bounded_pair_is_pinned_and_invalid_challengers_are_rejected(tmp_path):
    gate.collect_pairs(tmp_path, [], CONFIG, challenger="bounded")
    assert gate._prompt(tmp_path / "bounded", CONFIG) == "bounded"
    assert release.evaluate(tmp_path)["decision"] == "retain"
    with pytest.raises(ValueError, match="未登记"):
        gate.collect_pairs(tmp_path, [], CONFIG, challenger="../unknown")
    replay.write(tmp_path / "pair.json", {"challenger": "baseline"})
    with pytest.raises(ValueError, match="未登记"):
        release.evaluate(tmp_path)


def test_adjacent_runs_only_change_prompt_and_session(tmp_path, monkeypatch):
    calls = []

    def investigate(seed, rows, config, path):
        calls.append((path.parent.name, seed))
        return {"receipt": {"status": "sent"}}

    monkeypatch.setattr(replay, "investigate", investigate)
    rows = [{"src_ip": "192.0.2.17", "asset_id": "web-prod-01", "ts": "2026-12-22T12:00:00Z",
             "trace_id": "never-forward", "log_id": "never-forward", "truth": "never-forward"}]
    gate.collect_pairs(tmp_path, [("first", rows), ("second", rows)], CONFIG)
    assert [c[0] for c in calls] == ["baseline", "timeline", "timeline", "baseline"]
    assert len({s["case_id"] for _, s in calls}) == 4
    for name, seed in calls:
        assert "never-forward" not in json.dumps(seed)
        assert seed["run_mode"] == "evaluation"
        assert seed["alert_summary"] == replay.BASE_REQUEST + replay.REQUEST_SUFFIXES[name]
        assert gate._prompt(tmp_path / name, CONFIG) == name
    assert gate._compatible(gate.run_metadata(CONFIG, "baseline"), gate.run_metadata(CONFIG, "timeline"))


@pytest.mark.parametrize("key", ["policy", "manifest", "agent", "replay", "evaluator", "knowledge", "cases", "windows"])
def test_version_mismatch_cannot_qualify(key):
    left = gate.run_metadata(CONFIG, "baseline")
    right = {**gate.run_metadata(CONFIG, "timeline"), key: "changed"}
    assert not gate._compatible(left, right)


def test_retention_is_persistent_and_does_not_activate_incomplete_pair(tmp_path):
    store = tmp_path / "policy.db"
    assert release.current(CONFIG, store) == "baseline"
    for name in replay.REQUEST_SUFFIXES:
        arm = tmp_path / name
        arm.mkdir()
        replay.write(arm / "run.json", gate.run_metadata(CONFIG, name))
    outcome = release.change(store, folder=tmp_path)
    assert outcome["decision"] == "retain" and outcome["active"] == "baseline"
    assert "missing" in outcome["comparison"]["reasons"]
    assert release.current(CONFIG, store) == "baseline"
    modified = {**gate.run_metadata(CONFIG, "timeline"), "prompt_sha256": "wrong"}
    replay.write(tmp_path / "timeline/run.json", modified)
    with pytest.raises(ValueError, match="提示词"):
        release.change(store, folder=tmp_path)
    with closing(sqlite3.connect(store)) as db:
        assert db.execute("SELECT count(*) FROM releases").fetchone()[0] == 1


def test_rollback_preserves_inflight_seed_and_keeps_failed_release_inactive(tmp_path, monkeypatch):
    store = tmp_path / "policy.db"
    monkeypatch.setenv("SECLOG_PROMPT_STORE", str(store))
    minimal = {"case_id": "archived"}
    release.bind(minimal, CONFIG)
    assert minimal == {"case_id": "archived", "request_prompt": "baseline"}
    report = {"decision": "eligible", "timeline": {"versions": gate.run_metadata(CONFIG, "timeline")}}
    monkeypatch.setattr(release, "evaluate", lambda _: report)
    assert release.change(store, folder=tmp_path)["decision"] == "published"
    assert release.current(CONFIG) == "timeline"
    assert release.current({"agent_id": "another"}) == "baseline"
    with pytest.raises(ValueError, match="不能重复"):
        release.change(store, folder=tmp_path)
    seed = {"alert_summary": "本次调查"}
    release.bind(seed, CONFIG)
    original = seed.copy()
    report["decision"] = "retain"
    assert release.change(store, folder=tmp_path)["active"] == "timeline"
    assert release.change(store, rollback=True)["decision"] == "rollback"
    release.bind(seed, CONFIG)
    assert seed == original and seed["alert_summary"].endswith(replay.REQUEST_SUFFIXES["timeline"])
    assert release.current(CONFIG) == "baseline"
    assert release.change(store, rollback=True)["decision"] == "already_baseline"


def test_reused_session_fails_even_with_comparable_metrics(tmp_path, monkeypatch):
    def fake_score(arm):
        return {"versions": gate.run_metadata(CONFIG, arm.name),
                "summary": dict.fromkeys(("missing","invalid","normal_interventions","policy_conflicts","supplemented",
                                          "total","attacks","normal","key_total","detected","diagnosis","action",
                                          "key_hits","false_alarms","abstained"), 0)}

    monkeypatch.setattr(gate, "score", fake_score)
    monkeypatch.setattr(gate, "manifest", lambda: [{"case_id": "example"}])
    for name in replay.REQUEST_SUFFIXES:
        (tmp_path / name).mkdir()
        replay.write(tmp_path / name / "example.json", {"seed": {"case_id": "same"}, "receipt": {}})
    assert release.evaluate(tmp_path)["reasons"] == ["shared_session"]
