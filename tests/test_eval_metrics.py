"""Scoring and chart regressions for read-only platform results (#78)."""
import json

import pytest

from scripts import build_evolution_report as charts
from scripts import eval_runner as scorer


def test_four_fields_are_stricter_than_binary_classification(tmp_path):
    truth = dict(is_malicious=True, attack_type="Brute_Force", attacker_ip="192.0.2.7", victim_asset="web")
    agents = [truth, dict(truth, attacker_ip="192.0.2.8"), dict(truth, attack_type="insufficient_evidence")]
    paired = [(str(i), scorer.score_case(truth, agent)) for i, agent in enumerate(agents)]
    summary = scorer.aggregate(paired)
    assert summary["diagnosis_accuracy_strict"] == 1 / 3
    assert summary["diagnosis_accuracy"] == 1 / 2
    assert summary["attack_accuracy_strict"] == 2 / 3
    assert scorer.aggregate([])["diagnosis_accuracy_strict"] is None
    path = tmp_path / "new.md"
    path.write_text(scorer.render_markdown(summary, paired, [], [], [], "test"), encoding="utf-8")
    raw = charts.parse_report(path)["raw"]
    assert charts.pick(raw, "全样本四项诊断准确率") == "33.3%"
    assert charts.pick(raw, "全样本攻击判定准确率") == "66.7%"


def test_recommendations_and_simulated_executions_are_independent(tmp_path):
    normal = {"case_id": "normal", "is_malicious": False, "attack_type": "none"}
    other = dict(normal, case_id="other")
    path = tmp_path / "truth.json"
    path.write_text(json.dumps([normal, other]), encoding="utf-8")
    args = dict(truth_paths=[str(path)], logs_dir=tmp_path,
                agent_records=[dict(normal, recommended_action="block_ip"), other])
    summary = scorer.evaluate(**args)["summary"]
    assert summary["false_block_count"] == 1
    assert summary["executed_false_block_count"] is None
    assert "--response-log" in scorer.run_eval(**args)
    receipts = {"normal": [{"event": event, "action": "block_ip"} for event in ("rejected", "revoked")]}
    receipts["normal"].extend([
        {"action": "rate_limit"},
        {"event": "executed", "action": "notify"},
        {"event": "executed", "action": "block_ip", "executed": False},
    ])
    assert scorer.evaluate(**args, response_receipts=receipts)["summary"]["executed_false_block_count"] == 0
    receipts["other"] = [{"action": "rate_limit", "event": "executed"}] * 2
    assert scorer.evaluate(**args, response_receipts={"other": receipts["other"]})["summary"]["executed_false_block_count"] == 1
    summary = scorer.evaluate(**args, response_receipts=receipts)["summary"]
    assert summary["executed_false_block_count"] == 1


def test_legacy_reports_use_detail_rows_and_never_relabel_binary_as_diagnosis(tmp_path):
    path = tmp_path / "legacy.md"
    text = """- 评测案例总数：3
## 一、单轮评测指标汇总
| 调查 | 诊断准确率（判定+IP+资产+类型四项全对） | 50.0% |
| 调查 | 全样本诊断准确率（弃权记错） ((TP+TN)/3) | 66.7% |
| 防御 | 正常业务受损（误封）案例数 | 1 |
## 二、逐案例得分明细
| one | TP | 是 | 是 |
| two | TN | 否 | 否 |
| three | ABSTAIN | 否 | 否 |
"""
    path.write_text(text, encoding="utf-8")
    raw = charts.parse_report(path)["raw"]
    assert charts.pick(raw, "全样本四项诊断准确率") == "33.3%"
    assert charts.pick(raw, "全样本攻击判定准确率") == "66.7%"
    assert charts.pick(raw, "只读错误处置建议数") == "1"
    assert charts.pick(raw, "已执行模拟误封数") == "N/A"
    path.write_text(text.replace("总数：3", "总数：4"), encoding="utf-8")
    with pytest.raises(SystemExit, match="逐案"):
        charts.parse_report(path)
