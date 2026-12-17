"""Validate the actual node0 + node2 bundle with no scenario selector."""
import json
import sys
from types import SimpleNamespace

import pytest

from scripts.build_v3_review_node import NODES, build

SEED = dict(case_id="RUN-a73c", asset_id="web", src_ip="192.0.2.7",
            time_start="2026-11-25T08:30:00Z", time_end="2026-11-25T09:30:00Z")


@pytest.fixture
def nodes(monkeypatch):
    monkeypatch.setitem(sys.modules, "runtime", SimpleNamespace(Args=object))
    clean, review = {}, {}
    exec((NODES / "code_clean.py").read_text(encoding="utf-8"), clean)
    exec(build(), review)
    return clean["handler"], review


def clean_input(clean, seed):
    return clean(SimpleNamespace(input=SimpleNamespace(input=json.dumps(seed))))["result_key"]


def test_cross_source_window_keeps_verified_peers_without_trace(nodes):
    clean, review = nodes
    seed = clean_input(clean, SEED)
    assert seed == SEED
    src, server = seed["src_ip"], "192.0.2.11"
    rows = [
        dict(log_id="LOG-20261125-0001", asset_id="web", src_ip=src, dest_ip=server, log_source="nginx_access"),
        dict(log_id="LOG-20261125-0002", asset_id="web", src_ip=server, dest_ip="192.0.2.55", log_source="zeek_conn"),
        dict(log_id="LOG-20261125-0003", asset_id="other", src_ip=src, dest_ip="192.0.2.27", log_source="nginx_access"),
        dict(log_id="LOG-20261125-0004", asset_id="web", src_ip="192.0.2.6", dest_ip=server, log_source="auth_log"),
    ]
    for i, row in enumerate(rows):
        row["timestamp"] = f"2026-11-25T09:00:0{i}Z"

    def post(path, body):
        meta = dict(mock=False, degraded=False, backend_available=True)
        if path == "/tools/get_context":
            return dict(meta=dict(meta, data_source="asset_context"), asset_context=dict(asset_id="web", ip=server))
        if path == "/tools/verify_results":
            return dict(verified=True, triage=body["results"])
        assert path == "/tools/query_logs" and "trace_id" not in body and "time_window" not in body
        assert all(body[k] == seed[k] for k in ("case_id", "time_start", "time_end"))
        key = "dest_ip" if "dest_ip" in body else "src_ip"
        items = [row for row in rows if row[key] == body[key]]
        return dict(meta=dict(meta, data_source="clickhouse", time_base="absolute", total=len(items)), items=items)

    review["_post_json"] = post
    raw = dict(case_id=seed["case_id"], is_malicious=False, attack_type="none", attacker_ip=src,
               victim_asset="web", risk_level="LOW", recommended_action="none", requires_human_approval=False,
               evidence_log_ids=[rows[0]["log_id"], rows[1]["log_id"], rows[3]["log_id"]],
               attack_chain_summary="复核同一资产上的访问和网络连接。", unknown_items="")
    args = SimpleNamespace(input=SimpleNamespace(seed=json.dumps(seed), input=raw))
    assert review["handler"](args)["result_key"] == raw
    raw["evidence_log_ids"].append(rows[2]["log_id"])
    with pytest.raises(ValueError):
        review["handler"](args)
    raw["evidence_log_ids"] = [rows[1]["log_id"]]
    with pytest.raises(ValueError):
        review["handler"](args)


@pytest.mark.parametrize("override", [{"case_id": "chain-case-03"}, {"src_ip": " "}, {"asset_id": ""},
                                     {"trace_id": ""}, {"run_mode": "approval_demo"}])
def test_free_query_rejects_implicit_scenario_or_unscoped_approval(nodes, override):
    clean, review = nodes
    seed = dict(SEED, **override)
    with pytest.raises(ValueError):
        clean_input(clean, seed)
    with pytest.raises(ValueError):
        review["handler"](SimpleNamespace(input=SimpleNamespace(seed=seed, input="{}")))
