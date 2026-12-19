"""线上探针必须区分模型故障和正常空结果，避免原始异常进入巡检报告。"""

import pytest

from scripts.ops import pre_demo_check


@pytest.mark.parametrize("error", ["ValueError: Unrecognized model in /app", "ModelMountError"])
def test_model_failure_points_to_mount(monkeypatch, error):
    def respond(*args, **kwargs):
        return 503, {"details": {"error": error + " private-details"}}

    monkeypatch.setattr(pre_demo_check, "_http_json", respond)
    result = pre_demo_check.run_http_checks("https://example.invalid", check_mcp=False)
    check = next(row for row in result["checks"] if row["name"] == "search_knowledge:hybrid")
    assert not check["ok"]
    assert "503" in check["detail"] and "BGE_HOST_PATH" in check["detail"]
    assert "private-details" not in check["detail"]
