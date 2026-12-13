"""封版检查要识别同一条日志被错误归到其他场景，以及线上版本落后。"""

import httpx
import pytest

from scripts.ops import verify_knowledge_release as release
from src.knowledge.config import PROJECT_ROOT


def test_reviewed_evidence_matches_original_log_and_timestamp():
    cards, _ = release.release_cards(PROJECT_ROOT)
    review = release.audit_evidence(PROJECT_ROOT, cards)
    assert review["references_by_card"]["MEM-DEV-021"] == 6
    assert review["references_by_card"]["MEM-DEV-022"] == 4
    cards["MEM-DEV-022"]["evidence_refs"][0]["observed_at"] = "2000-01-01T00:00:00.000Z"
    with pytest.raises(ValueError, match="时间错误"):
        release.audit_evidence(PROJECT_ROOT, cards)


def test_online_release_detects_stale_version_and_missing_card(monkeypatch):
    cards, _ = release.release_cards(PROJECT_ROOT)
    public = [
        {"card_id": key, "card_type": card["card_type"], "version": card["version"]}
        for key, card in cards.items()
        if key != "MEM-DEV-022"
    ]
    next(c for c in public if c["card_id"] == "MEM-DEV-021")["version"] = 1
    monkeypatch.setattr(release, "fetch", lambda client, payload: public)
    report = release.verify("https://example.invalid", PROJECT_ROOT)
    assert set(report["differences"]) == {"MEM-DEV-021", "MEM-DEV-022"}


def test_release_rejects_degraded_response_even_with_hits():
    def respond(request):
        return httpx.Response(
            200,
            json={
                "meta": {"data_source": "hybrid_search", "mock": False, "degraded": True},
                "items": [{"card_id": "MEM-DEV-021"}],
            },
        )

    with httpx.Client(
        base_url="https://example.invalid", transport=httpx.MockTransport(respond)
    ) as client:
        with pytest.raises(ValueError, match="真实混合检索"):
            release.fetch(client, {"query": "会话复用"})
