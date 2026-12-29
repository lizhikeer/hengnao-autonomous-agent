"""核对早期登录、上传和延时注入线索。测试仅回放日志，不发送请求。"""

import json

import pytest

from scripts import detect_clues
from scripts.ops import holdout_regression, stream_evidence, stream_ingest
from src.ai_engine.investigation import InvestigationSession
from src.detection.from_full_chain import to_normalized
from src.detection.full_chain_rules import detect_supplementary
from src.web_signals import confirmed_types


def access(method, uri, *, body="", status=200, i=1):
    event = {
        "fields": {"asset_id": "web-prod-01", "asset_ip": "10.0.0.15"},
        "log": {"file": {"path": "/logs/access.log"}, "offset": i},
        "message": json.dumps({
            "time_iso8601": f"2026-12-28T11:00:{i:02d}Z", "remote_addr": "192.0.2.46", "server_port": "443",
            "request": f"{method} {uri} HTTP/1.1", "request_body": body, "status": status,
        }),
    }
    row = stream_ingest.parse_event(event)["row"]
    return {**row, "log_id": f"LOG-20261228-{i:04d}", "user": "member"}


@pytest.fixture
def delay_request():
    # 直接复用冻结开发集已有的请求，保留编码和原始参数边界。
    gate = holdout_regression
    entries = json.loads(gate.MANIFEST.read_text(encoding="utf8"))["cases"]
    entry = next(e for e in entries if e["case_id"] == "CHAIN-CASE-12" and e["split"] == "dev")
    return next(row for row in gate.read_frozen(entry, "log") if row["log_id"].endswith("-1204"))


def kinds(rows):
    return {a.attack_type for a in detect_supplementary([to_normalized(r) for r in rows])}


@pytest.mark.parametrize(("method", "status"), [("GET", 200), ("POST", 200), ("POST", 401)])
def test_admin_login_page_is_not_admin_privilege_use(method, status):
    row = access(method, "/admin/login.php", status=status)
    assert not any("admin_resource_access" in a["reason_codes"] for a in detect_clues.detect_rows([row], []))
    row["uri_or_target"] = "/admin/login.php/permissions"
    assert any("admin_resource_access" in a["reason_codes"] for a in detect_clues.detect_rows([row], []))


def test_login_rejection_still_counts_failures_and_checks_submitted_data(delay_request):
    rows = [access("POST", "/admin/login.php", status=401, i=i) for i in range(1, 8)]
    assert any("brute" in a["attack_type"].lower() for a in detect_clues.detect_rows(rows, []))
    uri = "/admin/login.php?" + delay_request["uri_or_target"].partition("?")[2]
    assert "SQL_Injection" in kinds([access("POST", uri, status=401)])


@pytest.mark.parametrize("method", ["GET", "HEAD", "POST", "PUT", "PATCH"])
def test_upload_requires_write_method_and_file_evidence(method):
    assert "Malicious_Upload" not in kinds([access(method, "/upload.php")])
    page = access(method, "/upload.php", body='filename="sample.txt"')
    assert "Malicious_Upload" not in kinds([page])
    sent = access(method, "/upload.php", body='filename="sample.jsp"')
    assert ("Malicious_Upload" in kinds([sent])) == (method in {"POST", "PUT", "PATCH"})


@pytest.mark.parametrize("field", ["query", "body"])
def test_delay_structure_survives_redaction_without_changing_old_receipts(delay_request, monkeypatch, field):
    assert confirmed_types(delay_request) == {"SQL_Injection"}
    endpoint, _, query = delay_request["uri_or_target"].partition("?")
    args = ("GET", delay_request["uri_or_target"]) if field == "query" else ("POST", endpoint)
    body = query if field == "body" else ""
    monkeypatch.setenv("SECLOG_WEB_STRUCTURE_SINCE", "2026-12-28T11:00:02Z")
    old = access(*args, body=body)
    assert "SQL_Injection" in kinds([old]) and not confirmed_types(old)
    new = access(*args, body=body, i=2)
    assert confirmed_types(new) == {"SQL_Injection"}
    assert new["uri_or_target"] == endpoint and "sleep" not in new["payload_summary"].lower()
    assert "SQL_Injection" in InvestigationSession._request_signals(new)[1]["strong"]
    assert not confirmed_types({**old, "uri_or_target": delay_request["uri_or_target"]})
    assert access(*args, body=body) == old


@pytest.mark.parametrize("query", [
    "duration=sleep(3)", "topic=how+to+sleep(5)", "q=AND+sleep(1)", "x=sleep(4)&end=--",
    "q=runBenchmark(10)", "help=example+sleep(2)+in+python",
])
def test_function_or_explanation_alone_does_not_confirm_injection(query):
    candidate = access("GET", "/search?" + query)
    assert not confirmed_types(candidate)
    assert not stream_evidence._supports_request(candidate, "SQL_Injection")


@pytest.mark.parametrize("mime", ["image/jpeg", "image/png", "image/webp"])
def test_upload_type_mismatch_is_only_an_attempt(monkeypatch, mime):
    body = f'multipart/form-data; name="upload"; filename="example.jsp"; Content-Type: {mime}; size=120'
    monkeypatch.setenv("SECLOG_WEB_STRUCTURE_SINCE", "2026-12-28T11:00:02Z")
    assert not confirmed_types(access("POST", "/upload.php", body=body))
    row = access("POST", "/upload.php", body=body, i=2)
    assert "example" not in row["payload_summary"] and confirmed_types(row) == {"Malicious_Upload"}
    assert not confirmed_types({**row, "action_or_method": "GET"})
    verdict = {"evidence_log_ids": [row["log_id"]], "victim_asset": row["asset_id"], "attacker_ip": row["src_ip"]}
    timeline = stream_evidence.stage_review(verdict, [row])
    assert timeline["stages"][0]["observation"] == "response_only" and not timeline["upload_steps"]


@pytest.mark.parametrize("body", [
    'multipart/form-data; filename="guide.png"; Content-Type: image/png',
    'multipart/form-data; filename="guide.jsp"; Content-Type: text/plain',
    'multipart/form-data; filename="guide.jsp"; filename="guide.jpg"; Content-Type: image/jpeg',
    'description=filename="guide.jsp"; Content-Type: image/png',
])
def test_unrelated_mime_does_not_confirm_script_submission(body):
    assert not confirmed_types(access("POST", "/upload.php", body=body))
