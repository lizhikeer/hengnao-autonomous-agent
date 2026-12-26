"""在解析容器内用内存事件验证上传来源归属。不会发送 HTTP 请求或向消息队列写入记录。"""

import json
import os
from datetime import datetime, timedelta

from scripts.ops import stream_ingest
from src.web_signals import upload_links, upload_pairs


def check():
    start = datetime.fromisoformat(os.environ["SECLOG_UPLOAD_SINCE"])

    def event(offset, *, submit=False, ip="8.8.8.27", name="sample.jsp", status=200):
        stamp = start + timedelta(seconds=offset)
        message = {
            "time_iso8601": stamp.isoformat(), "remote_addr": ip, "status": status,
            "request": "POST /submit HTTP/1.1" if submit else f"GET /uploads/{name} HTTP/1.1",
        }
        if submit:
            message["request_body"] = f'filename="{name}"'
        raw = {"message": json.dumps(message), "fields": {"asset_id": "web-prod-01", "asset_ip": "10.0.0.15"},
               "log": {"file": {"path": "/logs/access.log"}, "offset": offset + 10}}
        value = stream_ingest.parse_message(json.dumps(raw))
        if ip in value or (submit and name in value):
            raise ValueError("解析结果泄露了原始来源或上传名称")
        return json.loads(value)["row"]

    upload, access = event(1, submit=True), event(2)
    other = event(3, ip="8.8.8.29")
    legacy = event(-1, submit=True)
    captured = stream_ingest.parse_event({
        "message": json.dumps({"ts": start.timestamp() + 4, "id.orig_h": "8.8.8.27", "id.resp_h": "10.0.0.15",
                               "method": "POST", "uri": "/uploads/sample.jsp", "status_code": 200,
                               "request_body_len": 34, "uid": "capture-example"}),
        "fields": {"asset_id": "web-prod-01", "asset_ip": "10.0.0.15"},
        "log": {"file": {"path": "/logs/http.log"}, "offset": 15},
    })["row"]
    cases = {
        "zeek_origin_and_bytes": (list(upload_pairs([upload, captured])) == [(upload, captured)]
                                  and json.loads(captured["payload_summary"])["web_v1"]["request_body_len"] == 34),
        "same_origin": list(upload_pairs([access, upload])) == [(upload, access)],
        "replay": upload == event(1, submit=True),
        "masked": upload["src_ip"] == other["src_ip"] == "8.8.8.0",
        "different_origin": (not list(upload_pairs([upload, other]))
                             and next(upload_links([upload, other]))[2] == "upload_identity_conflict"),
        "legacy": "上传来源摘要" not in legacy["payload_summary"] and not list(upload_pairs([legacy, access])),
        "different_name": not list(upload_links([upload, event(2, name="other.jsp")])),
        "failed_access": not list(upload_links([upload, event(2, status=404)])),
        "time_reversal": not list(upload_links([upload, event(0)])),
        "outside_day": not list(upload_links([upload, event(86402)])),
        "same_second": not list(upload_pairs([upload, event(1, submit=True, ip="8.8.8.29"), access])),
        "ipv6": bool(list(upload_pairs([event(1, submit=True, ip="2606:4700:4700::11"),
                                        event(3, ip="2606:4700:4700::11")]))),
        "ipv6_other": not list(upload_pairs([event(1, submit=True, ip="2606:4700:4700::11"),
                                             event(3, ip="2606:4700:4700::12")])),
    }
    if not all(cases.values()):
        raise ValueError([name for name, ok in cases.items() if not ok])
    return cases


if __name__ == "__main__":
    print(json.dumps(check()))
