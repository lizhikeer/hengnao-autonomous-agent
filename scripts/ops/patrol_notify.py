"""独立消费 SQLite 通知队列。无收件人或 SMTP 凭据时保留任务，不消耗重试次数。"""

from __future__ import annotations

import argparse
import os
import time
from pathlib import Path

from scripts.ops import patrol_queue
from src.operations import email_notifier

TITLES = {
    "alert": "发现异常访问",
    "executed": "已执行受控处置",
    "revoked": "已解除处置",
    "needs_review": "调查待复核",
    "verified": "处置效果已核验",
}


def alert(event, payload):
    diagnosis = payload.get("attack_type", "待核对")
    title = TITLES.get(event, "巡检状态更新")
    action = payload.get("action_id") or "无"
    return {
        "case_id": payload["case_id"],
        "attack_type": f"{title} · {diagnosis}",
        "is_malicious": diagnosis == "Scan",
        "risk_level": "MEDIUM" if diagnosis == "Scan" else "LOW",
        "attacker_ip": payload["target"],
        "victim_asset": payload.get("asset_id", "web-prod-01"),
        "evidence_log_ids": payload.get("evidence_log_ids", []),
        "attack_chain_summary": f"隔离靶机{title}。关联处置单 {action}。",
        "recommended_action": "none",
        "requires_human_approval": False,
        "unknown_items": "需人工核对调查记录与证据。" if event == "needs_review" else "",
    }


def send(event, payload):
    return email_notifier.send_security_notification(alert(event, payload))


def dispatch(root):
    if not all(os.getenv(k, "").strip() for k in ("SMTP_USER", "SMTP_PASS", "ALERT_RECEIVER_EMAIL")):
        return "unconfigured"
    return patrol_queue.deliver_one(root, send)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("/app/work/patrol"))
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    patrol_queue.initialize(args.root)
    while True:
        status = dispatch(args.root)
        if args.once:
            print(status or "idle")
            break
        time.sleep(1 if status == "sent" else 15)
