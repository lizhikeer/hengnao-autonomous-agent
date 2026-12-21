"""独立消费 SQLite 通知队列。无收件人或 SMTP 凭据时保留任务，不消耗重试次数。"""

from __future__ import annotations

import argparse
import time
from pathlib import Path

from scripts.ops import patrol_queue
from src.operations import mail_queue


def send(event, payload):
    return mail_queue.send(event, payload, patrol=True)


def dispatch(root):
    if not mail_queue.configured():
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
