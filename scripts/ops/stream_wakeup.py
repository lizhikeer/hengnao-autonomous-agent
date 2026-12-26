"""写入端在 ClickHouse 回读成功后更新时间标记。巡检端只据此提前查询，不从标记读取证据。"""

from __future__ import annotations

import os
import time
from pathlib import Path

CHECK_INTERVAL = 0.2
QUIET_SECONDS = 0.25
MIN_POLL_INTERVAL = 1.0
MAX_BATCH_WAIT = 1.0


def marker():
    path = os.getenv("SECLOG_STREAM_WAKE_FILE")
    return Path(path) if path else None


def notify(path):
    """通知失败仍由定时查询发现新日志，不能妨碍 Kafka 提交已核实的消息。"""
    try:
        path.touch(mode=0o640)
    except OSError:
        return False
    return True


def _version(path):
    try:
        info = path.stat()
        return info.st_ino, info.st_mtime_ns
    except OSError:
        return None


class Wakeup:
    """一次轮询只接受一次唤醒。持续入库时限制查询频率和合并等待时间。"""

    def __init__(self, path):
        self.path = path
        self.begin()

    def begin(self):
        # 在读取数据库前取样。查询期间刚刚确认的新日志仍会触发下一轮。
        self.started = time.monotonic()
        self.version = _version(self.path)
        self.first_change = None
        self.last_change = None

    def delay(self):
        """返回还可等待的秒数。无新写入只检查文件属性，正常轮询时间由调度器控制。"""
        now = time.monotonic()
        current = _version(self.path)
        if current is not None and current != self.version:
            self.version = current
            if self.first_change is None:
                self.first_change = now
            self.last_change = now
        if self.first_change is None:
            return CHECK_INTERVAL
        quiet = self.last_change + QUIET_SECONDS
        due = max(self.started + MIN_POLL_INTERVAL, min(quiet, self.first_change + MAX_BATCH_WAIT))
        return max(0.0, min(CHECK_INTERVAL, due - now))
