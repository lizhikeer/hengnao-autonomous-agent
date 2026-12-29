"""实时初筛复用独立的 Python 进程。每次只运行一批，超时或异常退出后销毁进程。"""

from __future__ import annotations

import atexit
import json
import multiprocessing
import os
import tempfile
import threading
from pathlib import Path


def _serve(pipe):
    from scripts.detect_clues import detect_rows

    with pipe:
        while True:
            try:
                folder = Path(os.fsdecode(pipe.recv_bytes()))
            except EOFError:
                return
            try:
                # 控制管道只传目录和完成信号，大批日志不会阻塞父进程的超时检查。
                with (folder / "batch.json").open(encoding="utf-8") as source:
                    rows, history = json.load(source)
                results = detect_rows(rows, history)
                with (folder / "clues.json").open("w", encoding="utf-8") as output:
                    json.dump(results, output, ensure_ascii=False)
                del rows, history, results
            except Exception as exc:  # noqa: BLE001 - 只返回错误类别，不向巡检日志泄漏输入
                pipe.send_bytes(type(exc).__name__.encode())
                return
            pipe.send_bytes(b"ok")


class Detector:
    def __init__(self):
        self.lock = threading.Lock()
        self.process = self.pipe = None

    def close(self):
        if self.process is not None:
            self.pipe.close()
            self.process.join(timeout=0.2)
            if self.process.is_alive():
                self.process.kill()
                self.process.join()
            self.process.close()
            self.process = self.pipe = None

    def _start(self):
        # 不继承主进程已打开的数据库和恒脑连接。Windows 和 Linux 使用相同的启动方式。
        ctx = multiprocessing.get_context("spawn")
        parent, child = ctx.Pipe()
        with child:
            worker = ctx.Process(target=_serve, args=(child,), daemon=True)
            try:
                worker.start()
            except BaseException:
                parent.close()
                raise
        self.process, self.pipe = worker, parent

    def run(self, rows, history, *, timeout=120):
        with self.lock, tempfile.TemporaryDirectory(prefix="stream-detect-") as tmp:
            folder = Path(tmp)
            with (folder / "batch.json").open("w", encoding="utf-8") as out:
                json.dump([rows, history], out, ensure_ascii=False)
            if self.process is None or not self.process.is_alive():
                self.close()
                self._start()
            complete = False
            try:
                self.pipe.send_bytes(os.fsencode(tmp))
                if not self.pipe.poll(timeout):
                    raise TimeoutError("实时规则初筛超时")
                status = self.pipe.recv_bytes()
                if status != b"ok":
                    raise RuntimeError(f"实时规则初筛失败（{status.decode()}）")
                with (folder / "clues.json").open(encoding="utf-8") as result:
                    data = json.load(result)
                complete = True
                return data
            except EOFError as exc:
                raise RuntimeError("实时规则初筛进程退出") from exc
            finally:
                if not complete:
                    self.close()


detector = Detector()
atexit.register(detector.close)
