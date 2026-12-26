"""断网回环复测恒脑连接释放。仅发送固定测试记录，不读取平台凭据或触发处置。"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from scripts.ops import patrol_queue, stream_recheck
from scripts.ops import realtime_watch_trigger as watch


def _payload(case):
    result = {
        "case_id": case, "attacker_ip": "192.0.2.1", "victim_asset": "web-prod-01",
        "attack_type": "none", "is_malicious": False, "risk_level": "LOW",
        "recommended_action": "none", "requires_human_approval": False,
        "evidence_log_ids": ["LOG-20261226-6001"], "attack_chain_summary": "Normal access.",
        "unknown_items": "No additional observations.",
    }
    return json.dumps({"code": 0, "data": {"results": result}}).encode()


def run(mode):
    calls, closed = [], []
    stop = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            case = json.loads(body["inputs"]["input"])["case_id"]
            index = int(case[-2:])
            calls.append(index)
            payload = _payload(case)
            try:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                if index < 3 and mode == "headers":
                    self.flush_headers()
                    for _ in range(60):
                        if stop.wait(0.05):
                            return
                        self.wfile.write(b"X-Progress: pending\r\n")
                self.end_headers()
                if index < 3 and mode == "body":
                    for _ in range(60):
                        if stop.wait(0.05):
                            return
                        self.wfile.write(b" ")
                self.wfile.write(payload)
            except OSError:
                closed.append(index)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server, tempfile.TemporaryDirectory() as directory:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        root = Path(directory)
        patrol_queue.initialize(root)
        cfg = {"base_url": f"http://127.0.0.1:{server.server_port}",
               "agent_id": "fixture", "app_key": "fixture", "app_secret": "fixture"}

        def invoke(index):
            case = f"INV-STREAM-{index:018d}"
            request = {"case_id": case, "run_mode": "evaluation"}
            started = time.monotonic()
            reply, _, late = stream_recheck.receive(request, cfg, root, 1, started)
            return {"status": reply["status"], "error": reply.get("error"), "late": late,
                    "transport": reply.get("transport"),
                    "elapsed": round(time.monotonic() - started, 3)}

        try:
            with patch.dict(os.environ, {"SECLOG_SCOPE_DATABASE": "", "NO_PROXY": "127.0.0.1",
                                         "no_proxy": "127.0.0.1"}), patch.object(
                watch, "INVESTIGATION_TIMEOUT_SECONDS", 0.7,
            ), patch.object(watch, "LATE_RECEIVE_SECONDS", 0.3), ThreadPoolExecutor(max_workers=2) as pool:
                slow = list(pool.map(invoke, (1, 2)))
                quick = invoke(3)
                time.sleep(0.2)
                return {"mode": mode, "slow": slow, "next": quick, "server_received": sorted(calls),
                        "closed_before_cleanup": sorted(closed)}
        finally:
            stop.set()
            server.shutdown()


if __name__ == "__main__":
    print(json.dumps([run("body"), run("headers")]))
