"""Runs inside the disposable lab pod. No network endpoint accepts fault commands."""
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.request import urlopen

FLAG = Path("/state/fault")
requests = 0


def fault():
    if FLAG.exists():
        command = json.loads(FLAG.read_text())
        if time.time() >= command["until"]:
            FLAG.unlink()
        elif command["mode"] == "crash":
            print("Lab process exit", flush=True)
            sys.exit(42)
        elif command["mode"] == "oom":
            FLAG.unlink()  # one attempt, even across container restarts
            print("Lab memory limit exercise", flush=True)
            # Bounded even if a runtime fails to enforce the 64 MiB cgroup.
            block = bytearray(96 * 1024 * 1024)
            block[::4096] = b"x" * (len(block) // 4096)
            time.sleep(1)
            del block


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        global requests
        if self.path == "/metrics":
            body = (f'http_requests_total{{status="200"}} {requests}\n'
                    'http_requests_total{status="500"} 0\n')
        elif self.path == "/work":
            requests += 1
            body = "ok"
        elif self.path == "/ready":
            body = "ready"
        else:
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.end_headers()
        self.wfile.write(body.encode())


def traffic():
    while True:
        time.sleep(2)
        try:
            with urlopen("http://127.0.0.1:8080/work", timeout=1) as reply:
                reply.read()
        except OSError:
            pass


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] in ("crash", "oom"):
        with FLAG.with_suffix(".tmp").open("x") as out:
            json.dump({"mode": sys.argv[1], "until": time.time() + 150}, out)
        os.replace(out.name, FLAG)
        sys.exit(0)
    fault()
    server = HTTPServer(("0.0.0.0", 8080), Handler)
    server.timeout = .5
    threading.Thread(target=traffic, daemon=True).start()
    while True:
        server.handle_request()
        fault()
