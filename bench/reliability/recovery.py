#!/usr/bin/env python3
"""Verify application failover and recovery in a private Linux network namespace.

unshare --net sh -c 'ip link set lo up && python3 recovery.py ./jetgate'
"""

import argparse
import json
import os
import socket
import subprocess
import tempfile
import threading
import time
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import TCPServer

HOST = "127.0.0.1"
PORT = 18080
PAUSE_MS = 100


@contextmanager
def application(name, events):
    class Handler(BaseHTTPRequestHandler):
        timeout = 5

        def do_GET(self):
            status = 503 if self.server.down else 200
            body = f"{name} {status} {self.path}\n".encode()
            events.append((name, status, self.path))
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    with TCPServer((HOST, 0), Handler) as server:
        server.down = False
        thread = threading.Thread(target=server.serve_forever, args=(0.05,))
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def start(program, primary, backup):
    with tempfile.TemporaryDirectory() as folder, tempfile.TemporaryFile() as log:
        path = Path(folder)
        config = path / "site.conf"
        config.write_text(f"""workers 2
group shop {{
    {HOST}:{primary.server_address[1]} failures 1 pause {PAUSE_MS}ms
    {HOST}:{backup.server_address[1]} backup
}}
example.org {{
    listen {HOST}:{PORT}
    app shop
    retry 503
}}
""")
        env = {"JETGATE_STATE": str(path / "state"), "HOME": str(path), "TMPDIR": str(path)}
        process = subprocess.Popen([program, config], cwd=path, env=env, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 15
            while process.poll() is None and time.monotonic() < deadline:
                try:
                    socket.create_connection((HOST, PORT), timeout=1).close()
                    break
                except ConnectionRefusedError:
                    time.sleep(0.02)
            else:
                raise RuntimeError("jetgate did not start")
            yield
            if process.poll() is not None:
                raise RuntimeError("jetgate exited during the test")
        except Exception:
            log.seek(max(0, log.tell() - 2048))
            print(log.read().decode(errors="replace"), flush=True)
            raise
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
        if process.returncode:
            raise RuntimeError(f"jetgate exited with status {process.returncode}")


def check(path, events, *expected):
    with closing(HTTPConnection(HOST, PORT, timeout=5)) as client:
        client.request("GET", path, headers={"Host": "example.org", "Connection": "close"})
        answer = client.getresponse()
        body = answer.read()
    want = [(name, status, path) for name, status in expected]
    target = f"{expected[-1][0]} 200 {path}\n".encode()
    if events != want or answer.status != 200 or body != target:
        raise RuntimeError(f"{path} expected {want}, got {events}, HTTP {answer.status}, {body[:100]!r}")
    events.clear()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program", type=Path)
    parser.add_argument("--cycles", type=int, default=1000)
    args = parser.parse_args()
    if not 1 <= args.cycles <= 1000:
        parser.error("Choose between 1 and 1000 cycles.")
    if socket.if_nameindex() != [(1, "lo")] or os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net"):
        parser.error("Run in a private network namespace with only loopback enabled.")
    events = []
    with application("primary", events) as primary, application("backup", events) as backup:
        with start(args.program.resolve(strict=True), primary, backup):
            for cycle in range(1, args.cycles + 1):
                check(f"/before/{cycle}", events, ("primary", 200))
                primary.down = True
                check(f"/during/{cycle}", events, ("primary", 503), ("backup", 200))
                primary.down = False
                # The primary is healthy again, but still excluded during its pause.
                check(f"/paused/{cycle}", events, ("backup", 200))
                # Let the configured exclusion period expire before the next request.
                time.sleep((PAUSE_MS + 5) / 1000)
                check(f"/after/{cycle}", events, ("primary", 200))
    print(
        json.dumps(
            {
                "cycles": args.cycles,
                "pause_ms": PAUSE_MS,
                "primary_503": args.cycles,
                "backup_200": 2 * args.cycles,
                "recovered": args.cycles,
                "verified": 4 * args.cycles,
            }
        )
    )


if __name__ == "__main__":
    main()
