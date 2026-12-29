#!/usr/bin/env python3
"""Check a single jetgate process, including its firewall counters, in a private network."""

import argparse
import hashlib
import http.client
import os
import re
import socket
import subprocess
import tempfile
import time
from contextlib import closing
from pathlib import Path

TOTALS = {"smoke": 4096, "trial": 4_166_656, "full": 1_000_000_000}
CONFIG = """workers 12
log off
files.test {
    listen 127.0.0.1:18080
    files www
    header X-Sequence {query.seq}
}
stats.test {
    listen 127.0.0.1:18081
    /metrics { metrics }
}
"""


def counters():
    with closing(http.client.HTTPConnection("127.0.0.1", 18081, timeout=10)) as client:
        client.request("GET", "/metrics", headers={"Host": "stats.test"})
        response = client.getresponse()
        text = response.read().decode()
        if response.status != 200:
            raise RuntimeError(f"Expected metrics. Received {response.status} {text[:200]}")
    return {
        name: sum(int(n) for n in re.findall(rf'^jetgate_{name}{{[^}}]*site="files.test"[^}}]*}} (\d+)$', text, re.M))
        for name in ("requests_total", "firewall_requests_total")
    }


def sample(pid, start):
    proc = Path(f"/proc/{pid}")
    status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
    memory = [int(status[key].split()[0]) for key in ("VmRSS", "RssAnon", "Threads")]
    counts = counters()
    print(f"{time.monotonic() - start:.3f}", *counts.values(), *memory, len(os.listdir(proc / "fd")), flush=True)
    return counts


def measure(program, mode, root):
    config = root / "jetgate.conf"
    config.write_text(CONFIG)
    # Workers drop privileges. Allow traversal only, with read access to synthetic pages.
    root.chmod(0o711)
    (root / "www").mkdir()
    (root / "www").chmod(0o755)
    for page, size in enumerate((256, 1024, 4096, 16384)):
        (root / f"www/{page}.txt").write_bytes(bytes([ord("a") + size.bit_length() - 1]) * size)
        (root / f"www/{page}.txt").chmod(0o644)
    env = {"JETGATE_STATE": str(root / "state"), "HOME": str(root), "TMPDIR": str(root)}
    with subprocess.Popen([program, config], cwd=root, env=env) as server:
        try:
            for _ in range(300):
                if server.poll() is not None:
                    raise RuntimeError("Server exited during startup")
                try:
                    counters()
                    break
                except ConnectionRefusedError:
                    time.sleep(0.1)
            else:
                raise TimeoutError("No response on the metrics listener after 30 seconds")
            status = subprocess.check_output([program, "status", str(server.pid)], env=env, timeout=10, text=True)
            print(next(line.strip() for line in status.splitlines() if line.strip().startswith("Workers")))
            print("seconds responses inspected rss_KiB anonymous_KiB threads descriptors", flush=True)
            start = time.monotonic()
            with subprocess.Popen(
                [Path(__file__).with_name("verify").resolve(), mode], stdout=subprocess.PIPE, text=True
            ) as client:
                try:
                    while True:
                        try:
                            out, _ = client.communicate(timeout=30)
                            break
                        except subprocess.TimeoutExpired:
                            sample(server.pid, start)
                            if time.monotonic() - start > (13500 if mode == "full" else 180):
                                raise TimeoutError("Verification exceeded the time limit")
                finally:
                    if client.poll() is None:
                        client.kill()
            if client.returncode:
                raise RuntimeError(f"Verification failed with exit code {client.returncode}")
            expected = int(re.search(r"^verified (\d+)$", out, re.M)[1])
            if expected != TOTALS[mode]:
                raise RuntimeError(f"Expected {TOTALS[mode]} responses for {mode}, received {expected}")
            # Worker counters can trail the final write to a socket.
            until = time.monotonic() + 5
            final = sample(server.pid, start)
            while min(final.values()) < expected and time.monotonic() < until:
                time.sleep(0.05)
                final = sample(server.pid, start)
            if any(n != expected for n in final.values()):
                raise RuntimeError(f"Client verified {expected}, server counters were {final}")
            print(out, end="", flush=True)
        finally:
            server.terminate()
            try:
                server.wait(timeout=15)
            except subprocess.TimeoutExpired:
                server.kill()
                raise
        if server.returncode:
            raise RuntimeError(f"jetgate exited with status {server.returncode}")
    print("clean shutdown", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program", type=Path)
    parser.add_argument("mode", choices=TOTALS)
    args = parser.parse_args()
    if socket.if_nameindex() != [(1, "lo")] or os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net"):
        parser.error("Run in a private network namespace with only loopback up.")
    print(args.mode, "SHA-256", hashlib.sha256(args.program.read_bytes()).hexdigest(), flush=True)
    with tempfile.TemporaryDirectory() as folder:
        measure(args.program.resolve(), args.mode, Path(folder))


if __name__ == "__main__":
    main()
