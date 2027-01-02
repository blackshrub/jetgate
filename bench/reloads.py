#!/usr/bin/env python3
"""Check each reload with a new HTTP connection, first with default I/O and then with epoll.

Run in a private Linux network namespace with only loopback enabled.
unshare --net sh -c 'ip link set lo up && python3 bench/reloads.py ./jetgate 5000'
"""

import argparse
import http.client
import http.server
import os
import signal
import socket
import subprocess
import tempfile
import threading
from pathlib import Path

HOST = "127.0.0.1"


class Application(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


def check(port, revision):
    client = http.client.HTTPConnection(HOST, port, timeout=10)
    try:
        client.request("GET", "/", headers={"Connection": "close"})
        reply = client.getresponse()
        got = reply.status, reply.getheader("X-Revision"), reply.read()
        if got != (200, str(revision), b"ok"):
            raise RuntimeError(f"Wrong response after reload {revision}. Received {got!r}")
    finally:
        client.close()


def serving(pid):
    """The process that serves the visitors. If root has started jetgate, that is a child of the one that was started."""
    for child in subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True).stdout.split():
        if b"JETGATE_GUARD=" in Path(f"/proc/{child}/environ").read_bytes():
            return int(child)
    return pid


def sample(pid):
    proc = Path(f"/proc/{serving(pid)}")
    fields = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
    return int(fields["RssAnon"].split()[0]), int(fields["Threads"]), len(os.listdir(proc / "fd"))


def wait_for(server, message):
    line = "no message"
    signal.alarm(30)
    try:
        for line in server.stderr:
            if message in line:
                return
        raise RuntimeError(f"jetgate stopped before reporting {message!r}. Last message was {line.strip()!r}")
    finally:
        signal.alarm(0)


def run(program, count, origin, root, force_epoll):
    with socket.socket() as listener:
        listener.bind((HOST, 0))
        port = listener.getsockname()[1]
    config = root / "jetgate.conf"

    def write(revision):
        draft = root / "new"
        draft.write_text(f"workers 2\nhttp://{HOST}:{port} {{\napp {HOST}:{origin}\nheader X-Revision {revision}\n}}\n")
        draft.replace(config)

    write(0)
    env = {"JETGATE_STATE": str(root / "state"), "HOME": str(root), "TMPDIR": str(root)}
    if force_epoll:
        env["JETGATE_WITHOUT_IO_URING"] = "1"
    samples = []
    with subprocess.Popen([program, config], env=env, stderr=subprocess.PIPE, text=True) as server:
        try:
            wait_for(server, "listening on")
            status = subprocess.check_output([program, "status", str(server.pid)], env=env, text=True, timeout=10)
            workers = next(line.strip() for line in status.splitlines() if line.strip().startswith("Workers"))
            if force_epoll and not workers.endswith("with epoll"):
                raise RuntimeError(f"Expected epoll. Received {workers!r}")
            print("Forced epoll" if force_epoll else "Default", workers, flush=True)
            for revision in range(1, count + 1):
                write(revision)
                server.send_signal(signal.SIGHUP)
                wait_for(server, "in use as it is now")
                check(port, revision)
                if revision % 250 == 0 or revision == count:
                    samples.append(sample(server.pid))
        finally:
            server.terminate()
            try:
                server.wait(timeout=15)
            except subprocess.TimeoutExpired:
                server.kill()
                raise
        if server.returncode:
            raise RuntimeError(f"jetgate exited with status {server.returncode}")
    memory, threads, files = zip(*samples)
    print(
        f"Verified reloads {count}, samples {len(samples)}, RssAnon {min(memory)}–{max(memory)} KiB "
        f"(first {memory[0]}, last {memory[-1]}), threads {min(threads)}–{max(threads)}, "
        f"open descriptors {min(files)}–{max(files)}"
    )


def timeout(*args):
    raise TimeoutError("No confirmation from jetgate within 30 seconds. Check the server configuration and binary.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("program", type=Path)
    parser.add_argument("count", nargs="?", type=int, default=5000)
    args = parser.parse_args()
    if args.count < 1:
        parser.error("Choose at least one reload per run.")
    if socket.if_nameindex() != [(1, "lo")] or os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net"):
        parser.error("Use unshare --net and bring up only the loopback interface. See --help.")
    signal.signal(signal.SIGALRM, timeout)
    with http.server.ThreadingHTTPServer((HOST, 0), Application) as app:
        threading.Thread(target=app.serve_forever, daemon=True).start()
        try:
            for force in (False, True):
                with tempfile.TemporaryDirectory() as folder:
                    run(args.program.resolve(), args.count, app.server_port, Path(folder), force)
        finally:
            app.shutdown()


if __name__ == "__main__":
    main()
