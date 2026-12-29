#!/usr/bin/env python3
"""Check planned upgrades and rollbacks under HTTP/1.1 traffic on Linux.

unshare --net sh -c 'ip link set lo up && python3 upgrades.py ./previous ./candidate 1000'
"""

import argparse
import ctypes
import hashlib
import http.client
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HOST, PORT = "127.0.0.1", 18128


def client():
    return http.client.HTTPConnection(HOST, PORT, timeout=10)


def visit(connection, first, last):
    connection.request("GET", "/", headers={"Host": "version.test"})
    reply = connection.getresponse()
    body = reply.read()
    turn = int(reply.getheader("X-Revision"))
    expected = f"revision-{turn}".encode()
    if (
        not first <= turn <= last
        or reply.status != 200
        or body != expected
        or reply.getheader("Content-Length") != str(len(expected))
    ):
        raise RuntimeError(f"Expected revision {first} to {last}, received {reply.status} revision {turn} with body {body!r}")
    return reply.will_close


def fresh(first, last):
    visitor = client()
    try:
        visit(visitor, first, last)
    finally:
        visitor.close()


def run(root, builds, cycles, epoll):
    program, config, pidfile = root / "jetgate", root / "site.conf", root / "pid"
    env = {"JETGATE_STATE": str(root / "state"), "HOME": str(root), "TMPDIR": str(root)}
    if epoll:
        env["JETGATE_WITHOUT_IO_URING"] = "1"

    def install(turn):
        draft = root / "next"
        os.link(builds[turn % 2], draft)
        draft.replace(program)
        draft.write_text(
            f"workers 2\npid-file {pidfile}\nversion.test {{\nlisten {HOST}:{PORT}\nheader X-Revision {turn}\nrespond 200 revision-{turn}\n}}\n"
        )
        draft.replace(config)

    def identity(pid, turn):
        if int(pidfile.read_text()) != pid or not builds[turn % 2].samefile(f"/proc/{pid}/exe"):
            raise RuntimeError(f"Unexpected process or executable at revision {turn}, expected process {pid}")
        if turn < 2:
            status = subprocess.check_output([program, "status", str(pid)], env=env, text=True, timeout=10)
            workers = next(line.strip() for line in status.splitlines() if line.strip().startswith("Workers"))
            if epoll and not workers.endswith("with epoll"):
                raise RuntimeError(f"Expected epoll. Received {workers!r}")
            print(json.dumps(dict(revision=turn, workers=workers)), flush=True)

    stop = threading.Event()
    revision = answered = 0

    def traffic():
        nonlocal answered
        while not stop.is_set():
            start = revision
            fresh(start, start + 1)
            answered += 1
            stop.wait(0.002)

    install(0)
    started = time.monotonic()
    with (root / "server.log").open("w+") as log:
        server = subprocess.Popen(
            [program, config],
            cwd=root,
            env=env,
            start_new_session=True,
            stdout=log,
            stderr=log,
        )
        pid = server.pid
        try:
            while not pidfile.exists() or pidfile.read_text().strip() != str(pid):
                if server.poll() is not None or time.monotonic() - started > 30:
                    raise RuntimeError("jetgate did not start")
                time.sleep(0.01)
            identity(pid, 0)
            with ThreadPoolExecutor(max_workers=1) as pool:
                work = pool.submit(traffic)
                try:
                    for turn in range(1, 2 * cycles + 1):
                        waiting = client()
                        try:
                            if visit(waiting, turn - 1, turn - 1) or waiting.sock is None:
                                raise RuntimeError("Expected a persistent connection before the change")
                            install(turn)
                            before = answered
                            output = subprocess.check_output(
                                [program, "restart", str(pid)],
                                env=env,
                                text=True,
                                timeout=30,
                            )
                            if work.done():
                                work.result()
                            # The first completion can belong to an earlier request.
                            if answered - before < 2:
                                raise RuntimeError(f"Insufficient background responses during restart {turn}")
                            match = re.search(r"has taken over as process (\d+)\.", output)
                            if not match or int(match[1]) == pid:
                                raise RuntimeError(f"No process change at revision {turn}. {output}")
                            pid = int(match[1])
                            identity(pid, turn)
                            revision = turn
                            fresh(turn, turn)
                            if not visit(waiting, turn - 1, turn - 1):
                                raise RuntimeError("Expected the old process to close the connection after one last response")
                        finally:
                            waiting.close()
                        if turn % 200 == 0 or cycles <= 2:
                            print(
                                json.dumps(
                                    dict(
                                        transitions=turn,
                                        background=answered,
                                        pid=pid,
                                        seconds=round(time.monotonic() - started, 3),
                                    )
                                ),
                                flush=True,
                            )
                finally:
                    stop.set()
                    work.result()
            server.terminate()
            if server.wait(timeout=20) != 0:
                raise RuntimeError(f"Server exited with status {server.returncode}")
        except BaseException:
            log.seek(max(0, log.tell() - 2000))
            print(log.read(), flush=True)
            raise
        finally:
            try:
                os.killpg(server.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            server.wait()
            while True:
                try:
                    os.waitpid(-server.pid, 0)
                except ChildProcessError:
                    break
    print(
        json.dumps(
            dict(
                upgrades=cycles,
                rollbacks=cycles,
                background=answered,
                probes=6 * cycles,
                checked=answered + 6 * cycles,
                failed=0,
                seconds=round(time.monotonic() - started, 3),
            )
        ),
        flush=True,
    )


def interrupted(number, frame):
    raise SystemExit(128 + number)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("previous", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("cycles", nargs="?", type=int, default=1000)
    parser.add_argument("--epoll", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.cycles <= 1000:
        parser.error("Choose 1 to 1000 upgrade and rollback pairs.")
    if socket.if_nameindex() != [(1, "lo")] or os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net"):
        parser.error("Start with unshare --net and enable only the loopback interface. See --help.")
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGHUP, interrupted)
    # PR_SET_CHILD_SUBREAPER lets us reap any orphaned descendants if the server fails.
    if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) != 0:
        raise RuntimeError("Cannot take responsibility for orphaned processes")
    with tempfile.TemporaryDirectory(dir=".") as temp:
        root = Path(temp).resolve()
        builds = (root / "previous", root / "candidate")
        for source, target in zip((args.previous, args.candidate), builds):
            shutil.copyfile(source, target)
            target.chmod(0o700)
        digests = [hashlib.sha256(path.read_bytes()).hexdigest() for path in builds]
        if digests[0] == digests[1]:
            parser.error("Supply two different builds.")
        print(
            json.dumps(dict(previous=digests[0], candidate=digests[1], initial="candidate", forced_epoll=args.epoll)),
            flush=True,
        )
        # The original process remains the supervisor throughout the run.
        # Start on the candidate, then roll back and upgrade in each pair.
        run(root, builds[::-1], args.cycles, args.epoll)


if __name__ == "__main__":
    main()
