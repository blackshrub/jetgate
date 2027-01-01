#!/usr/bin/env python3
"""Counts the requests that get no answer while the server is changed and replaced.

usage: bench/changes.py PROGRAM [SECONDS [FILE]]
Starts PROGRAM with two workers. Of the 64 HTTP/1.1 clients, a third asks without a pause, a third waits up to
50 ms between two requests, as browsers do, and a third opens a new connection each time. The script waits half a second before
each change. It reloads the configuration three times, then starts a new process with the fourth change and repeats the cycle.
A request counts as lost if the connection was refused, was closed before the last byte of the answer, or if the answer is not
the page of one of the two configurations.
FILE gets the answers of each tenth of a second and the moments of all changes, for the picture on the website.
Run it in a network of its own: unshare --net bash -c 'ip link set lo up; bench/changes.py PROGRAM'
"""
import json
import multiprocessing
import os
import random
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from queue import Empty

import gather

PORT, PROCESSES, EACH = 18080, 8, 8
PAGES = {b"one" * 341 + b"\n", b"two" * 341 + b"\n"}
REQUEST = b"GET /page.txt HTTP/1.1\r\nHost: example.org\r\n\r\n"


def is_ready():
    """Whether the server sends the page. What fails before the server runs is no lost request."""
    try:
        with socket.create_connection(("127.0.0.1", PORT), 1) as connection:
            connection.sendall(REQUEST.replace(b"\r\n\r\n", b"\r\nConnection: close\r\n\r\n"))
            answer = b"".join(iter(lambda: connection.recv(65536), b""))
        return answer.startswith(b"HTTP/1.1 200") and answer.partition(b"\r\n\r\n")[2] in PAGES
    except OSError:
        return False


def visitor(kind, start, until, counts, tenths):
    """Asks for the page again and again. counts: answered, lost, connections opened, the longest answer in seconds."""
    connection, rest, dice = None, b"", random.Random()
    while time.monotonic() < until:
        try:
            if connection is None:
                connection, rest = socket.create_connection(("127.0.0.1", PORT), 10), b""
                connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                counts[2] += 1
            begin = time.monotonic()
            connection.sendall(REQUEST)
            while b"\r\n\r\n" not in rest:
                rest += connection.recv(65536) or (_ for _ in ()).throw(ConnectionError("closed before the answer"))
            head, _, rest = rest.partition(b"\r\n\r\n")
            head = head.lower()
            length = int(head.split(b"\r\ncontent-length:")[1].split(b"\r\n")[0])
            while len(rest) < length:
                rest += connection.recv(65536) or (_ for _ in ()).throw(ConnectionError("closed within the answer"))
            body, rest = rest[:length], rest[length:]
            if not head.startswith(b"http/1.1 200") or body not in PAGES:
                raise ConnectionError(f"another answer: {head[:80]!r}")
            finished = time.monotonic()
            counts[3] = max(counts[3], finished - begin)
            counts[0] += 1
            if finished < until:
                tenths[int((finished - start) * 10)] += 1
            if kind == 2 or b"\r\nconnection: close" in head:
                connection.close()
                connection = None
        except (OSError, IndexError, ValueError) as error:
            counts[1] += 1
            print(f"lost: {error}", file=sys.stderr)
            if connection:
                connection.close()
            connection = None
        if kind == 1:
            time.sleep(dice.random() / 20)
    if connection:
        connection.close()


def visitors(number, start, until, results):
    counts = [[0, 0, 0, 0.0] for _ in range(EACH)]
    tenths = [[0] * round((until - start) * 10) for _ in range(EACH)]
    gather.visit_all(visitor, [((number * EACH + i) % 3, start, until, counts[i], tenths[i]) for i in range(EACH)])
    if any(not (answered or lost) for answered, lost, _, _ in counts):
        sys.exit("A client had no time to send a request. Repeat the run with more seconds.")
    results.put([sum(c[0] for c in counts), sum(c[1] for c in counts), sum(c[2] for c in counts), max(c[3] for c in counts), [sum(all) for all in zip(*tenths)]])


def collect(crowd, results):
    totals = []
    while len(totals) < len(crowd):
        try:
            totals.append(results.get(timeout=1))
        except Empty:
            if any(p.exitcode not in (None, 0) for p in crowd) or (all(p.exitcode is not None for p in crowd) and results.empty()):
                sys.exit("A client stopped without reporting its requests. Check its error and repeat the run.")
    for process in crowd:
        process.join()
        if process.exitcode:
            sys.exit("A client failed. Check its error and repeat the run.")
    return totals


def counted(number, noun):
    return f"{number:,} {noun}" + ("" if number == 1 else "s")


def main():
    if not 2 <= len(sys.argv) <= 4:
        sys.exit("Run bench/changes.py PROGRAM [SECONDS [FILE]].")
    try:
        seconds = int(sys.argv[2]) if len(sys.argv) > 2 else 60
    except ValueError:
        seconds = 0
    if seconds < 1:
        sys.exit("Give a positive whole number of seconds, for example bench/changes.py PROGRAM 60.")
    program = os.path.abspath(sys.argv[1])
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        folder.chmod(0o755)
        for page in PAGES:
            (folder / page[:3].decode()).mkdir()
            (folder / page[:3].decode() / "page.txt").write_bytes(page)
        config = folder / "site.conf"

        def write(word):
            config.with_suffix(".new").write_text(f"workers 2\nexample.org {{\n  listen 127.0.0.1:{PORT}\n  files {folder}/{word}\n}}\n")
            config.with_suffix(".new").rename(config)

        write("one")
        environment = {**os.environ, "JETGATE_STATE": str(folder / "state")}
        server = subprocess.Popen([program, str(config)], env=environment, stdout=subprocess.DEVNULL)
        crowd = []
        try:
            for _ in range(100):
                if is_ready():
                    break
                time.sleep(0.1)
            else:
                sys.exit("The server does not send the page. Check its messages and repeat the run.")
            results, start = multiprocessing.Queue(), time.monotonic()
            until, moments = start + seconds, {"reload": [], "restart": []}
            for number in range(PROCESSES):
                process = multiprocessing.Process(target=visitors, args=(number, start, until, results))
                process.start()
                crowd.append(process)
            turn = 0
            while time.monotonic() < until - 1:
                time.sleep(0.5)
                turn += 1
                write("two" if turn % 2 else "one")
                word = "restart" if turn % 4 == 0 else "reload"
                done = subprocess.run([program, word, str(config)], env=environment, capture_output=True, text=True)
                if done.returncode:
                    sys.exit(f"{word}: {done.stdout}{done.stderr}")
                finished = time.monotonic()
                if finished >= until:
                    sys.exit(f"The {word} finished after the run. Repeat the run with more seconds.")
                moments[word].append(round(finished - start, 2))
            totals = collect(crowd, results)
        finally:
            for process in crowd:
                if process.is_alive():
                    process.terminate()
                process.join()
            server.terminate()
            try:
                server.wait(20)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
                raise
    answered, lost, opened = (sum(t[i] for t in totals) for i in range(3))
    reloads, restarts = len(moments["reload"]), len(moments["restart"])
    print(f"{counted(answered, 'request')} answered over {counted(opened, 'connection')} in {seconds} s, "
          f"{counted(reloads, 'reload')}, {counted(restarts, 'restart')}")
    print(f"{counted(lost, 'request')} lost, the longest answer took {1000 * max(t[3] for t in totals):.0f} ms")
    if len(sys.argv) > 3:
        tenths = [sum(all) for all in zip(*(t[4] for t in totals))]
        run = {"seconds": seconds, "answered": answered, "lost": lost, "connections": opened, "changes": moments["reload"], "upgrades": moments["restart"], "tenths": tenths}
        Path(sys.argv[3]).write_text(json.dumps(run) + "\n")


if __name__ == "__main__":
    main()
