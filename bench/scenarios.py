#!/usr/bin/env python3
"""What a web server does besides forwarding: files, answers from its cache, HTTPS, HTTP/2, HTTP/3 and a steady load.

usage: bench/scenarios.py [--check] SCENARIO JETGATE [NAME...]
SCENARIO is files, cache, https, handshakes, http2, http3 or steady, and with the OWASP rules guardedhttps or guardedhandshakes. JETGATE is the binary to test. NAME limits the test to some of the other
servers. With --check it only looks whether each server does what the scenario asks of it, in a few seconds. It needs root, wrk,
curl and openssl, and for the last three the programs that loads.sh builds. IMAGES is the folder that images.sh made. Each server
starts afresh and runs alone, on two cores or on BENCH_CORES, with 32 and with 4 connections for each core. A sample takes five
seconds, or BENCH_SECONDS. BENCH_SAMPLES gets one line for each. Run it several times and take the median.
Handshakes are more work for the client than for the server, so wrk gets eight cores for each one of the server.
With the rules every request is different, and a server that lets an attack through is not measured.
"""

import contextlib
import functools
import os
import re
import shutil
import signal
import subprocess
import sys
import time

from common import (
    ATTACKS,
    CORES,
    FEW,
    FOLDER,
    HELPERS,
    MANY,
    NoResponses,
    OPENED,
    SPREAD,
    SAME,
    SECONDS,
    application,
    beside,
    certificate,
    content,
    different,
    isolate,
    ours,
    parts,
    rules,
    running,
    save_samples,
    setup,
    split,
    status,
    stops_attacks,
    tried,
    wrk,
)
from servers import CACHES, FEWER, FIREWALLS, QUIC, SERVERS, WARM, competitors, program

APPLICATION, PORT = 38080, 38081
#: Streams on one connection at the same time, for HTTP/2 and HTTP/3.
STREAMS = 10
SCENES = ("files", "cache", "https", "handshakes", "http2", "http3", "steady", "guardedhttps", "guardedhandshakes")
#: Requests per second for each core of the server.
STEADY = (10000, 30000)
#: A thousand pages, one after the other.
PAGES = """
local n = 0
local id = 0
function setup(thread) id = id + 97; thread:set("n", id) end
function request() n = n + 1; return wrk.format("GET", "/1k?page=" .. n % 1000) end
"""


def named(port, path):
    """Has h2load ask for a name, as a browser does. OpenLiteSpeed ends each connection over HTTP/3 that comes without one."""
    return [f"--connect-to=127.0.0.1:{port}", f"https://www.example.org{path}"]


def h2load(cores, port, seconds, connections, more=(), path="/1k", size=1024):
    """Like wrk() in common.py, for HTTP/2 and HTTP/3."""
    threads, connections = split(len(cores), connections)
    OPENED.update(threads=threads, connections=connections, streams=STREAMS)
    log = FOLDER / "times"
    log.unlink(missing_ok=True)
    command = ["taskset", "-c", ",".join(cores), "h2load", f"-t{threads}", f"-c{connections}", f"-m{STREAMS}", f"-D{seconds}"]
    command += [f"--log-file={log}", "--tls13-ciphers=TLS_AES_128_GCM_SHA256", "--groups=X25519", *more]
    out = subprocess.run([*command, *named(port, path)], capture_output=True, text=True).stdout
    rate, done = re.search(r"([\d.]+) req/s", out), re.search(r"(\d+) succeeded, (\d+) failed, (\d+) errored, (\d+) timeout", out)
    good, amount = re.search(r"status codes: (\d+) 2xx, 0 3xx, 0 4xx, 0 5xx", out), re.search(r"\((\d+)\) data", out)
    if not (rate and done and good and amount) or done.groups()[1:] != ("0", "0", "0"):
        sys.exit(f"port {port} did not answer every request:\n{out}")
    count = int(done[1])
    # Under heavy load the run can end before the first answer.
    if not count:
        raise NoResponses(f"port {port} completed no requests. Check the load and the server log.\n{out}")
    if int(amount[1]) < 0.98 * size * count:
        sys.exit(f"port {port} sent less than {size} bytes for each request:\n{out}")
    # The third column is the time of a request in microseconds.
    times = subprocess.run(
        ["sort", "-n", "-S1G", "--parallel=8"], stdin=subprocess.Popen(["cut", "-f3", log], stdout=subprocess.PIPE).stdout, capture_output=True, text=True
    )
    times = times.stdout.split()
    OPENED.update({name: int(times[int(len(times) * part / 100)]) / 1000 for name, part in SPREAD.items()})
    return float(rate[1]), int(times[int(len(times) * 0.99)]) / 1000, count


def speaks(port, scheme, version, path):
    """The version, the status and the size of one answer, as curl sees it."""
    found = status(port, path, "%{http_version} %{http_code} %{size_download}", scheme)
    return (
        found.split()
        if version is None
        else subprocess.run(["h2load", "-n1", "-c1", *version, *named(port, path)], capture_output=True, text=True).stdout
    )


def main():
    check = "--check" in sys.argv
    rest = [word for word in sys.argv[1:] if word != "--check"]
    if len(rest) < 2 or rest[0] not in SCENES:
        sys.exit(__doc__)
    isolate()
    scene, jetgate, *chosen = rest
    guarded, scene = scene.startswith("guarded"), scene.removeprefix("guarded")
    field = FIREWALLS if guarded else SERVERS
    setups = {base: rules(base) for base in {base for *_, base, _ in FIREWALLS.values()}} if guarded else {}
    server, backend, load_cores = parts(heavy=8 if scene == "handshakes" else 0, alone=scene in ("files", "cache"))
    www = content({"1k": 1024, "64k": 65536})
    # The same work for every server: TLS 1.3 with the cipher and the key exchange that most browsers use on a server.
    (FOLDER / "openssl.cnf").write_text(
        "openssl_conf = all\n[all]\nssl_conf = ssl\n[ssl]\nsystem_default = load\n[load]\nMinProtocol = TLSv1.3\n"
        "Ciphersuites = TLS_AES_128_GCM_SHA256\nGroups = X25519\n"
    )
    pages = FOLDER / "pages.lua"
    pages.write_text(PAGES)
    tls = certificate() if scene in ("https", "handshakes", "http2", "http3") else None
    scheme = "https" if tls else "http"
    pull = functools.partial(wrk, load_cores, scheme=scheme)
    push = functools.partial(h2load, load_cores, more=["--alpn-list=h3" if scene == "http3" else "--alpn-list=h2"])
    again = different(close=True) if guarded else [*SAME, "-H", "Connection: close"]
    small, big = (different(), different("/64k")) if guarded else (SAME, SAME)
    # A handshake costs wrk more than the server. So it also gets the second thread of its cores, and each thread the same connections.
    every = sorted(beside(load_cores), key=int)
    if scene == "handshakes" and "wrk" in HELPERS:
        HELPERS["wrk"] = every

    def all_busy(connections):
        return max(1, round(connections / len(every))) * len(every)

    # The name of each case, how the load is made, its connections, its options, the path and the size of the answer.
    cases = {
        "files": [
            ("file, 1 KB", pull, MANY, SAME, "/files/1k", 1024),
            (f"file, 1 KB, {FEW} connections", pull, FEW, SAME, "/files/1k", 1024),
            ("file, 64 KB", pull, MANY, SAME, "/files/64k", 65536),
        ],
        "cache": [
            ("from the cache, 1 KB", pull, MANY, SAME, "/1k", 1024),
            (f"from the cache, 1 KB, {FEW} connections", pull, FEW, SAME, "/1k", 1024),
            ("from the cache, 1,000 pages", pull, MANY, [*SAME, "-s", str(pages)], "/1k", 1024),
            ("from the cache, 64 KB", pull, MANY, SAME, "/64k", 65536),
        ],
        "https": [
            ("HTTPS, 1 KB", pull, MANY, small, "/1k", 1024),
            (f"HTTPS, 1 KB, {FEW} connections", pull, FEW, small, "/1k", 1024),
            ("HTTPS, 64 KB", pull, MANY, big, "/64k", 65536),
        ],
        # The time wrk gives begins after the handshake, so only the number, the processor time and the memory count here.
        "handshakes": [
            ("HTTPS, a new connection each time", functools.partial(wrk, every, scheme=scheme), MANY, again, "/1k", 1024)
        ],
        "http2": [("HTTP/2, 1 KB", push, MANY, None, "/1k", 1024), (f"HTTP/2, 1 KB, {FEW} connections", push, FEW, None, "/1k", 1024)],
        "http3": [("HTTP/3, 1 KB", push, MANY, None, "/1k", 1024), (f"HTTP/3, 1 KB, {FEW} connections", push, FEW, None, "/1k", 1024)],
        "steady": [
            (f"steady, {rate:,} requests/s for each core", functools.partial(pull, program="wrk2"), MANY, [*SAME, f"-R{rate * CORES}"], "/1k", 1024)
            for rate in STEADY
        ],
    }[scene]
    # wrk2 looks for its pace for two seconds before it counts.
    seconds = (SECONDS or 5) + 2 * (scene == "steady")
    head = 'add_header Cache-Control "public, max-age=3600";' if scene == "cache" else ""
    behind = (backend, application(APPLICATION, www, len(backend), head=head))
    os.environ["OPENSSL_CONF"] = str(FOLDER / "openssl.cnf")

    def command(name):
        # What it wrote when it ran before.
        shutil.rmtree(FOLDER / name, ignore_errors=True)
        options = {"tls": tls, "cache": scene == "cache"}
        if name == "jetgate":
            return ours(jetgate, PORT, APPLICATION, workers=CORES, rules=setups.get("modsecurity"), files=www if scene == "files" else None, **options)
        image, path, configure, files, *firewall = field[name]
        if firewall:
            options.update(rules=setups[firewall[0]], module=firewall[1])
        able = {"files": files, "cache": name in CACHES, "http3": name in QUIC}.get(scene, True)
        found = able and program(image, path)
        return configure(found, setup(name, PORT, APPLICATION, www, CORES, quic=scene == "http3", **options)) if found else None

    for name in [*competitors(chosen, field), "jetgate"]:
        if not (start := command(name)):
            continue
        # The settings of the load are not for the servers.
        clean = ["env", "-u", "OPENSSL_CONF"]
        commands = {APPLICATION: (behind[0], [*clean, *behind[1]]), PORT: (server, [*clean, *start])}
        try:
            with running(commands, {PORT: name}, secure=[PORT] if tls else []) as pids:
                if scene == "cache":
                    # OpenLiteSpeed keeps nothing in its first second.
                    time.sleep(1)
                    for page in ["/1k", "/64k", *(f"/1k?page={n}" for n in range(1000))] if not check else ["/1k", "/1k"]:
                        status(PORT, page)
                if guarded:
                    stops_attacks(name, PORT, scheme)
                    print(f"{name} answered 403 to the {len(ATTACKS)} attacks", flush=True)
                if check:
                    print(f"{name}: {looks(scene, scheme, cases, pids)}", flush=True)
                    continue
                for title, load, connections, more, path, size in cases:
                    OPENED.clear()
                    few = guarded and name == FEWER
                    if few:
                        connections = min(connections, FEW)
                    if scene == "handshakes":
                        connections = all_busy(connections)
                    what = {"more": more} if more is not None else {}
                    tried(title, name, PORT, pids, functools.partial(load, connections=connections, path=path, size=size, **what), seconds, server, WARM * few)
        except SystemExit as reason:
            print(f"{name} fails: {reason}", flush=True)
            save_samples([{"case": scene, "failed": name, "reason": str(reason)}])


def looks(scene, scheme, cases, pids):
    """Whether the server does what the scenario is about."""
    if scene == "cache":
        # Without its application only an answer from the cache is left.
        for pid in subprocess.run(["fuser", f"{APPLICATION}/tcp"], capture_output=True, text=True).stdout.split():
            if int(pid) not in pids[PORT]:
                with contextlib.suppress(ProcessLookupError):
                    os.kill(int(pid), signal.SIGKILL)
        time.sleep(0.2)
        return speaks(PORT, scheme, None, "/1k")
    if scene in ("http2", "http3"):
        out = speaks(PORT, scheme, [f"--alpn-list=h{scene[-1]}"], "/1k")
        return " | ".join(re.findall(r"Application protocol: \S+|TLS Protocol: \S+|Cipher: \S+|\d+ succeeded|\d+ 2xx", out)) or f"FAILS {out[-300:]}"
    return [speaks(PORT, scheme, None, path) for path in dict.fromkeys(case[4] for case in cases)]


main()
