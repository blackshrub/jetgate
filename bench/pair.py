#!/usr/bin/env python3
"""Compare two builds of jetgate on the same two cores, alternating which goes first.

As root on an idle Linux machine with curl, wrk and 18 cores:
    python3 bench/pair.py BEFORE AFTER [--check] [--eight]

The first binary also serves the same files from eight application ports on eight
other cores. The last eight generate HTTP/1.1 load and check every response.
By default each file gets six rounds at 64 connections. --eight adds /1k at
8 connections and runs all cases four times per port assignment. Group the
results by firewall setting, file and connections before comparing builds.
--check only checks the configuration and responses, without generating load.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import time
from itertools import product
from pathlib import Path

from common import FOLDER, SAME, content, cpu, isolate, quiet_cores, running, status, watched, wrk

BACKENDS = range(38080, 38088)
BUILDS = {38180: "before", 38181: "after"}
CASES = {"1k": 1024, "turns.txt": 1024, "key.txt": 1024, "cache.txt": 1024, "large.txt": 65536}
CHECK = """
local threads = {}
function setup(t) table.insert(threads, t) end
local expected = string.rep("x", SIZE)
checked = 0
function response(status, headers, body)
    if status ~= 200 or body ~= expected then return end
    if wrk.path == "/cache.txt" and (headers["X-Cache"] or headers["x-cache"]) ~= "HIT" then return end
    checked = checked + 1
end
function done(summary, latency, requests)
    local count = 0
    for _, t in ipairs(threads) do count = count + t:get("checked") end
    if count ~= summary.requests and wrk.path == "/cache.txt" then
        print("Check that every /cache.txt response has X-Cache: HIT and the expected body.")
    end
    print("Checked responses: " .. count)
end
"""


def server(binary, name, workers, settings):
    folder = FOLDER / name
    folder.mkdir()
    (folder / "jetgate.conf").write_text(f"workers {workers}\nlog off\nrules update off\n{settings}\n")
    return ["env", f"JETGATE_STATE={folder}/state", str(binary), str(folder)]


def frontend(port, guarded):
    members = "".join(f"  127.0.0.1:{p}\n" for p in BACKENDS)
    return f"""group pool {{
{members}}}
group keyed {{
{members}  pick by {{uri}}
}}
* {{
  listen 127.0.0.1:{port}
  rules {"responses on" if guarded else "off"}
  app 127.0.0.1:{BACKENDS.start}
  /turns.txt app pool
  /key.txt app keyed
  /cache.txt {{
    app pool
    cache 10m
    header X-Cache {{cache}}
  }}
}}"""


def validate(port, guarded):
    for name, size in CASES.items():
        url = f"http://127.0.0.1:{port}/{name}"
        body = subprocess.check_output(["curl", "-fsS", "-m", "5", "-H", "Host: www.example.org", "-A", "Mozilla/5.0", url])
        if body != b"x" * size:
            raise SystemExit(f"Incorrect body at {url}")
    if status(port, "/cache.txt", "%header{x-cache}").strip().upper() != "HIT":
        raise SystemExit(f"No cache hit on port {port}")
    if status(port, "/error.html") != ("403" if guarded else "200"):
        raise SystemExit(f"Unexpected response inspection result on port {port}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--eight", action="store_true", help="include /1k at 8 connections and swap ports after four rounds")
    args = parser.parse_args()
    isolate()
    cores = quiet_cores(18)
    if len(cores) < 18:
        raise SystemExit("Select a machine with at least 18 available CPUs.")
    builds = [b.resolve(strict=True) for b in args.builds]
    print(json.dumps({"sha256": [hashlib.sha256(b.read_bytes()).hexdigest() for b in builds], "cpus": cores, "kernel": os.uname().release}))
    www = content(CASES)
    (www / "error.html").write_text("<p>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version</p>")
    listen = "".join(f"listen 127.0.0.1:{port}\n" for port in BACKENDS)
    # A separate inode prevents the application and only one frontend from sharing executable pages in PSS.
    application = FOLDER / "origin"
    shutil.copy(builds[0], application)
    backend = server(application, "application", 8, f"rules off\n* {{\n{listen}files {www}\n}}")
    workloads = [(name, 64) for name in CASES]
    ports = tuple(BUILDS)
    assignments = [ports]
    if args.eight:
        workloads.insert(0, ("1k", 8))
        assignments.append(ports[::-1])
    rounds = 4 if args.eight else 6
    for guarded, (phase, ports) in product((False, True), enumerate(assignments)):
        names = dict(zip(ports, BUILDS.values()))
        commands = {BACKENDS.start: (cores[2:10], backend)}
        for port, binary in zip(ports, builds):
            commands[port] = (cores[:2], server(binary, f"{names[port]}-{guarded}-{port}", 2, frontend(port, guarded)))
        with running(commands, names) as pids:
            for port in ports:
                validate(port, guarded)
            print(json.dumps({"firewall_and_responses": guarded, "ports": names, "checks": "passed"}), flush=True)
            if args.check:
                continue
            for name, connections in workloads:
                size = CASES[name]
                script = FOLDER / "check.lua"
                script.write_text(CHECK.replace("SIZE", str(size)))
                for turn in range(rounds):
                    for position, port in enumerate(ports if turn % 2 == 0 else ports[::-1], 1):
                        start = cpu(pids[port])
                        with watched(pids[port]) as samples:
                            rate, p99, count = wrk(cores[10:], port, 3, connections, [*SAME, "-s", str(script)], f"/{name}", size, checked=True)
                        cost = (cpu(pids[port]) - start) * 1e6 / count
                        print(json.dumps({"build": names[port], "firewall_and_responses": guarded, "file": name, "round": phase * rounds + turn + 1,
                                          "connections": connections, "position": position, "port": port,
                                          "checked": count, "requests_s": rate, "p99_ms": p99, "cpu_us": cost, "pss_mb": max(samples)}), flush=True)
                        time.sleep(0.3)


if __name__ == "__main__":
    main()
