#!/usr/bin/env python3
"""Appendix A of RFC 9411: known holes under load. What a firewall stops while ordinary traffic runs, and what that traffic notices.

usage: bench/accuracy/holes/load.py JETGATE RULES OUT [--records FILE] [--sustain SECONDS] [--rate N]

JETGATE is the program, RULES what stands after "rules" in its configuration (on, owasp, off), FILE (records/holes.jsonl.zst) the list that
collect.py writes, OUT a folder for the results. Needs root, zstd, openssl, h2load (nghttp2), a machine with two processors on which nothing else
runs, and no Docker. Steps, as in the RFC:
  1. the highest throughput with objects of 64 KB, over HTTP and over HTTPS, one after the other
  2. background traffic alone: 45% of both at the same time
  3. the same traffic, and --rate holes a second (10), each of them once over HTTP and once over HTTPS
The server runs on 4 processor cores (OWN), the application on the others of the same socket, the load on the other socket.
"""

import argparse
import asyncio
import base64
import collections
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import time
from pathlib import Path

HTTP, HTTPS, BACK = 8080, 8443, 9000
SIZE, CLIENTS, THREADS = 65536, int(os.getenv("CLIENTS", "128")), int(os.getenv("THREADS", "16"))
OBJECT = "/media/photo-1.jpg"


def cores():
    """The processor cores of each socket, every one with its second thread."""
    sockets = collections.defaultdict(lambda: collections.defaultdict(list))
    for folder in sorted(Path("/sys/devices/system/cpu").glob("cpu[0-9]*"), key=lambda p: int(p.name[3:])):
        place = folder / "topology"
        sockets[(place / "physical_package_id").read_text().strip()][int((place / "core_id").read_text())].append(folder.name[3:])
    return [list(found.values()) for _, found in sorted(sockets.items())]


def listed(part):
    return ",".join(thread for core in part for thread in core)


def start(program, folder, config, where, log):
    folder.mkdir(parents=True)
    (folder / "jetgate.conf").write_text(config)
    return subprocess.Popen(
        ["taskset", "-c", where, program, str(folder)], stdout=subprocess.DEVNULL, stderr=log, env=os.environ | {"RUST_BACKTRACE": "1"}
    )


def h2load(where, port, seconds, rate=0, log=None, threads=THREADS):
    """Starts h2load over HTTP/1.1. rate: requests a second of all clients together, 0 for as many as possible.

    The site has a name. The OWASP rules write two lines into the log for every request to a bare IP address, which would measure the log."""
    scheme = "https" if port == HTTPS else "http"
    command = ["taskset", "-c", where, "h2load", "--h1", "-c", str(CLIENTS), "-t", str(threads), "-D", str(seconds), "--warm-up-time=2"]
    if rate:
        command.append(f"--rps={rate / CLIENTS:.3f}")
    if log:
        command.append(f"--log-file={log}")
    address = [f"--connect-to=127.0.0.1:{port}", f"{scheme}://shop.example.com:{port}{OBJECT}"]
    return subprocess.Popen([*command, *address], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def told(process):
    """What h2load says at its end: requests a second, and how many went wrong."""
    text = process.communicate()[0]
    found = re.search(r"finished in [\d.]+\w+, ([\d.]+) req/s", text)
    counts = re.search(r"requests: (\d+) total, (\d+) started, (\d+) done, (\d+) succeeded, (\d+) failed, (\d+) errored, (\d+) timeout", text)
    codes = re.search(r"status codes: (\d+) 2xx, (\d+) 3xx, (\d+) 4xx, (\d+) 5xx", text)
    if not (found and counts and codes):
        sys.exit(text)
    names = ("total", "started", "done", "succeeded", "failed", "errored", "timeout")
    return {"rate": float(found[1]), **dict(zip(names, map(int, counts.groups()))), "codes": list(map(int, codes.groups()))}


def steady(log, begin, end):
    """Answers in each whole second between two times, and the farthest from their mean in percent."""
    seconds = collections.Counter()
    with open(log) as lines:
        for line in lines:
            at = (int(line.split("\t", 1)[0]) + int(line.rsplit("\t", 1)[1])) // 1_000_000
            if begin <= at < end:
                seconds[at] += 1
    values = [seconds[s] for s in range(int(begin), int(end))]
    mean = sum(values) / len(values)
    return {
        "mean": mean,
        "lowest": min(values),
        "highest": max(values),
        "deviation_percent": 100 * max(abs(v - mean) for v in values) / mean,
        "seconds": values,
    }


async def ask(raw, port, secure):
    """Sends one request and returns the status of the answer, or why there is none."""
    try:
        async with asyncio.timeout(10):
            reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=secure, server_hostname="shop.example.com" if secure else None)
            try:
                writer.write(raw)
                await writer.drain()
                line = await reader.readline()
            finally:
                writer.close()
        return int(line.split()[1]) if line.startswith(b"HTTP/") else "closed"
    except TimeoutError:
        return "no answer"
    except (OSError, ssl.SSLError, IndexError, ValueError) as error:
        return type(error).__name__


async def attack(holes, rate):
    """Each hole over HTTP and over HTTPS, `rate` of them a second. The requests of one hole follow each other."""
    secure = ssl.create_default_context()
    secure.check_hostname, secure.verify_mode = False, ssl.CERT_NONE
    results = []

    async def one(hole, scheme):
        statuses = [await ask(base64.b64decode(raw), *((HTTPS, secure) if scheme == "https" else (HTTP, None))) for raw in hole["requests"]]
        results.append({"cve": hole["cve"], "kind": hole["kind"], "scheme": scheme, "routes": hole["routes"], "statuses": statuses})

    begin, tasks = time.monotonic(), []
    for number, (hole, scheme) in enumerate((h, s) for s in ("http", "https") for h in holes):
        await asyncio.sleep(max(0, begin + number / rate - time.monotonic()))
        tasks.append(asyncio.create_task(one(hole, scheme)))
    await asyncio.gather(*tasks)
    return results


def closed(result):
    refused = [isinstance(s, int) and s >= 400 for s in result["statuses"]]
    return all(any(refused[n] for n in route) for route in result["routes"])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("program", "rules"):
        parser.add_argument(name, metavar=name.upper().replace("PROGRAM", "JETGATE"))
    parser.add_argument("out", type=Path, metavar="OUT")
    parser.add_argument("--records", type=Path, default=Path(__file__).resolve().parent / "records" / "holes.jsonl.zst")
    parser.add_argument("--sustain", type=int, default=60, metavar="SECONDS")
    parser.add_argument("--rate", type=float, default=10, metavar="N")
    options = parser.parse_args()
    if not os.getenv("APART"):  # A network of its own: nothing of the machine's packet filter is measured
        os.execvpe(
            "unshare", ["unshare", "--net", "sh", "-c", 'ip link set lo up && exec "$0" "$@"', sys.executable, *sys.argv], os.environ | {"APART": "1"}
        )
    reading = ["zstd", "-dc", options.records] if options.records.suffix == ".zst" else ["cat", options.records]
    holes = [json.loads(line) for line in subprocess.run(reading, check=True, stdout=subprocess.PIPE).stdout.splitlines()]
    out = options.out
    out.mkdir(parents=True)  # Results are never written over.
    work = Path("/dev/shm/rfc9411")
    shutil.rmtree(work, ignore_errors=True)
    (work / "www/media").mkdir(parents=True)
    (work / "www/media/photo-1.jpg").write_bytes(os.urandom(SIZE))
    (work / "www/photo-1.jpg").hardlink_to(work / "www/media/photo-1.jpg")  # Whether the folder in the address counts or not
    names = "subjectAltName=DNS:shop.example.com,IP:127.0.0.1"
    key = "req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=shop.example.com -addext".split()
    subprocess.run(["openssl", *key, names, "-keyout", work / "key.pem", "-out", work / "cert.pem"], check=True, capture_output=True)
    first, second = cores()[0], cores()[-1]
    # Few cores for the firewall: what asks and what answers behind it must never be the limit.
    own = int(os.getenv("OWN", "4"))
    server, behind, load = listed(first[:own]), listed(first[own:]), second
    both = [listed(load[: len(load) // 2]), listed(load[len(load) // 2 :])]
    threads = 2 * own
    log = open(out / "messages.txt", "w")
    origin = start(
        options.program,
        work / "origin",
        f"workers {2 * (len(first) - own)}\nlog off\nrules off\n* {{\n  listen 127.0.0.1:{BACK}\n  /media/* {{\n    files {work}/www\n  }}\n  /* {{\n    respond 200 ok\n  }}\n}}\n",
        behind,
        subprocess.DEVNULL,
    )
    site = f"  app 127.0.0.1:{BACK}\n"
    config = f"workers {threads}\nlog off\nrules {options.rules}\n* {{\n  listen 127.0.0.1:{HTTP}\n  listen 127.0.0.1:{HTTPS} tls\n  certificate {work}/cert.pem {work}/key.pem\n{site}}}\n"
    wall = start(options.program, work / "wall", config, server, log)
    try:
        time.sleep(3)
        for name, process in (("application", origin), ("firewall", wall)):
            if process.poll() is not None:
                sys.exit(f"The {name} has ended: see {out}/messages.txt")
        probe = asyncio.run(ask(f"GET {OBJECT} HTTP/1.1\r\nHost: shop.example.com\r\n\r\n".encode(), HTTP, None))
        if probe != 200:
            sys.exit(f"An ordinary request got {probe}.")
        result = {"rules": options.rules, "holes": len(holes), "cores": own}
        result["highest"] = {name: told(h2load(listed(load), port, 10, threads=16))["rate"] for name, port in (("http", HTTP), ("https", HTTPS))}
        print("highest, requests/s of 64 KB:", result["highest"], flush=True)
        result["clients"], result["threads"] = CLIENTS, THREADS
        rates = {name: 0.45 * rate for name, rate in result["highest"].items()}
        for step, seconds in (("alone", options.sustain), ("attacked", max(options.sustain, int(2 * len(holes) / options.rate) + 30))):
            logs = {name: work / f"{step}-{name}.log" for name in rates}
            running = {
                name: h2load(where, port, seconds, rates[name], logs[name]) for (name, port), where in zip((("http", HTTP), ("https", HTTPS)), both)
            }
            time.sleep(6)
            begin = int(time.time()) + 1
            if step == "attacked":
                answers = asyncio.run(attack(holes, options.rate))
                (out / "answers.jsonl").write_text("".join(json.dumps(a) + "\n" for a in answers))
                end = int(time.time())
            else:
                end = begin + seconds - 8
            result[step] = {name: told(process) for name, process in running.items()}
            for name, file in logs.items():
                result[step][name]["steady"] = steady(file, begin, end)
                file.unlink()
            for name in rates:
                result[step][name]["percent_of_highest"] = 100 * result[step][name]["rate"] / result["highest"][name]
            print(
                step,
                {
                    n: {k: v for k, v in r.items() if k != "steady"} | {"deviation %": round(r["steady"]["deviation_percent"], 2)}
                    for n, r in result[step].items()
                },
                flush=True,
            )
        for scheme in ("http", "https"):
            mine = [a for a in answers if a["scheme"] == scheme]
            result[f"closed_{scheme}"] = sum(map(closed, mine))
            print(scheme, "closed", result[f"closed_{scheme}"], "of", len(mine))
        statuses = collections.Counter(str(s) for a in answers for s in a["statuses"])
        result["statuses"] = statuses
        (out / "result.json").write_text(json.dumps(result, indent=1))
        print("statuses", dict(statuses))
    finally:
        for process in (wall, origin):
            process.terminate()
        for process in (wall, origin):
            process.wait(30)
        log.close()
    lines = [line for line in open(out / "messages.txt", errors="replace") if line.startswith("firewall:") and " refused at " in line]
    print("lines in the log that say refused:", len(lines))


if __name__ == "__main__":
    main()
