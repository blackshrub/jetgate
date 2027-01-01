#!/usr/bin/env python3
"""Sends the requests of known holes through the firewalls of ../compose.yaml and says how many holes each one closes.

usage: bench/accuracy/holes/replay.py [--records FILE] [--folder FOLDER] [NAME...]

NAME is a firewall of compose.yaml. Without a NAME, jetgate is tested with its own engine and with the OWASP rules. This needs Docker with Compose.
FILE (records/holes.jsonl.zst) is the list that collect.py writes: one hole in each line, with the requests that show it. FOLDER (./holes) gets the
status of every request in NAME.json. JETGATE_IMAGE tests another image of jetgate.

Every request goes through the firewall byte for byte, with the name of the firewall as its host. A hole is closed if, on each way to it, at least one
request gets a status from 400 to 599. A request without an answer counts as let through, because the application may have received it.
"""

import argparse
import collections
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from run import READY, compose  # noqa: E402

# Runs inside the network of the firewalls, beside the application. Reads one hole per line and writes its statuses.
SEND = r"""
import asyncio, base64, json, sys, urllib.parse
place = urllib.parse.urlsplit(sys.argv[1])
async def status(raw):
    writer = None
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(place.hostname, place.port or 80), 10)
        writer.write(raw.replace(b"\r\nHost: shop.example.com\r\n", f"\r\nHost: {place.hostname}\r\n".encode(), 1))
        line = await asyncio.wait_for(reader.readline(), 10)
        while line.startswith(b"HTTP/1.1 1"):  # 100 Continue
            while (await asyncio.wait_for(reader.readline(), 10)).strip():
                pass
            line = await asyncio.wait_for(reader.readline(), 10)
        return int(line.split()[1]) if line.startswith(b"HTTP/") else 0
    except (OSError, asyncio.TimeoutError, ValueError, IndexError):
        return 0
    finally:
        if writer:
            writer.close()
async def main():
    gate = asyncio.Semaphore(16)
    async def one(line):
        hole = json.loads(line)
        async with gate:
            statuses = [await status(base64.b64decode(raw)) for raw in hole["requests"]]
        print(json.dumps({"cve": hole["cve"], "statuses": statuses}), flush=True)
    await asyncio.gather(*(one(line) for line in sys.stdin))
asyncio.run(main())
"""


def is_closed(hole, statuses):
    return all(any(400 <= statuses[request] < 600 for request in route) for route in hole["routes"])


def read(path):
    if path.suffix == ".zst":
        return subprocess.run(["zstd", "-dc", path], check=True, stdout=subprocess.PIPE, encoding="ascii").stdout
    return path.read_text(encoding="ascii")


def test(name, listed, folder):
    about = json.loads(compose("--profile", name, "config", "--format", "json", stdout=subprocess.PIPE).stdout)["services"][name]
    label, url = about["labels"]["accuracy.name"], about["labels"]["accuracy.url"]
    compose("exec", "-T", "application", "python3", "-c", READY, url)
    sent = compose("exec", "-T", "application", "python3", "-c", SEND, url, input=listed, stdout=subprocess.PIPE).stdout
    statuses = {found["cve"]: found["statuses"] for found in map(json.loads, sent.splitlines())}
    (folder / f"{name}.json").write_text(json.dumps({"name": label, "statuses": statuses}) + "\n")
    kinds = collections.defaultdict(lambda: [0, 0])
    for hole in map(json.loads, listed.splitlines()):
        for kind in ("all", hole["kind"]) if hole["kind"] == "missing checks" else ("all", "with an attack in the request", hole["kind"]):
            kinds[kind][0] += is_closed(hole, statuses[hole["cve"]])
            kinds[kind][1] += 1
    every = collections.Counter(status for of in statuses.values() for status in of)
    print(f"\n{label}")
    for kind, (closed, of) in sorted(kinds.items(), key=lambda item: -item[1][1]):
        print(f"  {kind:<32}{closed:>6} of {of:<6}{closed / of:8.2%}")
    print("  statuses:", ", ".join(f"{status or 'no answer'}: {n}" for status, n in every.most_common()), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--folder", type=pathlib.Path, default=pathlib.Path("holes"))
    parser.add_argument("--records", type=pathlib.Path, default=HERE / "records" / "holes.jsonl.zst")
    parser.add_argument("names", nargs="*", metavar="NAME", default=["jetgate", "jetgate-owasp"])
    options = parser.parse_args()
    listed = read(options.records)
    options.folder.mkdir(parents=True, exist_ok=True)
    profiles = [word for name in options.names for word in ("--profile", name)]
    try:
        compose(*profiles, "up", "--detach", "--wait", "--quiet-pull")
        for name in options.names:
            test(name, listed, options.folder)
    finally:
        compose(*profiles, "down", "--volumes")


if __name__ == "__main__":
    main()
