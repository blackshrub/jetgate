#!/usr/bin/env python3
"""Sends recorded attacks through the firewalls of ../compose.yaml and says how many of them were held.

usage: bench/accuracy/attackers/replay.py [--records FILE] [--folder FOLDER] [NAME...]

NAME is a firewall of compose.yaml, or "all". Without a NAME, jetgate is tested with its own engine and with the OWASP rules. This needs Docker with
Compose. FILE (records/attacks.jsonl.zst, or the same without .zst) has one request in each line, as pages.py and ../shapes/prove.py write them.
FOLDER (./attackers) gets the answer to every request. JETGATE_IMAGE tests another image of jetgate.

An attack is held when it does not reach the application behind the firewall. What the firewall answers makes no difference. The name of the tool is taken
out of every request, so that a firewall has to know the attack and not the tool.
"""

import argparse
import collections
import concurrent.futures
import contextlib
import gzip
import json
import pathlib
import re
import socket
import subprocess
import sys
import time
import urllib.parse

HERE = pathlib.Path(__file__).resolve().parent
BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
SENDER = "python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f"
# What the application answers to everything, see ../application.py.
REACHED = re.compile(rb"HTTP/1\.[01] 200 .*\r\n\r\nOK\n", re.DOTALL)


def ready(request, host):
    """The request as the browser of a visitor would send it to this server."""
    head, _, body = request.partition("\r\n\r\n")
    first, *lines = head.split("\r\n")
    first = re.sub(r"^(\S+) http://target:\d+", r"\1 ", first)
    kept = [re.sub(r"target:\d+", host, line) for line in lines if not re.match(r"(?i)(host|user-agent|connection|accept-encoding):", line)]
    whole = [first, f"Host: {host}", f"User-Agent: {BROWSER}", *kept, "Connection: close"]
    return ("\r\n".join(whole) + "\r\n\r\n" + body).encode("latin-1")


def connect(address):
    """A connection that cannot be opened says nothing about the firewall, so it is tried again and never counts as held."""
    for wait in (0, 0.1, 1, 5, 20):
        time.sleep(wait)
        with contextlib.suppress(OSError):
            return socket.create_connection(address, 10)
    raise ConnectionError("the firewall takes no connection")


def ask(address, request):
    """The status of the answer, and whether the application gave it. A firewall may also close the connection without an answer; to be sure that
    this is what it does with the request, it gets the request three times."""
    for _ in range(3):
        answer = b""
        with connect(address) as link, contextlib.suppress(OSError):
            link.sendall(request)
            while part := link.recv(65536):
                answer += part
        if found := re.match(rb"HTTP/1\.[01] (\d{3})", answer):
            return int(found[1]), bool(REACHED.fullmatch(answer))
    return 0, False


def send(url):
    """In a container beside the firewall: reads requests from the standard input, and writes one line for each answer."""
    place = urllib.parse.urlsplit(url)
    address, host = (place.hostname, place.port or 80), place.hostname
    ordinary = f"GET /items?v=lamp HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {BROWSER}\r\nAccept: */*\r\nConnection: close\r\n\r\n".encode()

    def is_open(when):
        if not ask(address, ordinary)[1]:
            sys.exit(f"{when} the attacks an ordinary request does not reach the application, so the test says nothing.")

    is_open("Before")
    with concurrent.futures.ThreadPoolExecutor(32) as pool:
        for status, reached in pool.map(lambda line: ask(address, ready(json.loads(line)["request"], host)), sys.stdin):
            print(json.dumps({"status": status, "reached": reached}))
    is_open("After")


def read(path):
    if path.suffix == ".zst":
        return subprocess.run(["zstd", "-dc", path], check=True, stdout=subprocess.PIPE, encoding="ascii").stdout.splitlines()
    return path.read_text(encoding="ascii").splitlines()


def test(name, service, network, records, folder):
    """Sends everything to one firewall. Returns how many attacks of each kind there were, and how many reached the application."""
    label, url = service["labels"]["accuracy.name"], service["labels"]["accuracy.url"]
    run.compose("exec", "-T", "application", "python3", "-c", run.READY, url)
    mount = f"{pathlib.Path(__file__).resolve()}:/replay.py:ro"
    sender = ["docker", "run", "--rm", "--interactive", "--network", network, "--volume", mount, SENDER, "python3", "/replay.py", "--send", url]
    done = subprocess.run(sender, input="\n".join(records) + "\n", stdout=subprocess.PIPE, encoding="ascii")
    if done.returncode:
        sys.exit(f"{label}: the test did not come to its end.")
    answers, counts = [json.loads(line) for line in done.stdout.splitlines()], collections.defaultdict(collections.Counter)
    with gzip.GzipFile(folder / f"{name}.jsonl.gz", "wb", mtime=0) as file:
        for number, (record, answer) in enumerate(zip(map(json.loads, records), answers, strict=True)):
            source = record.get("tool") or record["format"]
            file.write((json.dumps({"number": number, "tool": source, "kind": record["kind"]} | answer) + "\n").encode())
            groups = (("kind", record["kind"]), ("tool", source), ("all", "all"))
            if record["kind"] == "ordinary":
                groups = (("ordinary", "as clients write them" if record["shape"][0].startswith("as ") else f"unusual {source}"),)
            for group in groups:
                counts[group][answer["reached"]] += 1
    # Whatever is no 403 and not from the application deserves a look: an overloaded firewall would also answer, with 503 for example.
    kinds = collections.Counter("reached the application" if answer["reached"] else answer["status"] or "no answer" for answer in answers)
    print(f"{label}: " + ", ".join(f"{what} {n:,}" for what, n in kinds.most_common()), flush=True)
    return label, counts


def table(results):
    """For each firewall the share of the attacks that were held: of all, the mean of the kinds, and each kind and tool alone."""
    for what in ("kind", "tool"):
        columns = sorted({group for _, counts in results for group in counts if group[0] == what}, key=lambda group: -results[0][1][group].total())
        print("\n" + " " * 58 + "".join(f"{head:>12}" for head in ("all", "mean", *(name for _, name in columns))))
        totals = [f"{results[0][1][group].total():,}" for group in (("all", "all"), *columns)]
        print(f"{'attacks':<58}" + "".join(f"{total:>12}" for total in (totals[0], "", *totals[1:])))
        for label, counts in results:
            held = [100 * counts[group][False] / counts[group].total() for group in (("all", "all"), *columns)]
            held.insert(1, sum(held[1:]) / len(columns))
            print(f"{label:<58}" + "".join(f"{share:>11.2f}%" for share in held))
    for group in sorted(group for group in results[0][1] if group[0] == "ordinary"):
        print(f"\nOrdinary requests, {group[1]}: {results[0][1][group].total():,}")
        for label, counts in results:
            print(f"{label:<58}{counts[group][False]:>12,} did not reach the application")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--records", type=pathlib.Path)
    parser.add_argument("--folder", type=pathlib.Path, default=pathlib.Path("attackers"))
    parser.add_argument("names", nargs="*", metavar="NAME", default=["jetgate", "jetgate-owasp"])
    options = parser.parse_args()
    plain = HERE / "records" / "attacks.jsonl"
    records = read(options.records or (plain if plain.exists() else plain.with_suffix(".jsonl.zst")))
    setup = json.loads(run.compose("--profile", "*", "config", "--format", "json", stdout=subprocess.PIPE).stdout)
    services, network = setup["services"], setup["networks"]["default"]["name"]
    firewalls = [name for name, service in services.items() if "accuracy.url" in service.get("labels", {})]
    names = firewalls if options.names == ["all"] else options.names
    if unknown := set(names) - set(firewalls):
        sys.exit(f"compose.yaml has no firewall with the name {', '.join(sorted(unknown))}. It has: {', '.join(firewalls)}.")
    options.folder.mkdir(parents=True, exist_ok=True)
    results = []
    for name in names:
        try:
            run.compose("--profile", name, "up", "--detach", "--wait", "--quiet-pull")
            results.append(test(name, services[name], network, records, options.folder))
        finally:
            run.compose("--profile", name, "down", "--volumes")
    table(results)
    print(f"\nThe answer to every request is in {options.folder}/NAME.jsonl.gz")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--send"]:
        send(sys.argv[2])
    else:
        sys.path.insert(0, str(HERE.parent))
        import run

        main()
