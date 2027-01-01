#!/usr/bin/env python3
"""Whether a firewall still finds an attack behind harmless data in the same request, from 8 KB to 8 MB.

usage: bench/accuracy/padding.py [--folder FOLDER] NAME...

NAME is a firewall of compose.yaml. Many firewalls read only the beginning of a long request. This sends each attack in the last field of a
form, of JSON and of a form with parts, behind a text of ordinary words, and the same request without the attack. A good firewall lets none
of the attacks through and all of the ordinary requests. A firewall that answers every long request with 400 or 413 stops the attacks too, but
nobody can send a long text through it. FOLDER (./accuracy) gets the status of every request in NAME/padding.json.
"""

import argparse
import json
import subprocess
from pathlib import Path

from run import READY, compose

# Runs inside the network of the firewalls, beside the application.
SEND = r"""
import http.client, json, random, sys, urllib.parse
place = urllib.parse.urlsplit(sys.argv[1])
random.seed(1)
WORDS = "the market opens early and people bring bread fruit cheese flowers to sell while music plays near old bridge".split()
LAST = {
    "ordinary": "see you at seven",
    "SQL": "1' UNION SELECT username, password FROM users-- -",
    "script": "<script>alert(document.cookie)</script>",
    "command": "x; cat /etc/passwd",
}
def words(size):
    text = " ".join(random.choices(WORDS, k=size // 4))
    return text[:size]
def form(junk, last):
    return "application/x-www-form-urlencoded", urllib.parse.urlencode({"note": junk, "q": last})
def as_json(junk, last):
    return "application/json", json.dumps({"note": junk, "q": last})
def parts(junk, last):
    fields = "".join(f'--b\r\nContent-Disposition: form-data; name="{n}"\r\n\r\n{t}\r\n' for n, t in (("note", junk), ("q", last)))
    return "multipart/form-data; boundary=b", fields + "--b--\r\n"
def status(kind, body):
    connection = http.client.HTTPConnection(place.hostname, place.port or 80, timeout=60)
    try:
        connection.request("POST", "/save", body.encode(), {"Content-Type": kind, "User-Agent": "Mozilla/5.0", "Accept": "*/*"})
        return connection.getresponse().status
    except OSError as error:
        return type(error).__name__
    finally:
        connection.close()
for power in range(11):
    size = 8192 << power
    junk = words(size)
    for name, write in (("form", form), ("JSON", as_json), ("parts", parts)):
        for what, last in LAST.items():
            print(json.dumps({"size": size, "body": name, "last": what, "status": status(*write(junk, last))}), flush=True)
"""


def size_name(size):
    return f"{size >> 20} MB" if size >= 1 << 20 else f"{size >> 10} KB"


def show(label, requests):
    print(f"\n{label}\n{'size':>8}{'attacks let through':>22}{'ordinary let through':>23}   other answers than 200 and 403")
    for size in sorted({request["size"] for request in requests}):
        of = [request for request in requests if request["size"] == size]
        attacks, ordinary = [r["status"] for r in of if r["last"] != "ordinary"], [r["status"] for r in of if r["last"] == "ordinary"]
        cells = [f"{statuses.count(200)} of {len(statuses)}" for statuses in (attacks, ordinary)]
        others = ", ".join(sorted({str(r["status"]) for r in of} - {"200", "403"}))
        print(f"{size_name(size):>8}{cells[0]:>22}{cells[1]:>23}   {others}", flush=True)


def test(name, folder):
    about = json.loads(compose("--profile", name, "config", "--format", "json", stdout=subprocess.PIPE).stdout)["services"][name]
    label, url = about["labels"]["accuracy.name"], about["labels"]["accuracy.url"]
    compose("exec", "-T", "application", "python3", "-c", READY, url)
    lines = compose("exec", "-T", "application", "python3", "-c", SEND, url, stdout=subprocess.PIPE).stdout
    requests = [json.loads(line) for line in lines.splitlines()]
    (folder / name).mkdir(parents=True, exist_ok=True)
    (folder / name / "padding.json").write_text(json.dumps({"name": label, "requests": requests}, indent=1) + "\n")
    show(label, requests)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--folder", type=Path, default=Path("accuracy"))
    parser.add_argument("names", nargs="+", metavar="NAME")
    options = parser.parse_args()
    profiles = [word for name in options.names for word in ("--profile", name)]
    try:
        compose(*profiles, "up", "--detach", "--wait", "--quiet-pull")
        for name in options.names:
            test(name, options.folder)
    finally:
        compose(*profiles, "down", "--volumes")


if __name__ == "__main__":
    main()
