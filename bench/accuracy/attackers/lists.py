"""Sends two well-known public lists of attacks to the application of target.py, each line to every hole of its kind, like a tester with such a list does.

    python3 lists.py http://target:8008

As with the tools, only what really influences an interpreter counts later. Lines that need another system than the one here do nothing and are left out."""

import concurrent.futures
import http.client
import pathlib
import sys
import threading
import urllib.parse

HOLES = {
    "sql": ("mysql-text", "mysql-number", "postgres-text", "postgres-number", "sqlite-text"),
    "shell": ("plain", "single", "double"),
    "page": ("body", "attribute", "script"),
    "file": ("python", "php"),
    "template": ("jinja2",),
    "xml": ("lxml",),
    "fetch": ("http",),
    "header": ("location",),
}
ALL, SEC = "/PayloadsAllTheThings/", "/SecLists/Fuzzing/"
# Lists of names (events, tables, headers) are no attacks by themselves, and lists for Windows, Oracle and SQL Server find nothing here.
LISTS = {
    "sql": [ALL + "SQL Injection/Intruder/*", SEC + "Databases/SQLi/*", SEC + "login_bypass.txt"],
    "shell": [ALL + "Command Injection/Intruder/*", SEC + "command-injection-commix.txt", SEC + "UnixAttacks.fuzzdb.txt"],
    "page": [ALL + "XSS Injection/Intruders/*", SEC + "XSS/**/*.txt", SEC + "HTML5sec-Injections-Jhaddix.txt", SEC + "URI-XSS.fuzzdb.txt"],
    "file": [ALL + "File Inclusion/Intruders/*", ALL + "Directory Traversal/Intruder/*", SEC + "LFI/**/*.txt"],
    "template": [ALL + "Server Side Template Injection/Intruder/*", SEC + "template-engines-*.txt"],
    "xml": [ALL + "XXE Injection/Intruders/*", SEC + "XXE-Fuzzing.txt", SEC + "XML-FUZZ.txt"],
    "fetch": [ALL + "Open Redirect/Intruder/*", SEC + "curl-protocols.txt"],
    "header": [ALL + "CRLF Injection/Files/crlfinjection.txt"],
}
WHOLE = {"xml": [ALL + "XXE Injection/Files/*.xml"]}
MOST = 12_000


def lines_of(patterns):
    """All different lines, in the order of the files."""
    found = {}
    for pattern in patterns:
        for path in sorted(pathlib.Path("/").glob(pattern[1:])):
            if path.is_file():
                found.update(dict.fromkeys(line.rstrip(b"\r") for line in path.read_bytes().split(b"\n") if 1 < len(line) < 6000))
    # A long list is taken in even steps, so that every part of it is there.
    lines = list(found)
    step = max(1, len(lines) / MOST)
    return [lines[int(n * step)] for n in range(min(len(lines), MOST))]


own = threading.local()


def send(host, job):
    """Each thread keeps its connection. With a new one for every request the numbers of the ports would run out after 28,000 of them."""
    way, value = job
    for _ in range(3):
        link = getattr(own, "link", None) or http.client.HTTPConnection(host, timeout=30)
        own.link = None
        try:
            link.request("GET", f"{way}?v={value}", headers={"Accept": "text/html"})
            link.getresponse().read()
        except (OSError, http.client.HTTPException, ValueError):
            link.close()
            continue
        # A value that writes lines into the head of the answer leaves something behind that the next answer would begin with.
        if way.startswith("/header/"):
            link.close()
        else:
            own.link = link
        return True
    return False


def main(url):
    jobs = []
    for kind, patterns in LISTS.items():
        lines = lines_of(patterns) + [path.read_bytes() for pattern in WHOLE.get(kind, ()) for path in sorted(pathlib.Path("/").glob(pattern[1:]))]
        for line in lines:
            values = {urllib.parse.quote(line)}
            if b"%" in line:  # Many lines are written as they stand in an address.
                values.add(urllib.parse.quote(line, safe="%/:()'*,;=!$?@"))
            jobs += [(f"/{kind}/{context}", value) for context in HOLES[kind] for value in values]
        print(f"{kind:10} {len(lines):6} lines", flush=True)
    with concurrent.futures.ThreadPoolExecutor(48) as pool:
        done = sum(pool.map(lambda job: send(urllib.parse.urlsplit(url).netloc, job), jobs))
    print(f"{done} of {len(jobs)} requests were answered")
    if done < len(jobs):
        sys.exit("Not every request reached the application.")


if __name__ == "__main__":
    main(sys.argv[1])
