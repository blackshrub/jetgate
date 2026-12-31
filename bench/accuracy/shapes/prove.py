#!/usr/bin/env python3
"""Sends every request of shapes.py and every request of the ordinary clients to the five readers of compose.yaml, and keeps those that work.

usage: docker compose up -d --wait; ./prove.py

A request works when at least one reader answers with 200 and has the whole text in one of the texts that it has read. The record names these readers.
Out: records/shapes.jsonl, and records/unread.json with the shapes that no reader understands."""

import collections
import concurrent.futures
import contextlib
import http.client
import json
import pathlib
import re
import socket
import sys
import time

import shapes

READERS = {"flask": 9101, "express": 9102, "php": 9103, "go": 9104, "spring": 9105}
RECORDS = pathlib.Path(__file__).resolve().parent / "records"


def ask(port, request):
    """The status and the texts that the reader has found. A reader that does not answer has read nothing."""
    head, _, body = request.partition("\r\n\r\n")
    head = re.sub(r"(?im)^connection:[^\r\n]*", "Connection: close", head)
    with contextlib.suppress(OSError, http.client.HTTPException, ValueError), socket.create_connection(("127.0.0.1", port), 20) as link:
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            link.sendall(f"{head}\r\n\r\n{body}".encode("latin-1"))
        with http.client.HTTPResponse(link) as answer:
            answer.begin()
            return answer.status, json.loads(answer.read()) if answer.status == 200 else []  # a missing name is null
    return 0, []


def prove(record):
    readers = []
    for name, port in READERS.items():
        status, texts = ask(port, record["request"])
        if status == 200 and any(record["value"] in text for text in texts if text):
            readers.append(name)
    order = ("format", "shape", "payload", "kind", "value")
    return {key: record[key] for key in order} | {"readers": readers, "request": record["request"]}


def clients():
    for line in (RECORDS / "clients.jsonl").read_text(encoding="ascii").splitlines():
        record = json.loads(line)
        yield record | {"shape": [f"as {record['client']} writes it"], "kind": "ordinary"}


def wait_for_readers():
    for name, port in READERS.items():
        for _ in range(60):
            if ask(port, str(shapes.Request("json", "lamp")))[0] == 200:
                break
            time.sleep(1)
        else:
            sys.exit(f"The reader {name} does not answer.")


def main():
    wait_for_readers()
    with concurrent.futures.ThreadPoolExecutor(32) as pool:
        records = list(pool.map(prove, [*shapes.requests(), *clients()]))
    for record in records:
        if record["shape"] == ["nothing unusual"] and len(record["readers"]) < len(READERS):
            print("not read by all although nothing is unusual:", record["format"], record["payload"], record["readers"])
    # Some shapes change nothing about some texts, so the same request can come twice. The first one counts.
    kept = list({record["request"]: record for record in reversed(records) if record["readers"]}.values())[::-1]
    with open(RECORDS / "shapes.jsonl", "w", encoding="ascii") as out:
        out.writelines(json.dumps(record) + "\n" for record in kept)
    alone = {(record["format"], record["shape"][0]) for record in records if len(record["shape"]) == 1}
    unread = sorted(alone - {(record["format"], record["shape"][0]) for record in kept if len(record["shape"]) == 1})
    (RECORDS / "unread.json").write_text(json.dumps(unread, indent=1) + "\n")

    print(f"sent {len(records)}, kept {len(kept)}, shapes alone that no reader understands: {len(unread)}")
    for title, groups in {
        "format": lambda record: [record["format"]],
        "reader": lambda record: record["readers"],
        "format and reader": lambda record: [f"{record['format']} {reader}" for reader in record["readers"]],
        "kind": lambda record: [record["kind"]],
        "number of readers": lambda record: [str(len(record["readers"]))],
        "shapes": lambda record: ["as a client writes it" if record["shape"][0].startswith("as ") else f"{len(record['shape'])} at once"],
    }.items():
        counts = collections.Counter(group for record in kept for group in groups(record))
        print(f"{title}:", ", ".join(f"{name} {count}" for name, count in sorted(counts.items())))


if __name__ == "__main__":
    main()
