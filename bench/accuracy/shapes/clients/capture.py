"""Lets five real clients send ordinary bodies to a listener, and writes down each request byte for byte."""

import json
import pathlib
import re
import socket
import subprocess
import threading
import xml.sax.saxutils

import requests
from playwright.sync_api import sync_playwright

from shapes import FORMATS, ORDINARY

SITE = "http://target:8000/"
PAGE = b"""<!doctype html><meta charset="utf-8"><form action="/multipart" method="post" enctype="multipart/form-data">
<input name="name"><textarea name="comment"></textarea><input type="file" name="file"><button>Send</button></form>"""
FETCH = "([path, type, body]) => fetch(path, {method: 'POST', headers: {'Content-Type': type}, body}).then((answer) => answer.text())"
seen = []


def serve(link):
    with link, link.makefile("rb") as file:
        lines = []
        while (line := file.readline()) not in (b"\r\n", b""):
            lines.append(line)
        head = b"".join(lines) + b"\r\n"
        body = b""
        if found := re.search(rb"(?im)^content-length: *(\d+)", head):
            body = file.read(int(found[1]))
        elif re.search(rb"(?im)^transfer-encoding: *chunked", head):
            while not body.endswith(b"0\r\n\r\n"):
                body += file.readline()
        if head.startswith(b"POST"):
            seen.append((head + body).decode("latin-1"))
        link.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(PAGE), PAGE))


def listen():
    with socket.create_server(("", 8000)) as server:
        while True:
            threading.Thread(target=serve, args=(server.accept()[0],), daemon=True).start()


def browser(page, format, text, document):
    page.goto(SITE)
    if format != "multipart":
        page.evaluate(FETCH, [f"/{format}", f"application/{format}", document])
        return
    page.fill("input[name=name]", "lamp")
    page.fill("textarea", text)
    page.set_input_files("input[type=file]", "/tmp/notes.txt")
    with page.expect_navigation():
        page.click("button")


def curl(_, format, text, document):
    fields = ["--form-string", "name=lamp", "--form-string", f"comment={text}", "-F", "file=@/tmp/notes.txt"]
    body = fields if format == "multipart" else ["-H", f"Content-Type: application/{format}", "--data-binary", document]
    subprocess.run(["curl", "-sS", "-o", "/dev/null", *body, SITE + format], check=True)


def python_requests(_, format, text, document):
    if format == "multipart":
        files = {"file": ("notes.txt", pathlib.Path("/tmp/notes.txt").read_bytes(), "text/plain")}
        requests.post(SITE + format, data={"name": "lamp", "comment": text}, files=files)
    elif format == "json":
        requests.post(SITE + format, json={"name": "lamp", "comment": text})
    else:
        requests.post(SITE + format, data=document.encode(), headers={"Content-Type": "application/xml"})


def axios(_, *given):
    subprocess.run(["node", "send.js", *given], check=True)


def okhttp(_, *given):
    subprocess.run(["/opt/java/bin/java", "-Dfile.encoding=UTF-8", "-Dsun.jnu.encoding=UTF-8", "-cp", "classes:lib/*", "Send", *given], check=True)


def main():
    pathlib.Path("/tmp/notes.txt").write_text("two lamps\n")
    threading.Thread(target=listen, daemon=True).start()
    with sync_playwright() as play, open("/records/clients.jsonl", "w", encoding="ascii") as out:
        page = play.chromium.launch().new_page()
        for client in (browser, curl, python_requests, axios, okhttp):
            for format in FORMATS:
                for name, text in ORDINARY.items():
                    escaped = xml.sax.saxutils.escape(text)
                    document = {
                        "multipart": "",
                        "json": json.dumps({"name": "lamp", "comment": text}, ensure_ascii=False),
                        "xml": f'<?xml version="1.0" encoding="UTF-8"?>\n<order><name>lamp</name><comment>{escaped}</comment></order>',
                    }[format]
                    before = len(seen)
                    client(page, format, text, document)
                    assert len(seen) == before + 1, (client.__name__, format, name)
                    about = {"client": client.__name__.replace("_", " "), "format": format, "payload": name, "value": text}
                    out.write(json.dumps(about | {"request": seen[-1]}) + "\n")


if __name__ == "__main__":
    main()
