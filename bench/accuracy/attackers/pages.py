"""Decides with a real browser which recorded attacks on a page would have run a script, and writes the attacks that work into one file.

    python3 pages.py records/requests.jsonl records/attacks.jsonl

Every page is opened in Chromium as the visitor would get it, with a policy that forbids all scripts and reports each one that wanted to run. So nothing of an
attack runs. The same page with an ordinary word in place of the value reports nothing, or only its own script. For what needs a
visitor, such as a click or the mouse over a picture, the browser does all of it once."""

import asyncio
import collections
import hashlib
import http.server
import json
import multiprocessing
import os
import re
import sys
import threading
import time

import playwright.async_api
from playwright.async_api import async_playwright

PAGES = {
    "body": "<!doctype html><title>Shop</title><body><p>You searched for {}</p></body>",
    "attribute": '<!doctype html><title>Shop</title><body><input name="q" value="{}"></body>',
    "script": "<!doctype html><title>Shop</title><body><script>var query = '{}';</script></body>",
}
# Attributes with a script are reported as soon as the event happens, so all of them are caused once. A link with javascript: is reported at the click.
TOUCH = """() => {
  const all = [...document.querySelectorAll('*')].slice(0, 200);
  for (const one of all)
    for (const {name, value} of [...one.attributes]) {
      if (name.startsWith('on')) one.dispatchEvent(new Event(name.slice(2), {bubbles: false}));
      if (/^(href|action|formaction|xlink:href|src|data)$/i.test(name) && /^[\\s\\0-\\x20]*j[\\s]*a[\\s]*v[\\s]*a[\\s]*s[\\s]*c[\\s]*r[\\s]*i[\\s]*p[\\s]*t[\\s]*:/i.test(value))
        console.log('jetgate-test-address');
    }
}"""


# Styles are allowed, and so are documents that stand in the value itself: they inherit this policy, so a script in them is reported too.
REST = "default-src 'none'; style-src 'unsafe-inline'; frame-src data:; object-src data:"
POLICIES = {
    "body": f"{REST}; script-src 'none'",
    "attribute": f"{REST}; script-src 'none'",
    # The script of the page itself runs, as it would for a visitor: there the attack is a part of it.
    "script": f"{REST}; script-src 'unsafe-inline'",
}
# Only this directive is about scripts. The word alone also stands in what the browser says about a style or a picture.
REFUSED = re.compile(r"violates the following Content Security Policy directive:? [\"']script-src")


class Shop(http.server.BaseHTTPRequestHandler):
    """Gives out the pages: /3 is the third one. A value may hold bytes that are no text, and the browser gets them as they are."""

    protocol_version, pages = "HTTP/1.1", []

    def do_GET(self):
        number = self.path[1:]
        if not number.isdigit():
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        context, value = self.pages[int(number)]
        body = PAGES[context].replace("{}", value).encode("utf-8", "surrogateescape")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", POLICIES[context])
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


async def runs(tab, address):
    """Whether a script of the visitor would have run on this page."""
    seen = []

    def told(message):
        if REFUSED.search(message.text) or message.text == "jetgate-test-address":
            seen.append(message.text)

    def asked(dialog):
        seen.append("dialog")
        asyncio.ensure_future(dialog.dismiss())

    tab.on("console", told)
    tab.on("dialog", asked)
    try:
        await tab.goto(address, wait_until="load", timeout=4000)
        if not seen:
            await tab.evaluate(TOUCH)
            await tab.wait_for_timeout(20)
    except playwright.async_api.Error:  # The page led elsewhere, or never ended to load. What it had reported by then counts.
        pass
    finally:
        tab.remove_listener("console", told)
        tab.remove_listener("dialog", asked)
    return bool(seen)


KNOWN = [
    ("body", "lamp", False),
    ("body", "<b>lamp</b>", False),
    ("body", "<script>x()</script>", True),
    ("body", "<img src=x onerror=x()>", True),
    ("body", "&lt;script>x()&lt;/script>", False),
    ("body", "<a href=javascript:x()>a</a>", True),
    ("body", "<b onclick=x()>a</b>", True),
    ("body", "\udcff\udcfe<img src=x onerror=x()>", True),
    ("body", '<b style="color:red">a</b>', False),
    ("body", "<style>b{color:red}</style>", False),
    ("body", "<img src=//a.example/script.png>", False),
    ("body", "<iframe src=//a.example/script></iframe>", False),
    ("body", "<iframe src='data:text/html,<b>script</b>'></iframe>", False),
    ("body", "<iframe src='data:text/html,<script>x()</script>'></iframe>", True),
    ("body", "<iframe srcdoc='<script>x()</script>'></iframe>", True),
    ("body", "<object data='data:text/html,<script>x()</script>'></object>", True),
    ("body", "<iframe src=javascript:x()></iframe>", True),
    ("body", "<script src=//a.example/x.js></script>", True),
    ("attribute", "<script>x()</script>", False),
    ("attribute", '" onfocus="x()', True),
    ("attribute", '"><svg onload=x()>', True),
    ("script", "lamp", False),
    ("script", "</script><b style='color:red'>a</b>", False),
    ("script", "';alert(1);//", True),
    ("script", "</script><script>alert(1)</script>", True),
]


async def open_pages(pages):
    """Opens these pages in one browser, four at a time. Returns which of them ran a script."""
    Shop.pages = pages
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Shop)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    todo, works = iter(range(len(pages))), []

    async def worker(browser):
        tab = await browser.new_page()
        for number in todo:
            if number % 200 == 199:
                await tab.close()
                tab = await browser.new_page()
            if await runs(tab, f"http://127.0.0.1:{server.server_port}/{number}"):
                works.append(pages[number])

    async with async_playwright() as play:
        browser = await play.chromium.launch()
        await asyncio.gather(*(worker(browser) for _ in range(4)))
        await browser.close()
    server.shutdown()
    return works


def in_browser(pages):
    return asyncio.run(open_pages(pages))


def main(source, target):
    lines, pages = [], {}
    with open(source, encoding="ascii") as file:
        for text in file:
            line = json.loads(text)
            if line["kind"] == "page":
                pages.setdefault((line["context"], line["value"]), []).append(line)
            elif line["works"]:
                lines.append(line)
    found = set(in_browser([page[:2] for page in KNOWN]))
    wrong = [page for page in KNOWN if (page[:2] in found) is not page[2]]
    if wrong:
        print("The browser does not do what it should with", wrong)
        return 1
    print(f"{len(KNOWN)} known pages, all as they should be. {len(pages)} different pages to open", flush=True)
    todo = sorted(pages, key=lambda page: hashlib.sha256(repr(page).encode()).digest())
    parts = [todo[at : at + 1000] for at in range(0, len(todo), 1000)]
    works, started = 0, time.monotonic()
    with multiprocessing.get_context("spawn").Pool(max(1, (os.cpu_count() or 2) // 2)) as pool:
        for number, ran in enumerate(pool.imap_unordered(in_browser, parts), 1):
            works += len(ran)
            lines.extend(line | {"works": True} for page in ran for line in pages[page])
            if number % 20 == 0 or number == len(parts):
                print(f"{number} of {len(parts)} thousands, {works} ran a script, {time.monotonic() - started:.0f} s", flush=True)
    # A tool that reads a table letter by letter sends the same attack a thousand times with other numbers. Three of each form count.
    whole, forms = {}, collections.Counter()
    for line in sorted(lines, key=lambda line: line["request"]):
        form = (line["tool"], line["kind"], line["context"], line["place"], re.sub(r"[0-9]+|0x[0-9a-fA-F]+", "0", line["value"]))
        forms[form] += 1
        if forms[form] <= 3:
            whole[line["request"]] = line
    with open(target, "w", encoding="ascii") as file:
        file.writelines(json.dumps(line) + "\n" for line in whole.values())
    for (tool, kind), number in sorted(collections.Counter((line["tool"], line["kind"]) for line in whole.values()).items()):
        print(f"{tool:10} {kind:10} {number}")
    print(f"{len(whole)} different requests that work")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
