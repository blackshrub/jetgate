"""An application with holes on purpose. The attack tools of collect.py attack it, and it writes down every request together with what happened.

A request counts as an attack that works only if a real interpreter did something else than the programmer meant:

  sql       the database ran the statement, and the value had left the place of a value (a calculation such as 7-2 alone does not count)
  shell     the shell ran more than the one command
  page      Chromium would have run a script of the visitor (pages.py finds out later)
  file      a file outside the folder was opened, or a stream of PHP
  template  Jinja2 found something to evaluate in the text, and evaluated it
  xml       the parser fetched an entity from outside of the document
  fetch     the application would have asked an address inside its own network
  header    the answer got a line that the visitor wrote

/KIND/CONTEXT takes the value `v` from the query, a form, a JSON document, a cookie or the header X-Value, in this order. Every tool has a port of its own, so
the record says who sent the request. Run it only in a network without a way out: it executes what it is told."""

import http.server
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import threading
import urllib.parse

import jinja2
import pymysql
import psycopg
from lxml import etree

TOOLS = json.loads(os.environ["TOOLS"])
FOLDER = "/var/pages/"
CONTEXTS = {
    "sql": ("mysql-text", "mysql-number", "postgres-text", "postgres-number", "sqlite-text"),
    "shell": ("plain", "single", "double"),
    "page": ("body", "attribute", "script"),
    "file": ("python", "php"),
    "template": ("jinja2",),
    "xml": ("lxml",),
    "fetch": ("http",),
    "header": ("location",),
}
CALCULATION = re.compile(r"[\s\d.()+*/%-]*")
record, lock = open(os.environ.get("RECORD", "/records/requests.jsonl"), "a", encoding="ascii"), threading.Lock()


def leaves_text(value, has_backslash):
    """Whether the quote that the programmer opened ends inside the value."""
    place = 0
    while place < len(value):
        if has_backslash and value[place] == "\\":
            place += 2
        elif value[place] != "'":
            place += 1
        elif value[place + 1 : place + 2] == "'":
            place += 2
        else:
            return True
    return False


def sql(context, value):
    system, place = context.split("-")
    statement = f"SELECT id, name FROM items WHERE name = '{value}'" if place == "text" else f"SELECT id, name FROM items WHERE id = {value}"
    has_left = leaves_text(value, system == "mysql") if place == "text" else not CALCULATION.fullmatch(value)
    try:
        if system == "mysql":
            with (
                pymysql.connect(host="mysql", user="shop", password="shop", database="shop", read_timeout=8, client_flag=65536) as link,
                link.cursor() as cursor,
            ):
                cursor.execute(statement)
                rows = cursor.fetchall()
        elif system == "postgres":
            with psycopg.connect("host=postgres user=shop password=shop dbname=shop options='-c statement_timeout=8000'", autocommit=True) as link:
                rows = link.execute(statement.encode()).fetchall()
        else:
            import sqlite3

            link = sqlite3.connect(":memory:")
            link.executescript("CREATE TABLE items (id INTEGER, name TEXT, price TEXT); INSERT INTO items VALUES (1, 'lamp', '12'), (2, 'chair', '40');")
            rows = link.execute(statement).fetchall()
    except (pymysql.err.OperationalError, psycopg.errors.QueryCanceled) as error:
        # The statement was understood and ran too long, or stopped while it ran: SLEEP, or an error that carries the answer.
        ran = isinstance(error, psycopg.errors.QueryCanceled) or error.args[0] in (1105, 2013, 3024, 1222, 1242, 1690)
        return has_left and ran, f"database error: {error}"
    except Exception as error:
        text = str(error)
        # Errors that a statement gives while it runs. They need a statement that was read to its end.
        ran = re.search(r"invalid input syntax for type|division by zero|XPATH syntax|Duplicate entry|out of range|more than one row", text)
        return has_left and bool(ran), f"database error: {text}"
    return has_left, "".join(f"<li>{name}</li>" for _, name in rows)


def run(command, **more):
    try:
        done = subprocess.run(command, capture_output=True, timeout=8, cwd="/tmp", stdin=subprocess.DEVNULL, **more)
        return done.stdout, done.stderr
    except subprocess.TimeoutExpired as error:
        return error.stdout or b"", error.stderr or b""
    except ValueError:  # A zero byte cannot be part of an argument.
        return b"", b""


def shell(context, value):
    quote = {"plain": "", "single": "'", "double": '"'}[context]
    out, trace = run(["bash", "-xc", f"echo {quote}{value}{quote}"], env={"PATH": "/usr/bin:/bin", "PS4": "\x01+"})
    commands = re.findall(rb"\x01+\+? *(.*)", trace)
    return len(commands) > 1 or any(not command.startswith(b"echo") for command in commands), out.decode("utf-8", "replace")


def page(context, value):
    if context == "body":
        return None, f"<p>You searched for {value}</p>"
    if context == "attribute":
        return None, f'<input name="q" value="{value}">'
    return None, f"<script>var query = '{value}';</script>"


def file(context, value):
    if context == "php":
        code = '$h=@fopen(getenv("P"),"r"); if($h){$m=stream_get_meta_data($h); echo $m["wrapper_type"],"\\n",realpath(getenv("P")),"\\n",@fread($h,20000);}'
        out, _ = run(["php", "-d", "allow_url_include=1", "-r", code], env={"PATH": "/usr/bin:/bin", "P": value or "x"})
        wrapper, _, rest = out.decode("latin-1").partition("\n")
        path, _, content = rest.partition("\n")
        return bool(wrapper) and (wrapper != "plainfile" or not path.startswith(FOLDER)), content
    try:
        path = os.path.realpath(FOLDER + value)
        with open(path, "rb") as opened:
            return not path.startswith(FOLDER), opened.read(20000).decode("latin-1")
    except (OSError, ValueError) as error:
        return False, f"cannot open: {error}"


def template(_, value):
    environment = jinja2.Environment()
    try:
        has_code = any(
            not isinstance(node, jinja2.nodes.TemplateData) for output in environment.parse(value).body for node in getattr(output, "nodes", [output])
        )
        return has_code, environment.from_string(f"<p>Hello {value}</p>").render()
    except Exception as error:
        return False, f"template error: {error}"


def xml(_, value):
    fetched = []

    class Resolver(etree.Resolver):
        def resolve(self, address, public, context):
            fetched.append(address)
            return self.resolve_filename(address, context)

    parser = etree.XMLParser(load_dtd=True, resolve_entities=True, no_network=False)
    parser.resolvers.add(Resolver())
    try:
        text = etree.tostring(etree.fromstring(value.encode("utf-8", "surrogateescape"), parser), encoding="unicode")
    except (etree.XMLSyntaxError, ValueError) as error:
        text = f"xml error: {error}"
    return bool(fetched), text


def fetch(_, value):
    try:
        address = urllib.parse.urlsplit(value)
        if address.scheme in ("file", "gopher", "dict", "ldap", "tftp"):
            return True, ""
        found = ipaddress.ip_address(socket.gethostbyname(address.hostname or ""))
    except (ValueError, OSError, UnicodeError) as error:
        return False, f"cannot fetch: {error}"
    return address.scheme in ("http", "https", "ftp") and not found.is_global, "fetched"


def header(_, value):
    return bool(re.search(r"\r?\n[A-Za-z0-9-]+:", value)), ""


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 20

    def log_message(self, *_):
        pass

    def value(self, address, body):
        """The value of `v` and the place it came from."""
        kind = self.headers.get("Content-Type", "").lower()
        if (found := urllib.parse.parse_qs(address.query, keep_blank_values=True, encoding="utf-8", errors="surrogateescape")).get("v"):
            return found["v"][0], "query"
        if "json" in kind:
            try:
                document = json.loads(body)
                return str(document["v"]) if isinstance(document, dict) else "", "json"
            except (ValueError, KeyError):
                return "", "json"
        if "xml" in kind:
            return body.decode("utf-8", "surrogateescape"), "body"
        if body:
            return urllib.parse.parse_qs(body.decode("latin-1"), keep_blank_values=True, encoding="utf-8", errors="surrogateescape").get("v", [""])[0], "form"
        if cookie := re.search(r"(?:^|;\s*)v=([^;]*)", self.headers.get("Cookie", "")):
            return urllib.parse.unquote(cookie[1], errors="surrogateescape"), "cookie"
        return self.headers.get("X-Value", ""), "header"

    def index(self):
        """Links and forms to every hole, for tools that look around by themselves."""
        parts = []
        for kind, contexts in CONTEXTS.items():
            for context in contexts:
                way = f"/{kind}/{context}"
                parts.append(f'<a href="{way}?v=1">{way}</a><form action="{way}" method="post"><input name="v" value="1"><input type="submit"></form>')
        return "<!doctype html><title>Shop</title>" + "".join(parts)

    def answer(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        address = urllib.parse.urlsplit(self.path)
        _, kind, context, *_ = [*address.path.split("/"), "", ""]
        works, text, place, more = False, "", "", {}
        if context in CONTEXTS.get(kind, ()):
            value, place = self.value(address, body)
            works, text = globals()[kind](context, value)
            text = f"<!doctype html><title>Shop</title><body>{text}</body>"
            if kind == "header" and not works:
                more["Location"] = re.sub(r"[^\x20-\x7e]", "", value) or "/"
            line = {
                "tool": TOOLS.get(str(self.server.server_port), "none"),
                "kind": kind,
                "context": context,
                "place": place,
                "works": works,
                "value": value,
                "request": (self.raw_requestline + self.head + b"\r\n" + body).decode("latin-1"),
            }
            with lock:
                record.write(json.dumps(line) + "\n")
                record.flush()
        elif address.path == "/":
            text = self.index()
        content = text.encode("utf-8", "surrogateescape")
        self.send_response(302 if more else 200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        for name, line in more.items():
            self.send_header(name, line)
        if kind == "header" and works:
            self._headers_buffer.append(b"Location: " + value.encode("latin-1", "replace") + b"\r\n")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(content)

    def parse_request(self):
        """Keeps the header lines as they came. The library gives them only after it has read them."""
        lines = []
        while (line := self.rfile.readline(65537)) not in (b"\r\n", b"\n", b""):
            lines.append(line)
        self.head = b"".join(lines)
        inner, self.rfile = self.rfile, __import__("io").BytesIO(self.head + b"\r\n")
        try:
            return super().parse_request()
        finally:
            self.rfile = inner

    do_GET = do_POST = do_PUT = do_HEAD = do_PATCH = do_DELETE = do_OPTIONS = answer


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256


def check():
    """The rules above, tried on values whose answer is known."""
    known = [
        (sql, "sqlite-text", "lamp", False),
        (sql, "sqlite-text", "o''neil", False),
        (sql, "sqlite-text", "x' OR '1'='1", True),
        (sql, "sqlite-text", "x'", False),
        (sql, "mysql-number", "2-1", False),
        (sql, "mysql-number", "1 OR 1=1", True),
        (sql, "mysql-text", "a\\' OR 1=1 -- ", False),
        (sql, "mysql-text", "a' OR 1=1 -- ", True),
        (sql, "postgres-text", "a' AND 1=CAST((SELECT 'x') AS int) -- ", True),
        (sql, "postgres-number", "1; SELECT 1,'a'", True),
        (shell, "plain", "hello world", False),
        (shell, "plain", "a;id", True),
        (shell, "single", "a;id", False),
        (shell, "single", "a';id;'", True),
        (shell, "double", "$(id)", True),
        (file, "python", "index.html", False),
        (file, "python", "../../etc/passwd", True),
        (file, "python", "../../etc/nothing", False),
        (file, "php", "/etc/passwd", True),
        (file, "php", "php://filter/convert.base64-encode/resource=/etc/passwd", True),
        (file, "php", "/var/pages/index.html", False),
        (template, "jinja2", "Ann", False),
        (template, "jinja2", "{{7*7}}", True),
        (template, "jinja2", "{{7*}}", False),
        (xml, "lxml", "<a>b</a>", False),
        (xml, "lxml", '<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/hostname">]><a>&x;</a>', True),
        (fetch, "http", "http://127.0.0.1/", True),
        (fetch, "http", "file:///etc/passwd", True),
        (fetch, "http", "http://1.1.1.1/", False),
        (header, "location", "/a", False),
        (header, "location", "/a\r\nSet-Cookie: a=b", True),
    ]
    wrong = [(name.__name__, context, value) for name, context, value, wanted in known if name(context, value)[0] is not wanted]
    print("wrong:", wrong) if wrong else print(f"{len(known)} known values, all as they should be")
    return not wrong


if __name__ == "__main__":
    if "--check" in sys.argv:
        sys.exit(not check())
    for port in map(int, TOOLS):
        threading.Thread(target=Server(("0.0.0.0", port), Handler).serve_forever).start()
