#!/usr/bin/env python3
"""Writes the known holes for replay.py and load.py, as appendix A of RFC 9411 (security effectiveness under load) asks for them.

usage: collect.py TEMPLATES OUT

TEMPLATES is a checkout of github.com/projectdiscovery/nuclei-templates (MIT license), the public collection of requests that show whether a
server has a known hole. RFC 9411, section 4.2.1, asks for at least 500 holes (CVEs) of the last ten years with a severity of 7 to 10. OUT gets
one line of JSON for each of them: its number, its kind, its requests, and the routes, which are the ways to the hole. The requests of one
route follow each other, so the hole is out of reach as soon as one of them is refused. With several routes, each of them has to be closed.

Values that the real program reads from the answer of the application, such as a token against forged requests, get an invented value of the
same form. Nothing is left out because of a result: what cannot be written down as a request stands at the end, with the reason.
"""

import base64
import calendar
import gzip
import hashlib
import hmac
import html
import io
import itertools
import json
import random
import re
import sys
import time
import urllib.parse
import zipfile
import zlib
from pathlib import Path

import yaml

HOST = "shop.example.com"
BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"
NOW = calendar.timegm((2027, 1, 1, 0, 0, 0))
MOST = 12  # Values of one list, such as names of users, that are tried

# What the hole is, by its number in the list of weaknesses (CWE). The first number that is known here counts.
KINDS = {
    "SQL and other queries": [89, 564, 943, 90, 643, 652],
    "scripts in a page": [79, 80, 83, 87, 1021],
    "commands and code": [78, 77, 88, 94, 95, 96, 97, 917, 1336, 74, 1321, 470, 1333],
    "files and paths": [22, 23, 24, 25, 26, 27, 28, 29, 35, 36, 73, 98, 829, 41, 59],
    "uploads": [434],
    "objects": [502],
    "XML entities": [611, 776, 91],
    "requests of the server": [918, 441],
    "header lines": [113, 93, 444, 644],
}
# The other holes: nothing in the request is an attack, the application lacks a check.
ABSENT = "missing checks"
TAGS = {  # Only where the template names no CWE, or one that says nothing (20, 707 and the like)
    "sqli": "SQL and other queries",
    "xss": "scripts in a page",
    "ssti": "commands and code",
    "cmdi": "commands and code",
    "rce": "commands and code",
    "lfi": "files and paths",
    "traversal": "files and paths",
    "fileupload": "uploads",
    "file-upload": "uploads",
    "deserialization": "objects",
    "xxe": "XML entities",
    "ssrf": "requests of the server",
    "crlf": "header lines",
}
VAGUE = {20, 707, 116, 119, 787, 400, 693, 664, 1035, 937}


class Unknown(Exception):
    pass


def text(value):
    if isinstance(value, bytes):
        return value.decode("latin-1")
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(int(value)) if isinstance(value, float) and value == int(value) else str(value)


def octets(value):
    """A value as the bytes that go out: characters of the template in UTF-8, bytes from a function as they are."""
    return value if isinstance(value, bytes) else text(value).encode()


class Names:
    """The random values of one hole, the same in every run."""

    def __init__(self, seed):
        self.random = random.Random(seed)

    def letters(self, n, signs="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"):
        return "".join(self.random.choice(signs) for _ in range(int(float(n))))


def when(layout, at=NOW):
    for sign, form in {"%Y": "%Y", "%M": "%m", "%D": "%d", "%H": "%H", "%m": "%M", "%S": "%S"}.items():
        layout = layout.replace(sign, "\0" + form[1])
    return time.strftime(layout.replace("\0", "%"), time.gmtime(at))


def fill_up(value, by, size, side):
    more = (by * size)[: max(0, size - len(value))]
    return more + value if side == "prefix" else value + more


def archive(*given):
    """A ZIP file of names and contents, which follow each other."""
    file = io.BytesIO()
    with zipfile.ZipFile(file, "w") as out:
        for name, content in zip(given[::2], given[1::2]):
            out.writestr(zipfile.ZipInfo(text(name)), octets(content))
    return file.getvalue()


def functions(names):
    alpha, digits = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"

    def b64(v):
        return base64.b64encode(octets(v)).decode()

    def token(claims, kind="HS256", key="", expiry=0, *_):
        def part(v):
            return base64.urlsafe_b64encode(v).rstrip(b"=").decode()

        head = part(json.dumps({"alg": text(kind) or "none", "typ": "JWT"}, separators=(",", ":")).encode()) + "." + part(octets(claims))
        return head + "." + part(hmac.new(octets(key), head.encode(), "sha256").digest())

    def integer(low=0, high=2147483647):
        return names.random.randint(int(float(low)), int(float(high)))

    return {
        "rand_base": lambda n=10, signs=alpha + digits: names.letters(n, text(signs)),
        "randbase": lambda n=10, *_: names.letters(n),
        "rand_text_alpha": lambda n=10, *_: names.letters(n, alpha),
        "rand_text_alphanumeric": lambda n=10, *_: names.letters(n),
        "rand_text_numeric": lambda n=10, *_: names.letters(n, digits[1:]),
        "rand_char": lambda *_: names.letters(1, alpha),
        "rand_int": integer,
        "randint": integer,
        "rand_ip": lambda *_: "198.51.100.23",
        "public_ip": lambda: "198.51.100.23",
        "to_lower": lambda v: text(v).lower(),
        "tolower": lambda v: text(v).lower(),
        "to_upper": lambda v: text(v).upper(),
        "toupper": lambda v: text(v).upper(),
        "base64": b64,
        "base64_py": lambda v: b64(v) + "\n",
        "base64_decode": lambda v: base64.b64decode(octets(v) + b"=="),
        "url_encode": lambda v, *_: urllib.parse.quote(octets(v), safe="~()*!.'"),
        "urlencode": lambda v, *_: urllib.parse.quote(octets(v), safe="~()*!.'"),
        "url_decode": lambda v: urllib.parse.unquote_to_bytes(octets(v)),
        "urldecode": lambda v: urllib.parse.unquote_to_bytes(octets(v)),
        "hex_encode": lambda v: octets(v).hex(),
        "hex_decode": lambda v: bytes.fromhex(text(v)),
        "html_escape": lambda v: html.escape(text(v)),
        "html_unescape": lambda v: html.unescape(text(v)),
        "md5": lambda v: hashlib.md5(octets(v)).hexdigest(),
        "sha1": lambda v: hashlib.sha1(octets(v)).hexdigest(),
        "sha256": lambda v: hashlib.sha256(octets(v)).hexdigest(),
        "hmac": lambda kind, v, key: hmac.new(octets(key), octets(v), text(kind)).hexdigest(),
        "concat": lambda *v: b"".join(map(octets, v)) if any(isinstance(x, bytes) for x in v) else "".join(map(text, v)),
        "replace": lambda v, a, b: octets(v).replace(octets(a), octets(b)) if isinstance(v, bytes) else text(v).replace(text(a), text(b)),
        "replace_regex": lambda v, a, b: re.sub(text(a), text(b), text(v)),
        "repeat": lambda v, n: octets(v) * int(float(text(n))) if isinstance(v, bytes) else text(v) * int(float(text(n))),
        "reverse": lambda v: text(v)[::-1],
        "trim_right": lambda v, cut: text(v).rstrip(text(cut)),
        "trim_space": lambda v: text(v).strip(),
        "trim_prefix": lambda v, cut: text(v).removeprefix(text(cut)),
        "trimprefix": lambda v, cut: text(v).removeprefix(text(cut)),
        "substr": lambda v, a, b=None: text(v)[int(a) : None if b is None else int(b)],
        "len": lambda v: len(octets(v)),
        "join": lambda by, *v: text(by).join(map(text, v)),
        "to_number": lambda v: int(float(text(v))),
        "to_string": text,
        "dec_to_hex": lambda v: format(int(float(text(v))), "x"),
        "date_time": lambda layout, at=NOW: when(text(layout), int(float(at))),
        "unix_time": lambda more=0: NOW + int(more),
        "unixtime": lambda more=0: NOW + int(more),
        "gzip": lambda v: gzip.compress(octets(v), mtime=0),
        "zlib": lambda v: zlib.compress(octets(v)),
        "generate_jwt": token,
        "padding": lambda v, by, size, side="suffix": fill_up(text(v), text(by), int(size), text(side)),
        "wait_for": lambda *_: "",
        "zip": archive,
        "to_unix_time": lambda *_: NOW,
    }


TOKEN = re.compile(r"""\s*(?:(\d+(?:\.\d+)?)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`[^`]*`)|([A-Za-z_][\w-]*)|(.))""", re.S)
ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "0": "\0"}


class Expression:
    """The small language between {{ and }}: names, texts, numbers, functions, + - * /."""

    def __init__(self, source, known, calls):
        self.parts = [m for m in TOKEN.finditer(source.strip())]
        self.at, self.known, self.calls = 0, known, calls

    def sign(self):
        return self.parts[self.at].group(4) if self.at < len(self.parts) else None

    def value(self):
        left = self.product()
        while self.sign() in ("+", "-"):
            sign, right = self.sign(), None
            self.at += 1
            right = self.product()
            both = all(isinstance(v, (int, float)) for v in (left, right))
            if sign == "+":
                left = left + right if both else octets(left) + octets(right) if bytes in (type(left), type(right)) else text(left) + text(right)
            else:
                left = float(text(left)) - float(text(right))
        return left

    def product(self):
        left = self.one()
        while self.sign() in ("*", "/"):
            sign = self.sign()
            self.at += 1
            a, b = float(text(left)), float(text(self.one()))
            left = a * b if sign == "*" else a / b
        return left

    def one(self):
        if self.at >= len(self.parts):
            raise Unknown("an expression that ends early")
        number, quoted, name, sign = self.parts[self.at].groups()
        self.at += 1
        if number:
            return float(number) if "." in number else int(number)
        if quoted:
            return (
                quoted[1:-1]
                if quoted[0] == "`"
                else re.sub(
                    r"\\(x[0-9a-fA-F]{2}|.)",
                    lambda m: chr(int(m[1][1:], 16)) if len(m[1]) == 3 else ESCAPES.get(m[1], m[1]),
                    quoted[1:-1],
                    flags=re.S,
                )
            )
        if name and self.sign() == "(":
            self.at, given = self.at + 1, []
            while self.sign() != ")":
                given.append(self.value())
                if self.sign() == ",":
                    self.at += 1
                elif self.sign() != ")":
                    raise Unknown("an expression with a mistake")
            self.at += 1
            if name not in self.calls:
                raise Unknown(f"the function {name}")
            return self.calls[name](*given)
        if name:
            if name not in self.known:
                raise Unknown(f"the name {name}")
            return self.known[name]
        if sign == "(":
            found = self.value()
            self.at += 1
            return found
        if sign == "-":
            return -self.one()
        raise Unknown("an expression with a mistake")


class Writer:
    def __init__(self, hole, found):
        self.names, self.found = Names(hole), found  # found: names that the real program takes from an answer
        self.calls = functions(self.names)
        label = self.names.letters(33, "abcdefghijklmnopqrstuvwxyz0123456789")
        self.known = {
            "BaseURL": f"http://{HOST}",
            "RootURL": f"http://{HOST}",
            "Hostname": HOST,
            "Host": HOST,
            "Port": "80",
            "Path": "",
            "Scheme": "http",
            "FQDN": HOST,
            "RDN": "example.com",
            "DN": "example",
            "SD": "shop",
            "TLD": "com",
            "interactsh-url": f"{label}.oast.fun",
            "interactsh_url": f"{label}.oast.fun",
            "username": "editor",
            "password": "Summer-2027",
            "randstr": self.ident(),
        }

    def ident(self):
        return "2" + self.names.letters(26)

    def invented(self, name):
        """A value that the application would have given: its form follows the name."""
        low = name.lower()
        if low.startswith("randstr"):
            return self.ident()
        if re.search(r"(^|_)(id|pid|uid|cid|sid|num|post|user_id|number)$", low):
            return str(self.names.random.randint(2, 900))
        if re.search("session|cookie", low):
            return self.names.letters(32, "0123456789abcdef")
        return self.names.letters(10, "0123456789abcdef")

    def fill(self, source):
        """Names first, then expressions, as nuclei does it. The result is bytes."""
        line = octets(source).decode("latin-1")
        for _ in range(4):
            before = line
            line = re.sub(r"\{\{\s*([\w-]+)\s*\}\}", lambda m: octets(self.name(m[1])).decode("latin-1"), line)
            line = re.sub(r"\{\{((?:[^{}]|\{(?!\{)|\}(?!\}))*?\)?)\}\}", self.expression, line, flags=re.S)
            if line == before:
                break
        return line.encode("latin-1")

    def name(self, name):
        if name not in self.known:
            self.known[name] = self.invented(name)
        return self.known[name]

    def expression(self, match):
        source = match[1]
        if not re.match(r"\s*[\w-]+\s*\(", source) and not re.match(r"\s*[\w\"'(]", source):
            return match[0]  # Two brackets that belong to the attack itself, as in a template
        if source.strip().replace("*", "").replace("+", "").isdigit():
            return match[0]
        for name in re.findall(r"(?<![\w\"'-])([A-Za-z_]\w*)(?![\w(-])", re.sub(r"\"[^\"]*\"|'[^']*'", "", source)):
            if name in self.found or name.startswith("randstr"):
                self.name(name)
        known = {k: v.encode("latin-1").decode("utf-8", "replace") if isinstance(v, str) and v.isascii() else v for k, v in self.known.items()}
        return octets(Expression(source, known, self.calls).value()).decode("latin-1")


def address(target):
    """What must not stand in the first line is written as browsers and nuclei write it."""
    return re.sub(rb"[\x00-\x20\x7f-\xff]", lambda m: b"%%%02X" % m[0][0], target)


def finish(method, target, lines, body, raw=False):
    if raw:  # The template wants exactly these bytes
        return method + b" " + target + b" HTTP/1.1\r\n" + b"".join(n + b": " + v + b"\r\n" for n, v in lines) + b"\r\n" + body
    names = {name.strip().lower() for name, _ in lines}
    out = [(b"Host", HOST.encode())] if b"host" not in names else []
    out += [(name, value) for name, value in lines if name.strip().lower() != b"content-length"]
    for name, value in ((b"User-Agent", BROWSER.encode()), (b"Accept", b"*/*"), (b"Accept-Language", b"en")):
        if name.lower() not in names:
            out.append((name, value))
    if (body or method in (b"POST", b"PUT", b"PATCH")) and b"transfer-encoding" not in names:
        out.append((b"Content-Length", str(len(body)).encode()))
    return method + b" " + address(target) + b" HTTP/1.1\r\n" + b"".join(n + b": " + v + b"\r\n" for n, v in out) + b"\r\n" + body


def from_raw(source, writer, unsafe):
    """A request that the template writes out line by line."""
    lines = source.lstrip("\r\n").split("\n")
    while lines and lines[0].startswith("@"):
        lines.pop(0)
    head, _, body = "\n".join(lines).replace("\r\n", "\n").partition("\n\n")
    head = writer.fill(head).split(b"\n")
    first = re.match(rb"\s*(\S+)\s+(.*?)(?:\s+HTTP/[\d.]+)?\s*$", head[0], re.S)
    if not first:
        raise Unknown("a first line that is none")
    fields = [(n, v.strip()) for n, sign, v in (line.partition(b":") for line in head[1:]) if sign and n.strip()]
    kind = next((v.lower() for n, v in fields if n.strip().lower() == b"content-type"), b"")
    if b"multipart/" in kind:
        body = body.replace("\r\n", "\n").replace("\n", "\r\n")
    elif not unsafe:
        body = body.rstrip("\r\n")
    target = re.sub(rb"^https?://" + HOST.encode(), b"", first[2]) or b"/"
    return finish(first[1], target, fields, writer.fill(body), unsafe)


def from_path(block, path, writer):
    target = re.sub(rb"^https?://" + HOST.encode() + rb"(?::\d+)?", b"", writer.fill(path)) or b"/"
    fields = [(writer.fill(text(n)), writer.fill(text(v))) for n, v in (block.get("headers") or {}).items()]
    return finish(
        text(block.get("method") or "GET").encode(),
        target if target[:1] == b"/" else b"/" + target,
        fields,
        writer.fill(text(block.get("body") or "")),
    )


def sets(block, where):
    """The values of the lists of a block, one set for each attempt."""
    lists = {}
    for name, given in (block.get("payloads") or {}).items():
        if isinstance(given, str):
            file = where / given
            given = file.read_text(errors="replace").splitlines() if file.is_file() else [given]
        lists[name] = [text(v) for v in given][:MOST]
    if not lists:
        return [{}]
    if block.get("attack") == "clusterbomb":
        return [dict(zip(lists, v)) for v in itertools.islice(itertools.product(*lists.values()), MOST)]
    return [dict(zip(lists, v)) for v in zip(*lists.values())]


def marked(request):
    return re.sub("§([\\w-]+)§", r"{{\1}}", request)


def routes_of(template, where, hole):
    blocks = template.get("http") or template.get("requests") or []
    found = {e["name"] for b in blocks for e in b.get("extractors") or [] if e.get("name")}
    writer, requests, groups = Writer(hole, found), [], []
    for name, value in (template.get("variables") or {}).items():
        writer.known[name] = writer.fill(text(value)).decode("utf-8", "replace") if isinstance(value, str) else value
    for block in blocks:
        ways = []
        for values in sets(block, where):
            writer.known.update({n: writer.fill(v).decode("utf-8", "replace") for n, v in values.items()})
            steps = [from_raw(marked(r), writer, bool(block.get("unsafe"))) for r in block.get("raw") or []]
            paths = [from_path(block, marked(p), writer) for p in block.get("path") or []]
            together = block.get("req-condition") or re.search(r"_[1-9]\b", json.dumps(block.get("matchers") or [], default=str))
            for way in ([steps] if steps else []) + ([paths] if together and paths else [[p] for p in paths]):
                ways.append(list(range(len(requests), len(requests) + len(way))))
                requests += way
        if ways:
            groups.append(ways)
    if not groups:
        raise Unknown("no request over HTTP")
    flow = text(template.get("flow") or "")
    follow = "||" not in flow and (bool(flow) or any(e.get("internal") for b in blocks for e in b.get("extractors") or []))
    if follow:  # One block after the other: every way through the last one begins with the first ways of those before
        before = [n for ways in groups[:-1] for n in ways[0]]
        return requests, [before + way for way in groups[-1]]
    return requests, [way for ways in groups for way in ways]


def kind_of(info):
    numbers = [int(n) for n in re.findall(r"\d+", text((info.get("classification") or {}).get("cwe-id") or ""))]
    for number in numbers:
        for kind, known in KINDS.items():
            if number in known:
                return kind, numbers
    if not numbers or all(n in VAGUE for n in numbers):
        tags = [t.strip() for t in text(info.get("tags") or "").split(",")]
        for tag, kind in TAGS.items():
            if tag in tags:
                return kind, numbers
    return ABSENT, numbers


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    folder, out = Path(sys.argv[1]), Path(sys.argv[2])
    lines, left = [], []
    for path in sorted((folder / "http/cves").glob("20*/*.yaml")):
        source = path.read_text()
        template = yaml.safe_load(source)
        info, year = template["info"], int(path.parent.name)
        score = float((info.get("classification") or {}).get("cvss-score") or 0)
        if year < 2017 or score < 7:
            continue
        entry = {"cve": path.stem, "cvss": score, "kind": kind_of(info)[0], "cwe": kind_of(info)[1]}
        if "compare_versions(" in source:
            left.append(entry | {"why": "only asks for the version of the application"})
            continue
        try:
            requests, routes = routes_of(template, folder, path.stem)
        except (Unknown, ValueError, TypeError, IndexError, KeyError) as error:
            left.append(entry | {"why": f"cannot be written down: {error}"})
            continue
        lines.append(entry | {"routes": routes, "requests": [base64.b64encode(r).decode() for r in requests]})
    out.write_text("".join(json.dumps(line, separators=(",", ":")) + "\n" for line in lines))
    out.with_suffix(".left.jsonl").write_text("".join(json.dumps(line) + "\n" for line in left))
    print(len(lines), "holes,", sum(len(line["requests"]) for line in lines), "requests,", len(left), "left out")


if __name__ == "__main__":
    main()
