"""Builds jetgate the way the fastest program is built: with what a run of it has taught the compiler.

usage: learn.py [FOLDER]

A compiler cannot know which parts of a program every visitor needs and which ones almost nobody. So this builds jetgate once in a
form that counts, has visitors use it for half a minute, and builds it again with the counts. What is needed often then lies side by
side, and what is not lies elsewhere. A first visit gains most: it finds the processor busy with something else, so each piece of the
program has to come from far away.

Before that, visitors only have small answers forwarded for a few seconds, first without the firewall and then with it, over io_uring
and then over epoll. The functions that this needs lie at the very front, the busiest first, and those that the other visitors need
come after them. At the end gather.py looks which functions and constants each kind of visitor really uses, also those of the libraries
in C, and links the program again with these side by side. The system reads a program in pieces of 64 KB, so a server then keeps less of
it in memory. The linker has to know how to do this. LLD does, and Rust uses it on x86_64. With another one everything works as before,
just without this order.

It takes as long as two builds, and leaves the program in FOLDER, which is target/learned if you name none.

CARGO_BUILD_TARGET=x86_64-unknown-linux-musl builds the program that brings its own C library and runs on every Linux. That needs a C
compiler for it, which CC_x86_64_unknown_linux_musl names.
"""

import hashlib
import http.client
import os
import platform
import random
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import gather
import relative

ROOT = Path(__file__).resolve().parent.parent
SECURE, PLAIN, FILES, APPLICATION, FORWARD = 8443, 8080, 8081, 8082, 8083
SECONDS = 30
# What the program is built for, if it is not this machine. Cargo reads the same variable, and gives the results a folder of that name.
KIND = os.environ.get("CARGO_BUILD_TARGET", "")
# So long, and with so many connections, answers are only forwarded: in each of these ways, and what they need lies in this order.
FORWARDING, CONNECTIONS = 5, 64
OLD = {"JETGATE_WITHOUT_IO_URING": "1"}
WAYS = {
    "plain": ("rules off", {}), "guarded": ("rules update off", {}),
    # Where the system does not allow io_uring, like in most containers.
    "old-plain": ("rules off", OLD), "old-guarded": ("rules update off", OLD),
}
# Without signs like a dot in the middle of a line, which an address cannot hold as they are.
WORDS = [word for word in (ROOT / "README.md").read_text().split() if word.isascii()]
SITE = """
worker_processes 2;
pid {folder}/pid;
error_log {folder}/error.log;
events {{ worker_connections 4096; }}
http {{
  types {{ text/html html; text/css css; application/javascript js; application/json json; image/svg+xml svg; image/jpeg jpg; }}
  access_log {folder}/access.log;
  gzip on;
  gzip_types text/css application/javascript application/json image/svg+xml;
  proxy_cache_path {folder}/cache keys_zone=pages:10m;
  ssl_certificate {folder}/site.pem;
  ssl_certificate_key {folder}/site.key;
  server {{ listen 127.0.0.1:{files}; root {folder}/www; }}
  server {{
    listen 127.0.0.1:{secure} ssl; listen 127.0.0.1:{secure} quic reuseport; listen 127.0.0.1:{plain};
    http2 on;
    server_name files.test;
    root {folder}/www;
    location ~ \\.(css|js|jpg|svg)$ {{ expires 30d; add_header Cache-Control public; }}
    location /form {{ client_max_body_size 4m; proxy_pass http://127.0.0.1:{application}; }}
  }}
  server {{
    listen 127.0.0.1:{secure} ssl; listen 127.0.0.1:{secure} quic; listen 127.0.0.1:{plain};
    server_name app.test;
    location / {{
      proxy_pass http://127.0.0.1:{files};
      proxy_set_header Host $host; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme;
    }}
    location /kept/ {{ proxy_cache pages; proxy_cache_valid 200 1m; proxy_pass http://127.0.0.1:{files}/; }}
  }}
  server {{
    listen 127.0.0.1:{secure} ssl; listen 127.0.0.1:{secure} quic; listen 127.0.0.1:{plain};
    server_name old.test;
    return 301 https://files.test$request_uri;
  }}
}}
"""
FORWARDS = """
workers 2
log off
{rules}
* {{
  listen 127.0.0.1:{forward}
  app 127.0.0.1:{application}
}}
"""
PAGES = ["files.test/", "files.test/style.css", "files.test/script.js", "files.test/photo.jpg", "files.test/data.json?page=2&sort=name"]
PAGES += ["app.test/", "app.test/style.css", "app.test/kept/index.html", "app.test/kept/script.js", "app.test/missing"]
PAGES += ["old.test/", "old.test/about?from=mail"]


class Application(BaseHTTPRequestHandler):
    """Takes what a form sends, and gives a small answer to everything else."""

    protocol_version = "HTTP/1.1"

    def do_GET(self):
        # In one piece. In two, the second one would wait until the first one is confirmed.
        self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1024\r\n\r\n" + b"x" * 1024)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        answer = b'{"saved": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, *_):
        pass


def do(*command, **more):
    subprocess.run([str(part) for part in command], check=True, **more)


def build(target, flags):
    before = os.environ.get("RUSTFLAGS", "")
    # With it the counts also fit the programs that packaging/build.sh builds from them.
    names = {"RUSTC_WRAPPER": str(ROOT / "bench/same-names.sh")}
    more = {"RUSTFLAGS": f"{before} {flags}".strip(), "CARGO_TARGET_DIR": str(target), **names}
    do("cargo", "build", "--release", "--locked", "-p", "jetgate", cwd=ROOT, env={**os.environ, **more})
    return target / KIND / "release/jetgate"


def used(tool, counts):
    """The functions that a run has used, the busiest first."""
    said = subprocess.run([tool, "show", "--all-functions", "--counts", counts], capture_output=True, text=True, check=True).stdout
    found = {}
    for name, numbers in re.findall(r"^  (\S.*):\n.*\n.*\n    Block counts: \[(.*)\]", said, re.M):
        # A function that only its own file can see has the name of that file in front.
        name, most = name.split(";")[-1], max(map(int, numbers.split(",")))
        if most:
            found[name] = max(found.get(name, 0), most)
    return sorted(found, key=found.get, reverse=True)


def sorting(folder, names):
    """What makes the linker put these functions side by side. Nothing if it cannot do that."""
    lines = "\n".join(names) + "\n"
    # The build tool only looks at the name of the file, not at what is in it. So other names get another file.
    order = folder / f"order-{hashlib.sha256(lines.encode()).hexdigest()[:12]}.txt"
    order.write_text(lines)
    flags = f"-Clink-arg=-Wl,--symbol-ordering-file={order} -Clink-arg=-Wl,--no-warn-symbol-ordering"
    (folder / "try.rs").write_text("fn main() {}\n")
    kind = ["--target", KIND] if KIND else []
    trial = ["rustc", *kind, *shlex.split(os.environ.get("RUSTFLAGS", "")), *flags.split(), "-o", folder / "try", folder / "try.rs"]
    if subprocess.run(trial, cwd=ROOT, capture_output=True).returncode == 0:
        return flags
    print("The linker of this machine cannot put functions in an order, so the program is built without one.")
    return ""


def text(count):
    return " ".join(random.choices(WORDS, k=count))


def prepare(folder):
    """A site with a certificate, and pages of the usual kinds and sizes."""
    www = folder / "www"
    www.mkdir()
    (www / "index.html").write_text(f"<!doctype html><title>Home</title><h1>Home</h1><p>{text(1500)}</p>")
    (www / "style.css").write_text("".join(f".a{n} {{ margin: {n % 40}px; color: #{n % 4096:03x} }}\n" for n in range(1200)))
    (www / "script.js").write_text("".join(f"function f{n}(a) {{ return a.b{n % 90} + '{text(4)!r}' }}\n" for n in range(2500)))
    (www / "data.json").write_text(str([{"id": n, "name": text(2)} for n in range(400)]))
    (www / "photo.jpg").write_bytes(random.randbytes(300_000))
    key = ("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "30", "-subj")
    do("openssl", *key, "/CN=learn", "-keyout", folder / "own.key", "-out", folder / "own.pem", stderr=subprocess.DEVNULL)
    names = "subjectAltName=DNS:files.test,DNS:app.test,DNS:old.test"
    signed = ("-CA", folder / "own.pem", "-CAkey", folder / "own.key", "-addext", names, "-addext", "basicConstraints=critical,CA:FALSE")
    files = ("-keyout", folder / "site.key", "-out", folder / "site.pem")
    do("openssl", *key, "/CN=files.test", *signed, *files, stderr=subprocess.DEVNULL)
    ports = {"secure": SECURE, "plain": PLAIN, "files": FILES, "application": APPLICATION}
    (folder / "site.conf").write_text(SITE.format(folder=folder, **ports))
    (folder / "pages.txt").write_text("".join(f"https://{page}\n" for page in PAGES))


def ask(until):
    """What a comparison of pages does not ask for: forms, uploads, parts of a file, pages that the browser has, and an attack."""
    line = http.client.HTTPConnection("127.0.0.1", PLAIN, timeout=20)
    browser = {"Host": "files.test", "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/150.0", "Accept-Language": "en,id;q=0.7"}
    kinds = ("gzip, deflate, br, zstd", "gzip, deflate, br", "gzip", "")
    while time.monotonic() < until:
        fields = {**browser, "Accept-Encoding": random.choice(kinds), "Cookie": f"session={random.randbytes(16).hex()}; theme=dark"}
        form = "&".join(f"{word.lower()}={random.choice(WORDS)}" for word in ("Name", "City", "Note")).replace(" ", "+")
        upload = b'--x\r\nContent-Disposition: form-data; name="photo"; filename="a.jpg"\r\nContent-Type: image/jpeg\r\n\r\n'
        upload += random.randbytes(random.choice((2_000, 200_000))) + b"\r\n--x--\r\n"
        asked = [
            ("GET", "/", None, {}), ("HEAD", "/style.css", None, {}), ("GET", f"/data.json?q={random.choice(form.split('&'))}", None, {}),
            ("POST", "/form", form, {"Content-Type": "application/x-www-form-urlencoded"}),
            ("POST", "/form", f'{{"name": "Ana", "items": [1, 2, 3], "id": {random.randrange(10**6)}}}', {"Content-Type": "application/json"}),
            ("POST", "/form", upload, {"Content-Type": "multipart/form-data; boundary=x"}),
            ("GET", "/photo.jpg", None, {"Range": "bytes=1000-90000"}), ("GET", "/script.js", None, {}), ("GET", "/none", None, {}),
            ("GET", "/?file=../../etc/passwd", None, {}),
        ]
        for method, target, body, more in asked:
            try:
                line.request(method, target, body, {**fields, **more})
                answer = line.getresponse()
                answer.read()
                if answer.getheader("ETag") and method == "GET":
                    line.request("GET", target, None, {**fields, "If-None-Match": answer.getheader("ETag")})
                    line.getresponse().read()
            except (http.client.HTTPException, ConnectionError):
                # After an attack the server may have closed the connection.
                line.close()


def forward(until):
    """Asks for small answers, one after the other."""
    line = http.client.HTTPConnection("127.0.0.1", FORWARD, timeout=20)
    while time.monotonic() < until:
        line.request("GET", "/")
        if line.getresponse().read() != b"x" * 1024:
            sys.exit("The server has not forwarded the answer as it is.")


def wait(running, port, folder):
    """Until the server listens there."""
    while f":{port:04X} 00000000:0000 0A" not in Path("/proc/net/tcp").read_text():
        if running.poll() is not None:
            sys.exit("The server has not started. It said:\n" + (folder / "said.txt").read_text())
        time.sleep(0.1)


def visit(server, visitor, counts):
    # Where it has a network of its own.
    subprocess.run(["ip", "link", "set", "lo", "up"], stderr=subprocess.DEVNULL)
    with tempfile.TemporaryDirectory(prefix="learn-") as name:
        folder = Path(name)
        folder.chmod(0o755)
        prepare(folder)
        application = ThreadingHTTPServer(("127.0.0.1", APPLICATION), Application)
        threading.Thread(target=application.serve_forever, daemon=True).start()
        said = (folder / "said.txt").open("w")
        for name, (rules, more) in WAYS.items():
            alone = folder / name
            alone.mkdir()
            (alone / "jetgate.conf").write_text(FORWARDS.format(rules=rules, forward=FORWARD, application=APPLICATION))
            apart = {"LLVM_PROFILE_FILE": f"{counts}/{name}-%m-%p.profraw", "JETGATE_STATE": str(alone / "state")}
            running = subprocess.Popen([server, alone], stdout=said, stderr=said, env={**os.environ, **apart, **more})
            try:
                wait(running, FORWARD, folder)
                # The first one asks here, so that a mistake ends everything.
                forward(time.monotonic() + 0.1)
                gather.visit_all(forward, [(time.monotonic() + FORWARDING,) for _ in range(CONNECTIONS)])
            finally:
                running.send_signal(signal.SIGTERM)
                running.wait(60)
        env = {**os.environ, "LLVM_PROFILE_FILE": f"{counts}/site-%m-%p.profraw"}
        running = subprocess.Popen([server, folder / "site.conf"], stdout=said, stderr=said, env=env)
        here = f"127.0.0.1:{SECURE}"
        compare = [visitor, here, here, folder / "pages.txt", "--roots", folder / "own.pem", "--at-once", "2"]
        try:
            wait(running, SECURE, folder)
            until = time.monotonic() + SECONDS
            with ThreadPoolExecutor(max_workers=2) as pool:
                visitors = [pool.submit(ask, until) for _ in range(2)]
                first = gather.checked_visit(compare, 2)
                print(first.stdout, first.stderr, sep="")
                while time.monotonic() < until:
                    gather.visit_all(gather.checked_visit, [([*compare, "--exchange", kind], 20) for kind in ("new", "usual")])
                for visitor in visitors:
                    visitor.result()
            time.sleep(1)
        finally:
            running.send_signal(signal.SIGTERM)
            running.wait(60)


def side_by_side(folder, alone, visitor, tool, names):
    """Links the program that was just built again, with what each kind of visitor uses side by side."""
    before = folder / "before.txt"
    before.write_text("\n".join(names))
    changed = [relative.change(one) for one in (folder / "kept").glob("*-jetgate-*.o")]
    if not sum(few for few, _ in changed):
        sys.exit("No place of a possible fault could be shortened: the reports in relative.py have other names now, or this folder was used before.")
    do(*alone, sys.executable, __file__, "--gather", folder, visitor, tool.with_name("llvm-nm"))
    given = (folder / "kept/given").read_text().split("\n")
    more = [f"-Wl,--symbol-ordering-file={folder}/order.txt", "-Wl,--no-warn-symbol-ordering", f"-Wl,-T,{folder}/constants.ld"]
    done = gather.link(given, folder / "gathered", *more)
    if done.returncode:
        sys.exit(f"The program cannot be linked in the new order:\n{done.stderr[-2000:]}")
    if relative.check(folder / "gathered") != sum(few for few, _ in changed):
        sys.exit("Places of possible faults were lost in the last link.")
    print(f"Not written at the start: {sum(few for few, _ in changed)} of {sum(all_ for _, all_ in changed)} places of possible faults.")
    return folder / "gathered"


def profiles(counts):
    """Every forwarding mode and the visit to the site must have left counts of their own."""
    groups = {}
    for name in (*WAYS, "site"):
        groups[name] = sorted(file for file in counts.glob(f"{name}-*.profraw") if file.is_file() and file.stat().st_size)
        if not groups[name]:
            sys.exit(f"No counts from {name}. Check that the server can write to {counts} and run bench/learn.py again.")
    return groups


def main():
    if sys.argv[1:2] == ["--visit"]:
        return visit(*sys.argv[2:5])
    if sys.argv[1:2] == ["--link"]:
        return gather.keep(Path(sys.argv[2]), sys.argv[3:])
    if sys.argv[1:2] == ["--gather"]:
        subprocess.run(["ip", "link", "set", "lo", "up"], stderr=subprocess.DEVNULL)
        folder, visitor, tool = Path(sys.argv[2]), *sys.argv[3:5]
        with tempfile.TemporaryDirectory(prefix="gather-") as name:
            place = Path(name)
            place.chmod(0o755)
            prepare(place)
            gather.visit(place, folder / "kept", visitor, tool, (folder / "before.txt").read_text().split("\n"))
            [shutil.copy2(place / one, folder / one) for one in ("order.txt", "constants.ld")]
        return None
    folder = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "target/learned").resolve()
    home = subprocess.run(["rustc", "--print", "sysroot"], capture_output=True, text=True, check=True, cwd=ROOT).stdout.strip()
    tool = next(Path(home).glob("lib/rustlib/*/bin/llvm-profdata"), None)
    if not tool:
        sys.exit("The compiler's tool for such counts is missing. Get it with: rustup component add llvm-tools")
    counts = folder / "counts"
    shutil.rmtree(counts, ignore_errors=True)
    counts.mkdir(parents=True)
    counts.chmod(0o777)
    do("cargo", "build", "--release", "--locked", cwd=ROOT / "bench/compare", env={**os.environ, "CARGO_TARGET_DIR": str(folder / "compare")})
    server = build(folder / "counting", f"--cfg learning -Cprofile-generate={counts}")
    # What lies there now comes from the build.
    [file.unlink() for file in counts.iterdir()]
    # In a network of its own no packet filter of this machine has to look at all these connections. Some systems keep that for root.
    ways = (["unshare", "--net"], ["unshare", "--user", "--map-current-user", "--keep-caps", "--net"], [])
    alone = next(way for way in ways if subprocess.run([*way, "true"], capture_output=True).returncode == 0)
    visitor = folder / "compare" / KIND / "release/compare"
    do(*alone, sys.executable, __file__, "--visit", server, visitor, counts)
    groups = profiles(counts)
    do(tool, "merge", "-o", folder / "counts.profdata", *(file for files in groups.values() for file in files))
    names = []
    for way in WAYS:
        do(tool, "merge", "-o", folder / f"{way}.profdata", *groups[way])
        names += used(tool, folder / f"{way}.profdata")
    names = list(dict.fromkeys(names + used(tool, folder / "counts.profdata")))
    order = sorting(folder, names)
    if order and platform.machine() == "x86_64":
        linker = folder / "linker"
        linker.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(__file__)} --link {shlex.quote(str(folder))}/kept "$@"\n')
        linker.chmod(0o755)
        order += f" -Clinker={linker}"
    # What no visitor has needed lies elsewhere. Without the second option that would also hold for what each connection needs only once.
    apart = " -Cllvm-args=-enable-split-machine-functions -Cllvm-args=-mfs-psi-cutoff=0" if platform.machine() == "x86_64" else ""
    # A task that goes on enters its loops in the middle. There the compiler loses count, and takes what every request needs for something
    # that nobody does. The first of these has it count again. With the second one it does not trade speed for size by its own guess.
    sure = " -Cllvm-args=-use-iterative-bfi-inference=true -Cllvm-args=-pgso=false"
    program = build(folder / "build", f"-Cprofile-use={folder}/counts.profdata{apart}{sure} {order}")
    if "-Clinker=" in order:
        program = side_by_side(folder, alone, visitor, tool, names)
    shutil.copy2(program, folder / "jetgate")
    print(f"Ready: {folder / 'jetgate'}")


if __name__ == "__main__":
    main()
