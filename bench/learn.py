"""Builds jetgate the way the fastest program is built: with what a run of it has taught the compiler.

usage: learn.py [FOLDER]

A compiler cannot know which parts of a program every visitor needs and which ones almost nobody. So this builds jetgate once in a
form that counts, has visitors use it for half a minute, and builds it again with the counts. What is needed often then lies side by
side, and what is not lies elsewhere. A first visit gains most: it finds the processor busy with something else, so each piece of the
program has to come from far away.

It takes as long as two builds, and leaves the program in FOLDER, which is target/learned if you name none.
"""

import http.client
import os
import platform
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECURE, PLAIN, FILES, APPLICATION = 8443, 8080, 8081, 8082
SECONDS = 30
WORDS = (ROOT / "README.md").read_text().split()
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
PAGES = ["files.test/", "files.test/style.css", "files.test/script.js", "files.test/photo.jpg", "files.test/data.json?page=2&sort=name"]
PAGES += ["app.test/", "app.test/style.css", "app.test/kept/index.html", "app.test/kept/script.js", "app.test/missing"]
PAGES += ["old.test/", "old.test/about?from=mail"]


class Application(BaseHTTPRequestHandler):
    """Takes what a form sends."""

    protocol_version = "HTTP/1.1"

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
    more = {"RUSTFLAGS": f"{before} {flags}".strip(), "CARGO_TARGET_DIR": str(target)}
    do("cargo", "build", "--release", "-p", "jetgate", cwd=ROOT, env={**os.environ, **more})
    return target / "release/jetgate"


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


def visit(server, visitor):
    # Where it has a network of its own.
    subprocess.run(["ip", "link", "set", "lo", "up"], stderr=subprocess.DEVNULL)
    with tempfile.TemporaryDirectory(prefix="learn-") as name:
        folder = Path(name)
        folder.chmod(0o755)
        prepare(folder)
        application = ThreadingHTTPServer(("127.0.0.1", APPLICATION), Application)
        threading.Thread(target=application.serve_forever, daemon=True).start()
        said = (folder / "said.txt").open("w")
        running = subprocess.Popen([server, folder / "site.conf"], stdout=said, stderr=said)
        here = f"127.0.0.1:{SECURE}"
        compare = [visitor, here, here, folder / "pages.txt", "--roots", folder / "own.pem", "--at-once", "2", "--rounds"]
        while f":{SECURE:04X} 00000000:0000 0A" not in Path("/proc/net/tcp").read_text():
            if running.poll() is not None:
                sys.exit("The server has not started. It said:\n" + (folder / "said.txt").read_text())
            time.sleep(0.1)
        until = time.monotonic() + SECONDS
        for _ in range(2):
            threading.Thread(target=ask, args=(until,)).start()
        first = subprocess.run([*compare, "2"], capture_output=True, text=True)
        print(first.stdout, first.stderr, sep="")
        while time.monotonic() < until:
            both = [subprocess.Popen([*compare, "20", "--exchange", kind], stdout=subprocess.DEVNULL) for kind in ("new", "usual")]
            [one.wait() for one in both]
        time.sleep(1)
        running.send_signal(signal.SIGTERM)
        running.wait(60)


def main():
    if sys.argv[1:2] == ["--visit"]:
        return visit(*sys.argv[2:4])
    folder = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "target/learned").resolve()
    home = subprocess.run(["rustc", "--print", "sysroot"], capture_output=True, text=True, check=True, cwd=ROOT).stdout.strip()
    tool = next(Path(home).glob("lib/rustlib/*/bin/llvm-profdata"), None)
    if not tool:
        sys.exit("The compiler's tool for such counts is missing. Get it with: rustup component add llvm-tools")
    counts = folder / "counts"
    shutil.rmtree(counts, ignore_errors=True)
    counts.mkdir(parents=True)
    counts.chmod(0o777)
    do("cargo", "build", "--release", cwd=ROOT / "bench/compare", env={**os.environ, "CARGO_TARGET_DIR": str(folder / "compare")})
    server = build(folder / "counting", f"--cfg learning -Cprofile-generate={counts}")
    # What lies there now comes from the build.
    [file.unlink() for file in counts.iterdir()]
    # In a network of its own no packet filter of this machine has to look at all these connections. Some systems keep that for root.
    ways = (["unshare", "--net"], ["unshare", "--user", "--map-current-user", "--keep-caps", "--net"], [])
    alone = next(way for way in ways if subprocess.run([*way, "true"], capture_output=True).returncode == 0)
    do(*alone, sys.executable, __file__, "--visit", server, folder / "compare/release/compare")
    files = [file for file in counts.iterdir() if file.stat().st_size]
    if not files:
        sys.exit("The run has left no counts, so there is nothing to learn from.")
    do(tool, "merge", "-o", folder / "counts.profdata", *files)
    apart = " -Cllvm-args=-enable-split-machine-functions" if platform.machine() == "x86_64" else ""
    program = build(folder / "build", f"-Cprofile-use={folder}/counts.profdata{apart}")
    shutil.copy2(program, folder / "jetgate")
    print(f"Ready: {folder / 'jetgate'}")


main()
