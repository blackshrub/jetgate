#!/usr/bin/env python3
"""jetgate next to other servers that make pages smaller on their way to the visitor, on two cores each.

usage: bench/compress.py JETGATE TEXTS VISITORS [WAY...] [NAME...]
JETGATE is the binary to test, TEXTS the folder that bench/texts.py has filled, VISITORS the one of bench/visitors.py. WAY is one of
visitors, application, cache and files, and NAME one of the other servers. Without them it tests all, which takes about ten minutes. It
needs root, wrk and curl. IMAGES is the folder that images.sh made.

First the application has a page of their own for each visitor. Then the same page comes from an application, from the cache of the
server and from a file. In each case a browser of today asks, which reads Zstandard and Brotli, and then a visitor who reads only gzip.
jetgate has no line about compression. The others have the ones that they need to compress the same types, with gzip at level 5, Brotli
at 4 and Zstandard at 3, which is what jetgate does by itself.
"""

import http.client
import json
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path

from common import FOLDER, SAME, application, compare, isolate, ours, quiet_cores, running, setup, wrk
from servers import SERVERS, program

APPLICATION, FIRST, OURS = 38080, 38081, 38180
PAGES = {"8 KB": "html-4k-2.html", "25 KB": "html-16k-4.html", "72 KB": "html-64k-0.html"}
OWN = {"8 KB": "8", "25 KB": "25", "72 KB": "72", "JSON": "json"}
WAYS = {
    "visitors": "a page for each visitor",
    "application": "the same page of an application",
    "cache": "the same page from the cache",
    "files": "the same page as a file",
}
#: The ways of a server that keeps no pages, and of one that has no files either.
PASSES = ("visitors", "application")
#: Before the load so many visitors come, each from an address of their own. They come so many times, and look at so many pages each time.
GUESTS, TIMES, LOOKS = 500, 3, 4
VISITORS = {"a browser": "gzip, deflate, br, zstd", "gzip only": "gzip"}
TYPES = "text/css text/plain application/javascript application/json image/svg+xml"


def nginx(command, s):
    load = more = keep = ""
    if s.name == "Angie":
        # The two others that nginx itself does not have come with packages of their own.
        load = "".join(f"load_module /usr/lib/angie/modules/ngx_http_{kind}_filter_module.so;" for kind in ("brotli", "zstd"))
        more = f"brotli on; brotli_comp_level 4; brotli_types {TYPES}; zstd on; zstd_comp_level 3; zstd_types {TYPES};"
    if s.way == "cache":
        keep = "proxy_cache pages; proxy_cache_valid 10m; proxy_cache_lock on;"
    temporary = " ".join(f"{kind}_temp_path {kind};" for kind in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    # The application must not compress: here the server has to.
    forward = f'proxy_pass http://application; proxy_http_version 1.1; proxy_set_header Connection ""; proxy_set_header Accept-Encoding ""; {keep}'
    if s.way == "files":
        forward = f"root {s.www};"
    (s.folder / "nginx.conf").write_text(
        f"{load} user root; worker_processes {s.workers}; daemon off; pid nginx.pid; error_log error.log crit;\n"
        "worker_rlimit_nofile 65536; events { worker_connections 16384; }\n"
        f"http {{ {temporary} access_log off; sendfile on; tcp_nopush on; keepalive_requests 1000000000; types {{ text/html html; }}\n"
        "open_file_cache max=1000 inactive=60s; proxy_buffers 16 32k; proxy_buffer_size 32k;\n"
        f"gzip on; gzip_comp_level 5; gzip_proxied any; gzip_vary on; gzip_types {TYPES}; {more}\n"
        f"proxy_cache_path {s.folder}/pages levels=1:2 keys_zone=pages:32m max_size=1g inactive=1h use_temp_path=off;\n"
        f"upstream application {{ server 127.0.0.1:{s.application}; keepalive 256; keepalive_requests 1000000000; }}\n"
        f"server {{ listen 127.0.0.1:{s.port} reuseport backlog=4096;\n"
        f"location / {{ {forward} }} }} }}\n"
    )
    return [*command, "-p", f"{s.folder}/", "-c", f"{s.folder}/nginx.conf", "-e", f"{s.folder}/error.log"]


def h2o(command, s):
    files = {"file.dir": str(s.www)}
    settings = {
        "user": "root",
        "num-threads": s.workers,
        "max-connections": 16384,
        "compress": {"gzip": 5, "br": 4},
        "listen": {"host": "127.0.0.1", "port": s.port},
        "hosts": {"default": {"paths": {"/": files if s.way == "files" else {"proxy.reverse.url": f"http://127.0.0.1:{s.application}/"}}}},
    }
    (s.folder / "h2o.yaml").write_text(json.dumps(settings))
    return [*command, "-c", f"{s.folder}/h2o.yaml"]


def caddy(command, s):
    forward = f"reverse_proxy 127.0.0.1:{s.application} {{\n  header_up -Accept-Encoding\n  transport http {{\n   keepalive_idle_conns_per_host 256\n   compression off\n  }}\n }}"
    what = f"root * {s.www}\n file_server" if s.way == "files" else forward
    (s.folder / "Caddyfile").write_text(
        f"{{\n admin off\n auto_https off\n persist_config off\n}}\nhttp://:{s.port} {{\n bind 127.0.0.1\n encode zstd gzip\n {what}\n}}\n"
    )
    return [*command, "run", "--config", f"{s.folder}/Caddyfile", "--adapter", "caddyfile"]


def varnish(command, s):
    (s.folder / "default.vcl").write_text(
        f'vcl 4.1; backend default {{ .host = "127.0.0.1"; .port = "{s.application}"; }}\n'
        "sub vcl_backend_response { set beresp.ttl = 1h; set beresp.do_gzip = true; }\n"
    )
    options = ["-p", "thread_pools=2", "-p", "thread_pool_min=200", "-p", "gzip_level=5", "-s", "malloc,256m"]
    return [*command, "-F", "-a", f"127.0.0.1:{s.port}", "-f", f"{s.folder}/default.vcl", "-n", f"{s.folder}/run", "-T", "none", *options]


def haproxy(command, s):
    (s.folder / "haproxy.cfg").write_text(
        f"global\n nbthread {s.workers}\n tune.bufsize 65536\n maxconn 20000\n"
        "defaults\n mode http\n timeout connect 1s\n timeout client 60s\n timeout server 60s\n http-reuse always\n"
        f"frontend f\n bind 127.0.0.1:{s.port}\n default_backend b\n"
        f"backend b\n server s 127.0.0.1:{s.application}\n compression algo gzip\n compression type text/html {TYPES}\n"
    )
    return [*command, "-db", "-f", f"{s.folder}/haproxy.cfg"]


#: How each of them is set up, and the ways in which it can have the pages.
OTHERS = {
    "Angie": (nginx, WAYS),
    "nginx": (nginx, WAYS),
    "OpenResty": (nginx, WAYS),
    "H2O": (h2o, (*PASSES, "files")),
    "HAProxy": (haproxy, PASSES),
    "Caddy": (caddy, (*PASSES, "files")),
    "Varnish": (varnish, ("cache",)),
}


def ask(port, pages, reads):
    """What a visitor gets who reads these codings: the coding, and how many bytes in the middle."""
    urls = [part for page in pages for part in ("-o", "/dev/null", f"http://127.0.0.1:{port}/{page}")]
    command = ["curl", "-s", "-w", "%{size_download} %header{content-encoding}\n", "-H", f"Accept-Encoding: {reads}", *urls]
    lines = subprocess.run(command, capture_output=True, text=True, check=True).stdout.splitlines()
    codings = {line.partition(" ")[2] or "as it is" for line in lines}
    return " and ".join(sorted(codings)), sum(int(line.split()[0]) for line in lines) // len(lines)


def welcome(port, pages):
    """Lets visitors come before the load, from addresses of their own, who read what a browser of today reads."""
    chance = random.Random()
    for guest in range(GUESTS):
        address = (f"127.0.{guest // 250 + 1}.{guest % 250 + 1}", 0)
        visitor = http.client.HTTPConnection("127.0.0.1", port, timeout=20, source_address=address)
        for _ in range(LOOKS):
            visitor.request("GET", "/" + chance.choice(pages), headers={"Accept-Encoding": VISITORS["a browser"]})
            visitor.getresponse().read()
        visitor.close()


def each(pages):
    """Makes wrk ask for the page of another visitor each time."""
    script = FOLDER / "each.lua"
    script.write_text(
        "local threads = 0\n"
        'function setup(thread) thread:set("id", threads); threads = threads + 1 end\n'
        "function init()\n  math.randomseed(os.time() + id)\n  requests = {}\n"
        f'  for page in ("{" ".join(pages)}"):gmatch("%S+") do requests[#requests + 1] = wrk.format("GET", "/" .. page) end\nend\n'
        "function request() return requests[math.random(#requests)] end\n"
    )
    return ["-s", str(script)]


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    isolate()
    jetgate, texts, visitors, *chosen = sys.argv[1:]
    others = [name for name in chosen if name in OTHERS] or list(OTHERS)
    cores = quiet_cores(18)
    www = FOLDER / "www"
    www.mkdir()
    (www / "1k").write_bytes(b"x" * 1024)
    for page in PAGES.values():
        shutil.copy(f"{texts}/{page}", www)
    for folder in OWN.values():
        shutil.copytree(f"{visitors}/{folder}", www / folder)
    own = {size: [f"{folder}/{page.name}" for page in sorted(Path(visitors, folder).iterdir())] for size, folder in OWN.items()}
    backend = application(APPLICATION, www, 8)
    settings = FOLDER / "application/nginx.conf"
    kinds = "types { text/html html; application/json json; }"
    settings.write_text(settings.read_text().replace("http {", f"http {{ {kinds}", 1).replace("max=1000", "max=5000"))
    for way in [way for way in WAYS if way in chosen] or WAYS:
        names, commands = {}, {APPLICATION: (cores[2:10], backend)}
        for port, name in enumerate(others, FIRST):
            configure, ways = OTHERS[name]
            if way in ways and (command := program(*SERVERS[name][:2])):
                shutil.rmtree(FOLDER / name, ignore_errors=True)
                s = setup(name, port, APPLICATION, www, 2)
                s.name, s.way = name, way
                names[port], commands[port] = name, (cores[:2], configure(command, s))
        shutil.rmtree(FOLDER / "jetgate", ignore_errors=True)
        names[OURS], commands[OURS] = ("jetgate", (cores[:2], ours(jetgate, OURS, APPLICATION, workers=2)))
        settings = FOLDER / "jetgate/jetgate.conf"
        line = f"  app 127.0.0.1:{APPLICATION}\n"
        settings.write_text(
            settings.read_text().replace(line, {"cache": line + "  cache 10m\n", "files": f"  files {www}\n"}.get(way, line))
        )
        with running(commands, names) as pids:
            for _ in range(TIMES if way == "visitors" else 0):
                for port in names:
                    welcome(port, [page for pages in own.values() for page in pages])
                time.sleep(10)
            for size, pages in own.items() if way == "visitors" else ((size, [page]) for size, page in PAGES.items()):
                for visitor, reads in VISITORS.items():
                    least = dict.fromkeys(names, 0)
                    more = [*SAME, "-H", f"Accept-Encoding: {reads}", *(each(pages) if way == "visitors" else ())]

                    def load(port, pages=pages, more=more, least=least):
                        return wrk(cores[10:], port, 1, 64, more, f"/{pages[0]}", least[port])

                    if way in ("cache", "files"):
                        # What is asked for often is compressed again and better by jetgate. Then it stays as it is.
                        for port in names:
                            load(port)
                        time.sleep(3)
                    answers = {port: ask(port, pages[:100], reads) for port in names}
                    # What comes from here on may be smaller still.
                    least |= {port: length * (0.95 if way == "visitors" else 0.5) for port, (_, length) in answers.items()}
                    compare(
                        f"{WAYS[way]}, {size}, {visitor}", names, pids, load, 3, {p: f"{n:10,} bytes, {c}" for p, (c, n) in answers.items()}
                    )


main()
