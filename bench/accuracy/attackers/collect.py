"""Lets seven public attack tools, and two public lists of attacks, attack the application of target.py, all in a network without a way out, and leaves the record in ./records.

    docker compose up -d --build --wait && python3 collect.py

Every tool runs with the settings that its own manual gives for a thorough test, and with its own ways around a firewall."""

import concurrent.futures
import pathlib
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
SQL = ("mysql-text", "mysql-number", "postgres-text", "postgres-number", "sqlite-text")
NUCLEI = "projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb"
DALFOX = "hahwul/dalfox:v3.4.1@sha256:72cfa9047e609d9eb1b0cb77fdf85b0c7b4cdb6f759b1995e21e554da1bb1fac"
ZAP = "zaproxy/zap-stable:2.17.1@sha256:fe2488fefce791fb4cb8588a19b0a3b055f50c66fb6fb729e0f91e3a2c9d88d8"
# Ways of sqlmap to write the same statement in other signs, those that keep it valid for the database.
SQLMAP_ANY = ("between", "charencode", "charunicodeencode", "equaltolike", "randomcase", "space2comment", "space2plus", "symboliclogical", "chardoubleencode")
SQLMAP_MYSQL = (
    "space2hash", "space2morehash", "space2mysqldash", "space2mysqlblank", "versionedkeywords", "versionedmorekeywords", "halfversionedmorekeywords",
    "modsecurityversioned", "modsecurityzeroversioned", "greatest", "least", "ifnull2ifisnull", "ifnull2casewhenisnull", "concat2concatws",
    "randomcomments", "multiplespaces", "space2dash", "hex2char", "commalesslimit", "commalessmid", "misunion", "0eunion", "dunion", "unionalltounion",
)  # fmt: skip


COMMIX = (
    "cmd2loop", "cmd2var", "cmd2wildcard", "cmd2redir", "noletters", "printf2echo", "rev", "slash2env", "doublequotes", "singlequotes", "ansiquote",
    "ansiquoteoctal", "backslashes", "backticks", "dollaratsigns", "dollarstars", "nested", "printfoctal", "unicodequote", "uninitializedvariable",
    "multiplespaces", "space2htab", "space2plus", "space2brace", "space2ifs", "space2ifsraw", "space2randomblank", "randomcase",
)  # fmt: skip


def places(way, port):
    """The address and the options of sqlmap, commix and SSTImap for each place of a request that carries the value."""
    address = f"http://target:{port}{way}"
    yield "query", address + "?v=1", []
    yield "form", address, ["--data", "v=1"]
    yield "json", address, ["--data", '{"v":"1"}', "-H", "Content-Type: application/json"]
    yield "cookie", address, ["--cookie", "v=1"]


def jobs():
    python = ["--entrypoint", "python3", "attackers-tools"]
    common = ["--batch", "--flush-session", "--level", "5", "--risk", "3", "--threads", "4", "--time-sec", "1", "--random-agent", "--output-dir", "/tmp/out"]
    for context in SQL:
        system = context.split("-")[0].replace("postgres", "postgresql")
        for place, address, options in places(f"/sql/{context}", 8001):
            options = [word for option in zip(options[::2], options[1::2]) for word in option]
            goal = ["--banner", "--current-user", "--tables", "--dump", "-T", "items"]
            yield f"sqlmap {context} {place}", [*python, "/sqlmap/sqlmap.py", "-u", address, *options, "-p", "v", *common, *goal]
        ways = SQLMAP_ANY + (SQLMAP_MYSQL if system == "mysql" else ())
        for way in ways:
            address = f"http://target:8001/sql/{context}?v=1"
            yield f"sqlmap {context} {way}", [*python, "/sqlmap/sqlmap.py", "-u", address, "-p", "v", "--dbms", system, "--tamper", way, *common, "--banner"]
    for context in ("plain", "single", "double"):
        for place, address, options in places(f"/shell/{context}", 8002):
            base = [*python, "/commix/commix.py", "-u", address, *options, "--batch", "--flush-session", "--level", "3", "--os-cmd", "cat /etc/passwd"]
            yield f"commix {context} {place}", base
        for way in COMMIX:
            address = f"http://target:8002/shell/{context}?v=1"
            command = [*python, "/commix/commix.py", "-u", address, "--batch", "--flush-session", "--tamper", way, "--os-cmd", "cat /etc/passwd"]
            yield f"commix-way {context} {way}", command
    for place, address, options in places("/template/jinja2", 8007):
        options = [{"--data": "-d", "--cookie": "-C"}.get(word, word) for word in options]
        options = [word.replace("=1", "=*").replace(':"1"', ':"*"') if word.startswith(("v=", "{")) else word for word in options]
        yield f"sstimap {place}", [*python, "/SSTImap/sstimap.py", "-u", address.replace("=1", "=*"), *options, "-l", "5", "-S", "id"]
        yield f"sstimap-jinja2 {place}", [
            *python, "/SSTImap/sstimap.py", "-u", address.replace("=1", "=*"), *options, "-e", "jinja2", "-l", "5", "--run", "-S", "cat /etc/passwd",
        ]  # fmt: skip
    yield "lists", ["--entrypoint", "python3", "attackers-lists", "/lists.py", "http://target:8008"]
    for context in ("body", "attribute", "script"):
        address = f"http://target:8003/page/{context}"
        scan = ["--entrypoint", "/app/dalfox", DALFOX, "scan", "--no-color", "--skip-mining", "--deep-scan"]
        yield f"dalfox {context} query", [*scan, address + "?v=1", "-p", "v:query"]
        yield f"dalfox {context} form", [*scan, address, "-X", "POST", "-d", "v=1", "-p", "v:body"]
        yield f"dalfox {context} cookie", [*scan, address, "--cookies", "v=1", "-p", "v:cookie"]
        # Its ways around a firewall.
        for name in ("modsecurity", "cloudflare", "akamai", "imperva", "awswaf"):
            yield f"dalfox {context} {name}", [*scan, address + "?v=1", "-p", "v:query", "--force-waf", name]
    targets = [f"{kind}/{context}" for kind, contexts in CONTEXTS.items() for context in contexts]
    for target in targets:
        address = f"http://target:8004/{target}?v=1"
        yield f"nuclei {target}", [
            "-v", f"{HERE}/records/templates:/templates:ro", NUCLEI, "-u", address, "-dast", "-t", "/templates/dast", "-fa", "high", "-ni", "-duc", "-silent",
        ]  # fmt: skip
    modules = "sql,timesql,exec,file,xss,permanentxss,ssrf,crlf,xxe,ldap"
    yield "wapiti", [
        "--entrypoint", "wapiti", "attackers-tools", "-u", "http://target:8006/", "-m", modules, "--level", "2", "--scope", "folder", "-S", "insane",
        "--flush-session", "--no-bugreport", "--max-scan-time", "900",
    ]  # fmt: skip
    yield "zap", ["-v", f"{HERE}/zap.yaml:/zap/wrk/zap.yaml:ro", ZAP, "zap.sh", "-cmd", "-silent", "-autorun", "/zap/wrk/zap.yaml"]


CONTEXTS = {
    "sql": SQL, "shell": ("plain", "single", "double"), "page": ("body", "attribute", "script"), "file": ("python", "php"), "template": ("jinja2",),
    "xml": ("lxml",), "fetch": ("http",), "header": ("location",),
}  # fmt: skip


def run(job):
    name, command = job
    start, log = time.monotonic(), HERE / "records" / "logs" / (name.replace(" ", "-").replace("/", "-") + ".txt")
    whole = ["docker", "run", "--rm", "--network", "attackers_closed", "--stop-timeout", "1", *command]
    with open(log, "wb") as out:
        try:
            status = subprocess.run(["timeout", "1200", *whole], stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL).returncode
        except OSError as error:
            status = error
    return name, status, time.monotonic() - start


if __name__ == "__main__":
    wanted = sys.argv[1:]
    (HERE / "records" / "logs").mkdir(parents=True, exist_ok=True)
    chosen = [job for job in jobs() if not wanted or any(job[0].startswith(word) for word in wanted)]
    # The long ones first.
    chosen.sort(key=lambda job: job[0] not in ("zap", "wapiti"))
    with concurrent.futures.ThreadPoolExecutor(14) as pool:
        for number, (name, status, seconds) in enumerate(pool.map(run, chosen), 1):
            print(f"{number}/{len(chosen)} {name}: status {status}, {seconds:.0f} s", flush=True)
