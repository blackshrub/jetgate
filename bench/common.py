"""What the benchmarks share: a network of their own, starting servers, loading them, and reading what they cost."""
import contextlib
import json
import os
import re
import resource
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

from servers import FIREWALLS, IMAGES, SERVERS, TEMPORARY, program

TICKS = os.sysconf("SC_CLK_TCK")
UNITS = {"us": 1e-3, "ms": 1, "s": 1e3}
#: In memory, and at the same place inside every image.
FOLDER = Path("/mnt/bench")
#: The options for wrk that send the same request each time.
SAME = [part for h in ("Host: www.example.org", "User-Agent: Mozilla/5.0", "Accept: */*") for part in ("-H", h)]
#: A wrk script in which every request comes from a new visitor who opens a new page. Its address, cookie, browser and referrer
#: never come back, neither from another thread nor in a later round, so it helps a server little to remember them.
DIFFERENT = """
local threads = 0

function setup(thread)
  thread:set("id", threads)
  threads = threads + 1
end

function init()
  start = (os.time() % 100000) .. id
  count = 100000
end

function request()
  count = count + 1
  local new = start .. count
  return wrk.format("GET", "/1k?q=running+shoes+" .. new .. "&page=" .. new, {
    ["Host"] = "www.example.org",
    ["User-Agent"] = "Mozilla/5.0 (X11; Linux x86_64; rv:" .. new .. ") Firefox/" .. new,
    ["Accept"] = "*/*",
    ["Cookie"] = "session=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIx" .. new .. ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9P; theme=dark",
    ["Referer"] = "https://example.org/members/" .. new,
  })
end
"""


def isolate():
    """Starts the script again in a network and a file system view of its own.

    There no packet filter of this machine slows a server down, and nothing the servers write stays behind.
    """
    if "ISOLATED" not in os.environ:
        os.environ["ISOLATED"] = "1"
        os.execvp("unshare", ["unshare", "--net", "--mount", sys.executable, *sys.argv])

    def do(*command):
        subprocess.run(command, check=True)

    do("ip", "link", "set", "lo", "up")
    # The usual default of Linux, whatever this machine uses.
    Path("/proc/sys/net/ipv4/tcp_congestion_control").write_text("cubic")
    resource.setrlimit(resource.RLIMIT_NOFILE, (65536, 65536))
    # Inside the images only the usual folder for temporary files exists.
    os.environ.pop("TMPDIR", None)
    do("mount", "-t", "tmpfs", "-o", "mode=755", "tmpfs", "/mnt")
    FOLDER.mkdir()
    names = {name for name, *_ in [*SERVERS.values(), *FIREWALLS.values()]} | {"coraza-spoa"}
    for image in {name for name in names if (IMAGES / name).is_dir()}:
        root, layers = IMAGES / image, Path("/mnt/layers") / image
        for part in ("upper", "work"):
            (layers / part).mkdir(parents=True)
        do("mount", "-t", "overlay", "overlay", "-o", f"lowerdir={root},upperdir={layers}/upper,workdir={layers}/work", str(root))
        for place in ("mnt/bench", "dev", "proc"):
            (root / place).mkdir(parents=True, exist_ok=True)
        do("mount", "--bind", str(FOLDER), str(root / "mnt/bench"))
        do("mount", "--rbind", "/dev", str(root / "dev"))
        do("mount", "-t", "proc", "proc", str(root / "proc"))


def setup(name, port, application, www, workers, rules=None, module=""):
    """What a server needs to know to write its configuration."""
    folder = FOLDER / name
    folder.mkdir()
    folder.chmod(0o777)
    names = {"port": port, "application": application, "www": www, "workers": workers, "rules": rules, "module": module}
    return SimpleNamespace(folder=folder, **names)


def rules(base):
    """Writes the setup of a firewall: the settings its makers recommend and the OWASP rules, both from IMAGES/rules.

    Returns the file that includes the rest, at a place that every server sees.
    """
    folder, source = FOLDER / f"rules-{base}", IMAGES / "rules"
    folder.mkdir()
    files = [source / f"{base}.conf", source / "crs/crs-setup.conf.example", *sorted((source / "crs/rules").glob("*.conf"))]
    for data in [*(source / "crs/rules").glob("*.data"), source / "unicode.mapping"]:
        shutil.copy(data, folder)
    lines = []
    for number, file in enumerate(files):
        shutil.copy(file, folder / f"{number:02}.conf")
        lines.append(f"Include {folder}/{number:02}.conf\n")
    lines.insert(1, "SecRuleEngine On\nSecResponseBodyAccess Off\nSecAuditEngine Off\n")
    (folder / "all.conf").write_text("".join(lines))
    return folder / "all.conf"


def content(sizes):
    """A folder with files of these sizes, named after them."""
    folder = FOLDER / "www"
    folder.mkdir()
    for name, size in sizes.items():
        (folder / name).write_bytes(b"x" * size)
    return folder


def different():
    """The options for wrk that send a different request each time."""
    script = FOLDER / "different.lua"
    script.write_text(DIFFERENT)
    return ["-s", str(script)]


def application(port, www, workers):
    """The application behind every server: Angie, set up so that nobody waits for it.

    It sends the head and the start of the body in one packet, like most applications do.
    """
    folder = setup("application", port, 0, www, workers).folder
    (folder / "nginx.conf").write_text(
        f"user root; worker_processes {workers}; daemon off; pid nginx.pid; error_log error.log crit;\n"
        "worker_rlimit_nofile 65536; events { worker_connections 16384; }\n"
        f"http {{ {TEMPORARY} access_log off; keepalive_requests 1000000000; open_file_cache max=1000 inactive=60s; output_buffers 2 128k;\n"
        f"server {{ listen 127.0.0.1:{port} reuseport backlog=4096; root {www}; }} }}\n"
    )
    return [*program("angie", "/usr/sbin/angie"), "-p", f"{folder}/", "-c", f"{folder}/nginx.conf", "-e", f"{folder}/error.log"]


def ours(server, port, backend, workers=1, rules=None):
    """The command that runs jetgate."""
    folder = setup("jetgate", port, backend, None, workers).folder
    (folder / "jetgate.conf").write_text(
        f"workers {workers}\nlog off\nrules {rules or 'off'}\n"
        f"* {{\n  listen 127.0.0.1:{port}\n  app 127.0.0.1:{backend}\n}}\n"
    )
    return [server, str(folder)]


def tree(pid):
    children = subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True).stdout.split()
    return [pid] + [p for c in children for p in tree(int(c))]


def about(pids, file):
    """What the kernel says about these processes. One that has ended is left out, like the one with which nginx looks through its cache."""
    for pid in pids:
        with contextlib.suppress(FileNotFoundError, ProcessLookupError):
            yield Path(f"/proc/{pid}/{file}").read_text()


def cpu(pids):
    """Seconds of processor time these processes have used."""
    fields = [text.rsplit(")", 1)[1].split() for text in about(pids, "stat")]
    return sum(int(f[11]) + int(f[12]) for f in fields) / TICKS


def memory(pids):
    """Megabytes these processes use, with shared pages split between them."""
    return sum(int(re.search(r"^Pss:\s+(\d+)", text, re.M)[1]) for text in about(pids, "smaps_rollup")) / 1024


def save_samples(rows):
    """Set BENCH_SAMPLES to a JSON Lines file to append the CPU selection and each round behind a table."""
    if path := os.getenv("BENCH_SAMPLES"):
        with open(path, "a") as output:
            for row in rows:
                print(json.dumps(row), file=output)


def quiet_cores(count):
    """The cores that did the least in the last two seconds."""

    def read():
        lines = [line.split() for line in Path("/proc/stat").read_text().splitlines() if re.match(r"cpu\d", line)]
        return {f[0][3:]: (int(f[4]) + int(f[5]), sum(map(int, f[1:9]))) for f in lines}

    before = read()
    time.sleep(2)
    after = read()
    idle = {c: (after[c][0] - before[c][0]) / max(1, after[c][1] - before[c][1]) for c in before}
    cores = sorted(idle, key=idle.get, reverse=True)[:count]
    save_samples([{"cpus": cores}])
    return cores


def status(port, target, wanted="%{http_code}"):
    command = ["curl", "-s", "-m", "5", "-o", "/dev/null", "-w", wanted, "-A", "Mozilla/5.0", "-H", "Host: www.example.org"]
    return subprocess.run([*command, f"http://127.0.0.1:{port}{target}"], capture_output=True, text=True).stdout


@contextlib.contextmanager
def running(commands, names):
    """Starts `{port: (cores, command)}`, waits until all of them answer, and stops them at the end."""
    processes = {}
    try:
        for port, (cores, command) in commands.items():
            processes[port] = subprocess.Popen(["taskset", "-c", ",".join(cores), *command], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        for port, process in processes.items():
            deadline = time.time() + 20
            while status(port, "/1k?page=1", "%{http_code} %{size_download}") != "200 1024":
                if time.time() > deadline or process.poll() is not None:
                    sys.exit(f"{names.get(port, 'the backend')} does not answer")
                time.sleep(0.1)
        yield {port: tree(process.pid) for port, process in processes.items()}
    finally:
        for how in (signal.SIGTERM, signal.SIGKILL):
            for process in processes.values():
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(process.pid, how)
            for process in processes.values():
                with contextlib.suppress(subprocess.TimeoutExpired):
                    process.wait(3)


def split(cores, connections):
    """Threads and connections for wrk, which gives every thread the same number of connections and leaves out the rest.

    So there must be no rest. If that takes more than a tenth of the cores away, a few connections are left out instead.
    """
    most = min(cores, connections)
    threads = next(n for n in range(most, 0, -1) if connections % n == 0)
    if threads >= 0.9 * most or connections < 16 * most:
        return threads, connections
    return most, connections // most * most


def wrk(cores, port, seconds, connections, more=(), path="/", size=1024, *, checked=False):
    """Loads one server, whose answers have to be at least `size` bytes. Returns requests per second, the time 99% stayed within in ms, and the number of requests."""
    threads, connections = split(len(cores), connections)
    command = ["taskset", "-c", ",".join(cores), "wrk", f"-t{threads}", f"-c{connections}", f"-d{seconds}s", "--timeout", "20s", "--latency", *more]
    run = subprocess.run([*command, f"http://127.0.0.1:{port}{path}"], capture_output=True, text=True)
    out = run.stdout
    if run.returncode:
        sys.exit(f"load test on port {port} failed with exit status {run.returncode}. Check the client output below.\n{out}{run.stderr}")
    if "Non-2xx" in out or "Socket errors" in out:
        sys.exit(f"port {port} did not answer every request. Check the load and the server log.\n{out}{run.stderr}")
    # Under heavy load the run can end before the first answer.
    totals = re.search(r"(\d+) requests in \S+, (\d+(?:\.\d+)?)([KMG]?)B read", out)
    slowest = re.search(r"^\s*99(?:\.0+)?%\s+(\d+(?:\.\d+)?)(us|ms|s)", out, re.M)
    rate = re.search(r"Requests/sec:\s+(\d+(?:\.\d+)?)(?:\s|$)", out)
    if not totals or not slowest or not rate or not int(totals[1]) or not float(rate[1]) or not float(slowest[1]):
        sys.exit(f"port {port} has no usable measurement. Check the request count, rate and 99th percentile below.\n{out}")
    count, amount, unit = totals.groups()
    if checked and f"Checked responses: {count}" not in out.splitlines():
        sys.exit(f"port {port} did not return the expected status and body for every request:\n{out}")
    if float(amount) * 1024 ** " KMG".index(unit or " ") < 0.98 * size * int(count):
        sys.exit(f"port {port} sent less than {size} bytes for each request:\n{out}")
    return float(rate[1]), float(slowest[1]) * UNITS[slowest[2]], int(count)


@contextlib.contextmanager
def watched(pids):
    """A list that fills with the megabytes these processes use while the block runs."""
    amounts, done = [], threading.Event()

    def watch():
        while not done.wait(0.3):
            amounts.append(memory(pids))

    watcher = threading.Thread(target=watch)
    watcher.start()
    try:
        yield amounts
    finally:
        done.set()
        watcher.join()


def compare(title, names, pids, load, rounds, notes=None):
    """Loads the servers in turn with `load(port)` and prints the best round of each, the most memory it used in any of them, and its note.

    Other work on the machine can only make a round worse, so the best one says most about the server.
    """
    ports, results = list(names), {port: [] for port in names}
    samples = []
    for n in range(rounds):
        for position, port in enumerate(ports[n % len(ports) :] + ports[: n % len(ports)], 1):
            before = cpu(pids[port])
            with watched(pids[port]) as amounts:
                rate, slowest, count = load(port)
            after = cpu(pids[port])
            cost, peak = (after - before) / count * 1e6, max(amounts)
            results[port].append((rate, slowest, cost, peak))
            samples.append({"case": title, "round": n + 1, "position": position, "port": port, "server": names[port],
                            "requests": count, "requests_s": rate, "p99_ms": slowest, "cpu_us": cost, "pss_mb": peak,
                            "cpu_before_s": before, "cpu_after_s": after})
            # wrk leaves up to 64 requests unfinished. A slow server still works on them, and the next one uses the same cores.
            time.sleep(0.3)
    save_samples(samples)
    width = max(28, len(title) + 2)
    print(f"\n{title:{width}}{'requests/s':>12}{'99% within':>14}{'CPU/request':>14}{'memory':>13}")
    for port, runs in results.items():
        rate = max(r[0] for r in runs)
        slowest, cost = (min(r[i] for r in runs) for i in (1, 2))
        note = notes[port] if notes else ""
        print(f"{names[port]:{width}}{rate:12,.0f}{slowest:11.2f} ms{cost:11.1f} us{max(r[3] for r in runs):10.1f} MB{note}", flush=True)
