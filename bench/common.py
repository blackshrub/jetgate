"""What the benchmarks share: a network of their own, starting servers, loading them, and reading what they cost."""
import contextlib
import functools
import json
import math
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
from socket import create_connection
from types import SimpleNamespace

from servers import FIREWALLS, IMAGES, SERVERS, TEMPORARY, program

TICKS = os.sysconf("SC_CLK_TCK")
UNITS = {"us": 1e-3, "ms": 1, "s": 1e3}
#: How the response times are spread: what each sample keeps beside the time in which 99% are answered, and for how many percent it stands.
SPREAD = {"p50_ms": 50, "p90_ms": 90, "p999_ms": 99.9}
#: How many cores the server under test gets in bench/proxy.py and bench/firewall.py.
CORES = int(os.getenv("BENCH_CORES", "2"))
#: With more than two, every part of the test gets whole cores, chosen by socket. BENCH_PLACED=1 does that with two cores as well.
PLACED = CORES > 2 or os.getenv("BENCH_PLACED") == "1"
#: The connections grow with the cores, so the load for each core stays the same.
MANY, FEW = 32 * CORES, 4 * CORES
#: Two cores for everything that is not tested, these scripts too: calm.sh sets BENCH_APART. Then each sample proves that nobody
#: disturbed it, or it is taken again.
APART = [core for core in os.getenv("BENCH_APART", "").split(",") if core]
TRIES = 5
#: A result counts when the server used at least this share of its cores. Otherwise something else was the limit.
BUSY = 0.95
#: The application and wrk are the limit when they are busier than this. Their cores are in HELPERS, once they are chosen.
FULL, HELPERS = 0.9, {}
#: What wrk really opened in its last run. Each sample carries it.
OPENED = {}
#: The length of a sample. Without it, each script has its own.
SECONDS = int(os.getenv("BENCH_SECONDS", "0"))
#: How often a script takes each sample. Without it, each script has its own number.
ROUNDS = int(os.getenv("BENCH_ROUNDS", "0"))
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

#: What every firewall has to stop before it is measured.
ATTACKS = [
    "/1k?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--%20-",
    "/1k?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E",
    "/1k?file=../../../../etc/passwd",
    "/1k?cmd=;cat%20/etc/passwd",
]


def enter_namespaces():
    """Re-execute this process once and check both namespaces before changing anything."""
    here = [os.readlink(f"/proc/self/ns/{kind}") for kind in ("net", "mnt")]
    pid = str(os.getpid())
    parent = os.environ.pop("BENCH_PARENT_NS", "").split()
    if not parent:
        env = os.environ | {"BENCH_PARENT_NS": " ".join([pid, *here])}
        os.execvpe("unshare", ["unshare", "--net", "--mount", "--propagation", "private", sys.executable, *sys.argv], env)
    if len(parent) != 3 or parent[0] != pid or any(ns in parent for ns in here):
        sys.exit("The network or mount namespace did not change. Check unshare and restart the benchmark.")


def isolate():
    """Starts the script again in a network and a file system view of its own.

    There no packet filter of this machine slows a server down, and nothing the servers write stays behind.
    """
    enter_namespaces()
    if APART:
        os.sched_setaffinity(0, map(int, APART))

    def do(*command):
        subprocess.run(command, check=True)

    do("ip", "link", "set", "lo", "up")
    # The usual default of Linux, whatever this machine uses.
    Path("/proc/sys/net/ipv4/tcp_congestion_control").write_text("cubic")
    resource.setrlimit(resource.RLIMIT_NOFILE, (65536, 65536))
    # A port stays taken for a minute after its connection. With a new connection for each request wrk would soon have none left and wait
    # for the ports, not for the server, and the servers that come later would have fewer than the first one.
    Path("/proc/sys/net/ipv4/tcp_max_tw_buckets").write_text("1000")
    # A connection must not take the port of a server or of the application, which could not start for a minute then.
    Path("/proc/sys/net/ipv4/ip_local_reserved_ports").write_text("38080-38180,39080-39180")
    if CORES > 2:
        # lighttpd opens a new connection to the application for each request.
        Path("/proc/sys/net/ipv4/ip_local_port_range").write_text("10000 65535")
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


def setup(name, port, application, www, workers, rules=None, module="", connections=0, tls=None, quic=False, cache=False):
    """What a server needs to know to write its configuration. With `connections`, its limits have room for that many.

    With `tls`, the files that certificate() made, it speaks HTTPS, with `quic` HTTP/3 as well, and with `cache` it keeps answers.
    """
    folder = FOLDER / name
    folder.mkdir()
    folder.chmod(0o777)
    names = {"port": port, "application": application, "www": www, "workers": workers, "rules": rules, "module": module, "connections": connections}
    names.update(tls=tls, quic=quic, cache=cache)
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


def guarded(test):
    """Whether this test of lanes.py uses a firewall."""
    return test == "with" or test.startswith("guarded")


def different(path="/1k", close=False):
    """The options for wrk that send a different request each time, with `close` over a new connection each."""
    script = FOLDER / f"different-{path.strip('/')}{'-close' * close}.lua"
    script.write_text(DIFFERENT.replace('"/1k?', f'"{path}?').replace("  })", '    ["Connection"] = "close",\n  })' if close else "  })"))
    return ["-s", str(script)]


def stops_attacks(name, port, scheme="http"):
    """Ends the test when the firewall lets one of the attacks through."""
    answers = [status(port, attack, scheme=scheme) for attack in ATTACKS]
    if answers != ["403"] * len(ATTACKS):
        sys.exit(f"{name} did not stop every attack: {' '.join(answers)}")


def certificate():
    """A certificate for the test, of the kind most sites have today."""
    folder = FOLDER / "tls"
    folder.mkdir()
    files = SimpleNamespace(cert=folder / "cert.pem", key=folder / "key.pem", both=folder / "both.pem")
    names = "subjectAltName=DNS:www.example.org,IP:127.0.0.1"
    kind = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "30", "-subj", "/CN=www.example.org", "-addext", names]
    subprocess.run(["openssl", "req", "-x509", *kind, "-keyout", files.key, "-out", files.cert], check=True, capture_output=True)
    files.both.write_bytes(files.cert.read_bytes() + files.key.read_bytes())
    for file in vars(files).values():
        file.chmod(0o644)
    return files


def application(port, www, workers, head=""):
    """The application behind every server: Angie, set up so that nobody waits for it.

    It sends the head and the start of the body in one packet, like most applications do.
    """
    folder = setup("application", port, 0, www, workers).folder
    (folder / "nginx.conf").write_text(
        f"user root; worker_processes {workers}; daemon off; pid nginx.pid; error_log error.log crit;\n"
        "worker_rlimit_nofile 65536; events { worker_connections 16384; }\n"
        f"http {{ {TEMPORARY} access_log off; keepalive_requests 1000000000; open_file_cache max=1000 inactive=60s; output_buffers 2 128k;\n"
        f"server {{ listen 127.0.0.1:{port} reuseport backlog=4096; root {www}; {head} }} }}\n"
    )
    return [*program("angie", "/usr/sbin/angie"), "-p", f"{folder}/", "-c", f"{folder}/nginx.conf", "-e", f"{folder}/error.log"]


def ours(server, port, backend, workers=1, rules=None, tls=None, cache=False, files=None):
    """The command that runs jetgate. The options are those of setup(). `files` is the folder for /files/."""
    if selected := os.getenv("BENCH_JETGATE_RULES"):
        if selected not in ("owasp", "on") or not rules:
            sys.exit("Choose owasp or on for a test with the firewall. Leave BENCH_JETGATE_RULES unset otherwise.")
        rules = f"{selected}\nrules update off"
    folder = setup("jetgate", port, backend, None, workers).folder
    site = [f"listen 127.0.0.1:{port}{' tls' if tls else ''}"]
    if tls:
        site.append(f"certificate {tls.cert} {tls.key}")
    if cache:
        site.append("cache 1h")
    if files:
        site.append(f"/files/* {{\n  files {files}\n  }}\n  /* {{\n  app 127.0.0.1:{backend}\n  }}")
    else:
        site.append(f"app 127.0.0.1:{backend}")
    inside = "".join(f"  {line}\n" for line in site)
    (folder / "jetgate.conf").write_text(f"workers {workers}\nlog off\nrules {rules or 'off'}\n* {{\n{inside}}}\n")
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
    """Mebibytes these processes use, with shared pages split between them, and with files in memory that they have only open."""
    mapped = sum(int(re.search(r"^Pss:\s+(\d+)", text, re.M)[1]) for text in about(pids, "smaps_rollup")) / 1024
    files = {}
    for pid in pids:
        for link in Path(f"/proc/{pid}/fd").glob("*"):
            with contextlib.suppress(OSError):
                if os.readlink(link).startswith("/memfd:"):
                    found = link.stat()
                    files[found.st_dev, found.st_ino] = found.st_blocks * 512
    if files:
        seen = {int(line.split()[4]) for text in about(pids, "maps") for line in text.splitlines() if "/memfd:" in line}
        mapped += sum(size for (_, inode), size in files.items() if inode not in seen) / 1048576
    return mapped


def save_samples(rows):
    """Set BENCH_SAMPLES to a JSON Lines file to append the CPU selection and each round behind a table."""
    if path := os.getenv("BENCH_SAMPLES"):
        with open(path, "a") as output:
            selected = os.getenv("BENCH_JETGATE_RULES")
            for row in rows:
                if selected and ("case" not in row or row.get("server", row.get("failed")) == "jetgate"):
                    row = row | {"jetgate_rules": selected}
                print(json.dumps(row), file=output)


def quietest():
    """All cores, first those that did the least in the last two seconds."""

    def read():
        lines = [line.split() for line in Path("/proc/stat").read_text().splitlines() if re.match(r"cpu\d", line)]
        return {f[0][3:]: (int(f[4]) + int(f[5]), sum(map(int, f[1:9]))) for f in lines}

    if lane := os.getenv("BENCH_LANE"):
        # lanes.py has chosen them, the ones for the server first.
        return lane.split(",")
    before = read()
    time.sleep(2)
    after = read()
    idle = {c: (after[c][0] - before[c][0]) / max(1, after[c][1] - before[c][1]) for c in before}
    if APART:
        # One thread of each core. The other one stays idle, because it would slow the first one down.
        threads = topology()
        taken = {threads[core][1] for core in APART}
        for core in sorted(idle, key=int):
            if threads[core][1] in taken:
                del idle[core]
            else:
                taken.add(threads[core][1])
    return sorted(idle, key=idle.get, reverse=True)


def quiet_cores(count):
    """The cores that did the least in the last two seconds."""
    cores = quietest()[:count]
    save_samples([{"cpus": cores}])
    return cores


def topology():
    """What the kernel says about each thread of the processors: {thread: (socket, all threads of its core)}."""
    folders = Path("/sys/devices/system/cpu").glob("cpu[0-9]*/topology")
    names = ("physical_package_id", "thread_siblings_list")
    return {f.parent.name[3:]: tuple((f / name).read_text().strip() for name in names) for f in folders}


def place(threads, count, heavy=0, alone=False):
    """Chooses one thread of each core for the server, the application and wrk.

    `threads` is what topology() returns, with the preferred ones first. The server stays on one socket. The other two go to the
    other socket as far as they fit, wrk first, and the application is never on both if one has enough for it. Each gets twice
    the cores of the server and at least eight. When the machine has fewer, they share what is left. A core of the fastest
    server kept 0.56 cores of the application and 0.73 of wrk busy, measured with four of them. So 0.6 and 0.75 are the least.
    With 32 of the 96 cores of a Xeon 6731E it was 0.84 and 0.79, so the application gets a little more of a small rest. Each sample says how busy both were. When the load is `heavy`, wrk gets that many cores
    for each one of the server, and the application at least eight. A server that answers `alone` needs the application only to fill its
    cache, which never took more than six cores. So wrk gets up to three cores for each one of the server: with fewer it was 94% busy, and
    what it measured was its own queue.
    """
    cores, sockets = {}, {}
    for thread, core in threads.items():
        cores.setdefault(core, thread)
    for (socket, _), thread in cores.items():
        sockets.setdefault(socket, []).append(thread)
    home = next((socket for socket, own in sockets.items() if len(own) >= count), None)
    least = [max(8, math.ceil(share * count)) for share in (0.75, 0.6)]
    left = len(cores) - count
    load = application = min(max(8, 2 * count), left // 2)
    if left < 3 * count:
        load = max(least[0], min(round(left * 0.47), left - least[1]))
        application = left - load
    if heavy:
        load, least = heavy * count, [heavy * count, 8]
        application = min(2 * count + 8, left - load)
    if alone:
        application = 8
        load, least = min(left - application, max(8, 3 * count)), [max(8, count), application]
    if home is None or load < least[0] or application < least[1]:
        sys.exit(
            f"A test with {count} cores needs {count + sum(least)} physical cores, {count} of them on one socket. "
            f"This machine has {len(cores)} on {len(sockets)} socket{'s' * (len(sockets) != 1)}."
        )
    away, near = [thread for socket, own in sockets.items() if socket != home for thread in own], sockets[home][count:]
    if load <= len(away) < load + application and len(near) >= least[1]:
        # Half of an application on each socket would leave it to chance how far a connection has to go: with few of them, the same server
        # answers 13,400 or 16,100 requests a second.
        return sockets[home][:count], near[:application], away[:load]
    rest = away + near
    return sockets[home][:count], rest[load : load + application], rest[:load]


def on_sockets(cores):
    """The sockets these cores are on."""
    threads = topology()
    return sorted({threads[core][0] for core in cores if core in threads})


def all_of(threads):
    """The numbers in a list of the kernel, such as 0-3,72."""
    ends = [part.partition("-") for part in threads.split(",")]
    return [str(n) for first, _, last in ends for n in range(int(first), int(last or first) + 1)]


def parts(heavy=0, alone=False):
    """The cores for the server, the application and wrk. For `heavy` and `alone` see place()."""
    if not PLACED:
        cores = quiet_cores(18)
        return cores[:2], cores[2:10], cores[10:]
    threads = topology()
    chosen = place({thread: threads[thread] for thread in quietest() if thread in threads}, CORES, heavy, alone)
    named = dict(zip(("server", "application", "wrk"), chosen, strict=True))
    save_samples([{"cores": CORES, "cpus": named, "sockets": {name: on_sockets(cores) for name, cores in named.items()}}])
    HELPERS.update(application=chosen[1], wrk=chosen[2])
    return chosen


def spent(cores):
    """Seconds that these cores have worked since the machine started."""
    lines = (line.split() for line in Path("/proc/stat").read_text().splitlines())
    own = {f"cpu{core}" for core in cores}
    # Waiting for a disk is the fifth number, and nothing to do the fourth.
    return sum(sum(map(int, line[1:9])) - int(line[4]) - int(line[5]) for line in lines if line[0] in own) / TICKS


def status(port, target, wanted="%{http_code}", scheme="http"):
    # In the version that wrk speaks.
    command = ["curl", "-sk", "--http1.1", "-m", "5", "-o", "/dev/null", "-w", wanted, "-A", "Mozilla/5.0", "-H", "Host: www.example.org"]
    return subprocess.run([*command, f"{scheme}://127.0.0.1:{port}{target}"], capture_output=True, text=True).stdout


def taken(port):
    """Whether somebody listens there."""
    try:
        create_connection(("127.0.0.1", port)).close()
    except ConnectionRefusedError:
        return False
    return True


@contextlib.contextmanager
def running(commands, names, secure=()):
    """Starts `{port: (cores, command)}` and stops them at the end. The ports in `secure` speak HTTPS.

    The application comes first, and each server starts when the one before answers, because those with a firewall read thousands of rules
    on the same cores. Among several, one that does not start leaves `names` and the samples say so. The test of the others goes on.
    """
    processes = {}

    def stop(*ended):
        for how in (signal.SIGTERM, signal.SIGKILL):
            for process in ended:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(process.pid, how)
            for process in ended:
                with contextlib.suppress(subprocess.TimeoutExpired):
                    process.wait(3)

    try:
        for port in sorted(commands, key=lambda port: port in names):
            cores, command = commands[port]
            # A server under heavy load can leave a process behind that answers a little longer, in place of the next one.
            deadline = time.time() + 30
            while taken(port):
                if time.time() > deadline:
                    sys.exit(f"port {port} is still taken 30 seconds after the test before")
                time.sleep(0.1)
            process = processes[port] = subprocess.Popen(
                ["taskset", "-c", ",".join(cores), *command], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True
            )
            answer = ("/1k?page=1", "%{http_code} %{size_download}", "https" if port in secure else "http")
            deadline = time.time() + 30
            while (found := status(port, *answer)) != "200 1024":
                if time.time() > deadline or process.poll() is not None:
                    ended = f"ended with status {process.returncode}" if process.returncode is not None else f"answers {found!r} after 30 seconds"
                    reason = f"{names.get(port, 'the application')} does not start, it {ended}"
                    if port not in names or names[port] == "jetgate" or len(names) == 1:
                        sys.exit(reason)
                    print(reason, flush=True)
                    save_samples([{"case": "the start", "failed": names.pop(port), "reason": reason}])
                    stop(processes.pop(port))
                    break
                time.sleep(0.1)
        yield {port: tree(process.pid) for port, process in processes.items()}
    finally:
        stop(*processes.values())


def split(cores, connections):
    """Threads and connections for wrk, which gives every thread the same number of connections and leaves out the rest.

    So there must be no rest. If that takes more than a tenth of the cores away, up to a tenth of the connections are left out instead.
    """
    most = min(cores, connections)
    threads = next(n for n in range(most, 0, -1) if connections % n == 0)
    if threads < 0.9 * most:
        threads = next(n for n in range(most, 0, -1) if connections // n * n >= 0.9 * connections)
    return threads, connections // threads * threads


class NoResponses(SystemExit):
    """The client finished without errors but completed no requests."""


class Refused(SystemExit):
    """The server closed connections or answered with an error while it had this load."""


def wrk(cores, port, seconds, connections, more=(), path="/", size=1024, *, checked=False, scheme="http", program="wrk", opening=0):
    """Loads one server, whose answers have to be at least `size` bytes. Returns requests per second, the time 99% stayed within in ms, and the number of requests.

    What is asked in the first `opening` seconds, while thousands of connections open, does not count.
    """
    threads, connections = split(len(cores), connections)
    OPENED.update(threads=threads, connections=connections)
    # A sample keeps nothing of the warm-up of the one before.
    for one in ("warm_s", "warm_requests"):
        OPENED.pop(one, None)
    first = [f"--warmup={opening}s"] if opening else []
    command = ["taskset", "-c", ",".join(cores), program, f"-t{threads}", f"-c{connections}", f"-d{seconds}s", "--timeout", "20s", "--latency", *first, *more]
    run = subprocess.run([*command, f"{scheme}://127.0.0.1:{port}{path}"], capture_output=True, text=True)
    out = run.stdout
    if run.returncode:
        sys.exit(f"load test on port {port} failed with exit status {run.returncode}. Check the client output below.\n{out}{run.stderr}")
    if "Non-2xx" in out or "Socket errors" in out:
        raise Refused(f"port {port} did not answer every request. Check the load and the server log.\n{out}{run.stderr}")
    # Under heavy load the run can end before the first answer.
    totals = re.search(r"(\d+) requests in \S+, (\d+(?:\.\d+)?)([KMG]?)B read", out)
    slowest = re.search(r"^\s*99(?:\.0+)?%\s+(\d+(?:\.\d+)?)(us|ms|s)", out, re.M)
    rate = re.search(r"Requests/sec:\s+(\d+(?:\.\d+)?)(?:\s|$)", out)
    if totals and not int(totals[1]):
        raise NoResponses(f"port {port} completed no requests. Check the load and the server log.\n{out}")
    if not totals or not slowest or not rate or not float(rate[1]) or not float(slowest[1]):
        sys.exit(f"port {port} has no usable measurement. Check the request count, rate and 99th percentile below.\n{out}")
    count, amount, unit = totals.groups()
    if checked and f"Checked responses: {count}" not in out.splitlines():
        sys.exit(f"port {port} did not return the expected status and body for every request:\n{out}")
    if float(amount) * 1024 ** " KMG".index(unit or " ") < 0.98 * size * int(count):
        sys.exit(f"port {port} sent less than {size} bytes for each request:\n{out}")
    times = {float(part): float(time) * UNITS[unit] for part, time, unit in re.findall(r"^\s*(\d+(?:\.\d+)?)%\s+(\d+(?:\.\d+)?)(us|ms|s)\b", out, re.M)}
    if not times.keys() >= {*SPREAD.values()} or [times[part] for part in sorted(times)] != sorted(times.values()):
        sys.exit(f"port {port} has no usable spread of response times. bench/loads.sh builds the {program} that prints it.\n{out}")
    OPENED.update({name: times[part] for name, part in SPREAD.items()})
    if opening:
        OPENED.update(warm_s=opening, warm_requests=int(re.search(r"Warm-up: (\d+) requests", out)[1]))
    return float(rate[1]), times[99], int(count)


def others(pids, cores):
    """Seconds of processor time that everybody else has used, for each program that ran on these cores last: {process: seconds}."""
    found = {}
    for folder in Path("/proc").glob("[0-9]*"):
        with contextlib.suppress(FileNotFoundError, ProcessLookupError):
            fields = (folder / "stat").read_text().rsplit(")", 1)[1].split()
            # What the kernel does itself, it does for the server.
            if int(folder.name) not in pids and fields[1] != "2" and fields[36] in cores:
                found[folder.name] = (int(fields[11]) + int(fields[12])) / TICKS
    return found


def beside(cores):
    """These threads and the other ones of the same cores. Whoever works there slows the server down too."""
    threads = topology()
    return {thread for core in cores for thread in all_of(threads[core][1])}


def clock(cores, which="scaling_cur_freq"):
    """How fast these cores run now, in MHz. With "scaling_max_freq", how fast they may run."""
    return sum(int(Path(f"/sys/devices/system/cpu/cpu{c}/cpufreq/{which}").read_text()) for c in cores) / len(cores) / 1000


@contextlib.contextmanager
def watched(pids, cores=(), clocks=None):
    """A list that fills with the mebibytes these processes use while the block runs, and `clocks` with the speed of the cores."""
    amounts, done = [], threading.Event()

    def watch():
        while not done.wait(0.3):
            amounts.append(memory(pids))
            if clocks is not None:
                clocks.append(clock(cores))

    watcher = threading.Thread(target=watch)
    watcher.start()
    try:
        yield amounts
    finally:
        done.set()
        watcher.join()


def nearly_all(text):
    """Whether wrk says that at least 99 of 100 requests got their answer."""
    done, errors = re.search(r"(\d+) requests in", text), re.search(r"Socket errors: (.*)", text)
    lost = [*re.findall(r"\d+", errors[1] if errors else ""), *re.findall(r"Non-2xx or 3xx responses: (\d+)", text)]
    return bool(done) and sum(map(int, lost)) * 100 <= int(done[1])


def tried(title, name, port, pids, load, seconds, cores, warm=0):
    """compare() for one server. If it gives no answer or closes connections, it gets a second chance, with four times the time.

    If that fails too, the samples say so. A server that has more to do than it can may need longer than others for its first answers.
    One that carried a smaller load in this test, or answers nearly all of this one, and then refuses requests twice has a result as well:
    how many it refused. Ours may not.
    Before it is measured, it gets `warm` seconds of the same load.
    """
    if warm:
        with contextlib.suppress(NoResponses, Refused):
            load(port, seconds=warm)
    carried = False
    with contextlib.suppress(OSError, IndexError), open(os.environ.get("BENCH_SAMPLES", "")) as samples:
        carried = any(row.get("server") == name and "requests" in row for row in map(json.loads, samples))
    for given in (seconds, 4 * seconds):
        if given > seconds:
            OPENED["second_try_s"] = given
            time.sleep(3)
        try:
            return compare(title, {port: name}, pids, functools.partial(load, seconds=given), rounds=1, cores=cores)
        except (NoResponses, Refused) as reason:
            if isinstance(reason, Refused) and (name == "jetgate" or given > seconds and not (carried or nearly_all(str(reason)))):
                raise
            print(f"{name} fails with {title} in {given} seconds: {reason}", flush=True)
            why, silent = str(reason), isinstance(reason, NoResponses)
        finally:
            OPENED.pop("second_try_s", None)
    save_samples([{"case": title, "failed": name, "no_responses" if silent else "refused": True, "seconds": [seconds, 4 * seconds], "reason": why}])


def in_turn(title, names, pids, load, rounds, seconds, cores, warm=0):
    """compare() for many servers. In the field, which has one round, a server that fails does not end the test of the others.

    All of them get `warm` seconds of the same load before they are measured.
    """
    if rounds > 1:
        for port in names if warm else ():
            load(port, seconds=warm)
        return compare(title, names, pids, functools.partial(load, seconds=seconds), rounds, cores=cores)
    for port, name in names.items():
        try:
            tried(title, name, port, pids, load, seconds, cores, warm=warm)
        except SystemExit as reason:
            print(f"{name} fails: {reason}", flush=True)
            save_samples([{"case": title, "failed": name, "reason": str(reason)}])


def compare(title, names, pids, load, rounds, notes=None, cores=()):
    """Loads the servers in turn with `load(port)` and prints the best round of each, the most memory it used in any of them, and its note.

    Other work on the machine can only make a round worse, so the best one says most about the server. With the `cores` of the
    server, each sample says which share of them it used. The table marks a server that did not use them all in its fastest round.
    """
    ports, results = list(names), {port: [] for port in names}
    where = {"cores": len(cores), "cpus": cores, "sockets": on_sockets(cores)} if cores else {}
    samples, disturbed, limited = [], set(), {}
    near, limit = (beside(cores), clock(cores, "scaling_max_freq")) if APART and cores else (set(), 0)
    for n in range(rounds):
        for position, port in enumerate(ports[n % len(ports) :] + ports[: n % len(ports)], 1):
            for left in reversed(range(TRIES)):
                clocks = [] if APART and cores else None
                stray = others(pids[port], near) if clocks is not None else {}
                before, helped = cpu(pids[port]), {name: spent(own) for name, own in HELPERS.items()}
                with watched(pids[port], cores, clocks) as amounts:
                    rate, slowest, count = load(port)
                after = cpu(pids[port])
                # A client with fewer threads than cores is at its limit when all of its threads are.
                able = {name: min(len(own), OPENED.get("threads", len(own))) if name == "wrk" else len(own) for name, own in HELPERS.items()}
                # The processor time is that of the warm-up too.
                took, answered = count / rate + OPENED.get("warm_s", 0), count + OPENED.get("warm_requests", 0)
                helped = {name: (spent(own) - helped[name]) / took / able[name] for name, own in HELPERS.items()}
                cost, peak = (after - before) / answered * 1e6, max(amounts)
                # The time that wrk measured, without its start and its end.
                busy = (after - before) / took / len(cores) if cores else 1
                sample = {"case": title, "round": n + 1, "position": position, "port": port, "server": names[port],
                          "requests": count, "requests_s": rate, "p99_ms": slowest, "cpu_us": cost, "pss_mb": peak,
                          "cpu_before_s": before, "cpu_after_s": after, **OPENED, **({"busy": round(busy, 4), **where} if cores else {}),
                          **{f"{name}_busy": round(share, 4) for name, share in helped.items()}}
                samples.append(sample)
                if clocks is None:
                    break
                sample["mhz"] = round(sum(clocks) / len(clocks), 1)
                # In percent of what the cores of the server can do in this time.
                used = sum(now - stray.get(pid, 0) for pid, now in others(pids[port], near).items())
                sample["others"] = round(100 * used / took / len(cores), 3)
                # A core that waits reports less than it would give.
                if sample["others"] <= 1 and (busy < BUSY or sample["mhz"] >= 0.97 * limit):
                    break
                sample["disturbed"] = True
                if not left:
                    disturbed.add(port)
                time.sleep(1)
            results[port].append((rate, slowest, cost, peak, busy))
            limited.setdefault(port, []).append((rate, max(helped, key=helped.get, default=""), max(helped.values(), default=0)))
            # wrk leaves up to 64 requests unfinished. A slow server still works on them, and the next one uses the same cores.
            time.sleep(0.3)
    save_samples(samples)
    width = max(28, len(title) + 2)
    print(f"\n{title:{width}}{'requests/s':>12}{'99% within':>14}{'CPU/request':>14}{'memory':>14}")
    for port, runs in results.items():
        rate = max(r[0] for r in runs)
        slowest, cost = (min(r[i] for r in runs) for i in (1, 2))
        note = notes[port] if notes else ""
        busy = max(runs)[4]
        if PLACED and busy < BUSY:
            note += f"  not the limit, used {busy:.0%} of its cores"
        _, helper, share = max(limited[port])
        if share > FULL:
            note += f"  the {helper} may be the limit, {share:.0%} busy"
        if port in disturbed:
            note += f"  DISTURBED in {TRIES} samples in a row"
        print(f"{names[port]:{width}}{rate:12,.0f}{slowest:11.2f} ms{cost:11.1f} us{max(r[3] for r in runs):10.1f} MiB{note}", flush=True)
