#!/usr/bin/env python3
"""Runs the tests of field.sh one after the other, each on cores of its own.

usage: bench/lanes.py [--both-rules] JETGATE FIRST_ROUND LAST_ROUND CORES...

With --both-rules each workload with a firewall runs twice. One run compares all servers on OWASP rules. Another runs jetgate
alone with its own engine, on the same cores. They change places on each pass, and never share the same running program.

Cores that share a cache stay together, and the server shares its cache with nobody. LANES=4 runs up to four tests side by side
where the machine has room. That is for a quick look only: on 96 cores the neighbours took up to 18% from some servers and nothing
from others, although no core and no cache of the second level was shared. ONLY="without files" takes these tests.
"""

import math
import os
import subprocess
import sys
import time
from pathlib import Path

from common import APART, all_of, guarded, topology
from servers import JETGATE_ONLY

BENCH = Path(__file__).resolve().parent
#: Each test: its script, the seconds of a sample, and about how long it takes, because the longest one starts first.
TESTS = {
    "curve": (["connections.py"], 1, 255),
    "steady": (["scenarios.py", "steady"], 5, 230),
    "guardedcurve": (["connections.py", "--firewall"], 2, 200),
    "with": (["firewall.py"], 2, 150),
    "guardedhttps": (["scenarios.py", "guardedhttps"], 2, 150),
    "guardedhandshakes": (["scenarios.py", "guardedhandshakes"], 2, 80),
    "without": (["proxy.py"], 1, 100),
    "files": (["scenarios.py", "files"], 1, 95),
    "https": (["scenarios.py", "https"], 1, 95),
    "cache": (["scenarios.py", "cache"], 1, 75),
    "http2": (["scenarios.py", "http2"], 1, 70),
    "handshakes": (["scenarios.py", "handshakes"], 2, 45),
    "http3": (["scenarios.py", "http3"], 1, 40),
}


def shared(threads):
    """The cores that have a cache of the second level together, one thread of each core, without those for everything else."""
    groups, seen = {}, set()
    apart = {threads[core][1] for core in APART}
    for core in sorted(threads, key=int):
        if threads[core][1] in seen:
            continue
        seen.add(threads[core][1])
        cache = Path(f"/sys/devices/system/cpu/cpu{core}/cache/index2/shared_cpu_list").read_text().strip()
        groups.setdefault(cache, []).append(core)
    free = {cache: own for cache, own in groups.items() if not apart & {threads[core][1] for core in all_of(cache)}}
    # Beside the cores for everything else some may be left. Only a test that needs the whole machine takes them, for its load.
    spare = [core for cache, own in groups.items() if cache not in free for core in own if threads[core][1] not in apart]
    return [*free.values()], spare


def workloads(order):
    only = os.getenv("ONLY", "").split() or list(TESTS)
    if unknown := set(only) - TESTS.keys():
        sys.exit(f"Choose a workload from {', '.join(TESTS)} instead of {', '.join(sorted(unknown))}.")
    # A larger server would wait for the client that opens the connections.
    return [(test, cores) for cores in order for test in only if not test.endswith("handshakes") or cores <= 8]


def run(jetgate, first, last, tests, folder=Path("results"), *, jetgate_only=False, rules=None):
    if not APART:
        sys.exit("Start the benchmark with bench/calm.sh on a dedicated machine.")
    threads = topology()
    groups, spare = shared(threads)
    if not groups or any(cores <= 0 or cores > len(groups) * len(groups[0]) for _, cores in tests):
        sys.exit("Choose a positive core count and leave cores for the application and the load generator.")
    size, most = len(groups[0]), 1 if jetgate_only else int(os.getenv("LANES", "1"))
    if most < 1:
        sys.exit("Set LANES to 1 or more.")
    if rules == "both" and most != 1 and any(guarded(test) for test, _ in tests):
        sys.exit("Use LANES=1 for a comparison of both rule sets on the same cores.")

    def room(test, cores):
        """How many groups of cores a test takes: for the server, and for the application and the load."""
        # The application was 88% to 98% busy behind the fastest server when it had less than twice its cores.
        # The client has more than six times the work of the server when every request needs a new connection.
        helpers = 8 * cores + 8 if test.endswith("handshakes") else max(16, math.ceil(3.5 * cores))
        server = math.ceil(cores / size)
        return server, min(math.ceil(helpers / size), len(groups) - server)

    for number in range(first, last + 1):
        begun = time.monotonic()
        jobs = tests.copy()
        # First the tests with a firewall, which matter most. Of the rest the large ones first and alone. The next round uses the cores the other way round, so nobody always has the same neighbour.
        jobs.sort(key=lambda job: (not guarded(job[0]), -sum(room(*job)), -TESTS[job[0]][2]))
        # Run the two rule sets back to back. The second one gets exactly the same lane, with a fresh server.
        modes = ("owasp", "on") if rules == "both" else (rules,)
        if number % 2 == 0:
            modes = modes[::-1]
        jobs = [(test, cores, mode) for test, cores in jobs for mode in (modes if guarded(test) else (None,))]
        free, running = [*groups][:: 1 if number % 2 else -1], []
        sockets = {}
        if most == 1:
            for group in free:
                sockets.setdefault(threads[group[0]][0], []).append(group)
        while jobs or running:
            for job in [*jobs]:
                test, cores, mode = job
                server, helpers = room(test, cores)
                if len(running) >= most or server + helpers > len(free):
                    if server + helpers > len(groups) // 2:
                        break
                    continue
                mine, free = free[: server + helpers], free[server + helpers :]
                # With one test at a time the other socket can hold all helpers, even if the core numbers alternate.
                chosen = mine
                if len(sockets) == 2:
                    home, away = sockets.values()
                    if server <= len(home) and helpers <= len(away):
                        chosen = home[:server] + away[:helpers]
                own = [core for group in chosen[:server] for core in group]
                lane = own[:cores] + [core for group in chosen[server:] for core in group]
                if len(mine) == len(groups):
                    lane += spare
                script, seconds, _ = TESTS[test]
                engine = rules == "both" and mode == "on"
                extra = [JETGATE_ONLY] if jetgate_only or engine else []
                to = (folder / "engine" if engine else folder) / str(cores)
                to.mkdir(parents=True, exist_ok=True)
                files = [to / f"{test}-{number}.{kind}" for kind in ("jsonl", "txt", "err")]
                files[0].unlink(missing_ok=True)
                seconds = os.getenv("BENCH_SECONDS") or str(seconds)
                settings = os.environ | {"BENCH_CORES": str(cores), "BENCH_SAMPLES": str(files[0]), "BENCH_LANE": ",".join(lane), "BENCH_SECONDS": seconds}
                settings.pop("BENCH_JETGATE_RULES", None)
                if mode:
                    settings["BENCH_JETGATE_RULES"] = mode
                with files[1].open("w") as out, files[2].open("w") as err:
                    process = subprocess.Popen([sys.executable, BENCH / script[0], *script[1:], jetgate, *extra], env=settings, stdout=out, stderr=err)
                running.append((process, job, mine, files[2], time.monotonic()))
                jobs.remove(job)
            time.sleep(0.2)
            for one in [*running]:
                process, (test, cores, mode), mine, errors, since = one
                if process.poll() is None:
                    continue
                running.remove(one)
                free = mine + free
                label = f"{test} (rules {mode})" if mode else test
                print(f"round {number}, {cores} cores, {label}: {time.monotonic() - since:.0f} seconds", flush=True)
                # One failure must not end the rented time of all others.
                if process.returncode:
                    why = (errors.read_text().splitlines() or [f"exit status {process.returncode}"])[-1]
                    print(line := f"FAILED: {label}, {cores} cores, round {number}: {why}", flush=True)
                    with (folder / "failed.txt").open("a") as log:
                        print(line, file=log)
        print(f"round {number} done: {time.monotonic() - begun:.0f} seconds", flush=True)


if __name__ == "__main__":
    args = sys.argv[1:]
    paired = args[:1] == ["--both-rules"]
    if paired:
        args.pop(0)
    if len(args) < 4:
        sys.exit(__doc__)
    first, last, *order = map(int, args[1:])
    run(args[0], first, last, workloads(order), rules="both" if paired else None)
