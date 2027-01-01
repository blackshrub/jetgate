#!/usr/bin/env python3
"""Puts the results of the benchmarks into docs/numbers.md, both tables, into the pictures of the README, and into the website.

usage: bench/report.py [--check | --field DIRECTORY]
--field prints Markdown tables from the numbered field runs, grouped by workload, core count and actual load.
--check verifies all three runs, both throughput charts, the tables and the website data without changing any file.
For each run save the output as bench/results/without-N.txt or with-N.txt and set BENCH_SAMPLES to the matching .jsonl file.
The tables use the median of the individual rounds for each metric and the highest observed memory use. The 26 December
archive has no individual rounds and retains its original best results.
"""
import argparse
import json
import math
import re
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median

import pictures
from common import ATTACKS, TRIES, guarded, split
from evidence import cases_for, not_there
from servers import FEWER, FIREWALLS, GUARDED_LIMITS, SERVERS

HERE = Path(__file__).resolve().parent
DIFFERENT, SAME, FEW, LARGE = "every request different", "same request", "same request, 8 connections", "same request, 64 KB answer"
OURS = "jetgate"
#: Why a server has no number with a firewall.
WITHOUT_ONE = {"H2O": "no free firewall found", "lighttpd": "no free firewall found", "Varnish": "not tested", "Pingora": "a library"}


def check_load(row, cores, field, available):
    """Verify the load against the requested case, including wrk's rounding across threads."""
    case, name = row["case"], row["server"]
    if field in ("curve", "guardedcurve"):
        requested = int(case.split(" ", 1)[0])
        if requested < 1:
            raise ValueError(f"check the requested connections for {case}")
    elif case.endswith(" connections"):
        requested = 4 * cores
        if not case.endswith(f", {requested} connections"):
            raise ValueError(f"check the case name {case}. Expected {requested} connections.")
    elif guarded(field) and name == FEWER:
        requested = 4 * cores
    else:
        requested = 32 * cores
    if not available:
        raise ValueError("check the CPU list for the load generator")
    if field.endswith("handshakes"):
        # As scenarios.py does it: every thread of the load has work, and all of them have the same number of connections.
        requested = max(1, round(requested / available)) * available
    threads, connections = split(available, requested)
    if (row["threads"], row["connections"]) != (threads, connections):
        raise ValueError(f'{name} used {row["threads"]} threads and {row["connections"]} connections for {case}. '
                         f'Rerun with {threads} threads and {connections} connections.')
    if field in ("http2", "http3") and row["streams"] != 10:
        raise ValueError(f'{name} reported a stream count of {row["streams"]} for {case}. Rerun with 10 streams per connection.')


def rounds(path, kind, summaries):
    """Match the clean rounds to the printed results before combining runs."""
    values = defaultdict(list)
    try:
        with path.open() as source:
            head = json.loads(next(source))
            if "cpus" not in head or head.get("cores", 2) != 2:
                raise ValueError("the charts require a two-core run")
            for line in source:
                row = json.loads(line)
                key = row["case"], row["server"]
                if key not in summaries or row.get("cores", 2) != 2:
                    raise ValueError(f"unexpected measurement for {key}")
                if row.get("disturbed"):
                    continue
                if "connections" in row or "threads" in row:
                    load = head["cpus"]["wrk"] if isinstance(head["cpus"], dict) else head["cpus"][10:]
                    check_load(row, 2, kind, len(load))
                if "others" in row and not 0 <= row["others"] <= 1:
                    raise ValueError(f"other processes used too much CPU during {key}")
                sample = tuple(row[k] for k in ("requests_s", "p99_ms", "cpu_us", "pss_mb"))
                if row["round"] != len(values[key]) + 1 or not all(math.isfinite(x) and x > 0 for x in (*sample, row["requests"])):
                    raise ValueError(f"missing, duplicate or invalid round for {key}")
                values[key].append(sample)
    except (OSError, KeyError, TypeError, ValueError, StopIteration) as error:
        raise SystemExit(f"Check the individual rounds in {path}. {error}") from error
    for key, summary in summaries.items():
        count = 2 if kind == "with" else 6 if key[0] == FEW else 3
        if len(values[key]) != count:
            raise SystemExit(f"{path} needs {count} clean rounds for {key}. Check the raw output.")
        rates, times, costs, memory = zip(*values[key], strict=True)
        printed = (round(max(rates)), round(min(times), 2), round(min(costs), 1), round(max(memory), 1))
        if printed != summary:
            raise SystemExit(f"{path} does not match the printed result for {key}. Check that both files came from the same run.")
    return values


def read(kind, check=False):
    """Return rates, p99 and CPU time by load and server, plus peak memory by server."""
    data, memory, samples = {}, {}, defaultdict(list)
    paths = sorted((HERE / "results").glob(f"{kind}-*.txt"))
    raw = sorted((HERE / "results").glob(f"{kind}-*.jsonl"))
    if (check or raw) and [p.name for p in paths] != [f"{kind}-{n}.txt" for n in (1, 2, 3)]:
        raise SystemExit(f"Check the three {kind} runs in bench/results. Expected exactly runs 1, 2 and 3.")
    if any((HERE / "results").glob("with*-*.jsonl")) and raw != [p.with_suffix(".jsonl") for p in paths]:
        raise SystemExit(f"Save the individual rounds for every {kind} run in a matching .jsonl file.")
    servers = (FIREWALLS if kind == "with" else SERVERS).keys() | {OURS}
    loads = (DIFFERENT, SAME) if kind == "with" else (DIFFERENT, SAME, FEW, LARGE)
    for path in paths:
        missing = {(case, name) for case in loads for name in servers}
        summaries = {}
        title = None
        lines = path.read_text().splitlines()
        if kind == "with" and f"all {len(servers)} servers answered 403 to the 4 attacks" not in lines:
            raise SystemExit(f"{path} lacks the firewall check. Verify the run before using its results.")
        for line in lines:
            if match := re.match(r"(\S.*?)\s{2,}requests/s", line):
                title = match[1]
            elif match := re.match(r"(\S.*?)\s{2,}([\d,]+)\s+([\d.]+) ms\s+([\d.]+) us(?:\s+([\d.]+) Mi?B)?", line):
                new = (int(match[2].replace(",", "")), float(match[3]), float(match[4]))
                key = title, match[1]
                if key not in missing or min(new) <= 0:
                    raise SystemExit(f"{path} has a duplicate, unexpected or invalid result for {key}. Check the raw output.")
                missing.remove(key)
                if raw:
                    summaries[key] = (*new, float(match[5] or 0))
                else:
                    # The original archive has only the best values per run and a separate memory line.
                    old = data.setdefault(title, {}).get(match[1], new)
                    data[title][match[1]] = (max(new[0], old[0]), min(new[1], old[1]), min(new[2], old[2]))
            elif not raw and line.startswith("memory after the test:"):
                for name, amount in re.findall(r"(\w+) ([\d.]+) Mi?B", line):
                    memory[name] = max(float(amount), memory.get(name, 0))
        if missing:
            raise SystemExit(f"{path} is incomplete. Check the missing results for {sorted(missing)}.")
        if raw:
            for key, values in rounds(path.with_suffix(".jsonl"), kind, summaries).items():
                samples[key].extend(values)
        elif not any(line.startswith("memory after the test:") for line in lines):
            raise SystemExit(f"{path} needs its individual rounds. Set BENCH_SAMPLES to {path.with_suffix('.jsonl')} when measuring.")
    for (case, name), values in samples.items():
        rates, times, costs, amounts = zip(*values, strict=True)
        data.setdefault(case, {})[name] = (round(median(rates)), median(times), median(costs))
        memory[name] = max(max(amounts), memory.get(name, 0))
    if not paths:
        raise SystemExit(f"No {kind} results found. Check the files in bench/results.")
    return data, memory


def left(without, guarded, name):
    """The part of its speed that a server keeps with a firewall, from 0 to 1."""
    return guarded[DIFFERENT][name][0] / without[FEW if name == FEWER else DIFFERENT][name][0]


def share(part, name):
    return f"{100 * part:.1f}%{'*' if name == FEWER else ''}"


def table(head, rows):
    """A Markdown table. The first column is text, a column whose title starts with `:` too, the others are numbers."""
    lines = ["| " + " | ".join(h.lstrip(":") for h in head) + " |", "|" + "|".join(" --- " if not h or h[0] == ":" else " ---: " for h in head) + "|"]
    for name, *cells in rows:
        cells = [f"**{c}**" if name == OURS else c for c in (name, *cells)]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def tables(without, guarded, memory, more_memory, few_connections=8):
    first, second = [], []
    for n in sorted(without[DIFFERENT], key=lambda n: -without[DIFFERENT][n][0]):
        rate, slowest, cost = without[DIFFERENT][n]
        others = [f"{without[load][n][0]:,}" for load in (SAME, FEW, LARGE)]
        first.append((n, f"{rate:,}", *others, f"{slowest:.1f}&nbsp;ms", f"{cost:.0f}&nbsp;µs", f"{memory[n]:.0f}&nbsp;MiB"))
    for n in sorted(guarded[DIFFERENT], key=lambda n: -guarded[DIFFERENT][n][0]):
        rate, slowest, cost = guarded[DIFFERENT][n]
        firewall = FIREWALLS[n][3] if n in FIREWALLS else "built in"
        some = [f"{rate:,}", share(left(without, guarded, n), n), f"{guarded[SAME][n][0]:,}", f"{slowest:.0f}&nbsp;ms"]
        second.append((n, *some, f"{cost:,.0f}&nbsp;µs", f"{more_memory[n]:,.0f}&nbsp;MiB", firewall))
    end = ["99% within", "Processor time", "Memory"]
    return (
        table(["", "Every request different", "Same request", f"{few_connections:,} connections", "64 KB answer", *end], first),
        table(["", "Every request different", "Remaining throughput", "Same request", *end, ":Firewall"], second),
    )


def numbers(without, guarded, memory, more_memory):
    """What the website shows: the same numbers as in docs/numbers.md. A server without a tested firewall has no `with`."""
    servers = []
    for name in sorted(without[DIFFERENT], key=lambda n: -without[DIFFERENT][n][0]):

        def kind(loads, amount, name=name):
            rate, slowest, cost = loads[DIFFERENT][name]
            return {"rate": rate, "ms": slowest, "us": cost, "same": loads[SAME][name][0], "mb": amount[name]}

        bare = kind(without, memory) | {"few": without[FEW][name][0], "few_ms": without[FEW][name][1], "large": without[LARGE][name][0]}
        checked = kind(guarded, more_memory) | {"left": left(without, guarded, name)} if name in guarded[DIFFERENT] else None
        firewall = FIREWALLS[name][3] if name in FIREWALLS else "built in" if checked else None
        servers.append({"name": name, "firewall": firewall, "without": bare, "with": checked})
    return "[\n" + ",\n".join("  " + json.dumps(server, ensure_ascii=False) for server in servers) + "\n]\n"


# field.sh starts a new process for each pass and records one clean round per server and case.
FIELDS = {
    "without": "Reverse proxy", "with": "Reverse proxy", "curve": "Identical requests", "guardedcurve": "Varied requests",
    "files": "Static files", "cache": "Cache", "https": "HTTPS", "handshakes": "New TLS connections",
    "http2": "HTTP/2", "http3": "HTTP/3", "steady": "Steady load",
    "guardedhttps": "HTTPS", "guardedhandshakes": "New TLS connections",
}


def field_round(path, cores, field, clock, topology, reserved, *, rules=None):
    """Check CPU placement and separate clean readings, missing responses and disturbed attempts for each load."""
    with path.open() as source:
        head = json.loads(next(source))
        if head.get("jetgate_rules") != rules:
            raise ValueError("check the rule set of the two firewall runs")
        cpus = head["cpus"]
        roles = ("server", "application", "wrk")
        physical = [topology[c] for role in roles for c in cpus[role]]
        sockets = {role: sorted({topology[c][0] for c in cpus[role]}) for role in roles}
        if (head["cores"] != cores or len(cpus["server"]) != cores or len(set(physical)) != len(physical)
                or not all(cpus[role] for role in roles) or reserved.intersection(physical)
                or len(sockets["server"]) != 1 or sockets != head["sockets"]):
            raise ValueError("check the core count, socket and CPU assignments")
        samples, pending, overloaded = {}, Counter(), set()
        expected = cases_for(field, cores)
        names = (FIREWALLS if guarded(field) else SERVERS).keys() | {OURS}
        for line in source:
            row = json.loads(line)
            key = case, name = row["case"], row["failed"] if "failed" in row else row["server"]
            if "engine" in row or row.get("jetgate_rules") != (rules if name == OURS else None) or (rules == "on" and name != OURS):
                raise ValueError(f"unexpected rule set for {key}")
            if case not in expected or name not in names:
                raise ValueError(f"unexpected load or server for {field} on {cores} cores: {key}")
            if key in samples or key in overloaded or ("failed" in row and "server" in row):
                raise ValueError(f"duplicate result for {key}")
            if pending[key] >= TRIES:
                raise ValueError(f"more than {TRIES} attempts for {key}. Check the run log.")
            if "failed" in row:
                # A server that starts but cannot carry the load even with more time has a result too. Ours may not have this one.
                if name == OURS or True not in (row.get("no_responses"), row.get("refused")) or "seconds" not in row:
                    raise ValueError(f'{row["failed"]} failed on {row["case"]}. Review the run log.')
                pending.pop(key, None)
                overloaded.add(key)
                continue
            if (row["round"] != 1 or row["cores"] != cores
                    or row["cpus"] != cpus["server"] or row["sockets"] != sockets["server"]):
                raise ValueError(f"misplaced sample for {key}")
            if row.get("disturbed"):
                pending[key] += 1
                continue
            pending.pop(key, None)
            counts = (row["requests"], row["connections"], row["threads"], row.get("streams", 1))
            if not all(type(n) is int and n > 0 for n in counts):
                raise ValueError(f"invalid count for {key}")
            # A new connection each time costs the client so much that it uses the second thread of its cores too.
            loaders = {topology[c] for c in cpus["wrk"]}
            check_load(row, cores, field, sum(place in loaders for place in topology.values()) if field.endswith("handshakes") else len(cpus["wrk"]))
            try:
                times = [row[k] for k in ("p50_ms", "p90_ms", "p99_ms", "p999_ms")]
            except KeyError as error:
                raise ValueError(f"missing {error} for {key}. Check the latency data in the run log.") from error
            metrics = [*times, row["requests_s"], row["cpu_us"], row["pss_mb"], row["mhz"]]
            if ((field in ("http2", "http3")) != ("streams" in row)
                    or not all(type(x) in (int, float) and math.isfinite(x) and x > 0 for x in metrics)):
                raise ValueError(f"invalid measurement for {key}")
            if times != sorted(times):
                raise ValueError(f"inconsistent latency for {key}")
            # Only thousands of connections are opened before the count starts, see connections.py.
            if ("warm_s" in row) != ("warm_requests" in row) or ("warm_s" in row) != (field.endswith("curve") and int(case.split()[0]) >= 1024):
                raise ValueError(f"a warm-up that does not belong to {key}")
            # A warm-up costs processor time too, and its requests count for that alone.
            spent, took = row["cpu_after_s"] - row["cpu_before_s"], row["requests"] / row["requests_s"] + row.get("warm_s", 0)
            cost = spent * 1e6 / (row["requests"] + row.get("warm_requests", 0))
            if not math.isclose(cost, row["cpu_us"]) or not math.isclose(spent / took / cores, row["busy"], abs_tol=0.000051):
                raise ValueError(f"the CPU counters disagree for {key}")
            usage = (row["busy"], row["application_busy"], row["wrk_busy"])
            if (not all(math.isfinite(x) and x >= 0 for x in usage) or not 0 <= row["others"] <= 1
                    or (row["busy"] >= 0.95 and row["mhz"] < clock * 0.97)):
                raise ValueError(f"check CPU use and frequency for {key}")
            samples[key] = row
    # A competitor whose attempts were all disturbed has no result at this load, and the table says so. Ours needs a clean one.
    for key, attempts in pending.items():
        if attempts != TRIES:
            raise ValueError(f"only {attempts} of {TRIES} attempts for {key}. Repeat the incomplete pass.")
    missing = sorted(case for case in expected if (case, OURS) not in samples)
    if missing:
        raise ValueError(f"missing clean {OURS} measurements for {field} on {cores} cores. Check the run log for {missing}")
    if guarded(field) and field != "guardedcurve":
        said = path.with_suffix(".txt").read_text().splitlines()
        count = 1 if rules == "on" else len(FIREWALLS) + 1
        who = [f"all {count} servers"] if field == "with" else {name for _, name in samples}
        if not all(f"{name} answered 403 to the {len(ATTACKS)} attacks" in said for name in who):
            raise ValueError("missing firewall check")
    return samples, overloaded, set(pending)


def field_tables(cores, field, samples, overloaded, *, count=None):
    """Keep the actual load separate from the requested number of connections. `overloaded` counts the passes without an answer."""
    names = (FIREWALLS if guarded(field) else SERVERS).keys() | {OURS}
    tables = defaultdict(dict)
    for (case, name), rows in samples.items():
        settings = {(r["connections"], r.get("streams", 1), r["threads"]) for r in rows}
        if len(settings) != 1:
            raise ValueError(f"inconsistent load for {case}, {name}")
        connections, streams, threads = settings.pop()
        entries = tables[case, connections, streams, threads]
        entries[name] = rows
        if name == OURS and "engine" in rows[0]:
            entries["jetgate (own engine)"] = [row["engine"] for row in rows]
    title = f"## {cores} cores · {FIELDS[field]} · firewall {'on' if guarded(field) else 'off'}"
    if count is not None:
        title += f" · {count} {'pass' if count == 1 else 'passes'}"
    out = [title]
    for (case, connections, streams, threads), entries in sorted(tables.items(), key=lambda pair: pair[0][1:]):
        load = f"Connections used {connections:,} · Load threads {threads}"
        if streams > 1:
            load += f" · {streams} streams per connection"
        passes = len(samples[case, OURS])
        # A retry with no answer has no load of its own. Report it once, with this server's other passes.
        silent = {name: n for (which, name), n in overloaded.items()
                  if which == case and (name in entries or (OURS in entries and (case, name) not in samples))}
        # A server may have one silent pass and one disturbed pass without a single clean reply.
        disturbed = {name: passes - len(entries.get(name, ())) - silent.get(name, 0) for name in entries.keys() | silent.keys()}
        slow = sorted(name for name, rows in entries.items() if any("second_try_s" in r for r in rows))
        if field in ("curve", "guardedcurve"):
            case = f"Connections requested {int(case.split()[0]):,}"
        out.append(f"### {case} · {load}")
        metrics = {"requests_s": "Requests/s"}
        if not field.endswith("handshakes"):
            metrics.update(p50_ms="p50 (ms)", p90_ms="p90 (ms)", p99_ms="p99 (ms)", p999_ms="p99.9 (ms)")
        metrics.update(cpu_us="CPU (µs/request)", pss_mb="Peak memory (MiB)")
        body = []
        for name, rows in sorted(entries.items(), key=lambda pair: -median(r["requests_s"] for r in pair[1])):
            cells = [(max if k == "pss_mb" else median)(r[k] for r in rows) for k in metrics]
            usage = min(r["busy"] for r in rows)
            helper = max(max(r["wrk_busy"], r["application_busy"]) for r in rows)
            if name == OURS and "engine" in rows[0]:
                name = "jetgate (OWASP)"
            body.append([name, *(f"{x:,.3f}" for x in cells), f"{usage:.1%}", f"{helper:.1%}"])
        out.append(table([":Server", *metrics.values(), "Min server CPU", "Max helper CPU"], body))
        if silent:
            out.append("No answer, or connections closed and errors, in two attempts, the second four times as long: "
                       + ", ".join(f"{name} (in {n} of {passes} passes)" for name, n in sorted(silent.items())) + ".")
        if any(disturbed.values()):
            out.append("Only disturbed attempts in some passes: "
                       + ", ".join(f"{name} (in {n} of {passes} passes)" for name, n in sorted(disturbed.items()) if n) + ".")
        if slow:
            out.append("Measured four times as long, after an attempt without a usable answer: " + ", ".join(slow) + ".")
        if absent := sorted(names - entries.keys() - silent.keys()):
            out.append("No measurement at this load, or only disturbed ones: " + ", ".join(absent) + ".")
    return "\n\n".join(out)


def check_participants(field, cores, attempted):
    """In a published comparison even a server that could not answer must have a record of the attempt."""
    servers = SERVERS.keys() - not_there(field).keys()
    for case in sorted(cases_for(field, cores)):
        expected = servers | {OURS}
        if field == "guardedcurve":
            connections = int(case.split()[0])
            expected -= {name for name, limit in GUARDED_LIMITS.items() if connections > limit}
        found = {name for load, name in attempted if load == case}
        if missing := expected - found:
            raise ValueError(f"missing results for {', '.join(sorted(missing))} at {case}. Check the run log before publishing.")
        if extra := found - expected:
            raise ValueError(f"unexpected results for {', '.join(sorted(extra))} at {case}. Check which servers ran.")


def pair_rules(path, current, cores, field, clock, topology, reserved):
    """Keep the second result with its OWASP sample. It is never an opponent or a replacement for it."""
    other = path.parents[1] / "engine" / path.parent.name / path.name
    with path.open() as first, other.open() as second:
        if json.loads(next(first))["cpus"] != json.loads(next(second))["cpus"]:
            raise ValueError(f"the two rule sets did not run on the same cores in {other}")
    engine, _, _ = field_round(other, cores, field, clock, topology, reserved, rules="on")
    for key, row in engine.items():
        if any(row.get(name) != current[key].get(name) for name in ("connections", "threads", "streams")):
            raise ValueError(f"the two rule sets did not get the same load for {key}")
        current[key]["engine"] = row


def field_samples(root, *, publishing=False):
    """The checked passes of a field run: how many, the clock in MHz, and the samples and the servers without an answer by cores and workload."""
    path = root / "failed.txt"
    try:
        # The samples themselves show which attempts were disturbed, and field_round() decides about them. Any other failure needs a new run.
        if path.exists() and any(not line.endswith(": all attempts disturbed") for line in path.read_text().splitlines()):
            raise ValueError("resolve the failed runs before reporting")
        paired = (root / "engine").is_dir()
        if paired and (root / "engine/failed.txt").exists():
            raise ValueError("repeat the failed runs of jetgate with its own engine")
        path = root / "calm.txt"
        calm = path.read_text()
        speed = re.search(r"^clock: (\d+) (\d+) kHz$", calm, re.M)
        apart = re.search(r"^cores for everything else: ([\d,]+)$", calm, re.M)
        heat = re.findall(r"^too hot, times: (\d+)$", calm, re.M)
        if not speed or not apart or int(speed[2]) <= 0 or len(heat) != 2 or heat[0] != heat[1]:
            raise ValueError("check the reserved cores, clock and thermal throttling")
        clock = int(speed[2]) / 1000
        path = root / "governor.txt"
        if path.read_text().split() != [speed[1], "performance"]:
            raise ValueError("check the CPU governor on every core")
        path = root / "topology.csv"
        rows = (line.split(",") for line in path.read_text().splitlines() if not line.startswith("#"))
        topology = {cpu: (socket, core) for cpu, _, socket, core in rows}
        if len(topology) != int(speed[1]):
            raise ValueError("the CPU count differs from the clock record")
        reserved = {topology[c] for c in apart[1].split(",")}
        files = defaultdict(dict)
        for path in sorted(root.glob("*/*.jsonl")):
            if not path.parent.name.isdecimal():
                continue
            field, _, number = path.stem.rpartition("-")
            if field not in FIELDS or not re.fullmatch("[1-9][0-9]*", number) or not re.fullmatch("[1-9][0-9]*", path.parent.name):
                raise ValueError("expected a core count and a workload followed by its pass number")
            files[int(path.parent.name), field][int(number)] = path
        if not files:
            raise ValueError("no numbered field runs")
        if paired:
            needed = {root / "engine" / path.relative_to(root) for (_, field), item in files.items() if guarded(field) for path in item.values()}
            actual = set(root.glob("engine/*/*.jsonl"))
            if needed != actual:
                raise ValueError(f"check the list of firewall runs, starting with {min(needed ^ actual)}")
        # One test may be ahead of the others, then on every number of cores.
        most = {test: max(max(paths) for (_, field), paths in files.items() if field == test) for _, test in files}
        passes = min(most.values())
        measured = {}
        # A run may be of some tests only (ONLY of lanes.py). publish.py wants all of them.
        tests = [field for field in FIELDS if any(field == test for _, test in files)]
        for cores in sorted({n for n, _ in files}):
            for field in tests:
                if field.endswith("handshakes") and cores > 8 and (cores, field) not in files:
                    continue
                path = root / str(cores)
                paths = files[cores, field]
                if len(paths) != most[field]:
                    raise ValueError(f"check the pass numbers for {field} on {cores} cores")
                samples, overloaded, tested = defaultdict(list), Counter(), None
                for number, path in sorted(paths.items()):
                    rules = "owasp" if paired and guarded(field) else None
                    current, silent, disturbed = field_round(path, cores, field, clock, topology, reserved, rules=rules)
                    if rules:
                        pair_rules(path, current, cores, field, clock, topology, reserved)
                    attempted = current.keys() | silent | disturbed
                    if publishing:
                        check_participants(field, cores, attempted)
                    if tested is not None and tested != attempted:
                        raise ValueError("the servers or cases differ between passes")
                    tested = attempted
                    overloaded.update(silent)
                    for key, row in current.items():
                        row["pass"] = number
                        if "engine" in row:
                            row["engine"]["pass"] = number
                        samples[key].append(row)
                measured[cores, field] = samples, overloaded
        return passes, clock, measured
    except (OSError, KeyError, TypeError, ValueError, StopIteration, OverflowError) as error:
        raise SystemExit(f"Check the field results in {path}. {error}") from error


def field_results(root, only=None, *, checked=None):
    """All tables of a field run, or those for one number of cores. It leaves the published comparison as it is."""
    passes, clock, measured = checked if checked is not None else field_samples(root)
    counts = {key: max(map(len, rows.values())) for key, (rows, _) in measured.items() if only is None or key[0] == only}
    few, most = min(counts.values(), default=passes), max(counts.values(), default=passes)
    span = str(few) if few == most else f"{few}–{most}"
    result = [
        "# Field measurements" + (f" on {only} cores" if only else ""),
        f"Passes per workload {span} · CPU frequency limit {clock:g} MHz",
        "Each table shows medians across clean passes. Memory is the highest sum of process PSS and allocated space "
        "in open memfd files that none of these processes mapped. "
        "Helpers are the load generator and the application. Server CPU below 95% or helper CPU above 90% "
        "can indicate a limit outside the server. The client timer excludes the TLS handshake, so new connections "
        "have no latency column.",
    ]
    try:
        for cores in sorted({n for n, _ in counts}):
            for field in FIELDS:
                if (cores, field) in measured:
                    count = counts[cores, field] if few != most else None
                    result.append(field_tables(cores, field, *measured[cores, field], count=count))
                elif field.endswith("handshakes"):
                    result.append(f"## {cores} cores · {FIELDS[field]} · firewall {'on' if guarded(field) else 'off'}\n\nNo handshake measurements at this core count.")
    except (KeyError, TypeError, ValueError) as error:
        raise SystemExit(f"Check the field results in {root}. {error}") from error
    return "\n\n".join(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify the published comparison without replacing it")
    mode.add_argument("--field", type=Path, metavar="DIRECTORY", help="print the measurements in a field results directory")
    args = parser.parse_args()
    if args.field:
        print(field_results(args.field))
        return
    check = args.check
    if check and (HERE / "results/field").is_dir():
        import publish

        publish.check()
        return
    (without, memory), (guarded, more_memory) = read("without", check), read("with", check)
    raw = any((HERE / "results").glob("with*-*.jsonl"))
    # The banner assumes a unique leader. Include even the servers that have no bar in the paired chart.
    losses = []
    for mode, data in (("off", without), ("on", guarded)):
        for case, rows in data.items():
            other = max((n for n in rows if n != OURS), key=lambda n: rows[n][0])
            ours, theirs = rows[OURS][0], rows[other][0]
            label = f"Firewall {mode}, {case}"
            print(f"{label}: {OURS} {ours:,}, {other} {theirs:,} requests/s")
            if ours <= theirs and (check or raw or case == DIFFERENT):
                losses.append(label)
    if losses:
        raise SystemExit(f"No outright lead in {', '.join(losses)}. Keep the results and review the claims before publication.")
    docs = HERE.parent / "docs"
    page = docs / "numbers.md"
    words = page.read_text()
    if raw:
        method = ("- **Selection of results.** Throughput, 99th percentile latency and processor time are the medians of all clean rounds\n"
                  "  across the three runs for each workload. Memory is the highest observed value.\n")
        words, found = re.subn(r"^- \*\*Selection of results\.\*\*.*?(?=^- \*\*)", method, words, flags=re.M | re.S)
        if found != 1:
            raise SystemExit("Describe the selection of results in docs/numbers.md before publishing the comparison.")
    for name, new in zip(("without", "with"), tables(without, guarded, memory, more_memory), strict=True):
        words, found = re.subn(rf"(<!-- {name} -->\n).*?(<!-- end -->)", lambda m, new=new: f"{m[1]}{new}\n{m[2]}", words, flags=re.S)
        if found != 1:
            raise SystemExit(f"docs/numbers.md needs one place marked {name}")
    site = HERE.parent / "site/src/numbers.json"
    data = numbers(without, guarded, memory, more_memory)
    if check:
        expected = {page: words, site: data}
        for width, suffix in ((pictures.WIDE, ""), (pictures.PHONE, "-phone")):
            expected[docs / f"pictures/speed{suffix}.svg"] = pictures.speed(width, json.loads(data), 2)
        for path, contents in expected.items():
            if not path.is_file() or path.read_text() != contents:
                raise SystemExit(f"{path} differs from the raw results. Review the inputs and regenerate the comparison.")
        return
    page.write_text(words)
    site.write_text(data)
    pictures.main(2)


if __name__ == "__main__":
    main()
