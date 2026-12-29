#!/usr/bin/env python3
"""Puts the results of the benchmarks into docs/numbers.md, both tables, into the pictures of the README, and into the website.

usage: bench/report.py [--check]
--check verifies all three runs, both throughput charts, the tables and the website data without changing any file.
For each run save the output as bench/results/without-N.txt or with-N.txt and set BENCH_SAMPLES to the matching .jsonl file.
The tables use the median of the individual rounds for each metric and the highest observed memory use. The 26 December
archive has no individual rounds and retains its original best results.
"""
import argparse
import json
import math
import re
from collections import defaultdict
from pathlib import Path
from statistics import median

import pictures
from servers import FIREWALLS, SERVERS

HERE = Path(__file__).resolve().parent
DIFFERENT, SAME, FEW, LARGE = "every request different", "same request", "same request, 8 connections", "same request, 64 KB answer"
OURS = "jetgate"
#: Tested with 8 connections in the second benchmark, so it is compared with its speed at 8 connections in the first one.
FEWER = "Traefik"
#: Why a server has no number with a firewall.
WITHOUT_ONE = {"H2O": "no free firewall found", "lighttpd": "no free firewall found", "Varnish": "not tested", "Pingora": "a library"}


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
            elif match := re.match(r"(\S.*?)\s{2,}([\d,]+)\s+([\d.]+) ms\s+([\d.]+) us(?:\s+([\d.]+) MB)?", line):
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
                for name, amount in re.findall(r"(\w+) ([\d.]+) MB", line):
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


def tables(without, guarded, memory, more_memory):
    first, second = [], []
    for n in sorted(without[DIFFERENT], key=lambda n: -without[DIFFERENT][n][0]):
        rate, slowest, cost = without[DIFFERENT][n]
        others = [f"{without[load][n][0]:,}" for load in (SAME, FEW, LARGE)]
        first.append((n, f"{rate:,}", *others, f"{slowest:.1f}&nbsp;ms", f"{cost:.0f}&nbsp;µs", f"{memory[n]:.0f}&nbsp;MB"))
    for n in sorted(guarded[DIFFERENT], key=lambda n: -guarded[DIFFERENT][n][0]):
        rate, slowest, cost = guarded[DIFFERENT][n]
        firewall = FIREWALLS[n][3] if n in FIREWALLS else "built in"
        some = [f"{rate:,}", share(left(without, guarded, n), n), f"{guarded[SAME][n][0]:,}", f"{slowest:.0f}&nbsp;ms"]
        second.append((n, *some, f"{cost:,.0f}&nbsp;µs", f"{more_memory[n]:,.0f}&nbsp;MB", firewall))
    end = ["99% within", "Processor time", "Memory"]
    return (
        table(["", "Every request different", "Same request", "8 connections", "64 KB answer", *end], first),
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify the published comparison without replacing it")
    check = parser.parse_args().check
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
                  "  across the three runs for each workload. Memory is the highest observed proportional set size.\n")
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
            expected[docs / f"pictures/speed{suffix}.svg"] = pictures.speed(width, json.loads(data))
        for path, contents in expected.items():
            if not path.is_file() or path.read_text() != contents:
                raise SystemExit(f"{path} differs from the raw results. Review the inputs and regenerate the comparison.")
        return
    page.write_text(words)
    site.write_text(data)
    pictures.main()


if __name__ == "__main__":
    main()
