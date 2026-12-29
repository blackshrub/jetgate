#!/usr/bin/env python3
"""Puts the results of the benchmarks into docs/numbers.md, both tables, into the pictures of the README, and into the website.

usage: bench/report.py [--check]
--check verifies all three runs, both throughput charts, the tables and the website data without changing any file.
It reads bench/results/without-*.txt, which bench/proxy.py printed, and with-*.txt from bench/firewall.py. Other work on the
machine can only make a round worse, so it takes the best round of every server.
"""
import argparse
import json
import re
from pathlib import Path

import pictures
from servers import FIREWALLS, SERVERS

HERE = Path(__file__).resolve().parent
DIFFERENT, SAME, FEW, LARGE = "every request different", "same request", "same request, 8 connections", "same request, 64 KB answer"
OURS = "jetgate"
#: Tested with 8 connections in the second benchmark, so it is compared with its speed at 8 connections in the first one.
FEWER = "Traefik"
#: Why a server has no number with a firewall.
WITHOUT_ONE = {"H2O": "no free firewall found", "lighttpd": "no free firewall found", "Varnish": "not tested", "Pingora": "a library"}


def read(kind, check=False):
    """The best of all rounds: {load: {server: (requests per second, ms, µs)}}, and the most memory of each server in MB."""
    best, memory = {}, {}
    paths = sorted((HERE / "results").glob(f"{kind}-*.txt"))
    if check and [p.name for p in paths] != [f"{kind}-{n}.txt" for n in (1, 2, 3)]:
        raise SystemExit(f"Check the three {kind} runs in bench/results. Expected exactly runs 1, 2 and 3.")
    servers = (FIREWALLS if kind == "with" else SERVERS).keys() | {OURS}
    loads = (DIFFERENT, SAME) if kind == "with" else (DIFFERENT, SAME, FEW, LARGE)
    for path in paths:
        missing = {(case, name) for case in loads for name in servers}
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
                old = best.setdefault(title, {}).get(match[1], new)
                best[title][match[1]] = (max(new[0], old[0]), min(new[1], old[1]), min(new[2], old[2]))
                memory[match[1]] = max(float(match[5] or 0), memory.get(match[1], 0))
            elif line.startswith("memory"):
                # Results of 26 December 2026 and before have the memory in one line at the end.
                for name, amount in re.findall(r"(\w+) ([\d.]+) MB", line):
                    memory[name] = max(float(amount), memory.get(name, 0))
        if missing:
            raise SystemExit(f"{path} is incomplete. Check the missing results for {sorted(missing)}.")
    if not paths:
        raise SystemExit(f"No {kind} results found. Check the files in bench/results.")
    return best, memory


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
    # The banner assumes a unique leader. Include even the servers that have no bar in the paired chart.
    losses = []
    for mode, data in (("off", without), ("on", guarded)):
        for case, rows in data.items():
            other = max((n for n in rows if n != OURS), key=lambda n: rows[n][0])
            ours, theirs = rows[OURS][0], rows[other][0]
            label = f"Firewall {mode}, {case}"
            print(f"{label}: {OURS} {ours:,}, {other} {theirs:,} requests/s")
            if ours <= theirs and (check or case == DIFFERENT):
                losses.append(label)
    if losses:
        raise SystemExit(f"No outright lead in {', '.join(losses)}. Keep the results and review the claims before publication.")
    docs = HERE.parent / "docs"
    page = docs / "numbers.md"
    words = page.read_text()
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
