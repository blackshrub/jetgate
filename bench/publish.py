#!/usr/bin/env python3
"""Puts the results of field.sh into docs/numbers.md, the pictures of the README and the website.

usage: bench/publish.py RESULTS
RESULTS is the folder that field.sh has filled. Each table of docs/numbers.md that stands between two marks is written anew. All tables, one file
for each number of cores, and the raw samples go to bench/results/field.
"""

import json
import re
import shutil
import sys
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from statistics import median

import pictures
from report import DIFFERENT, OURS, field_results, field_samples, numbers, table, tables
from servers import SERVERS

HERE = Path(__file__).resolve().parent
KEPT = HERE / "results/field"
#: The columns of the table with everything that is not a plain forwarded request: workload, case and title.
SCENES = (
    ("files", "file, 1 KB", "File"), ("cache", "from the cache, 1 KB", "Cache"), ("https", "HTTPS, 1 KB", "HTTPS"),
    ("handshakes", "HTTPS, a new connection each time", "New HTTPS connections"), ("http2", "HTTP/2, 1 KB", "HTTP/2"), ("http3", "HTTP/3, 1 KB", "HTTP/3"),
)
#: What is compared: its name in the samples, in words, and whether more is better.
METRICS = (("requests_s", "requests per second", True), ("p99_ms", "99% within", False), ("cpu_us", "processor time", False), ("pss_mb", "memory", False))


def the_machine(root):
    """The processor, how many cores it has, the kernel and the day of the last sample, as field.sh has kept them."""
    facts = dict(re.findall(r"^(Model name|Core\(s\) per socket|Socket\(s\)): +(.+)$", (root / "lscpu.txt").read_text(), re.M))
    day = datetime.fromtimestamp(max(path.stat().st_mtime for path in root.glob("*/*.jsonl")), UTC)
    return {"processor": re.sub(r"\(R\)|\(TM\)| CPU| @.*", "", facts["Model name"]).strip(), "cores": int(facts["Core(s) per socket"]) * int(facts["Socket(s)"]),
            "kernel": (root / "kernel.txt").read_text().split()[2].split("-")[0], "day": f"{day.day} {day:%B %Y}"}


def middle(rows, metric):
    """One result out of all passes, as in report.py: the median, and the highest memory."""
    return (max if metric == "pss_mb" else median)(row[metric] for row in rows)


def by_case(samples):
    """{case: {server: rows}} in the order in which they were measured."""
    found = defaultdict(dict)
    for (case, name), rows in samples.items():
        found[case][name] = rows
    return found


def pair(measured, cores, field):
    """What tables() and numbers() of report.py read: rates, p99 and processor time by load and server, and memory by server."""
    data, memory = defaultdict(dict), {}
    for case, servers in by_case(measured[cores, field][0]).items():
        # The names in report.py are those of two cores.
        case = re.sub(r"^same request, \d+ connections$", "same request, 8 connections", case)
        for name, rows in servers.items():
            data[case][name] = (round(middle(rows, "requests_s")), middle(rows, "p99_ms"), middle(rows, "cpu_us"))
            memory[name] = max(memory.get(name, 0), middle(rows, "pss_mb"))
    return data, memory


def growth(measured, field):
    """Requests per second of each server for each number of cores."""
    sizes = sorted(cores for cores, which in measured if which == field)
    rates = {n: {name: middle(rows, "requests_s") for name, rows in by_case(measured[n, field][0])[DIFFERENT].items()} for n in sizes}
    order = sorted(rates[sizes[0]], key=lambda name: -max(rates[n].get(name, 0) for n in sizes))
    return table(["", *(f"{n} cores" for n in sizes)], [(name, *(f"{rates[n][name]:,.0f}" if name in rates[n] else "" for n in sizes)) for name in order])


def scenes(measured, cores):
    """Requests per second of each server in every other scene."""
    shown = [(title, by_case(measured[cores, field][0])[case]) for field, case, title in SCENES if (cores, field) in measured]
    names = sorted({name for _, servers in shown for name in servers}, key=lambda name: (name != OURS, -max(middle(s[name], "requests_s") for _, s in shown if name in s)))
    return table(["", *(title for title, _ in shown)], [(name, *(f"{middle(s[name], 'requests_s'):,.0f}" if name in s else "" for _, s in shown)) for name in names])


def few_to_many(measured, cores):
    """jetgate for each number of connections, with the best of the others beside it."""
    lines = []
    for case, servers in by_case(measured[cores, "curve"][0]).items():
        rival, rate = max(((name, middle(rows, "requests_s")) for name, rows in servers.items() if name != OURS), key=lambda pair: pair[1], default=("", 0))
        own = servers[OURS]
        lines.append((f"{int(case.split()[0]):,}", f"{middle(own, 'requests_s'):,.0f}", f"{middle(own, 'p99_ms'):.2f}&nbsp;ms", f"{middle(own, 'pss_mb'):.1f}&nbsp;MB", f"{rate:,.0f} ({rival})"))
    return table(["Connections", "Requests per second", "99% within", "Memory", "Next best server"], lines)


def places(measured):
    """In how many comparisons jetgate is first, and all those in which it is not."""
    first, behind = 0, []
    for (cores, field), (samples, _) in sorted(measured.items()):
        for case, servers in by_case(samples).items():
            for metric, words, more in METRICS:
                values = {name: middle(rows, metric) for name, rows in servers.items()}
                own = values.pop(OURS)
                # The clock of a new connection stops before the handshake, and a steady load sets the rate for all who can keep up with it.
                kept = field == "steady" and metric == "requests_s" and own > 0.99 * cores * int(re.sub(r"\D", "", case.split()[1]))
                if (field, metric) == ("handshakes", "p99_ms") or kept or not values:
                    continue
                rival, best = (max if more else min)(values.items(), key=lambda pair: pair[1])
                if own > best if more else own < best:
                    first += 1
                else:
                    title = f"{cores} cores, {'1 connection' if case == '1 connections' else case}{', firewall on' if field in ('with', 'guardedcurve') else ''}"
                    behind.append((title, words, *(f"{x:,.0f}" if x >= 1000 else f"{x:.3g}" for x in (own, best)), rival))
    return first, behind


def for_the_website(measured, passes, clock, machine, first, behind):
    """What the page with the results draws: rates by cores and by connections, the other scenes, and where another server leads."""
    sizes = sorted({cores for cores, _ in measured})
    large = max((n for n in sizes if n <= 32), default=sizes[-1])

    def line(columns):
        """{server: [rate or None, one for each column]}"""
        return {name: [round(middle(c[name], "requests_s")) if name in c else None for c in columns] for name in sorted({name for c in columns for name in c})}

    def curve(cores, field):
        found = by_case(measured[cores, field][0])
        return {"at": [int(case.split()[0]) for case in found], "rates": line(list(found.values()))}

    return {
        "passes": passes, "mhz": clock, "machine": machine, "first": first, "of": first + len(behind), "behind": behind,
        "cores": {"at": sizes, **{field: line([by_case(measured[n, field][0])[DIFFERENT] for n in sizes]) for field in ("without", "with")}},
        "connections": {str(n): {field: curve(n, field) for field in ("curve", "guardedcurve")} for n in (sizes[0], large)},
        "scenes": {str(n): {title: {name: round(middle(rows, "requests_s")) for name, rows in by_case(measured[n, field][0])[case].items()}
                            for field, case, title in SCENES if (n, field) in measured} for n in (sizes[0], large)},
    }


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    root = Path(sys.argv[1])
    passes, clock, measured = field_samples(root)
    machine = the_machine(root)
    sizes = sorted({cores for cores, _ in measured})
    small, large = sizes[0], max((n for n in sizes if n <= 32), default=sizes[-1])
    (without, memory), (guarded, more_memory) = pair(measured, small, "without"), pair(measured, small, "with")
    plain, checked = tables(without, guarded, memory, more_memory)
    first, behind = places(measured)
    total = first + len(behind)
    lost = "None." if not behind else table(["", ":Measured", "jetgate", "Best", ":Server"], behind)
    marks = {
        "without": plain, "with": checked, "sizes": growth(measured, "without"), "sizes-with": growth(measured, "with"),
        "scenes": scenes(measured, small), "scenes-large": scenes(measured, large), "connections": few_to_many(measured, small),
        "places": f"jetgate is first in **{first} of {total}** comparisons: every load, with {', '.join(map(str, sizes[:-1]))} and {sizes[-1]} cores, by requests per\n"
                  f"second, by the time in which 99% are answered, by processor time and by memory. Every value is the median of {passes} passes.".replace(" of 1 passes", " of one pass"),
        "behind": lost,
        "machine": f"- **Machine.** {machine['processor']} with {machine['cores']} cores at {clock / 1000:.1f} GHz, Linux {machine['kernel']}, rented for these tests, with nothing else running. The last\n"
                   f"  sample is of {machine['day']}.",
    }
    page = HERE.parent / "docs/numbers.md"
    words = page.read_text()
    for name, new in marks.items():
        words, found = re.subn(rf"(<!-- {name} -->\n).*?(<!-- end -->)", lambda m, new=new: f"{m[1]}{new}\n{m[2]}", words, flags=re.S)
        if found != 1:
            sys.exit(f"docs/numbers.md needs one place marked {name}")
    missing = SERVERS.keys() - without[DIFFERENT].keys()
    if missing:
        print("without a result on the smallest size:", ", ".join(sorted(missing)))
    if KEPT.exists():
        shutil.rmtree(KEPT)
    shutil.copytree(root, KEPT, ignore=shutil.ignore_patterns("*.err", "not-the-limit.txt"))
    site = HERE.parent / "site"
    raw = site / "public/results"
    if raw.exists():
        shutil.rmtree(raw)
    raw.mkdir(parents=True)
    for cores in sizes:
        words_of = field_results(root, cores) + "\n"
        (KEPT / f"{cores}-cores.md").write_text(words_of)
        (raw / f"{cores}-cores.txt").write_text(words_of)
    page.write_text(words)
    (site / "src/numbers.json").write_text(numbers(without, guarded, memory, more_memory))
    (site / "src/field.json").write_text(json.dumps(for_the_website(measured, passes, clock, machine, first, behind), ensure_ascii=False) + "\n")
    pictures.main()
    print(f"first in {first} of {total}, {len(behind)} behind")


if __name__ == "__main__":
    main()
