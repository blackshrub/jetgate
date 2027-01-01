#!/usr/bin/env python3
"""Puts the results of field.sh into docs/numbers.md, README.md, its pictures and the website.

usage: python3 bench/publish.py RESULTS
RESULTS is the folder that field.sh has filled. Everything in docs/numbers.md and README.md that stands between two marks is written anew. All
tables, one file for each number of cores, and the raw samples go to bench/results/field.
"""

import json
import re
import shutil
import subprocess
import sys
import textwrap
import tempfile
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from statistics import median

import pictures
from evidence import MEASURES, every_sample, evidence, held, lost, tally
from report import DIFFERENT, FIELDS, OURS, field_results, field_samples, numbers, table, tables
from servers import SERVERS

HERE = Path(__file__).resolve().parent
KEPT = HERE / "results/field"
#: The columns of the table with everything that is not a plain forwarded request: workload, case and title.
SCENES = (
    ("files", "file, 1 KB", "File"), ("cache", "from the cache, 1 KB", "Cache"), ("https", "HTTPS, 1 KB", "HTTPS"),
    ("handshakes", "HTTPS, a new connection each time", "New HTTPS connections"), ("http2", "HTTP/2, 1 KB", "HTTP/2"), ("http3", "HTTP/3, 1 KB", "HTTP/3"),
)


def day_of(root):
    """The day of the last sample. A checkout gives the files a new time, so main() writes the day beside the samples that it publishes."""
    kept = root / "day.txt"
    return datetime.fromisoformat(kept.read_text().strip()) if kept.exists() else datetime.fromtimestamp(max(path.stat().st_mtime for path in root.glob("*/*.jsonl")), UTC)


#: How a sentence names the tests without a firewall.
NAMED = {"without": "the reverse proxy", "curve": "1 to 10,240 connections", "steady": "the steady load", "files": "files", "cache": "the cache",
         "https": "HTTPS", "handshakes": "new HTTPS connections", "http2": "HTTP/2", "http3": "HTTP/3"}


def still_running(fields):
    """The sentences about the tests that are missing. The results with the firewall on may be published while tests without it still run."""
    if not fields:
        return ""
    if not NAMED.keys() - {"without"} >= fields:
        sys.exit(f"there are no samples of {', '.join(sorted(fields))}")
    names = ", ".join(words for field, words in NAMED.items() if field in fields)
    return textwrap.fill(f"We are still measuring the following workloads with the firewall off ({names}).", 135)


def more_passes(measured, passes):
    """The sentence about the tests that have more passes than the others, or nothing."""
    counts = {field: max(map(len, samples.values())) for (_, field), (samples, _) in measured.items()}
    ahead = [field for field, count in counts.items() if count > passes]
    if not ahead:
        return ""
    if len({counts[field] for field in ahead}) > 1 or not NAMED.keys() >= {*ahead}:
        sys.exit(f"the pages have no words for the extra passes of {', '.join(ahead)}")
    *most, last = [words for field, words in NAMED.items() if field in ahead]
    return f"For {', '.join(most) + ' and ' if most else ''}{last} with the firewall off, we report the median of {counts[ahead[0]]} runs."


def the_machine(root):
    """The processor, how many cores it has, the kernel and the day of the last sample, as field.sh has kept them."""
    facts = dict(re.findall(r"^(Model name|Core\(s\) per socket|Socket\(s\)): +(.+)$", (root / "lscpu.txt").read_text(), re.M))
    day = day_of(root)
    return {"processor": re.sub(r"\(R\)|\(TM\)| CPU| @.*", "", facts["Model name"]).strip(), "cores": int(facts["Core(s) per socket"]) * int(facts["Socket(s)"]),
            "kernel": (root / "kernel.txt").read_text().split()[2].split("-")[0], "day": f"{day.day} {day:%B %Y}"}


def placed(root, sizes):
    """How many cores the server, the application and the load had, for each size: the first line of the samples of one test."""
    found = {}
    for cores in sizes:
        with next((root / str(cores)).glob("with-*.jsonl")).open() as samples:
            cpus = json.loads(next(samples))["cpus"]
        found[cores] = {"server": len(cpus["server"]), "application": len(cpus["application"]), "load": len(cpus["wrk"])}
    return found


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
            for row in rows:
                if not held(row, "memory"):
                    sys.exit(f"{name} answered {row['requests']} requests on {row['connections']} connections. "
                             f"Repeat {field} on {cores} cores ({row['case']}) before comparing memory.")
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
    if not any((cores, field) in measured for field, *_ in SCENES):
        return "These tests are still running."
    shown = [(title, by_case(measured[cores, field][0])[case]) for field, case, title in SCENES if (cores, field) in measured]
    names = sorted({name for _, servers in shown for name in servers}, key=lambda name: (name != OURS, -max(middle(s[name], "requests_s") for _, s in shown if name in s)))
    return table([f":{cores} cores", *(title for title, _ in shown)], [(name, *(f"{middle(s[name], 'requests_s'):,.0f}" if name in s else "" for _, s in shown)) for name in names])


def few_to_many(measured, cores):
    """jetgate for each number of connections, with the best of the others beside it: with the firewall on and off."""
    parts = []
    for field, words in (("guardedcurve", "With the firewall on, each request used a different URL."), ("curve", "With the firewall off, the client repeated the same request.")):
        if (cores, field) not in measured:
            continue
        lines = []
        for case, servers in by_case(measured[cores, field][0]).items():
            rival, rate = max(((name, middle(rows, "requests_s")) for name, rows in servers.items() if name != OURS), key=lambda pair: pair[1], default=("", 0))
            own = servers[OURS]
            lines.append((f"{int(case.split()[0]):,}", f"{own[0]['connections']:,}", f"{middle(own, 'requests_s'):,.0f}", f"{middle(own, 'p99_ms'):.2f}&nbsp;ms", f"{middle(own, 'pss_mb'):.1f}&nbsp;MiB", f"{rate:,.0f} ({rival})"))
        parts.append(words + "\n\n" + table(["Requested", "Used", "jetgate (req/s)", "99% within", "Memory", "Fastest competitor (req/s)"], lines))
    if parts:
        parts.insert(0, f"On {cores} cores, the client split the connections evenly across its threads. The first two columns show how many connections it requested and used.")
    return "\n\n".join(parts)


def lines(words):
    """A paragraph in lines of at most 140 characters, as in the pages around it."""
    return textwrap.fill(words, 140, break_long_words=False, break_on_hyphens=False)


def leads(everything):
    """The throughput ratio to the fastest competitor across loads and core counts."""
    rows = []
    for group in everything["groups"]:
        found = [(cell["said"]["rate"], size, load["title"]) for load in group["loads"] for size, cell in load["cells"].items() if "rate" in cell["said"]]
        if found:
            (least, size, title), (most, *_) = (some(found, key=lambda one: one[0][1]) for some in (min, max))
            top = max(median(cell["servers"][OURS][0]) for load in group["loads"] for cell in load["cells"].values() if cell["servers"].get(OURS, [[]])[0])
            rows.append((group["title"], f"{top:,.0f}", f"{factor(least[1])} to {factor(most[1])}×", f"{title}, {size} cores ({least[0]})"))
    return table([":Workload", "jetgate peak (req/s)", "Ratio range", ":Test with the lowest ratio"], rows)


def factor(times):
    return f"{times:.{0 if times >= 9.95 else 1 if times >= 1.995 else 2}f}"


def why(servers, cores):
    """What explains the distance with the firewall on: the processor time of one request, and the sum that anybody can check."""
    own = next(one for one in servers if one["name"] == OURS)
    busy = {one["name"]: one["with"]["rate"] * one["with"]["us"] / 1e6 / cores for one in servers if one["with"]}
    best = max((one for one in servers if one["with"] and one is not own and busy[one["name"]] > 0.95), key=lambda one: one["with"]["rate"])
    if any(one["with"] and one["with"]["us"] < own["with"]["us"] for one in servers):
        sys.exit("The text says that jetgate needs the least processor time with the firewall on, and that is not so here.")
    sums = [format(float(format(cores * 1e6 / one["with"]["us"], ".3g")), ",.0f") for one in (own, best)]
    return (f"With the same rules enabled, jetgate used {own['with']['us'] / 1000:.3f} ms of CPU time per request. "
            f"{best['name']} with {best['firewall']} used {best['with']['us'] / 1000:.1f} ms. "
            f"At full CPU use, {cores} cores provide {cores} seconds of CPU time each second. "
            f"That gives an estimate of {sums[0]} requests per second for jetgate and {sums[1]} for {best['name']}. "
            f"We measured {own['with']['rate']:,} and {best['with']['rate']:,}, respectively.")



def plugin(measured, sizes):
    """The memory of Traefik looks like an error. This note says why it is none."""
    rows = {n: [row for case in by_case(measured[n, "with"][0]).values() for row in case.get("Traefik", [])] for n in sizes}
    most = {n: max(some, key=lambda row: row["pss_mb"]) for n, some in rows.items() if some}
    if not most:
        return ""
    grown = ", ".join(f"{row['pss_mb'] / 1024:.1f} GiB with {row['connections']}" for row in most.values())
    return "\n\n" + lines(
        "\\* The memory of Traefik is no error. Its plugin loads one copy of the firewall, a WebAssembly module, for every request that is checked at the same time, and each "
        f"copy takes about 0.3 GiB. Memory use grew with the number of connections ({grown}). We requested 4 connections per core for Traefik and 32 for the other servers. "
        "[Other users report similar memory use](https://github.com/jcchavezs/coraza-http-wasm-traefik/issues/9). "
        "For Traefik’s remaining throughput, we compared runs with the same connection count. With the firewall on, every request used a different URL. "
        "With it off, the client repeated one URL. The percentage reflects both changes.")


def filled(page, marks):
    """Writes everything between the marks of this page anew. Each mark has to be there once."""
    words = page.read_text()
    for name, new in marks.items():
        words, found = re.subn(rf"(<!-- {name} -->\n).*?(<!-- end -->)", lambda m, new=new: f"{m[1]}{new}\n{m[2]}", words, flags=re.S)
        if found != 1:
            sys.exit(f"{page.name} needs one place marked {name}")
    page.write_text(words)


def rough(milliseconds):
    """Two digits say enough at the top of a page: 0.024 ms, 270 ms."""
    return f"{float(f'{milliseconds:.2g}'):,g} ms"


def front(page, servers, everything, behind, running, cores, measured):
    """The numbers of README.md: beside the picture of the speed, under the map of all comparisons, and in the words for those who hear the pictures."""
    own, *others = sorted(servers, key=lambda one: one["name"] != OURS)
    checked = [one for one in others if one["with"]]
    bare, second = (max(some, key=lambda one: one[way]["rate"]) for some, way in ((others, "without"), (checked, "with")))
    if own["without"]["rate"] < bare["without"]["rate"] or own["with"]["rate"] < second["with"]["rate"]:
        sys.exit(f"{page.name} calls jetgate the fastest with the firewall off and on, and one of the two is not so here.")
    adds = {one["name"]: (one["with"]["us"] - one["without"]["us"]) / 1000 for one in (own, *checked)}
    times = round(own["with"]["rate"] / second["with"]["rate"])
    rows = [
        ("Requests per second, firewall off", f"**{own['without']['rate']:,}**", f"{bare['without']['rate']:,} ({bare['name']})"),
        ("Requests per second, firewall on", f"**{own['with']['rate']:,}**", f"{second['with']['rate']:,} ({second['name']})"),
        ("Extra CPU time per request with the firewall on", f"**{rough(adds[OURS])}**", f"{rough(min(adds[one['name']] for one in checked))}"),
        ("99th percentile response time at full load, firewall on", f"**{rough(own['with']['ms'])}**", f"{rough(min(one['with']['ms'] for one in checked))}"),
    ]
    samples = by_case(measured[cores, "with"][0])[DIFFERENT]
    peak, next_peak = (middle(samples[name], "pss_mb") for name in (OURS, second["name"]))
    hours = []
    for mode, label, peer in (("with", "On", second), ("without", "Off", bare)):
        ours, theirs = (one[mode]["us"] / 3.6 for one in (own, peer))
        hours.append((label, f"**{ours:,.2f}**", f"{theirs:,.2f} ({peer['name']})", f"{theirs - ours:,.2f}"))
    ahead, level, _ = tally(everything)
    total, sizes = sum(tally(everything)), everything["sizes"]
    scope = f"on {cores}" if len(sizes) == 1 else f"across {pictures.core_range(sizes)}"
    losses = f"\n\n<details>\n<summary>The {len(behind)} comparisons in which another server leads</summary>\n\n" + table([":Load", ":Measured", "jetgate", "Best", "Difference", ":Server"], behind) + "\n\n</details>"
    filled(page, {
        "capacity": lines(f"Estimated CPU core-hours for the reverse proxy on {cores} cores, with a different URL for each request and a 1 KB response. "
                          "Each row compares jetgate with the next fastest server by throughput in that test.")
        + "\n\n" + table([":Firewall", "jetgate", "Next fastest server", "Difference in core-hours"], hours)
        + "\n\n" + lines(f"With the firewall on, peak memory was **{peak:,.1f} MiB** for jetgate and **{next_peak:,.1f} MiB** for {second['name']}. "
                         "The figures include unmapped server files held in memory. Only CPU time scales with request count in this estimate."),
        "speed": table([f":On {cores} processor cores", "jetgate", "Second best"], rows)
        + "\n\n" + lines("We compare servers with the firewall off in one test and with the same OWASP rules enabled in another. The runner-up can differ by metric.")
        + "\n\n**What explains the gap?** " + lines("." * 32 + why(servers, cores))[32:],
        "leads": leads(everything),
        "every": f"jetgate leads in **{ahead:,} of {total:,}** comparisons {scope} cores. "
                 + (f"We recorded {level} ties. " if level else "")
                 + ("With the firewall on, we tested" if running else "We tested") + " 1 to 10,240 connections."
                 + (f"\n{running}" if running else "") + (losses if behind else ""),
    })
    words = page.read_text()
    heard = {
        "hero": (r"[\d,]+ requests per second on \w+ processor cores with the firewall on, \d+ times the second fastest server\. [\d,]+ with", f"{own['with']['rate']:,} requests per second on {cores} processor cores with the firewall on, {times} times the second fastest server. {own['without']['rate']:,} with"),
        "speed": (r"in both: .*? with the firewall\.", f"in both: {own['without']['rate']:,} and {own['with']['rate']:,}. The second fastest are {bare['name']} with {bare['without']['rate']:,} without and {second['name']} with {second['with']['rate']:,} with the firewall."),
        "the workload link": (r"bench/results/field/\d+-cores\.md", f"bench/results/field/{cores}-cores.md"),
        "the table of technologies": (r"at \d+ times the throughput of the second fastest server( on \d+ cores)?", f"at {times} times the throughput of the second fastest server on {cores} cores"),
    }
    for name, (old, new) in heard.items():
        words, found = re.subn(old, new, words)
        if found != 1:
            sys.exit(f"{page.name} needs one place with the numbers of {name}")
    page.write_text(words)
    # The page of the firewall names the same lead.
    page = HERE.parent / "docs/firewall.md"
    words, found = re.subn(r"In tests on \d+ cores( with the same rules enabled, jetgate delivered\s+)\[\d+ times the throughput\]",
                           rf"In tests on {cores} cores\g<1>[{times} times the throughput]", page.read_text())
    if found != 1:
        sys.exit("docs/firewall.md needs one place with the lead over the second fastest server")
    page.write_text(words)


def check():
    """Writes everything once more, in a copy, from the samples that are published. Ends with an error when a file differs."""
    tree = HERE.parent
    written = ["README.md", "docs", "bench/results/field", "site/src/numbers.json"]
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder)
        for name in ("README.md", "docs", "bench", "site/src/numbers.json"):
            (copy / name).parent.mkdir(parents=True, exist_ok=True)
            (shutil.copytree if (tree / name).is_dir() else shutil.copy2)(tree / name, copy / name)
        # Start without an old field, then repeat the repair command with the copy's own samples.
        shutil.rmtree(copy / "bench/results/field")
        for source in (KEPT, copy / "bench/results/field"):
            run = subprocess.run([sys.executable, "-B", copy / "bench/publish.py", source], capture_output=True, text=True)
            if run.returncode:
                sys.exit(run.stdout + run.stderr)
            for name in written:
                item = copy / name
                for path in sorted(item.rglob("*")) if item.is_dir() else [item]:
                    own = tree / path.relative_to(copy)
                    if path.is_file() and (not own.is_file() or own.read_bytes() != path.read_bytes()):
                        sys.exit(f"{own} differs from the raw results. Run python3 bench/publish.py bench/results/field.")
    print(f"README.md, docs and the pictures agree with the samples in {KEPT.relative_to(tree)}.")


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    root = Path(sys.argv[1]).resolve()
    site = HERE.parent / "site"
    raw = site / "public/results"
    for target in (KEPT, raw):
        output = target.resolve()
        if root in output.parents or output in root.parents or (target == raw and root == output):
            sys.exit(f"Publishing would overwrite the input in {root}. Copy the samples to a separate folder and use that folder instead.")
    checked_runs = field_samples(root, publishing=True)
    passes, clock, measured = checked_runs
    running = still_running(FIELDS.keys() - {field for _, field in measured})
    repeated = more_passes(measured, passes)
    machine = the_machine(root)
    sizes = sorted({cores for cores, _ in measured})
    # Finish checking all loads before replacing any of the published files.
    reports = {cores: field_results(root, cores, checked=checked_runs) + "\n" for cores in sizes}
    small, large = sizes[0], pictures.headline_cores(sizes)
    (without, memory), (guarded, more_memory) = pair(measured, large, "without"), pair(measured, large, "with")
    samples = measured[large, "without"][0]
    regular = samples[DIFFERENT, OURS][0]["connections"]
    few = samples[f"same request, {4 * large} connections", OURS][0]["connections"]
    plain, checked = tables(without, guarded, memory, more_memory, few)
    plain = (f"On {large} cores, the client used {regular:,} of {32 * large:,} requested connections. "
             f"For the lighter load it used {few:,} of {4 * large:,}.\n\n" + plain)
    active = measured[large, "with"][0]
    load = f"On {large} cores, the client used {active[DIFFERENT, OURS][0]['connections']:,} of {32 * large:,} requested connections"
    if "Traefik" in guarded[DIFFERENT]:
        load += f", except for Traefik ({active[DIFFERENT, 'Traefik'][0]['connections']:,} of {4 * large:,})"
        amount = f"{more_memory['Traefik']:,.0f}&nbsp;MiB"
        checked = checked.replace(amount, amount + "*") + plugin(measured, sizes)
    everything = evidence(measured)
    ahead, level, behind = tally(everything)
    guarded_ahead, guarded_level, guarded_behind = tally(everything, True)
    ties = ("For single runs, differences below 3% count as ties." if passes == 1 and not repeated else
            "With at least three clean passes per server, overlapping ranges count as ties. Otherwise, differences below 3% count as ties.")
    marks = {
        "without": plain, "with": load + ".\n\n" + checked,
        "sizes": growth(measured, "without"), "sizes-with": growth(measured, "with"),
        "scenes": scenes(measured, large), "scenes-small": scenes(measured, small) if small != large else "", "connections": few_to_many(measured, large),
        "places": f"jetgate leads in **{ahead} of {ahead + level + behind}** comparisons. {f'We recorded {level} ties. ' if level else ''}{f'Other servers led in {behind} comparisons.' if behind else 'No other server took the lead.'} With the firewall on, jetgate leads\n"
                  f"in **{guarded_ahead} of {guarded_ahead + guarded_level + guarded_behind}**. For each workload, metric and core count ({', '.join(map(str, sizes))}), we compare jetgate\n"
                  f"with the best result from any other server. {ties}"
                  + (f"\n{repeated}" if repeated else "")
                  + (f"\n\n{running}" if running else ""),
        "behind": table(["", ":Measured", "jetgate", "Best", "Difference", ":Server"], lost(everything)) if behind else "None.",
        "machine": f"- **Machine.** {machine['processor']} with {machine['cores']} cores at {clock / 1000:.1f} GHz, Linux {machine['kernel']}, rented for these tests, with nothing else running. The last\n"
                   f"  sample is of {machine['day']}.",
    }
    whole = {"passes": passes, "running": running.replace("\n", " "), "repeated": repeated, "mhz": clock, "machine": machine, "places": placed(root, sizes), "measures": [[short, words_of, unit, more] for short, _, words_of, unit, more in MEASURES], **everything}
    shown = numbers(without, guarded, memory, more_memory)
    marks |= {"why": lines(why(json.loads(shown), large)), "leads": leads(everything)}
    missing = SERVERS.keys() - without[DIFFERENT].keys()
    if missing:
        print(f"without a result on {large} cores:", ", ".join(sorted(missing)))
    if not KEPT.exists() or not root.samefile(KEPT):
        if KEPT.exists():
            shutil.rmtree(KEPT)
        shutil.copytree(root, KEPT, ignore=shutil.ignore_patterns("*.err", "not-the-limit.txt"))
    if not (KEPT / "day.txt").exists():
        (KEPT / "day.txt").write_text(f"{day_of(root):%Y-%m-%d}\n")
    # The runs before the field had two workloads on two cores, in files of their own.
    for old in (HERE / "results").glob("with*-*.txt"):
        old.unlink()
    for w, end in ((pictures.WIDE, ""), (pictures.PHONE, "-phone")):
        for measure, *_ in MEASURES:
            (HERE.parent / f"docs/pictures/every-{measure}{end}.svg").write_text(pictures.every(w, everything, measure))
    if raw.exists():
        shutil.rmtree(raw)
    raw.mkdir(parents=True)
    for cores, words_of in reports.items():
        (KEPT / f"{cores}-cores.md").write_text(words_of)
        (raw / f"{cores}-cores.txt").write_text(words_of)
    with (raw / "all.csv").open("w") as out:
        every_sample(measured, out)
    # The website draws its map from this while it is built, and a reader who opens a comparison loads the same file.
    (site / "src/all.json").write_text(json.dumps(whole, ensure_ascii=False, separators=(",", ":")) + "\n")
    filled(HERE.parent / "docs/numbers.md", marks)
    front(HERE.parent / "README.md", json.loads(shown), everything, lost(everything), running, large, measured)
    (site / "src/numbers.json").write_text(shown)
    pictures.main(large)
    print("ahead {}, level {}, behind {}".format(*tally(everything)), "| firewall on: {}, {}, {}".format(*tally(everything, True)))


if __name__ == "__main__":
    main()
