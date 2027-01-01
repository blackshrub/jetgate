#!/usr/bin/env python3
"""Check a new version of jetgate for performance regressions before release.

usage: IMAGES=FOLDER bench/calm.sh python3 bench/against.py OLD NEW          (as root, on a machine that has nothing else to do)
       IMAGES=FOLDER bench/calm.sh python3 bench/against.py --rules on owasp OLD NEW
       python3 bench/against.py --read FOLDER                  (reads the results of such a run again)

By default both versions use the same external OWASP files. With --rules, select the built-in rules for OLD and NEW in that order.
Use on owasp to compare the OWASP rules of 1.0.0 and 2.0.0, and on on for the two defaults. Runs without a firewall stay the same.

Both programs do every test of field.sh, by themselves and in turn. The results go to ./against. A value counts as worse when the median of
the new version is more than 3% behind and all of its rounds are behind all rounds of the old one. Among hundreds of values this also
happens by chance, so the tests with such a value are done again in as many rounds, and only what is still behind in all of them counts.
The defaults are ROUNDS=3 and CORES="2 8 32". ONLY="with https" selects two workloads. A regression or an incomplete run exits with 1.
"""

import fcntl
import json
import math
import os
import sys
from collections import defaultdict
from pathlib import Path
from statistics import median

import lanes
from evidence import MEASURES, cases_for, compared, held
from report import check_load

LEVEL = 0.03


def measure(programs, folder, numbers, tests, rules):
    # Save the plan first. Even when both runs stop at the same point, --read must see what is missing.
    with (folder / "runs.txt").open("a") as plan:
        for number in numbers:
            for test, cores in tests:
                print(f"{cores}/{test}-{number}.jsonl", file=plan)
    for number in numbers:
        for name in ("old", "new") if number % 2 else ("new", "old"):
            print(f"{name}:", flush=True)
            lanes.run(programs[name], number, number, tests, folder / name / "results", jetgate_only=True, rules=rules.get(name))


def samples(path, cores, test, rules):
    """One clean reading for each expected load, including retries after interference."""
    missing = cases_for(test, cores)
    with path.open() as source:
        head = json.loads(source.readline())
        if head["cores"] != cores or not missing:
            raise ValueError("unexpected workload or core count")
        if head.get("jetgate_rules") != rules:
            raise ValueError("the rule set differs from the comparison plan")
        cpus = head["cpus"]
        if len(cpus["server"]) != cores or not cpus["wrk"]:
            raise ValueError("check the CPU assignments")
        for row in map(json.loads, source):
            if row.get("failed") == "jetgate":
                raise ValueError(f"jetgate failed on {row['case']}: {row['reason']}")
            if row.get("server") != "jetgate":
                continue
            if row.get("jetgate_rules") != rules:
                raise ValueError("the sample uses a different rule set")
            case = row["case"]
            if case not in missing or row["round"] != 1 or row["cores"] != cores or row["cpus"] != cpus["server"]:
                raise ValueError(f"duplicate or misplaced reading for {case}")
            if row.get("disturbed"):
                continue
            missing.remove(case)
            counts = row["connections"], row["threads"], row.get("streams", 1)
            if not all(type(n) is int and n > 0 for n in (*counts, row["requests"])) or not held(row, "memory"):
                raise ValueError(f"invalid count or too few responses for {case}")
            # Handshakes use sibling threads as well, which the core list does not include.
            check_load(row, cores, test, row["threads"] if test.endswith("handshakes") else len(cpus["wrk"]))
            yield case, (*counts, row.get("second_try_s"), cpus), row
    if missing:
        raise ValueError(f"no clean reading for {sorted(missing)}")


def results(place, expected, rules=None):
    """Keep pass numbers and actual load alongside the values so neither can silently change."""
    if (failed := place / "failed.txt").exists():
        sys.exit(f"Check the failed runs in {failed} and repeat the comparison.\n{failed.read_text()}")
    paths = {path.relative_to(place) for path in place.glob("*/*.jsonl")}
    if not paths or expected is not None and paths != expected:
        sys.exit(f"Incomplete results in {place}. Check runs.txt and repeat the comparison.")
    found, loads, passes = defaultdict(list), {}, defaultdict(set)
    path = place
    try:
        for relative in sorted(paths):
            path = place / relative
            cores = int(relative.parent.name)
            test, _, number = path.stem.rpartition("-")
            if cores < 1 or str(cores) != relative.parent.name or int(number) < 1 or str(int(number)) != number:
                raise ValueError("invalid core count or pass number")
            passes[cores, test].add(int(number))
            for case, counts, row in samples(path, cores, test, rules if lanes.guarded(test) else None):
                loads[cores, test, case, number] = counts
                for short, key, *_ in MEASURES:
                    if compared(test, short):
                        value = row[key]
                        if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
                            raise ValueError(f"invalid {key} for {case}")
                        found[cores, test, case, key].append(value)
    except (KeyError, ValueError, TypeError, AttributeError, OverflowError, OSError) as error:
        sys.exit(f"Check {path} and repeat the comparison. {error}")
    for (cores, test), numbers in passes.items():
        if max(numbers) != len(numbers):
            sys.exit(f"Missing pass for {test} on {cores} cores in {place}. Repeat the comparison.")
    return loads, found


def selection(modes):
    if len(modes) != 2 or any(mode not in ("owasp", "on") for mode in modes):
        sys.exit("Choose on or owasp for each version. For example, use --rules on owasp OLD NEW.")
    return dict(zip(("old", "new"), modes, strict=True))


def judge(folder):
    plan = folder / "runs.txt"
    expected = set(map(Path, plan.read_text().splitlines())) if plan.exists() else None
    source = folder / "rules.txt"
    rules = selection(source.read_text().split()) if source.exists() else {}
    if rules:
        print(f"Firewall settings for the old and new versions: rules {rules['old']} and rules {rules['new']}")
    first, old = results(folder / "old/results", expected, rules.get("old"))
    second, new = results(folder / "new/results", expected, rules.get("new"))
    if first != second:
        sys.exit("The versions used different loads, CPU assignments or passes. Repeat the comparison with the same settings.")
    measures = {key: (label, more) for _, key, label, _, more in MEASURES}
    worse, better = [], []
    for key in sorted(old):
        (name, is_more), before, after = measures[key[3]], old[key], new[key]
        start, end = median(before), median(after)
        gain = (end - start) / start
        if abs(gain) < LEVEL or math.isclose(abs(gain), LEVEL, rel_tol=1e-12):
            continue
        gain = gain if is_more else -gain
        is_behind = max(after) < min(before) if is_more else min(after) > max(before)
        is_ahead = min(after) > max(before) if is_more else max(after) < min(before)
        line = f"{key[0]:3} cores, {key[1]}, {key[2]}: {name} {start:,.4g} -> {end:,.4g} ({gain:+.1%})"
        if is_behind:
            worse.append((gain, line, key[:2]))
        elif is_ahead:
            better.append((gain, line))
    print(f"{len(old)} values: {len(worse)} worse, {len(better)} better, {len(old) - len(worse) - len(better)} the same.")
    for title, lines in (("Worse", sorted(worse)), ("Better", sorted(better, reverse=True)[:10])):
        for _, line, *_ in lines:
            print(f"{title}: {line}", flush=True)
    return {test for *_, test in worse}


def main():
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "--read":
        sys.exit(bool(judge(Path(args[1]).resolve())))
    rules = {}
    if args[:1] == ["--rules"]:
        rules, args = selection(args[1:3]), args[3:]
    if len(args) != 2:
        sys.exit(__doc__)
    folder = Path("against").resolve()
    if folder.exists():
        sys.exit(f"{folder} is there already. Move it away first.")
    programs = {"old": Path(args[0]).resolve(), "new": Path(args[1]).resolve()}
    if not os.getenv("IMAGES") or not lanes.APART:
        sys.exit("Use IMAGES=FOLDER bench/calm.sh python3 bench/against.py OLD NEW on a dedicated machine.")
    try:
        rounds = int(os.getenv("ROUNDS", "3"))
        cores = list(map(int, os.getenv("CORES", "2 8 32").split()))
    except ValueError:
        sys.exit("Use positive integers for ROUNDS and CORES.")
    tests = lanes.workloads(cores)
    if not tests or rounds < 1 or min(cores) < 1 or len(set(tests)) != len(tests):
        sys.exit("Choose positive ROUNDS and a nonempty set of workloads and core counts without duplicates.")
    images = Path(os.environ["IMAGES"]).resolve()
    os.environ.update(IMAGES=str(images), PATH=f"{images}/bin:{os.environ['PATH']}", BENCH_ROUNDS="1", BENCH_PLACED="1",
                      LC_ALL="C.UTF-8", PYTHONDONTWRITEBYTECODE="1", PYTHONUNBUFFERED="1")
    if not os.environ.setdefault("JETGATE_WITHOUT_IO_URING", "1"):
        del os.environ["JETGATE_WITHOUT_IO_URING"]
    with open("/run/lock/jetgate-field", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            sys.exit("Another benchmark is running. Wait for it to finish before comparing versions.")
        folder.mkdir()
        if rules:
            (folder / "rules.txt").write_text(f"{rules['old']} {rules['new']}\n")
        measure(programs, folder, range(1, rounds + 1), tests, rules)
        again = judge(folder)
        if again:
            repeat = [(test, count) for count, test in sorted(again)]
            print(f"Testing again: {repeat}", flush=True)
            measure(programs, folder, range(rounds + 1, 2 * rounds + 1), repeat, rules)
            sys.exit(bool(judge(folder)))


if __name__ == "__main__":
    main()
