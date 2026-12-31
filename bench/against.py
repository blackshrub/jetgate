#!/usr/bin/env python3
"""Shows whether a new version of jetgate is nowhere slower than an older one. Every release has to pass this.

usage: bench/calm.sh python3 bench/against.py OLD NEW          (as root, on a machine that has nothing else to do)
       python3 bench/against.py --read FOLDER                  (reads the results of such a run again)

Both programs do every test of field.sh, by themselves and in turn. The results go to ./against. A value counts as worse when the median of
the new version is more than 3% behind and all of its rounds are behind all rounds of the old one. Among hundreds of values this also
happens by chance, so the tests with such a value are done again in as many rounds, and only what is still behind in all of them counts.
ROUNDS=3 and CORES="2 8 32" are what it takes without other wishes, ONLY="with https" takes these tests. It ends with 1 if anything is worse.
"""

import json
import os
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
#: What is compared, its name, and whether more is better.
MEASURES = {
    "requests_s": ("requests per second", True),
    "p99_ms": ("99% answered within", False),
    "cpu_us": ("CPU time per request", False),
    "pss_mb": ("memory", False),
}
LEVEL = 0.03
#: Runs a test without the other servers.
ALONE = f"import runpy, sys; sys.path.insert(0, {str(HERE)!r}); import servers; servers.SERVERS.clear(); servers.FIREWALLS.clear(); " \
    "sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0], run_name='__main__')"


def prepare():
    sys.path.insert(0, str(HERE))
    import lanes

    real = subprocess.Popen
    lanes.subprocess.Popen = lambda command, **how: real([command[0], "-c", ALONE, *command[1:]], **how)
    return lanes


def measure(lanes, programs, folder, numbers, cores):
    for number in numbers:
        # Neither of them is always the first one.
        for name in ("old", "new") if number % 2 else ("new", "old"):
            place = folder / name
            place.mkdir(parents=True, exist_ok=True)
            os.chdir(place)
            print(f"{name}:", flush=True)
            sys.argv = ["lanes.py", str(programs[name]), str(number), str(number), *cores]
            lanes.main()


def results(place):
    """The values of each round for each case."""
    if (failed := place / "results/failed.txt").exists():
        sys.exit(f"{failed}:\n{failed.read_text()}")
    found = defaultdict(list)
    for path in sorted(place.glob("results/*/*.jsonl")):
        test = path.stem.rsplit("-", 1)[0]
        for line in path.read_text().splitlines():
            row = json.loads(line)
            if row.get("server") == "jetgate" and not row.get("disturbed"):
                for measure in MEASURES.keys() & row.keys():
                    found[int(path.parent.name), test, row["case"], measure].append(row[measure])
    return found


def judge(folder):
    old, new = results(folder / "old"), results(folder / "new")
    if not old or old.keys() != new.keys():
        sys.exit(f"The two versions do not have the same results: {sorted(map(str, old.keys() ^ new.keys()))[:5]}")
    worse, better = [], []
    for key in sorted(old):
        (name, is_more), before, after = MEASURES[key[3]], old[key], new[key]
        if not median(before):
            continue
        gain = median(after) / median(before) - 1
        gain = gain if is_more else -gain
        is_behind = max(after) < min(before) if is_more else min(after) > max(before)
        is_ahead = min(after) > max(before) if is_more else max(after) < min(before)
        line = f"{key[0]:3} cores, {key[1]}, {key[2]}: {name} {median(before):,.4g} -> {median(after):,.4g} ({gain:+.1%})"
        if gain < -LEVEL and is_behind:
            worse.append((gain, line, key[:2]))
        elif gain > LEVEL and is_ahead:
            better.append((gain, line))
    print(f"{len(old)} values: {len(worse)} worse, {len(better)} better, {len(old) - len(worse) - len(better)} the same.")
    for title, lines in (("Worse", sorted(worse)), ("Better", sorted(better, reverse=True)[:10])):
        for _, line, *_ in lines:
            print(f"{title}: {line}", flush=True)
    return {test for *_, test in worse}


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    if sys.argv[1] == "--read":
        folder = Path(sys.argv[2]).resolve()
    else:
        folder = Path("against").resolve()
        if folder.exists():
            sys.exit(f"{folder} is there already. Move it away first.")
        programs = {"old": Path(sys.argv[1]).resolve(), "new": Path(sys.argv[2]).resolve()}
        lanes, rounds = prepare(), int(os.getenv("ROUNDS", "3"))
        measure(lanes, programs, folder, range(1, rounds + 1), os.getenv("CORES", "2 8 32").split())
        again = judge(folder)
        for cores in sorted({cores for cores, _ in again}):
            os.environ["ONLY"] = " ".join(sorted(test for number, test in again if number == cores))
            print(f"Once more with {cores} cores: {os.environ['ONLY']}", flush=True)
            measure(lanes, programs, folder, range(rounds + 1, 2 * rounds + 1), [str(cores)])
        if not again:
            return
    sys.exit(bool(judge(folder)))


if __name__ == "__main__":
    main()
