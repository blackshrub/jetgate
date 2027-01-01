"""List samples limited by the client, incomplete runs and loads with no clean result."""
import json
from collections import Counter
from pathlib import Path

from common import TRIES


def summarize(folder):
    """Keep earlier job failures. A competitor can lack a result only after the full set of attempts."""
    found = 0
    for file in sorted([*folder.glob("*/*.jsonl"), *folder.glob("engine/*/*.jsonl")]):
        pending = Counter()
        for row in map(json.loads, file.read_text().splitlines()):
            if "failed" in row:
                kind = "overloaded" if row["failed"] != "jetgate" and True in (row.get("no_responses"), row.get("refused")) and "seconds" in row else "failed"
                # Each field file has one round. A final refusal ends retries of just this server and load.
                previous = pending.pop((row["failed"], row["case"], 1), 0)
                if previous >= TRIES:
                    kind = "failed"
                with (folder / f"{kind}.txt").open("a") as log:
                    print(f"{file}: {row['failed']}, {row['case']}: {row['reason'].splitlines()[0]}", file=log)
                continue
            if "case" not in row:
                continue
            key = row["server"], row["case"], row["round"]
            if row.get("disturbed"):
                pending[key] += 1
                print(f"{file}: {row['server']}, {row['case']}, round {row['round']}: DISTURBED, others {row['others']}%, {row['mhz']} MHz")
                continue
            pending.pop(key, None)
            if row.get("busy", 1) < 0.95:
                found += 1
                print(f"{file}: {row['server']}, {row['case']}, round {row['round']}: {row['busy']:.0%} of {row['cores']} cores")
        for (name, case, number), tries in sorted(pending.items()):
            kind = "disturbed" if name != "jetgate" and tries == TRIES else "failed"
            reason = "all attempts disturbed" if kind == "disturbed" else f"no clean sample in {tries} of {TRIES} attempts"
            with (folder / f"{kind}.txt").open("a") as log:
                print(f"{file}: {name}, {case}, round {number}: {reason}", file=log)
    print(f"{found} samples in which the server was not the limit")


if __name__ == "__main__":
    summarize(Path("results"))
