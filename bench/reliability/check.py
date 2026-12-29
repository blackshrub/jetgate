#!/usr/bin/env python3
"""Check the published reliability counts against the recorded run, without starting a server."""

import hashlib
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def phase(log, name):
    blocks = re.findall(rf"^\S+ begin {name}\n(.*?)^\S+ complete {name}$", log, re.M | re.S)
    require(len(blocks) == 1, f"Expected one complete {name} run")
    return blocks[0].splitlines()


def check_recovery(log):
    (summary,) = phase(log, "recovery")
    result = json.loads(summary)
    cycles = result["cycles"]
    require(cycles > 0 and result["primary_503"] == result["recovered"] == cycles, "Incomplete application recovery")
    require(result["backup_200"] == 2 * cycles and result["verified"] == 4 * cycles, "Check the recovery counts")
    return result


def check_upgrades(log, hashes):
    start, old, new, *samples, result = map(json.loads, phase(log, "upgrades"))
    require(start["candidate"] == hashes["candidate"] and start["previous"] == hashes["baseline"], "Check the build hashes")
    require(start["initial"] == "candidate" and [old["revision"], new["revision"]] == [0, 1], "Unexpected version order")
    pairs = result["upgrades"]
    require(0 < pairs <= 1000 and result["rollbacks"] == pairs and result["failed"] == 0, "Incomplete or failed version changes")
    require([s["transitions"] for s in samples] == list(range(200, 2 * pairs + 1, 200)), "Missing upgrade samples")
    background = [s["background"] for s in samples]
    require(all(a < b for a, b in zip([0] + background, background)), "No traffic between upgrade samples")
    require(background and background[-1] <= result["background"], "Upgrade traffic exceeds the reported total")
    require(result["probes"] == 6 * pairs, "Expected three probes per change")
    require(result["checked"] == result["background"] + result["probes"], "Check the response total during upgrades")
    return result


def check_endurance(log, hashes):
    lines = phase(log, "endurance")
    require(lines[0] == "full SHA-256 " + hashes["candidate"], "Check the endurance build hash")
    require(lines[-1] == "clean shutdown", "Missing clean shutdown")
    start = lines.index("seconds responses inspected rss_KiB anonymous_KiB threads descriptors") + 1
    seconds, responses = 0, 0
    samples = lines[start:-6]
    require(len(samples) == 240, "Expected 240 process samples")
    for line in samples:
        elapsed, count, inspected, rss, anon, threads, files = line.split()
        require(0 < float(elapsed) - seconds < 45, f"Check the sampling interval at {elapsed} s")
        require(responses < int(count) == int(inspected), f"Check the response and firewall counts at {elapsed} s")
        require(0 < int(anon) <= int(rss) and min(int(threads), int(files)) > 0, f"Invalid process sample at {elapsed} s")
        seconds, responses = float(elapsed), int(count)
    require(7200 <= seconds < 7260, "The log must cover the reported two hours")
    latency = []
    for name, line in zip(("p50_us", "p95_us", "p99_us", "max_us"), lines[-6:-2]):
        key, value = line.split()
        require(key == name, f"Expected {name} in the endurance log")
        latency.append(int(value.removeprefix(">=")))
    require(0 < latency[0] and sorted(latency) == latency, "Inconsistent response times")
    require(lines[-2] == f"verified {responses}", "The client and server totals differ")
    return responses


def check():
    log = (HERE.parent / "results/reliability.txt").read_text()
    hashes = {name: value for value, name in re.findall(r"^([0-9a-f]{64})  (\S+)$", log, re.M)}
    for name in ("verify.rs", "endurance.py", "recovery.py", "upgrades.py"):
        require(hashes[name] == hashlib.sha256((HERE / name).read_bytes()).hexdigest(), f"Source hash mismatch for {name}")
    require(hashes["baseline"] != hashes["candidate"], "Expected two different server builds")
    recovery = check_recovery(log)
    changes = check_upgrades(log, hashes)
    total = check_endurance(log, hashes)

    readme = (ROOT / "README.md").read_text()
    claim = readme.partition("**Battle-tested under controlled load.**")[2].split("\n\n", 1)[0]
    claim = " ".join(claim.replace("**", "").split())
    require(total == 1_000_000_000, "The full test requires one billion responses")
    require("All 1 billion responses passed verification" in claim, "Check the README response count")
    require("firewall enabled and no client retries" in claim, "Check the README test conditions")
    require("docs/security-testing.md#reliability-under-load" in claim, "Link the README claim to the reliability tests")

    docs = (ROOT / "docs/security-testing.md").read_text().partition("## Reliability under load")[2].split("\n## ", 1)[0]
    for key, number in (
        ("responses", total),
        ("requests across", recovery["verified"]),
        ("failure and recovery cycles", recovery["cycles"]),
        ("upgrades", changes["upgrades"]),
        ("rollbacks", changes["rollbacks"]),
        ("responses passed", changes["checked"]),
        ("checks at the transitions", changes["probes"]),
    ):
        require(re.search(rf"(?<![\d,]){number:,} {key}\b", docs), f"Expected {number:,} {key} in docs/security-testing.md")
    for build in ("baseline", "candidate"):
        commit = re.findall(rf"^([0-9a-f]{{40}})  {build}$", log, re.M)
        require(len(commit) == 1 and f"`{commit[0][:7]}`" in docs, f"Check the {build} revision in docs/security-testing.md")
    print(
        f"Verified counts in the run log and documentation for {total:,} requests, {changes['upgrades']:,} pairs and "
        f"{recovery['cycles']:,} recovery cycles."
    )


if __name__ == "__main__":
    try:
        check()
    except (IndexError, KeyError, OSError, TypeError, ValueError) as error:
        raise SystemExit(f"Check the reliability evidence. {error}") from error
