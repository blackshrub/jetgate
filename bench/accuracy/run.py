#!/usr/bin/env python3
"""How many attacks a firewall blocks and how many ordinary requests it refuses, with the public data and the tool of the WAF Comparison Project.

usage: bench/accuracy/run.py [--folder FOLDER] [--workers N] [--at-once N] [--fast] [NAME...]

NAME is a firewall of compose.yaml, or "all". Without a NAME, jetgate is tested with its own engine and with the OWASP rules. This needs
Docker with Compose, 40 GB of disk and 4 GB of memory for each firewall that is tested at once. FOLDER (./accuracy) keeps the data and the
results. The tool sends all 1,114,166 requests to each firewall over the network, --workers of them at the same time. --fast sends 15% of
them, for a trial. JETGATE_IMAGE tests another image of jetgate.
"""

import argparse
import gzip
import hashlib
import json
import re
import shutil
import subprocess
import sys
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
# The tool, unchanged, in the version of the published results.
COMMIT = "8ec8263eebba76816601f7c7052f8ffb83e31312"
SOURCE = f"https://github.com/openappsec/waf-comparison-project.git#{COMMIT}"
TOOL = f"waf-comparison-project:{COMMIT[:7]}"
DATA = "https://downloads.openappsec.io/waf-comparison-project/"
ARCHIVES = {
    "malicious.zip": "131314e5c13b07ec686e6b16b8010008063d977b5ff8eb552819c138c00b7b2b",
    "legitimate.zip": "58faee18c54229759287a574f6f8cb1e3b951fa135e403ea9a679d2b18efd778",
}
ATTACKS, ORDINARY, UNSEEN = "attacks", "ordinary requests", "ordinary requests of unseen sites"
# Run inside the network of the firewalls: waits until the firewall lets an ordinary request through and stops an attack.
READY = """
import sys, time, urllib.error, urllib.parse, urllib.request
def status(query):
    try:
        return urllib.request.urlopen(sys.argv[1] + "/?a=" + urllib.parse.quote(query), timeout=5).status
    except urllib.error.HTTPError as error:
        return error.code
    except OSError as error:
        return error
end = time.monotonic() + 300
while (found := (status("1"), status("<script>alert(1)</script>"))) != (200, 403):
    if time.monotonic() > end:
        sys.exit(f"An ordinary request got {found[0]} and an attack {found[1]}, expected 200 and 403.")
    time.sleep(1)
"""


def docker(*words, **options):
    return subprocess.run(["docker", *map(str, words)], check=True, text=True, **options)


def compose(*words, **options):
    return docker("compose", "--file", HERE / "compose.yaml", *words, **options)


def fetch(folder):
    """The public data. Another file than that of the published results would give results that cannot be compared."""
    folder.mkdir(parents=True, exist_ok=True)
    sets = folder / "datasets"
    for name, wanted in ARCHIVES.items():
        archive = folder / name
        if not archive.exists():
            print(f"Fetching {DATA}{name}", flush=True)
            part = folder / f"{name}.part"
            urllib.request.urlretrieve(DATA + name, part)
            part.rename(archive)
        with archive.open("rb") as file:
            found = hashlib.file_digest(file, "sha256").hexdigest()
        if found != wanted:
            sys.exit(f"{archive} has the SHA-256 {found}, but the published results were made with {wanted}. Delete it to fetch it again.")
        unpacked = sets / name.removesuffix(".zip").capitalize()
        if not unpacked.exists():
            new = folder / "new"
            shutil.rmtree(new, ignore_errors=True)
            with zipfile.ZipFile(archive) as content:
                content.extractall(new)
            sets.mkdir(exist_ok=True)
            (new / unpacked.name).rename(unpacked)
    return sets


def is_unseen(site):
    """Whether this site of the dataset was not used for the development of jetgate's engine. A hash of its name decided that before the work
    began. The endings are cut off because several people have recorded the same site."""
    name = re.sub(r"^browsing_\d+_", "", site.lower())
    name = re.sub(r"(?:[-_ ]*\(?\d+\)?|_(?:al|az|hl|mu|ni|searching|shopping|home|photos|h2))+$", "", name)
    return hashlib.sha256(re.sub(r"[^a-z0-9]", "", name).encode()).digest()[0] & 1 == 1


def count(files):
    """The numbers of requests of each kind: all, those without an answer, those that were blocked, and those that got another error. The tool says
    what is blocked: an answer with the status 403. The application answers everything with 200, so it never saw a request with another error."""
    counts = {kind: {"requests": 0, "unanswered": 0, "blocked": 0, "errors": 0} for kind in (ATTACKS, ORDINARY, UNSEEN)}
    for file in files:
        kinds = [ATTACKS] if file["set"] == "Malicious" else [ORDINARY, UNSEEN] if is_unseen(file["file"]) else [ORDINARY]
        for kind in kinds:
            counts[kind]["requests"] += file["requests"]
            counts[kind]["unanswered"] += sum(status == 0 for _, status, _ in file["others"])
            counts[kind]["blocked"] += sum(is_blocked for *_, is_blocked in file["others"])
            counts[kind]["errors"] += sum(status not in (0, 200) and not is_blocked for _, status, is_blocked in file["others"])
    return counts


def rate(counts):
    """The share of blocked requests in percent. Like the tool, it leaves out the requests that got no answer."""
    answered = counts["requests"] - counts["unanswered"]
    return 100 * counts["blocked"] / answered if answered else 0


def test(name, service, network, folder, sets, options):
    """Has the tool send everything to one firewall and keeps the status of every request."""
    results = folder / name
    docker("run", "--rm", "--volume", f"{folder}:/results", "--entrypoint", "rm", TOOL, "-rf", f"/results/{name}")
    results.mkdir()
    label, url = service["labels"]["accuracy.name"], service["labels"]["accuracy.url"]
    compose("exec", "-T", "application", "python3", "-c", READY, url)
    volumes = ["--volume", f"{results}:/app/results", "--volume", f"{sets}:/app/results/datasets:ro"]
    begin = time.monotonic()
    with (results / "tool.log").open("w") as log:
        tool = ["--waf-name", label, "--waf-url", url, "--max-workers", options.workers, *["--fast"] * options.fast]
        docker("run", "--rm", "--init", "--network", network, *volumes, TOOL, *tool, stdout=log, stderr=log)
    export = ["--volume", f"{HERE / 'export.py'}:/export.py:ro", "--entrypoint", "python", TOOL, "/export.py"]
    lines = docker("run", "--rm", "--network", "none", *volumes, *export, stdout=subprocess.PIPE).stdout
    with gzip.GzipFile(results / "requests.jsonl.gz", "wb", mtime=0) as file:
        file.write(lines.encode())
    # The database holds every request with its cookies. The numbers are enough to find a request in the public data.
    docker("run", "--rm", *volumes, "--entrypoint", "rm", TOOL, "-rf", "results/db")
    summary = {
        "name": label,
        "image": service["image"],
        "digest": docker("inspect", "--format", "{{.Image}}", container(name), stdout=subprocess.PIPE).stdout.strip(),
        "tool": COMMIT,
        "data": ARCHIVES,
        "workers": options.workers,
        "is_fast": options.fast,
        "finished": f"{datetime.now(UTC):%Y-%m-%d %H:%M} UTC",
        "hours": round((time.monotonic() - begin) / 3600, 2),
        "counts": count(map(json.loads, lines.splitlines())),
    }
    (results / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def container(name):
    return compose("ps", "--quiet", name, stdout=subprocess.PIPE).stdout.strip()


def table(summaries):
    if any(summary["is_fast"] for summary in summaries):
        print("\nA trial with 15% of the requests. Its shares are not those of the whole data.")
    heads = ("attacks blocked", "ordinary requests refused", "unseen sites", "balanced", "other errors", "no answer")
    widths = (24, 28, 14, 11, 14, 11)
    print("\n" + " " * 42 + "".join(f"{head:>{width}}" for head, width in zip(heads, widths, strict=True)))
    for summary in summaries:
        attacks, ordinary, unseen = (summary["counts"][kind] for kind in (ATTACKS, ORDINARY, UNSEEN))
        cells = [
            *(f"{one['blocked']:,} = {rate(one):.3f}%" for one in (attacks, ordinary)),
            f"{rate(unseen):.3f}%",
            f"{(rate(attacks) + 100 - rate(ordinary)) / 2:.3f}%",
            *(f"{attacks[what] + ordinary[what]:,}" for what in ("errors", "unanswered")),
        ]
        print(f"{summary['name']:<42}" + "".join(f"{cell:>{width}}" for cell, width in zip(cells, widths, strict=True)))


def published():
    """The figures that the tool carries for firewalls that it has tested before."""
    code = "import json; print(open('report/waf_results_2025_2026.json').read())"
    figures = json.loads(docker("run", "--rm", "--entrypoint", "python", TOOL, "-c", code, stdout=subprocess.PIPE).stdout)
    print("\nPublished by the WAF Comparison Project, whose maker sells open-appsec / CloudGuard WAF:")
    for name, about in sorted(figures.items(), key=lambda item: -item[1]["Balanced Accuracy"]):
        blocked, passed = about["Security Quality (TPR)"], about["Detection Quality (TNR)"]
        print(f"{name:<68}{blocked:>8.3f}%{100 - passed:>9.3f}%{about['Balanced Accuracy']:>9.3f}%")


def is_repeated(name, summary):
    """Says whether the counts are those that stand in this repository."""
    ours = HERE / "results" / name / "summary.json"
    if summary["is_fast"] or not ours.exists():
        return True
    before = json.loads(ours.read_text())
    is_same = before["counts"] == summary["counts"]
    print(f"{summary['name']}: {'the same counts as' if is_same else 'OTHER counts than'} in {ours.relative_to(HERE.parent.parent)}")
    return is_same


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--folder", type=Path, default=Path("accuracy"))
    parser.add_argument("--workers", type=int, default=16)
    parser.add_argument("--at-once", type=int, default=2)
    parser.add_argument("--fast", action="store_true")
    parser.add_argument("names", nargs="*", metavar="NAME", default=["jetgate", "jetgate-owasp"])
    options = parser.parse_args()
    setup = json.loads(compose("--profile", "*", "config", "--format", "json", stdout=subprocess.PIPE).stdout)
    services, network = setup["services"], setup["networks"]["default"]["name"]
    firewalls = [name for name, service in services.items() if "accuracy.url" in service.get("labels", {})]
    names = firewalls if options.names == ["all"] else options.names
    if unknown := set(names) - set(firewalls):
        sys.exit(f"compose.yaml has no firewall with the name {', '.join(sorted(unknown))}. It has: {', '.join(firewalls)}.")
    folder = options.folder.resolve()
    sets = fetch(folder)
    docker("build", "--quiet", "--tag", TOOL, SOURCE, stdout=subprocess.DEVNULL)
    profiles = [word for name in names for word in ("--profile", name)]
    try:
        compose(*profiles, "up", "--detach", "--wait", "--quiet-pull")
        with ThreadPoolExecutor(options.at_once) as pool:
            summaries = list(pool.map(lambda name: test(name, services[name], network, folder, sets, options), names))
    finally:
        with (folder / "firewalls.log").open("w") as log:
            compose(*profiles, "logs", "--no-color", stdout=log)
        compose(*profiles, "down", "--volumes")
    table(summaries)
    published()
    print(f"\nThe result of every request is in {folder}/NAME/requests.jsonl.gz")
    sys.exit(not all([is_repeated(name, summary) for name, summary in zip(names, summaries, strict=True)]))


if __name__ == "__main__":
    main()
