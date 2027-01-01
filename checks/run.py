#!/usr/bin/env python3
"""run.py OPENGREP: looks for what may not be written in jetgate without a look at it, with the rules beside this file.

OPENGREP is the program, https://github.com/opengrep/opengrep. First the rules have to find every marked line in examples/ and no other. Then
they read crates/. Exit code 1 if they find a place that is not in read.txt, or if a file was not read to its end."""
import json
import subprocess
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
root = here.parent
RULES = ("header-line-by-hand", "memory-for-a-foreign-number", "file-opened-for-a-request")


def found(program, folder):
    command = [program, "scan", "--disable-version-check", "--no-git-ignore", "--taint-intrafile", "--timeout", "60", "--json"]
    run = subprocess.run([*command, "--config", here / "rules.yaml", folder], cwd=root, capture_output=True, text=True)
    if not run.stdout:
        sys.exit(f"{program} has said nothing:\n{run.stderr}")
    said = json.loads(run.stdout)
    lines = {}
    places = []
    for one in said["results"]:
        path = (root / one["path"]).resolve()
        if path not in lines:
            lines[path] = path.read_text().splitlines()
        row = one["start"]["line"]
        places.append((one["check_id"].split(".")[-1], str(path.relative_to(root)), row, lines[path][row - 1].strip()))
    return places, said["errors"]


if len(sys.argv) != 2:
    sys.exit(__doc__)
program = sys.argv[1]
failed = False

places, errors = found(program, "checks/examples")
wanted = set()
for path in (here / "examples").glob("*.rs"):
    for row, line in enumerate(path.read_text().splitlines(), 1):
        rule = line.rpartition("// ")[2]
        if rule in RULES:
            wanted.add((rule, str(path.relative_to(root)), row))
have = {place[:3] for place in places}
if errors or have != wanted:
    sys.exit(f"The rules do not fit the examples.\nMissed: {sorted(wanted - have)}\nToo many: {sorted(have - wanted)}\nErrors: {errors}")

known = {}
for line in (here / "read.txt").read_text().splitlines():
    if line and not line.startswith("#"):
        place, _, reason = line.partition(" ## ")
        rule, file, text = place.split(" ", 2)
        known[(rule, file, text)] = reason
places, errors = found(program, "crates")
for rule, file, row, text in places:
    if known.pop((rule, file, text), None) is None:
        failed = True
        print(f"{file}:{row}: {text}\n  {rule}. If it is right as it is, add it to checks/read.txt with the reason.")
for rule, file, text in known:
    failed = True
    print(f"{file}: {text}\n  is in checks/read.txt, and {rule} does not find it any more. Take it out.")
for error in errors:
    failed = True
    print(f"Not read to its end: {str(error.get('message'))[:200]}")
print(f"{len(places)} places, " + ("not all of them read" if failed else "all of them read"))
sys.exit(failed)
