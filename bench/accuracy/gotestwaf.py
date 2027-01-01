#!/usr/bin/env python3
"""The test of GoTestWAF, by Wallarm, for the firewalls of compose.yaml.

usage: bench/accuracy/gotestwaf.py [--folder FOLDER] NAME...

The tool is unchanged and brings its own attacks and ordinary requests. FOLDER (./accuracy) gets its report in NAME/gotestwaf.json. The score
is the tool's own. In this version, half of it comes from 14 attacks on interfaces of programs, a quarter from the other 661 attacks and a
quarter from 141 ordinary requests.
"""

import argparse
import json
import subprocess
from pathlib import Path

from run import READY, compose, docker

TOOL = "wallarm/gotestwaf@sha256:ff7184da90029a98c87bfdbadcee544c979b999593175d17b2d38f642ee29977"


def test(name, setup, folder):
    labels = setup["services"][name]["labels"]
    compose("exec", "-T", "application", "python3", "-c", READY, labels["accuracy.url"])
    results = (folder / name).resolve()
    results.mkdir(parents=True, exist_ok=True)
    words = ["--url", labels["accuracy.url"], "--wafName", labels["accuracy.name"], "--sendDelay", 0, "--randomDelay", 1]
    words += ["--noEmailReport", "--reportFormat", "json", "--reportPath", "/results", "--reportName", "gotestwaf", "--skipWAFIdentification"]
    network = setup["networks"]["default"]["name"]
    with (results / "gotestwaf.log").open("w") as log:
        docker("run", "--rm", "--user", "0", "--network", network, "--volume", f"{results}:/results", TOOL, *words, stdout=log, stderr=log)
    report = json.loads((results / "gotestwaf.json").read_text())
    parts = report["summary"]
    blocked, passed = parts["true_positive_tests"]["score"], parts["true_negative_tests"]["score"]
    print(f"{labels['accuracy.name']}: score {report['score']}, attacks blocked {blocked}%, ordinary requests passed {passed}%", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--folder", type=Path, default=Path("accuracy"))
    parser.add_argument("names", nargs="+", metavar="NAME")
    options = parser.parse_args()
    profiles = [word for name in options.names for word in ("--profile", name)]
    setup = json.loads(compose("--profile", "*", "config", "--format", "json", stdout=subprocess.PIPE).stdout)
    try:
        compose(*profiles, "up", "--detach", "--wait", "--quiet-pull")
        for name in options.names:
            test(name, setup, options.folder)
    finally:
        compose(*profiles, "down", "--volumes")


if __name__ == "__main__":
    main()
