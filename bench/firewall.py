#!/usr/bin/env python3
"""Every server with a firewall, jetgate too: the same OWASP rules, on two cores each.

usage: bench/firewall.py JETGATE [NAME...]
JETGATE is the binary to test. NAME limits the test to some of the other servers. It takes about four minutes and needs
root, wrk and curl. IMAGES is the folder that images.sh and firewalls.sh made. The loads are the first two of bench/proxy.py,
which runs the servers without a firewall, so the difference is what the firewall costs.
"""
import sys

from common import SAME, application, compare, content, different, isolate, memory, ours, quiet_cores, rules, running, setup, status, wrk
from servers import FIREWALLS, program

APPLICATION, FIRST, OURS = 38080, 38081, 38180
#: The plugin for Traefik needs a copy of the firewall for every request that runs at the same time, about 150 MB each. With 64
#: connections it took more than 12 GB, so it gets fewer. It drops the copies when it is idle, so it is tested on its own, after
#: 15 seconds of requests.
ALONE = {"Traefik": 8}
ATTACKS = [
    "/1k?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--%20-",
    "/1k?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E",
    "/1k?file=../../../../etc/passwd",
    "/1k?cmd=;cat%20/etc/passwd",
]


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    isolate()
    jetgate, *chosen = sys.argv[1:]
    cores = quiet_cores(18)
    www = content({"1k": 1024})
    setups = {base: rules(base) for base in {base for *_, base, _ in FIREWALLS.values()}}
    names, commands = {}, {}
    for port, name in enumerate(chosen or FIREWALLS, FIRST):
        image, path, configure, _, base, module = FIREWALLS[name]
        if command := program(image, path):
            what = setup(name, port, APPLICATION, www, 2, rules=setups[base], module=module)
            names[port], commands[port] = name, (cores[:2], configure(command, what))
    names[OURS] = "jetgate"
    commands[OURS] = (cores[:2], ours(jetgate, OURS, APPLICATION, workers=2, rules=[setups["modsecurity"]]))
    commands[APPLICATION] = (cores[2:10], application(APPLICATION, www, 8))
    loads = {"every request different": different(), "same request": SAME}

    with running(commands, names) as pids:
        for port, name in names.items():
            answers = [status(port, attack) for attack in ATTACKS]
            if answers != ["403"] * len(ATTACKS):
                sys.exit(f"{name} did not stop every attack: {' '.join(answers)}")
        print(f"all {len(names)} servers answered 403 to the {len(ATTACKS)} attacks")
        together = {port: name for port, name in names.items() if name not in ALONE}
        for group in [together, *({port: name} for port, name in names.items() if name in ALONE)]:
            for title, more in loads.items():
                # With a firewall some servers need a third of a second for a request, so one second says little about them.
                def load(port, seconds=4, more=more):
                    return wrk(cores[10:], port, seconds, ALONE.get(names[port], 64), more, "/1k")

                if group is not together:
                    load(*group, seconds=15)
                compare(title, group, pids, load, rounds=2)
        print("\nmemory after the test: " + ", ".join(f"{name} {memory(pids[port]):.1f} MB" for port, name in names.items()))


main()
