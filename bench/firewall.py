#!/usr/bin/env python3
"""Every server with a firewall, jetgate too: the same OWASP rules, on two cores each, or on BENCH_CORES.

usage: bench/firewall.py JETGATE [NAME...]
JETGATE is the binary to test. NAME limits the test to some of the other servers. It takes about four minutes and needs
root, wrk and curl. IMAGES is the folder that images.sh and firewalls.sh made. The loads are the first two of bench/proxy.py,
which runs the servers without a firewall, so the difference is what the firewall costs.
"""
import functools
import sys

from common import (
    ATTACKS,
    CORES,
    FEW,
    MANY,
    ROUNDS,
    SAME,
    SECONDS,
    application,
    content,
    different,
    in_turn,
    isolate,
    ours,
    parts,
    rules,
    running,
    setup,
    stops_attacks,
    wrk,
)
from servers import FEWER, FIREWALLS, WARM, competitors, program

APPLICATION, FIRST, OURS = 38080, 38081, 38180


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    isolate()
    jetgate, *chosen = sys.argv[1:]
    server, backend, load_cores = parts()
    www = content({"1k": 1024})
    setups = {base: rules(base) for base in {base for *_, base, _ in FIREWALLS.values()}}
    names, commands = {}, {}
    for port, name in enumerate(competitors(chosen, FIREWALLS), FIRST):
        image, path, configure, _, base, module = FIREWALLS[name]
        if command := program(image, path):
            what = setup(name, port, APPLICATION, www, CORES, rules=setups[base], module=module)
            names[port], commands[port] = name, (server, configure(command, what))
    names[OURS] = "jetgate"
    commands[OURS] = (server, ours(jetgate, OURS, APPLICATION, workers=CORES, rules=setups["modsecurity"]))
    commands[APPLICATION] = (backend, application(APPLICATION, www, len(backend)))
    loads = {"every request different": different(), "same request": SAME}

    with running(commands, names) as pids:
        for port, name in names.items():
            stops_attacks(name, port)
        print(f"all {len(names)} servers answered 403 to the {len(ATTACKS)} attacks")
        few = {port: name for port, name in names.items() if name == FEWER}
        for group, connections, warm in ((names.items() - few.items(), MANY, 0), (few.items(), FEW, WARM)):
            for title, more in loads.items() if group else ():
                load = functools.partial(wrk, load_cores, connections=connections, more=more, path="/1k")
                # With a firewall some servers need a third of a second for a request, so one second says little about them.
                in_turn(title, dict(sorted(group)), pids, load, ROUNDS or 2, SECONDS or 4, server, warm)


main()
