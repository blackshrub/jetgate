#!/usr/bin/env python3
"""Every server without a firewall, jetgate too: forwarding requests to an application, on two cores each, or on BENCH_CORES.

usage: bench/proxy.py JETGATE [NAME...]
JETGATE is the binary to test. NAME limits the test to some of the other servers. It takes about six minutes and needs root,
wrk and curl. IMAGES is the folder that images.sh made, and sources.sh builds the rest. bench/firewall.py does the same with a
firewall in every server, and its two loads are the first two here.
"""
import functools
import sys

from common import CORES, FEW, MANY, ROUNDS, SAME, SECONDS, application, content, different, in_turn, isolate, ours, parts, running, setup, wrk
from servers import SERVERS, competitors, program

APPLICATION, FIRST, OURS = 38080, 38081, 38180


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    isolate()
    jetgate, *chosen = sys.argv[1:]
    server, backend, load_cores = parts()
    www = content({"1k": 1024, "64k": 65536})
    # Connections, the options for wrk, the path and its size.
    loads = {
        "every request different": (MANY, different(), "/1k", 1024),
        "same request": (MANY, SAME, "/1k", 1024),
        f"same request, {FEW} connections": (FEW, SAME, "/1k", 1024),
        "same request, 64 KB answer": (MANY, SAME, "/64k", 65536),
    }
    names, commands = {}, {}
    for port, name in enumerate(competitors(chosen, SERVERS), FIRST):
        image, path, configure, _ = SERVERS[name]
        if command := program(image, path):
            names[port], commands[port] = name, (server, configure(command, setup(name, port, APPLICATION, www, CORES)))
    names[OURS], commands[OURS] = "jetgate", (server, ours(jetgate, OURS, APPLICATION, workers=CORES))
    commands[APPLICATION] = (backend, application(APPLICATION, www, len(backend)))
    with running(commands, names) as pids:
        for title, (connections, more, path, size) in loads.items():
            load = functools.partial(wrk, load_cores, connections=connections, more=more, path=path, size=size)
            # With few connections one interruption by other work on the machine decides the 99%, so they get more rounds.
            in_turn(title, names, pids, load, ROUNDS or (6 if connections == FEW else 3), SECONDS or 1, server)


main()
