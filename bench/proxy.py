#!/usr/bin/env python3
"""Every server without a firewall, jetgate too: forwarding requests to an application, on two cores each.

usage: bench/proxy.py JETGATE [NAME...]
JETGATE is the binary to test. NAME limits the test to some of the other servers. It takes about six minutes and needs root,
wrk and curl. IMAGES is the folder that images.sh made, and sources.sh builds the rest. bench/firewall.py does the same with a
firewall in every server, and its two loads are the first two here.
"""
import functools
import sys

from common import SAME, application, compare, content, different, isolate, ours, quiet_cores, running, setup, wrk
from servers import SERVERS, program

APPLICATION, FIRST, OURS = 38080, 38081, 38180


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    isolate()
    jetgate, *chosen = sys.argv[1:]
    cores = quiet_cores(18)
    www = content({"1k": 1024, "64k": 65536})
    # Connections, the options for wrk, the path and its size.
    loads = {
        "every request different": (64, different(), "/1k", 1024),
        "same request": (64, SAME, "/1k", 1024),
        "same request, 8 connections": (8, SAME, "/1k", 1024),
        "same request, 64 KB answer": (64, SAME, "/64k", 65536),
    }
    names, commands = {}, {}
    for port, name in enumerate(chosen or SERVERS, FIRST):
        image, path, configure, _ = SERVERS[name]
        if command := program(image, path):
            names[port], commands[port] = name, (cores[:2], configure(command, setup(name, port, APPLICATION, www, 2)))
    names[OURS], commands[OURS] = "jetgate", (cores[:2], ours(jetgate, OURS, APPLICATION, workers=2))
    commands[APPLICATION] = (cores[2:10], application(APPLICATION, www, 8))
    with running(commands, names) as pids:
        for title, (connections, more, path, size) in loads.items():
            load = functools.partial(wrk, cores[10:], seconds=1, connections=connections, more=more, path=path, size=size)
            # With few connections one interruption by other work on the machine decides the 99%, so they get more rounds.
            compare(title, names, pids, load, rounds=6 if connections == 8 else 3)


main()
