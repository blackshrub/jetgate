#!/usr/bin/env python3
"""Every server with 1 up to 10,240 connections, on two cores each, or on BENCH_CORES. With --firewall, the same OWASP rules in each.

usage: bench/connections.py [--firewall] JETGATE [NAME...]
JETGATE is the binary to test. NAME limits the test to some of the other servers. It needs root, wrk and curl. IMAGES is the folder
that images.sh and firewalls.sh made. Each server starts afresh and runs alone, from one connection upwards, so its memory shows
what these connections need. BENCH_SAMPLES gets one line for each number of connections. Run it several times and take the median.
Up to 256 connections a server has the limits of bench/proxy.py. For more it starts again, with room for all of them.
BENCH_ROOM=N sets that room, to find the better limits for a server. A sample takes five seconds, or BENCH_SECONDS.
"""

import functools
import os
import shutil
import sys

from common import (
    CORES,
    FOLDER,
    SAME,
    SECONDS,
    application,
    compare,
    content,
    different,
    isolate,
    ours,
    parts,
    rules,
    running,
    save_samples,
    setup,
    wrk,
)
from servers import FIREWALLS, SERVERS, program

APPLICATION, PORT = 38080, 38081
STEPS = {0: (1, 4, 16, 64, 256), 10240: (1024, 4096, 10240)}
#: The firewall of Traefik needs about 150 MB for every request that runs at the same time.
MOST = {"Traefik": 64}


def main():
    guarded = "--firewall" in sys.argv
    names = [name for name in sys.argv[1:] if name != "--firewall"]
    if not names:
        sys.exit(__doc__)
    isolate()
    jetgate, *chosen = names
    server, backend, load_cores = parts()
    www = content({"1k": 1024})
    field = FIREWALLS if guarded else SERVERS
    setups = {base: rules(base) for base in {base for *_, base, _ in FIREWALLS.values()}} if guarded else {}
    more = different() if guarded else SAME

    behind = (backend, application(APPLICATION, www, len(backend)))

    def command(name, room):
        # What it wrote when it ran before.
        shutil.rmtree(FOLDER / name, ignore_errors=True)
        if name == "jetgate":
            return ours(
                jetgate,
                PORT,
                APPLICATION,
                workers=CORES,
                rules=setups.get("modsecurity"),
            )
        image, path, configure, _, *firewall = field[name]
        base, module = firewall or (None, "")
        if found := program(image, path):
            what = setup(
                name,
                PORT,
                APPLICATION,
                www,
                CORES,
                rules=setups.get(base),
                module=module,
                connections=room,
            )
            return configure(found, what)
        return None

    for name in [*(chosen or field), "jetgate"]:
        for room, steps in STEPS.items():
            room = int(os.getenv("BENCH_ROOM", room))
            if not (start := command(name, room)):
                continue
            most = MOST.get(name, max(steps)) if guarded else max(steps)
            commands = {
                APPLICATION: behind,
                PORT: (server, start),
            }
            with running(commands, {PORT: name}) as pids:
                for connections in (n for n in steps if n <= most):
                    title = f"{connections} connections"
                    load = functools.partial(
                        wrk,
                        load_cores,
                        seconds=SECONDS or 5,
                        connections=connections,
                        more=more,
                        path="/1k",
                    )
                    try:
                        compare(title, {PORT: name}, pids, load, rounds=1, cores=server)
                    except SystemExit as reason:
                        print(f"{name} fails with {title}: {reason}", flush=True)
                        save_samples([{"case": title, "failed": name, "reason": str(reason)}])


main()
