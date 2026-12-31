#!/usr/bin/env python3
"""Every server with 1 up to 10,240 connections, on two cores each, or on BENCH_CORES. With --firewall, the same OWASP rules in each.

usage: bench/connections.py [--firewall] JETGATE [NAME...]
JETGATE is the binary to test. NAME limits the test to some of the other servers. It needs root, wrk and curl. IMAGES is the folder
that images.sh and firewalls.sh made. Each server starts afresh and runs alone, from one connection upwards, so its memory shows
what these connections need. BENCH_SAMPLES gets one line for each number of connections. Run it several times and take the median.
Up to 256 connections a server has the limits of bench/proxy.py. For more it starts again, with room for all of them.
BENCH_ROOM=N sets that room, to find the better limits for a server. A sample takes five seconds, or BENCH_SECONDS.
With 1,024 connections or more it takes one second longer, and the same load runs for three seconds before it, until all of them are open.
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
    content,
    different,
    isolate,
    ours,
    parts,
    rules,
    running,
    save_samples,
    setup,
    tried,
    wrk,
)
from servers import FEWER, FIREWALLS, SERVERS, WARM, competitors, program

APPLICATION, PORT = 38080, 38081
STEPS = {0: (1, 4, 16, 64, 256), 10240: (1024, 4096, 10240)}
#: The firewall of Traefik needs about 300 MB for every request that runs at the same time.
MOST = {FEWER: 64}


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

    for name in [*competitors(chosen, field), "jetgate"]:
        for room, steps in STEPS.items():
            # On two cores Apache closed connections when it had exactly as many threads as there were.
            room = int(os.getenv("BENCH_ROOM", room)) or 512 * (name == "Apache")
            if not (start := command(name, room)):
                continue
            most = MOST.get(name, max(steps)) if guarded else max(steps)
            commands = {
                APPLICATION: behind,
                PORT: (server, start),
            }
            try:
                with running(commands, {PORT: name}) as pids:
                    for connections in (n for n in steps if n <= most):
                        title = f"{connections} connections"
                        # How fast a server takes thousands of new connections is not what this test compares.
                        opening = 3 * (connections >= 1024)
                        load = functools.partial(wrk, load_cores, connections=connections, more=more, path="/1k", opening=opening)
                        tried(title, name, PORT, pids, load, (SECONDS or 5) + (connections >= 1024), server, WARM * (guarded and name == FEWER))
            except SystemExit as reason:
                print(f"{name} fails: {reason}", flush=True)
                save_samples([{"case": f"up to {max(steps)} connections", "failed": name, "reason": str(reason)}])


main()
