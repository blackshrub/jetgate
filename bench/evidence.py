"""Every comparison of the field in one form: which load, on how many cores, all servers, every pass.

publish.py writes it for the website, and the map of all comparisons in the README is drawn from it. A comparison is one load on one number
of cores in one measure: jetgate against the best of all others. Losses stand in it like everything else.
"""

import csv
import re
from collections import defaultdict
from statistics import median

from common import guarded
from servers import CACHES, FIREWALLS, QUIC, SERVERS

OURS = "jetgate"
#: Why a server has no result with a firewall.
WITHOUT_ONE = {"H2O": "no free firewall found", "lighttpd": "no free firewall found", "Varnish": "firewall not tested", "Pingora": "a library"}
#: Short name, name in the samples, words, unit, and whether more is better.
MEASURES = (
    ("rate", "requests_s", "Requests per second", "", True), ("p99", "p99_ms", "99% of responses within", "ms", False),
    ("p999", "p999_ms", "99.9% of responses within", "ms", False), ("cpu", "cpu_us", "Processor time per request", "µs", False),
    ("memory", "pss_mb", "Memory", "MiB", False),
)
CONNECTIONS = (1, 4, 16, 64, 256, 1024, 4096, 10240)


def crowd(field):
    return tuple((field, f"{n} connections", f"{n:,} connection{'s' * (n > 1)}") for n in CONNECTIONS)


#: Every load in the order in which people ask: the firewall first. Name of the group, what it is, and its loads: workload, case, words.
#: FEW in a case stands for four connections for each core.
GROUPS = (
    ("Firewall on", "OWASP Core Rule Set, reverse proxy", (("with", "every request different", "Every request different"), ("with", "same request", "Same request"))),
    ("Firewall on, by connections", "Every request different", crowd("guardedcurve")),
    ("Firewall on, HTTPS", "OWASP Core Rule Set, every request different", (
        ("guardedhttps", "HTTPS, 1 KB", "1 KB"), ("guardedhttps", "HTTPS, 1 KB, FEW", "1 KB, few connections"), ("guardedhttps", "HTTPS, 64 KB", "64 KB"),
        ("guardedhandshakes", "HTTPS, a new connection each time", "New connections"),
    )),
    ("Reverse proxy", "Firewall off", (
        ("without", "every request different", "Every request different"), ("without", "same request", "Same request"), ("without", "same request, FEW", "Few connections"),
        ("without", "same request, 64 KB answer", "64 KB responses"),
    )),
    ("Reverse proxy, by connections", "Firewall off, same request", crowd("curve")),
    ("Files", "From the disk of the server", (("files", "file, 1 KB", "1 KB"), ("files", "file, 1 KB, FEW", "1 KB, few connections"), ("files", "file, 64 KB", "64 KB"))),
    ("Cache", "Answered without the application", (
        ("cache", "from the cache, 1 KB", "1 KB"), ("cache", "from the cache, 1 KB, FEW", "1 KB, few connections"), ("cache", "from the cache, 1,000 pages", "1,000 pages"),
        ("cache", "from the cache, 64 KB", "64 KB"),
    )),
    ("HTTPS", "TLS 1.3", (
        ("https", "HTTPS, 1 KB", "1 KB"), ("https", "HTTPS, 1 KB, FEW", "1 KB, few connections"), ("https", "HTTPS, 64 KB", "64 KB"),
        ("handshakes", "HTTPS, a new connection each time", "New connections"),
    )),
    ("HTTP/2", "10 streams per connection", (("http2", "HTTP/2, 1 KB", "1 KB"), ("http2", "HTTP/2, 1 KB, FEW", "1 KB, few connections"))),
    ("HTTP/3", "10 streams per connection", (("http3", "HTTP/3, 1 KB", "1 KB"), ("http3", "HTTP/3, 1 KB, FEW", "1 KB, few connections"))),
    ("Steady load", "The same number of requests for all", (
        ("steady", "steady, 10,000 requests/s for each core", "10,000 a second per core"), ("steady", "steady, 30,000 requests/s for each core", "30,000 a second per core"),
    )),
)


def cases_for(field, cores):
    """The exact load names used by both the tables and the charts."""
    return {case.replace("FEW", f"{4 * cores} connections")
            for _, _, loads in GROUPS for test, case, _ in loads if test == field}


def compared(field, measure):
    """The clock of a new connection starts after its handshake, and a steady load sets the rate itself."""
    return not (field.endswith("handshakes") and measure in ("p99", "p999")) and (field, measure) != ("steady", "rate")


def held(row, measure):
    """Memory counts only for a server that has answered on as many connections as there are. One that answers 274 requests of 10,240
    connections has not taken the others yet, so it needs no memory for them."""
    return measure != "memory" or row["requests"] >= row["connections"]


def verdict(cell, measure):
    """(best other server, times by which jetgate leads it, "ahead", "level" or "behind"), or None without a comparison.

    Level: the passes of both overlap, or with fewer than three passes the difference is below 3%.
    """
    at, more = next((i, one[4]) for i, one in enumerate(MEASURES) if one[0] == measure)
    passes = {name: rows[at] for name, rows in cell["servers"].items() if rows[at]}
    own = passes.pop(OURS, None)
    if not own or not passes:
        return None
    best = (max if more else min)(passes, key=lambda name: middle(passes[name], measure))
    mine, its = middle(own, measure), middle(passes[best], measure)
    times = mine / its if more else its / mine
    if min(len(own), len(passes[best])) >= 3:
        near = min(own) <= max(passes[best]) and min(passes[best]) <= max(own)
    else:
        near = abs(times - 1) < 0.03
    return best, times, "level" if near else "ahead" if times > 1 else "behind"


def middle(values, measure):
    """One result out of all passes: the median, and the highest memory."""
    return max(values) if measure == "memory" else median(values)


def not_there(field):
    """Every server that cannot do what this load asks for, and why."""
    if guarded(field):
        return {name: WITHOUT_ONE[name] for name in SERVERS if name not in FIREWALLS}
    able, why = {"files": ({name for name, one in SERVERS.items() if one[3]}, "serves no files"), "cache": (CACHES, "no cache of its own"), "http3": (QUIC, "no HTTP/3")}.get(field, (SERVERS, ""))
    return {name: why for name in SERVERS if name not in able}


def short(value):
    """Five digits are more than a measurement knows."""
    return float(f"{value:.5g}") if value < 10000 else round(value)


def series(field, rows):
    values = [
        [short(row[key]) for row in rows] if compared(field, one) and all(key in row and held(row, one) for row in rows) else []
        for one, key, *_ in MEASURES
    ]
    values.append([round(100 * min(row["busy"] for row in rows)), round(100 * max(max(row["application_busy"], row["wrk_busy"]) for row in rows))])
    return values


def evidence(measured):
    """{"sizes", "groups"} out of what report.py has checked. `measured` is {(cores, workload): (samples, servers without an answer)}."""
    sizes = sorted({cores for cores, _ in measured})
    groups = []
    for title, words, loads in GROUPS:
        found = []
        for field, case, name in loads:
            cells = {}
            for cores in sizes:
                samples, silent = measured.get((cores, field), ({}, {}))
                real = case.replace("FEW", f"{4 * cores} connections")
                servers = {}
                for (which, server), rows in samples.items():
                    if which == real:
                        servers[server] = series(field, rows)
                if servers:
                    counts = {row["connections"] for (which, _), rows in samples.items() if which == real for row in rows}
                    cell = {"connections": max(counts), "servers": servers, "silent": sorted(server for which, server in silent if which == real and server not in servers)}
                    # No engine sample may be picked as a rival, even if it ranks second.
                    own = samples[real, OURS]
                    if "engine" in own[0]:
                        cell["engine"] = series(field, [row["engine"] for row in own])
                    cells[cores] = cell | {"said": {measure: [best, float(f"{times:.4g}"), how] for measure, *_ in MEASURES for best, times, how in [verdict(cell, measure) or ("", 0, "")] if best}}
            if cells:
                found.append({"id": re.sub(r"[^a-z0-9]+", "-", f"{field} {case}".lower()).strip("-"), "title": name, "field": field, "case": case, "guarded": guarded(field), "absent": not_there(field), "cells": cells})
        if found:
            groups.append({"title": title, "words": words, "loads": found})
    return {"sizes": sizes, "groups": groups}


def verdicts(all_of_it):
    """Every comparison: (group, load, cores, measure, what verdict() says)."""
    for group in all_of_it["groups"]:
        for load in group["loads"]:
            for cores, cell in load["cells"].items():
                for measure, *_ in MEASURES:
                    if said := verdict(cell, measure):
                        yield group, load, cores, measure, said


def tally(all_of_it, firewall=None):
    """How many comparisons jetgate leads, how many are level and how many another server leads."""
    counts = defaultdict(int)
    for _, load, _, _, (_, _, how) in verdicts(all_of_it):
        if firewall in (None, load["guarded"]):
            counts[how] += 1
    return counts["ahead"], counts["level"], counts["behind"]


def every_sample(measured, out):
    """All samples as one table, a line for each server, load and pass."""
    keys = ("requests_s", "p50_ms", "p90_ms", "p99_ms", "p999_ms", "cpu_us", "pss_mb", "requests", "connections", "streams", "threads", "busy", "application_busy", "wrk_busy", "mhz", "others", "warm_s", "warm_requests")
    lines = csv.writer(out, lineterminator="\n")
    lines.writerow(["cores", "firewall", "workload", "load", "server", "pass", *keys])
    for (cores, field), (samples, _) in sorted(measured.items()):
        for (case, server), rows in sorted(samples.items()):
            for row in rows:
                rows_to_write = [("jetgate (OWASP)", row), ("jetgate (own engine)", row["engine"])] if "engine" in row else [(server, row)]
                for name, sample in rows_to_write:
                    lines.writerow([cores, "on" if guarded(field) else "off", field, case, name, sample["pass"], *(sample.get(key, "") for key in keys)])


def shown(value, measure):
    """A value with its unit and enough digits to see a difference: 526,476, 0.151 ms, 61.4 µs."""
    unit = next(one[3] for one in MEASURES if one[0] == measure)
    return f"{value:.3g} {unit}" if value < 100 and unit else f"{value:,.0f} {unit}".rstrip()


def lost(all_of_it):
    """Every comparison in which another server leads: load, measure, both values, how far jetgate is behind, and the server."""
    found = []
    for group, load, cores, measure, (best, times, how) in verdicts(all_of_it):
        if how == "behind":
            servers, at = load["cells"][cores]["servers"], [one[0] for one in MEASURES].index(measure)
            words = next(one[2] for one in MEASURES if one[0] == measure)
            found.append((times, [f"{group['title']}, {load['title']}, {cores} cores", words, *(shown(middle(servers[name][at], measure), measure) for name in (OURS, best)), f"{OURS if measure == 'rate' else best} {100 * (1 - times):.1f}% {'fewer' if measure == 'rate' else 'less'}", best]))
    return [row for _, row in sorted(found, key=lambda pair: pair[0])]
