#!/usr/bin/env python3
"""Puts the results of the benchmarks into docs/numbers.md, both tables, into the chart of the README, and into the website.

usage: bench/report.py
It reads bench/results/without-*.txt, which bench/proxy.py printed, and with-*.txt from bench/firewall.py. Other work on the
machine can only make a round worse, so it takes the best round of every server.
"""
import json
import re
from html import escape
from pathlib import Path

from servers import FIREWALLS

HERE = Path(__file__).resolve().parent
DIFFERENT, SAME, FEW, LARGE = "every request different", "same request", "same request, 8 connections", "same request, 64 KB answer"
OURS = "jetgate"
#: Tested with 8 connections in the second benchmark, so it is compared with its speed at 8 connections in the first one.
FEWER = "Traefik"
#: Why a server has no number with a firewall.
WITHOUT_ONE = {"H2O": "no free firewall found", "lighttpd": "no free firewall found", "Varnish": "not tested", "Pingora": "a library"}
#: Background, text, quiet text, line, the bars of the others and the bar of jetgate. The drawing has a background of its own, so it
#: can be read on the light and on the dark pages of GitHub.
COLOURS = ("#ffffff", "#17191c", "#545b63", "#a9b1b9", "#a7afb8", "#ffc800")


def read(kind):
    """The best of all rounds: {load: {server: (requests per second, ms, µs)}}, and the most memory of each server in MB."""
    best, memory = {}, {}
    for path in sorted((HERE / "results").glob(f"{kind}-*.txt")):
        title = None
        for line in path.read_text().splitlines():
            if match := re.match(r"(\S.*?)\s{2,}requests/s", line):
                title = match[1]
            elif match := re.match(r"(\S.*?)\s{2,}([\d,]+)\s+([\d.]+) ms\s+([\d.]+) us(?:\s+([\d.]+) MB)?", line):
                new = (int(match[2].replace(",", "")), float(match[3]), float(match[4]))
                old = best.setdefault(title, {}).get(match[1], new)
                best[title][match[1]] = (max(new[0], old[0]), min(new[1], old[1]), min(new[2], old[2]))
                memory[match[1]] = max(float(match[5] or 0), memory.get(match[1], 0))
            elif line.startswith("memory"):
                # Results of 26 December 2026 and before have the memory in one line at the end.
                for name, amount in re.findall(r"(\w+) ([\d.]+) MB", line):
                    memory[name] = max(float(amount), memory.get(name, 0))
    return best, memory


def left(without, guarded, name):
    """The part of its speed that a server keeps with a firewall, from 0 to 1."""
    return guarded[DIFFERENT][name][0] / without[FEW if name == FEWER else DIFFERENT][name][0]


def share(part, name):
    return f"{100 * part:.1f}%{'*' if name == FEWER else ''}"


def table(head, rows):
    """A Markdown table. The first column is text, a column whose title starts with `:` too, the others are numbers."""
    lines = ["| " + " | ".join(h.lstrip(":") for h in head) + " |", "|" + "|".join(" --- " if not h or h[0] == ":" else " ---: " for h in head) + "|"]
    for name, *cells in rows:
        cells = [f"**{c}**" if name == OURS else c for c in (name, *cells)]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def tables(without, guarded, memory, more_memory):
    first, second = [], []
    for n in sorted(without[DIFFERENT], key=lambda n: -without[DIFFERENT][n][0]):
        rate, slowest, cost = without[DIFFERENT][n]
        others = [f"{without[load][n][0]:,}" for load in (SAME, FEW, LARGE)]
        first.append((n, f"{rate:,}", *others, f"{slowest:.1f}&nbsp;ms", f"{cost:.0f}&nbsp;µs", f"{memory[n]:.0f}&nbsp;MB"))
    for n in sorted(guarded[DIFFERENT], key=lambda n: -guarded[DIFFERENT][n][0]):
        rate, slowest, cost = guarded[DIFFERENT][n]
        firewall = FIREWALLS[n][3] if n in FIREWALLS else "built in"
        some = [f"{rate:,}", share(left(without, guarded, n), n), f"{guarded[SAME][n][0]:,}", f"{slowest:.0f}&nbsp;ms"]
        second.append((n, *some, f"{cost:,.0f}&nbsp;µs", f"{more_memory[n]:,.0f}&nbsp;MB", firewall))
    end = ["99% within", "Processor time", "Memory"]
    return (
        table(["", "Every request different", "Same request", "8 connections", "64 KB answer", *end], first),
        table(["", "Every request different", "Remaining throughput", "Same request", *end, ":Firewall"], second),
    )


def chart(all_without, all_guarded, wide):
    """Both benchmarks as bars on one scale: side by side, or one above the other for a phone."""
    without, guarded = all_without[DIFFERENT], all_guarded[DIFFERENT]
    page, ink, quiet, line, grey, accent = COLOURS
    names = sorted(without, key=lambda n: -without[n][0])
    pitch, thick, label, value = 27, 15, 104, 58
    width = 840 if wide else 360
    panel = (width - label - 24) // 2 if wide else width - label
    scale = (panel - value) / max(rate for rate, *_ in without.values())
    parts = []

    def text(x, y, words, size=13, colour=ink, weight=400, anchor="start"):
        parts.append(f'<text x="{x:.0f}" y="{y:.0f}" font-size="{size}" font-weight="{weight}" fill="{colour}" text-anchor="{anchor}">{escape(words)}</text>')

    def bars(left_edge, top, title, under, values):
        text(left_edge, top, title, 16, weight=600)
        text(left_edge, top + 19, under, colour=quiet)
        if values is guarded:
            text(left_edge + panel, top + 19, "remaining", colour=quiet, anchor="end")
        top += 34
        parts.append(f'<path d="M{left_edge - 0.5} {top}v{pitch * len(names)}" stroke="{line}"/>')
        for row, name in enumerate(names):
            middle, ours = top + pitch * (row + 0.5), name == OURS
            if name not in values:
                text(left_edge + 8, middle + 4.5, WITHOUT_ONE[name], colour=quiet)
                continue
            rate = values[name][0]
            length = max(rate * scale, 1.5)
            curve = min(4, length)
            parts.append(
                f'<path d="M{left_edge} {middle - thick / 2}h{length - curve:.1f}q{curve:.1f} 0 {curve:.1f} {curve:.1f}v{thick - 2 * curve:.1f}'
                f'q0 {curve:.1f} -{curve:.1f} {curve:.1f}h-{length - curve:.1f}z" fill="{accent if ours else grey}"/>'
            )
            text(left_edge + length + 7, middle + 4.5, f"{rate:,}", weight=600 if ours else 400)
            if values is guarded:
                text(left_edge + panel, middle + 4.5, share(left(all_without, all_guarded, name), name), weight=600, anchor="end")

    def servers(top):
        for row, name in enumerate(names):
            text(label - 10, top + 34 + pitch * (row + 0.5) + 4.5, name, weight=600 if name == OURS else 400, anchor="end")

    text(0, 20, "Throughput without and with a web application firewall" if wide else "Throughput and firewall", 19, weight=600)
    about = ["Requests per second on two processor cores, higher is", "better. Every request is different. Both charts use one scale."]
    for row, words in enumerate([" ".join(about)] if wide else about):
        text(0, 42 + 18 * row, words, colour=quiet)
    first, second = ("Without a firewall", "reverse proxy, responses of 1 KB"), ("With a firewall", "OWASP Core Rule Set enabled")
    top = 82 if wide else 102
    servers(top)
    bars(label, top, *first, without)
    height = 34 + pitch * len(names)
    if not wide:
        top += height + 44
        servers(top)
    bars(label + panel + 24 if wide else label, top, *second, guarded)
    top += height + 26
    note = ["* Traefik was tested with 8 connections, because of the", "memory that its firewall needs."]
    for words in [" ".join(note)] if wide else note:
        text(0, top, words, 12, quiet)
        top += 17
    side, above = (36, 28) if wide else (18, 20)
    whole, height = width + 2 * side, top + 2 * above - 12
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="-{side} -{above} {whole} {height}" width="{whole}" height="{height}" role="img" '
        'font-family="-apple-system, BlinkMacSystemFont, \'Segoe UI\', \'Noto Sans\', Helvetica, Arial, sans-serif" style="font-variant-numeric: tabular-nums">'
        f'<title>Requests per second without and with a web application firewall</title><path d="M{0.5 - side} {0.5 - above}h{whole - 1}v{height - 1}h-{whole - 1}z" fill="{page}" stroke="#dfe3e7"/>'
        + "".join(parts)
        + "</svg>\n"
    )


def numbers(without, guarded, memory, more_memory):
    """What the website shows: the same numbers as in docs/numbers.md. A server without a tested firewall has no `with`."""
    servers = []
    for name in sorted(without[DIFFERENT], key=lambda n: -without[DIFFERENT][n][0]):

        def kind(loads, amount, name=name):
            rate, slowest, cost = loads[DIFFERENT][name]
            return {"rate": rate, "ms": slowest, "us": cost, "same": loads[SAME][name][0], "mb": amount[name]}

        bare = kind(without, memory) | {"few": without[FEW][name][0], "few_ms": without[FEW][name][1], "large": without[LARGE][name][0]}
        checked = kind(guarded, more_memory) | {"left": left(without, guarded, name)} if name in guarded[DIFFERENT] else None
        firewall = FIREWALLS[name][3] if name in FIREWALLS else "built in" if checked else None
        servers.append({"name": name, "firewall": firewall, "without": bare, "with": checked})
    return "[\n" + ",\n".join("  " + json.dumps(server, ensure_ascii=False) for server in servers) + "\n]\n"


def main():
    (without, memory), (guarded, more_memory) = read("without"), read("with")
    docs = HERE.parent / "docs"
    page = docs / "numbers.md"
    words = page.read_text()
    for name, new in zip(("without", "with"), tables(without, guarded, memory, more_memory), strict=True):
        words, found = re.subn(rf"(<!-- {name} -->\n).*?(<!-- end -->)", lambda m, new=new: f"{m[1]}{new}\n{m[2]}", words, flags=re.S)
        if found != 1:
            raise SystemExit(f"docs/numbers.md needs one place marked {name}")
    page.write_text(words)
    (docs / "speed.svg").write_text(chart(without, guarded, wide=True))
    (docs / "speed-phone.svg").write_text(chart(without, guarded, wide=False))
    (HERE.parent / "site/src/numbers.json").write_text(numbers(without, guarded, memory, more_memory))


main()
