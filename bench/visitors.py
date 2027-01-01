#!/usr/bin/env python3
"""Pages that are different for every visitor, as an application makes them.

usage: bench/visitors.py TEXTS FOLDER [COUNT]
TEXTS is the folder that bench/texts.py has filled. Three of its pages get what a shop adds to a page for one visitor: the name and
the cart, a secret token in each form, a new nonce for each script, the time, and a table with this visitor's own orders. FOLDER gets
COUNT of each (default 1000), in the folders 8, 25 and 72 by their size in KB. The folder json gets the answers of an API: the same
orders as JSON, where no text is the same for two visitors. Use a new FOLDER for a smaller COUNT.
"""
import json
import random
import re
import sys
from pathlib import Path

#: The page, and how many orders are in its table.
PAGES = {"8": ("html-4k-2.html", 5), "25": ("html-16k-4.html", 12), "72": ("html-64k-0.html", 40)}
FIRST = """Aaliyah Adam Agnes Ahmed Aiko Alejandro Amara Ananya Andrei Anna Arjun Astrid Beatriz Bilal Carlos Chiara Chloe Daniel Dewi Diego
Elena Emeka Emma Fatima Felix Gabriel Giulia Hana Hugo Ibrahim Ines Ivan Jakub James Joao Julia Kwame Lars Leila Liam Lucia Mario Maya
Mei Mohammed Nadia Noah Olga Omar Oscar Priya Rafael Rosa Samuel Sofia Sven Tariq Yuki Zanele Zoe""".split()
LAST = """Abbas Adeyemi Andersson Bauer Becker Bianchi Brown Carvalho Chen Costa Dubois Eriksen Fernandez Fischer Garcia Gupta Haddad Hansen
Hoffmann Ibrahim Ivanov Jansen Johnson Kaya Khan Kim Kowalski Kumar Larsen Lee Lopez Martin Mbeki Meyer Moreau Nakamura Nguyen Novak
Okafor Olsen Osei Park Patel Pereira Petrov Popescu Rahman Rossi Santos Sato Schmidt Silva Singh Smith Suzuki Tan Wagner Weber Wijaya
Yilmaz""".split()
THINGS = """backpack blanket bottle bowl cable candle chair clock desk drill flask glove hammer jacket kettle ladder lamp mirror mug
notebook pan pillow planter radio rug saw scarf shelf stool tent toaster towel tripod umbrella vase wallet""".split()
KINDS = "aluminium bamboo black blue ceramic copper cotton foldable glass green grey leather linen oak red steel walnut white wool yellow".split()
STATES = ["Paid", "Shipped", "Delivered", "Open", "Returned"]


def orders(r, count):
    """The orders of one visitor."""
    for _ in range(count):
        items = [
            {"sku": f"{r.choice(THINGS)[:3].upper()}-{r.randrange(10000, 99999)}", "name": f"{r.choice(KINDS)} {r.choice(THINGS)}",
             "quantity": r.randrange(1, 5), "price": r.randrange(300, 30000) / 100}
            for _ in range(r.randrange(1, 4))
        ]  # fmt: skip
        yield {
            "id": r.randrange(100000, 999999),
            "created_at": f"2026-{r.randrange(1, 13):02}-{r.randrange(1, 29):02}T{r.randrange(24):02}:{r.randrange(60):02}:{r.randrange(60):02}Z",
            "status": r.choice(STATES),
            "recipient": f"{r.choice(FIRST)} {r.choice(LAST)}",
            "items": items,
            "total": round(sum(item["price"] * item["quantity"] for item in items), 2),
        }


def row(order):
    first, more = order["items"][0]["name"], len(order["items"]) - 1
    return (
        f'<tr><td><a class="order-link" href="/orders/{order["id"]}">#{order["id"]}</a></td><td>{order["created_at"][:10]}</td>'
        f'<td>{order["recipient"]}</td><td>{first}{f" and {more} more" if more else ""}</td>'
        f'<td><span class="badge badge-{order["status"].lower()}">{order["status"]}</span></td><td class="amount">${order["total"]:,.2f}</td></tr>\n'
    )


def page(text, r, count):
    """The page for one visitor."""
    first, last = r.choice(FIRST), r.choice(LAST)
    token, nonce = f"{r.getrandbits(256):064x}", f"{r.getrandbits(128):032x}"
    mine = list(orders(r, count))
    hello = (
        f'<div class="visitor"><a href="/account">{first} {last}</a> <span class="mail">{first.lower()}.{last.lower()}{r.randrange(100)}@example.com</span> '
        f'<a class="cart" href="/cart">Cart <span class="count">{r.randrange(1, 9)}</span> ${r.randrange(500, 90000) / 100:,.2f}</a></div>\n'
    )
    table = '<table class="table orders"><thead><tr><th>Order</th><th>Date</th><th>For</th><th>What</th><th>State</th><th>Total</th></tr></thead>\n'
    table = f"<h2>Your orders</h2>\n{table}<tbody>\n{''.join(map(row, mine))}</tbody></table>\n"
    text = re.sub(r"(<head[^>]*>)", lambda m: f'{m[1]}<meta name="csrf-token" content="{token}">', text, count=1)
    text = re.sub(r"(<body[^>]*>)", lambda m: m[1] + hello, text, count=1)
    text = re.sub(r"<script", f'<script nonce="{nonce}"', text)
    text = re.sub(r"(<form[^>]*>)", lambda m: f'{m[1]}<input type="hidden" name="_token" value="{token}">', text)
    # The page of a shop has a place for them. The two others get them at the end of what they show.
    place = '<tbody id="orders-rows"></tbody>'
    if place in text:
        text = text.replace(place, f'<tbody id="orders-rows">\n{"".join(map(row, mine))}</tbody>')
    else:
        text = re.sub(r"(</main>|<footer)", lambda m: table + m[1], text, count=1)
    made = f"<!-- made for visitor {r.randrange(10**6, 10**7)} in {r.randrange(8, 90)} ms -->\n"
    return text.replace("</body>", made + "</body>")


def main():
    if len(sys.argv) not in (3, 4):
        sys.exit(__doc__)
    texts, folder = map(Path, sys.argv[1:3])
    try:
        count = int(sys.argv[3]) if len(sys.argv) == 4 else 1000
    except ValueError:
        count = 0
    if count <= 0:
        sys.exit("COUNT must be a positive integer. Use 1000 or leave it out.")
    # The compression test reads every file. Check all four folders before replacing any page.
    for size in (*PAGES, "json"):
        directory = folder / size
        if not directory.exists():
            continue
        if not directory.is_dir():
            sys.exit(f"{directory} is not a directory. Choose a new FOLDER.")
        ending = "json" if size == "json" else "html"
        for path in directory.iterdir():
            n = int(path.stem) if path.stem.isdecimal() else -1
            if not (0 <= n < count and path.name == f"{n}.{ending}" and path.is_file()):
                sys.exit(f"{path} would be an extra input to the compression test. Choose a new FOLDER.")
    for size, (name, many) in PAGES.items():
        text = (texts / name).read_text(errors="replace")
        (folder / size).mkdir(parents=True, exist_ok=True)
        for visitor in range(count):
            (folder / size / f"{visitor}.html").write_text(page(text, random.Random(f"{size} {visitor}"), many))
    (folder / "json").mkdir(exist_ok=True)
    for visitor in range(count):
        r = random.Random(f"json {visitor}")
        answer = {"account": r.randrange(10**6, 10**7), "orders": list(orders(r, 75)), "next": f"/api/orders?after={r.randrange(10**6)}"}
        (folder / "json" / f"{visitor}.json").write_text(json.dumps(answer, separators=(",", ":")))


main()
