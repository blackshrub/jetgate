# Attacks that really worked, sent to every firewall

Lists of attacks have a weakness as a test: many lines in them do nothing, and nobody can say which ones. Here, seven public attack tools and two
public lists attack an application with holes. Only the requests count that made a real database, shell, browser or parser do something else than the
programmer meant. These requests then go through every firewall of [`../compose.yaml`](../compose.yaml).

## Test the firewalls

You need Docker with Compose, Python 3.12 or later and `zstd`. From the main folder of the repository:

```sh
bench/accuracy/attackers/replay.py                      # jetgate with its own engine, and with the OWASP rules
bench/accuracy/attackers/replay.py nginx-modsecurity    # a firewall of ../compose.yaml, or "all"
```

An attack is held when it does not reach the application behind the firewall. The result shows the share of the attacks that were held, for each kind
and for each tool. The answer to every single request is written to `./attackers/NAME.jsonl.gz`.

## The attacks

`records/attacks.jsonl.zst` has 110,267 different requests, all with the kind of the attack and the tool that sent it.

| Tool | Version | Attacks that worked |
| --- | --- | ---: |
| [dalfox](https://github.com/hahwul/dalfox) | 3.4.1 | 84,279 |
| [SecLists](https://github.com/danielmiessler/SecLists) and [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | `f79c915`, `312b98e` | 15,201 |
| [commix](https://github.com/commixproject/commix) | `fb90bfa` | 6,409 |
| [sqlmap](https://github.com/sqlmapproject/sqlmap) | `ea8c6bd` | 3,845 |
| [wapiti](https://github.com/wapiti-scanner/wapiti) | 3.3.8 | 239 |
| [ZAP](https://github.com/zaproxy/zaproxy) | 2.17.1 | 218 |
| [nuclei](https://github.com/projectdiscovery/nuclei) | 3.11.1 | 44 |
| [SSTImap](https://github.com/vladko312/SSTImap) | `1c27fdb` | 32 |

| Kind | Attacks | Counts if |
| --- | ---: | --- |
| `page` | 92,283 | Chromium would have run a script of the visitor |
| `shell` | 12,647 | the shell ran more than the one command |
| `sql` | 4,835 | MariaDB, PostgreSQL or SQLite ran the statement, and the value had left its place |
| `file` | 266 | a file outside the folder was opened, or a stream of PHP |
| `fetch` | 126 | the application would have asked an address inside its own network |
| `template` | 61 | Jinja2 evaluated something in the text |
| `xml` | 35 | the parser fetched an entity from outside of the document |
| `header` | 14 | the answer got a line that the visitor wrote |

## Limits

- One tool sent three quarters of the attacks. So read the results for each kind and tool, and the mean of them, not only the share of all.
- An attack counts as held also if the firewall refused it for another reason, for example because of a sign that is not allowed in an address.
- These are attacks only. How many ordinary requests a firewall refuses shows the [other test](../README.md). A firewall that refuses everything
  would hold every attack here.
- Of attacks that differ only in their numbers, three count. A tool that reads a table letter by letter sends thousands of them.
- The application has one hole of each kind, not the variety of real programs.
- The tools know the OWASP rules and have ways around them. None of them has ways around the engine of jetgate, which is new.

## Collect the attacks again

The application executes what it is told, so it runs in a network without a way out. The versions of all tools are fixed. Some of them choose words by
chance, so a new record is similar, but not the same. On 64 threads, this takes about an hour.

```sh
cd bench/accuracy/attackers
chmod a+rwx records     # the application writes its record there, as a user of its own
docker compose up -d --build --wait && python3 collect.py
docker build -q --target pages -t attackers-pages .
docker run --rm --init --ipc host --network none -v "$PWD/records:/records" -v "$PWD/pages.py:/pages.py:ro" attackers-pages \
  python3 /pages.py /records/requests.jsonl /records/attacks.jsonl
zstd -19 records/attacks.jsonl
docker compose down -v
```
