# Accuracy of web application firewalls

`run.py` measures two things for each firewall: how many attacks it blocks, and how many ordinary requests it refuses. It sends the public
data of the [WAF Comparison Project](https://github.com/openappsec/waf-comparison-project) with the project's own tool, both unchanged.
Check Point runs that project and sells one of the firewalls in it, open-appsec / CloudGuard WAF.

## Run it

You need Docker with Compose, Python 3.12 or later, 40 GB of disk and 4 GB of memory for each firewall that is tested at once.

```sh
bench/accuracy/run.py                          # jetgate with its own engine, and with the OWASP rules
bench/accuracy/run.py nginx-modsecurity        # another firewall of compose.yaml
bench/accuracy/run.py --fast all               # 15% of the requests, for a trial
```

The first run downloads 1.2 GB of data. All requests to one firewall took between 1.2 and 2.7 hours with 24 or 32 workers (`--workers`).
The program ends with a table and writes the status of every request to `accuracy/NAME/requests.jsonl.gz`.

The test uses the image of jetgate 2.0.0, the first version with an engine of its own. Before its release, or for a jetgate that you have
changed, build an image from the source code. This needs [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild) with zig, and
Docker with buildx. On a machine with an x86-64 processor:

```sh
packaging/build.sh programs x86_64-musl
packaging/container/build.sh load jetgate:local
JETGATE_IMAGE=jetgate:local bench/accuracy/run.py
```

## Data

| Set | Requests | Origin |
| --- | ---: | --- |
| Attacks | 73,924 | The public [collection of mgm security partners](https://github.com/mgm-sp/WAF-Payload-Collection) |
| Ordinary requests | 1,040,242 | Recorded by people who used 185 real websites: signing up, searching, filling a cart |

`run.py` checks the SHA-256 of both archives and uses one fixed commit of the tool, so two runs send the same requests.

## How the result is counted

| Column | Meaning |
| --- | --- |
| attacks blocked | Attacks answered with 403, as a share of all attacks that got an answer |
| ordinary requests refused | Ordinary requests answered with 403, as a share of those that got an answer |
| unseen sites | The same share, only for the sites that were left out while jetgate's engine was developed |
| balanced | The mean of the attacks blocked and the ordinary requests let through, as the project ranks its results |
| other errors | Answers with another status than 200 and 403 |
| no answer | Requests without an answer in 0.5 seconds, three times in a row |

These rules are the tool's own. The application behind the firewall answers every request with 200, so every other status comes from the
firewall. Other errors count as let through in the shares, although the visitor would not have received the page. The table therefore shows
their number.

A hash of the site's name divides the ordinary requests into two parts. The function `is_unseen` in `run.py` shows how.

## Firewalls and settings

Each firewall runs with the settings its maker delivers. [`compose.yaml`](compose.yaml) fixes the version of every image and explains each
setting that differs.

| Name | Firewall |
| --- | --- |
| `jetgate` | jetgate with its own engine, the default |
| `jetgate-owasp` | jetgate with the OWASP Core Rule Set 4.32.0 alone |
| `nginx-modsecurity` | nginx, ModSecurity 3, the same rules |
| `apache-modsecurity` | Apache, ModSecurity 2, the same rules |
| `caddy-coraza` | Caddy, Coraza 3.8.2, the same rules |
| `haproxy-coraza` | HAProxy, Coraza 3.9.0, the same rules |
| `open-appsec`, `open-appsec-critical` | open-appsec 1.1.38 with the basic model of its image, at high and at critical confidence |
| `open-appsec-advanced`, `open-appsec-advanced-critical` | The same with the advanced model, which you download with a free account at its maker |

Cloud services and commercial firewalls cannot run here. For those, the program prints the figures that the WAF Comparison Project
publishes. We did not measure them.

## Limits

- About 2.7% of the ordinary requests announce a longer body than the data holds. Most firewalls wait for the rest, so these requests get no
  answer and are left out of the shares.
- All attacks come from one public collection, and we saw every one of them while we developed jetgate's engine. Its share of blocked attacks
  is therefore no measure for attacks that are new to it. Of the ordinary requests, we left the unseen sites out of the development.
- The application accepts everything. The test does not show whether an attack would have worked against a real application.
- All requests come from one address. Protection that judges the behaviour of a visitor over time is not measured.

## More tests

The collection above has attacks that would do nothing in a real application, and every body is written in the usual way. These tests run through
the same firewalls:

- [`attackers/`](attackers/README.md): 110,267 attacks of seven public tools and two public lists that worked against a real database, shell,
  browser or parser.
- [`shapes/`](shapes/README.md): 6,801 forms, JSON and XML bodies of unusual shape, with attacks and ordinary texts, that at least one of five
  frameworks reads completely.
- [`holes/`](holes/README.md): the requests that show 2,634 known holes (CVE) of the last ten years, as RFC 9411 asks for them, also while
  ordinary traffic runs.
- `padding.py`: attacks behind 8 KB to 8 MB of ordinary words, in a form, in JSON and in a form with parts, and the same requests without the
  attack. The table shows for each size how many of both reached the application. The right numbers are none of the attacks and all of the
  ordinary requests. Some firewalls answer every request over their limit with 400 or 413. That stops the attacks, and also everybody who
  sends a long text.
- `gotestwaf.py`: [GoTestWAF](https://github.com/wallarm/gotestwaf) by Wallarm, unchanged and in one fixed version, with the attacks and
  ordinary requests that it brings. Half of its score comes from 14 attacks on interfaces of programs, a quarter from 661 other attacks and a
  quarter from 141 ordinary requests. The program therefore prints the shares of attacks and ordinary requests beside the score.

```sh
bench/accuracy/padding.py jetgate nginx-modsecurity
bench/accuracy/gotestwaf.py jetgate nginx-modsecurity
```

To add a firewall, write a service with the labels `accuracy.name` and `accuracy.url` into `compose.yaml`. It has to answer an ordinary
request with 200 and `<script>alert(1)</script>` in the query with 403 before the test begins.
