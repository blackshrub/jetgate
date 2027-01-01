# Known holes, sent to every firewall

Programs have holes that everybody can read about, and attackers try them on every server. This test sends the requests that show 2,634 such holes
through every firewall of [`../compose.yaml`](../compose.yaml), and counts the holes that the firewall closes. Appendix A of
[RFC 9411](https://www.rfc-editor.org/rfc/rfc9411.html#appendix-A) describes such a test: at least 500 holes of the last ten years with a severity
(CVSS) of 7 to 10, also while ordinary traffic runs.

## Test the firewalls

You need Docker with Compose, Python 3.12 or later and `zstd`. From the main folder of the repository:

```sh
bench/accuracy/holes/replay.py                      # jetgate with its own engine, and with the OWASP rules
bench/accuracy/holes/replay.py nginx-modsecurity    # a firewall of ../compose.yaml
```

The result shows the share of the holes that are closed, for all of them and for each kind. The status of every single request is written to
`./holes/NAME.json`.

A hole is closed if no way to it is left. A way is a row of requests, for example a login and then the attack, and it is closed if the firewall
refuses one of them with a status from 400 to 599. Some holes have several ways, and each of them has to be closed. A request without an answer
counts as let through.

## The holes

`records/holes.jsonl.zst` has 5,294 requests. They come from [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) of
ProjectDiscovery ([MIT license](records/LICENSE)), commit `0f6262d`: every hole with a request over HTTP, a number (CVE) from 2017 on and a severity of 7
or more.

| Kind | Holes |
| --- | ---: |
| missing checks | 840 |
| commands and code | 484 |
| files and paths | 459 |
| SQL and other queries | 446 |
| uploads | 120 |
| requests of the server | 118 |
| scripts in a page | 67 |
| objects | 63 |
| XML entities | 32 |
| header lines | 5 |

**Missing checks** are holes whose requests contain no attack. The program forgets to ask for a login, for example, and answers an ordinary address. A
firewall that does not know the program can only let these requests pass. The result therefore also shows the share of the 1,794 other holes, "with an
attack in the request".

206 more holes of the collection are not in the list. Their templates only ask for the version of the program, or need an answer that only the real
program can give.

## Under load

`load.py` is the whole test of the RFC for jetgate. It measures the highest throughput with objects of 64 KB, then keeps up 45% of it over HTTP and
45% over HTTPS at the same time, and sends ten holes a second, each of them over HTTP and over HTTPS. The result shows the closed holes, and whether
ordinary requests were refused or became slower meanwhile.

```sh
sudo bench/accuracy/holes/load.py /usr/bin/jetgate on results
```

It needs `h2load`, `openssl`, `zstd`, and a machine with two processors on which nothing else runs. Close to the limit of the machine, the share over
HTTP can stay below 45%. The result shows the share that was reached.

## Limits

- The requests show that a hole exists. Somebody who uses the hole may write them in another way.
- The application behind the firewalls has none of these holes. The test says which requests are stopped, not which ones would have worked.
- Values that only the real program can know, such as a token against forged requests, are invented in the same form.
- jetgate's engine was improved with half of this list, after a first test with all of it. A hash of the CVE number chose the half. The list is
  therefore no measure for holes that are new to the engine.
- How many ordinary requests a firewall refuses shows the [other test](../README.md).

## Make the list again

```sh
git clone https://github.com/projectdiscovery/nuclei-templates && git -C nuclei-templates checkout 0f6262d
bench/accuracy/holes/collect.py nuclei-templates holes.jsonl     # needs PyYAML
sha256sum holes.jsonl                                            # 8f564f7d34cb3d16…
```
