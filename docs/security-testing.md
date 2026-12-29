# Security and reliability tests

## Reliability under load

We tested jetgate under synthetic HTTP/1.1 traffic on 29 December 2026. Every response passed the checks below.

| Test | Result |
| --- | --- |
| [Application recovery](../bench/reliability/recovery.py) | All 4,000 requests across 1,000 failure and recovery cycles returned the expected body and HTTP 200. |
| [Planned version changes](../bench/reliability/upgrades.py) | 1,000 rollbacks and 1,000 upgrades. All 325,636 responses passed, including 6,000 checks at the transitions. |

We ran the tests separately on one rented Linux server. The client, jetgate and the test applications used loopback in private network namespaces.
The [run log](../bench/results/reliability.txt) includes the machine specifications, source revisions, executable hashes and counts.
The static x86-64 builds used epoll. The tested server code was at `3ff6553`. Only a WebSocket test fixture changed between compilation and that commit.

### What the tests measured

During each recovery cycle the primary application served one request, then returned HTTP 503. jetgate retried that request on the backup.
The backup served a separate request during the 100 ms exclusion period, even though the primary was already healthy.
The primary served the next request after that period. The test checked the order of all five application calls.

The upgrade test started on `3ff6553`, switched to `fe04f01` and returned to `3ff6553` in each pair.
It checked the process ID and executable at every change, a new connection to the new process and a final response on an existing connection to the old process.
Another client opened fresh connections throughout the test. In an earlier trial, a stop signal failed to reach a process after four rapid changes.
We fixed signal forwarding, added a [regression test](../crates/jetgate/tests/life.rs) and verified shutdown at the end of the run.

These tests cover planned changes and controlled application failures on unencrypted HTTP/1.1 connections.
They give no uptime guarantee for a forced process termination, a host outage or a public network.

### Production deployment

On 27 December 2026, we moved 87 hostnames, including aliases and redirects, to jetgate on one production server.
External checks of 322 URLs over HTTP/1.1 and HTTP/2 matched the prior status code, negotiated protocol and certificate verification result
in all 644 comparisons. This deployment used an earlier build. Those checks covered response metadata only.

For the [speed comparison](../bench/results/next-page.csv), we alternated servers over 12 rounds on a simulated 20 Mbit/s link with a 40 ms round trip.
The table groups subsequent requests by hostname and protocol. It includes 11,568 pairs with matching status codes and excludes HTTP 429.
For each group, the [tool](../bench/compare/src/main.rs) counts the times jetgate finished first (`w`) in `n` pairs.
It scores each group using `(2w − n) / √n`. A score of 3 or higher means faster. A score of −3 or lower means slower. We report all other results as inconclusive.
Repeated requests can share a connection. This threshold describes the observed sample.

## Configuration reloads

On 29 December 2026, jetgate completed 300 configuration reloads across five runs with six clients per run.
Every response had the expected status and an accepted body. The number of access log entries matched the number of responses in each run.

In a separate run with the default firewall, the server answered a request with HTTP 200 after each of 5,000 reloads.
At all 20 samples, 250 reloads apart, the process had five threads and 16 open file descriptors.
Anonymous resident memory ranged from 13,668 to 13,696 KiB. These reload measurements used revision `18ca4d0`.

### Static Linux build

The x86-64 static build completed 10,000 more reloads with the default firewall and two workers.
After each change, a new HTTP connection had to return status 200, the application body and the exact revision header.
The [reload test](../bench/reloads.py) sampled the server every 250 changes. These measurements used the quick build profile.

| I/O | Verified changes | Anonymous resident memory | Threads | Open descriptors |
| --- | ---: | ---: | ---: | ---: |
| io_uring | 5,000 | 20,172–20,536 KiB | 5 | 16–17 |
| epoll | 5,000 | 20,416–20,776 KiB | 5 | 18–19 |

During five separate upgrades, the previous process went from 159–162 MiB to 9–54 MiB of anonymous resident memory
while finishing a request. The [cache test](../crates/jetgate/tests/kept.rs) verifies that the new process receives the last page too.

These are internal regression tests on Linux. Server tests used local applications in isolated networks.
The results cover the cases below. They do not establish long-term availability or replace an independent security audit.

## Firewall

The tests load the OWASP Core Rule Set into the firewall and check decisions and logs. They also compare the logs for modified
requests with and without optimizations. Both versions share test cases.

| Core Rule Set | Tests | Requests | Documented differences from upstream | Modified requests with matching logs |
| --- | ---: | ---: | ---: | ---: |
| 4.32.0 | 5,478 | 5,484 | 13 | 43,584 |
| 4.30.0 | 5,193 | 5,199 | 10 | 41,328 |

The table counts test inputs, including requests that should pass. The [test code](../crates/firewall/tests/crs.rs) lists
the expected differences.

The [ModSecurity 3.0.19 runner](../crates/firewall/tests/modsecurity.rs) checks all 1,736 cases. All 365 previously excluded cases run. Eight require syntax corrections and three return a different HTTP status.
The checks cover configuration loading, HTTP status, 29 operator results and captures, and audit records. They do not compare every debug message.

| Check | Result |
| --- | --- |
| Invalid configurations | All 45 expected parser errors were rejected. |
| Incomplete rule chains | 23 cases were rejected. The runner then removes the unfinished last rule, which the reference engine leaves inactive. |
| Other syntax corrections | The parser rejected seven unclosed quotes and one malformed pattern. The runner also checks the corrected rules in memory. |
| Differences from the reference | 25 HTTP statuses and four JSON records differ. The runner checks the jetgate product name in one record and the matching rule with an empty offset field in three. |

The [firewall reference](firewall.md#conformance-tests) covers the operator, transformation and detection tests.
Read the [custom rule limits](firewall.md#custom-rule-limits) before moving an existing rule file.

## Access and recovery

| Scenario | Observed result |
| --- | --- |
| Static x86-64 executable in an isolated root without system libraries | An unprivileged process served a file with the default firewall. A reload changed the response header and preserved the file contents, with both io_uring and epoll. |
| HTTP/1.1 on a local link with 8 ms delay and 2% simulated packet loss | All 100 requests returned 200 without an HTTP retry. Each file, revision header and access log count matched across eight reloads. Half the requests used io_uring and half used epoll. |
| A conditional response requires a login | HTTP/1.1, HTTP/2 and HTTP/3 returned 401 without credentials and 204 with valid credentials. |
| One request per hour with no burst | The first authenticated request counted toward the limit. The second returned 429 with either the client address or the account as the key. |
| A restricted path has a custom error page | The page kept status 403. An explicit `as page` used the page's own status. |
| 128 application responses over HTTP/1.1 | Status, order, length and content matched for 64 responses each under default settings and with io_uring disabled. |
| 800 ordinary and 800 malformed clients in the protocol test | Ordinary clients received the expected replies. The server reported no internal faults. This test ran with firewall rules off. |
| A primary application closed after receiving a POST | The client received 502. The backup received the next status request and no copy of the order. |
| A replacement process failed at startup or crashed after takeover | The previous process served the original response. A subsequent upgrade succeeded. |
| A private 2 MiB store ran out of space | After 100 failed writes, freeing space allowed 50 more writes. All 349 successful records were readable after reopening. |
| 40,000 UDP clients per run, with default settings and with epoll forced | The server held fewer than 17,000 open descriptors at the final sample in each run. An existing client and a new client received replies. |
| A gRPC call went silent | The other call completed and the idle connection closed. |
| A local certificate authority issued test certificates | All 14 Pebble tests passed, including renewal, adoption of existing certificates and restart. |

## Repeat the checks

### Reproduce the reliability tests

Use an isolated x86-64 Linux machine with Python 3.12, iproute2, util-linux and permission to create network namespaces.
The programs refuse to run in the host network. Only loopback is used. Each run creates its own configuration and test data.

Build the two server revisions with cargo-zigbuild, Zig and the `x86_64-unknown-linux-musl` toolchain target.
From the repository root, run these commands in a shell with enough disk space for both builds.

```sh
set -eu
work=$(mktemp -d)
for rev in fe04f01 3ff6553
do
  mkdir "$work/$rev"
  git archive "$rev" | tar -x -C "$work/$rev"
  (cd "$work/$rev" && OUT="$work/build-$rev" sh packaging/build.sh programs x86_64-musl)
  cp "$work/build-$rev/programs/x86_64-musl/jetgate" "$work/jetgate-$rev"
done
cp bench/reliability/*.py "$work/"
cd "$work"
unshare --net sh -c 'ip link set lo up && python3 recovery.py ./jetgate-3ff6553'
unshare --net sh -c 'ip link set lo up && python3 upgrades.py ./jetgate-fe04f01 ./jetgate-3ff6553 1000'
```

For a short check, use `--cycles 3` for recovery and `2` pairs for upgrades. Keep the output and remove the temporary build directory when finished.

### Reload and firewall tests

To repeat the static tests with a Linux binary, run the following as a user who can create a network namespace.

```sh
unshare --net sh -c 'ip link set lo up && python3 bench/reloads.py ./jetgate 5000'
```

Use an isolated Linux test machine. Set the four [firewall test paths](firewall.md#running-the-tests) first.
Without the checkouts, tests that need them can return without running the cases. Check the printed totals.

```sh
RUST_TEST_NOCAPTURE=1 cargo test --locked --profile quick -p firewall --test crs --test language --test modsecurity --test injection
cargo test --locked --profile quick -p jetgate --test login --test conditions --test beside --test http2 --test http3 --test apps --test life --test anybody --test app_answers
```

For the second row of the table, set `CRS_DIR` to the 4.30.0 checkout and `MODSECURITY_DIR` to the 2.9.17 checkout.
Run the reload test five times to repeat the 300 changes.

```sh
RUST_TEST_NOCAPTURE=1 cargo test --locked --profile quick -p firewall --test crs
for run in 1 2 3 4 5
do
  cargo test --locked --profile quick -p jetgate --test life nobody_notices_many_changes || exit 1
done
```

The optional tests list their prerequisites in the source for
[disk space](../crates/disk/tests/disk.rs), [UDP](../crates/jetgate/tests/udp.rs),
[gRPC](../crates/jetgate/tests/grpc.rs), [certificate issuance](../crates/certificates/tests/pebble.rs)
and [server renewal](../crates/jetgate/tests/certificates.rs). Use a separate temporary filesystem for the disk test.
