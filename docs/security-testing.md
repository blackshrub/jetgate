# Security and reliability tests

## Reliability under load

On 29 December 2026, jetgate served **1,000,000,000 responses** in a two-hour HTTP/1.1 test with the default firewall enabled.
Every response passed verification without a retry. The client, server and firewall totals matched exactly.
[Run log](../bench/results/reliability.txt) · [Reproduce the tests](#reproduce-the-reliability-tests)

| Test | Result |
| --- | --- |
| [Sustained load](../bench/reliability/endurance.py) | The [client](../bench/reliability/verify.rs) checked the status, sequence number, length and every byte of each response across 128 persistent connections. |
| [Application recovery](../bench/reliability/recovery.py) | All 4,000 requests across 1,000 failure and recovery cycles returned the expected body and HTTP 200. |
| [Planned version changes](../bench/reliability/upgrades.py) | 1,000 rollbacks and 1,000 upgrades. All 325,636 responses passed, including 6,000 checks at the transitions. |

We ran each of the three tests separately on a rented Linux server. The tests used synthetic, unencrypted HTTP/1.1 traffic over loopback
in isolated networks. The [run log](../bench/results/reliability.txt) lists machine specifications, source revisions, executable hashes and counts.
The static x86-64 builds used epoll. The server code matched commit `3ff6553`. Only a WebSocket test fixture changed between the build and that commit.

### What the tests measured

The two-hour test used 12 workers and OWASP Core Rule Set 4.32.0. The client requested each of four files 250 million times.
The server and firewall counters agreed in all 240 samples. The server shut down cleanly after the final check.

In each recovery cycle, the primary application served one request and returned HTTP 503 on the next. jetgate retried the failed request
on the backup. The backup handled a separate request during the 100 ms exclusion period, even though the primary had already recovered.
After that period, the primary served the next request. The test verified the order of all five application calls.

The upgrade test started on `3ff6553`, switched to `fe04f01` and returned to `3ff6553` in each pair.
It checked the process ID and executable at every change, a new connection to the new process and a final response on an existing connection to the old process.
Another client opened fresh connections throughout the test. In an earlier trial, a stop signal failed to reach a process after four rapid changes.
We fixed signal forwarding, added a [regression test](../crates/jetgate/tests/life.rs) and verified shutdown at the end of the run.

The recovery and upgrade tests covered planned changes and controlled application failures. Forced termination, host outages and public networks were outside their scope.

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

The [ModSecurity 3.0.19 runner](../crates/firewall/tests/modsecurity.rs) checks all 1,736 cases, including all 365 previously excluded cases.
Of those 365, eight require syntax corrections and three return a different HTTP status. The table covers the full suite.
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
| HTTP/2 conformance, [h2spec](https://github.com/summerwind/h2spec) 2.6.0 in strict mode over TLS | All 147 checks passed on 30 December 2026. To repeat it: `h2spec --strict -t -k -h HOST -p 443` |
| 128 application responses over HTTP/1.1 | Status, order, length and content matched for 64 responses each under default settings and with io_uring disabled. |
| 800 ordinary and 800 malformed clients in the protocol test | Ordinary clients received the expected replies. The server reported no internal faults. This test ran with firewall rules off. |
| A primary application closed after receiving a POST | The client received 502. The backup received the next status request and no copy of the order. |
| A replacement process failed at startup or crashed after takeover | The previous process served the original response. A subsequent upgrade succeeded. |
| A private 2 MiB store ran out of space | After 100 failed writes, freeing space allowed 50 more writes. All 349 successful records were readable after reopening. |
| 40,000 UDP clients per run, with default settings and with epoll forced | The server held fewer than 17,000 open descriptors at the final sample in each run. An existing client and a new client received replies. |
| A gRPC call went silent | The other call completed and the idle connection closed. |
| A local certificate authority issued test certificates | All 14 Pebble tests passed, including renewal, adoption of existing certificates and restart. |

## Source code

| Check | What it refuses |
| --- | --- |
| Clippy | `unwrap` outside tests, and an `unsafe` block in the server without the reason why it is sound. Only `crates/jetgate` and `crates/lookaround` may use `unsafe`. |
| [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) 0.22.3 with [`deny.toml`](../deny.toml) | A library with a license that is not on the list, two versions of one library, and every source other than crates.io |
| [Opengrep](https://github.com/opengrep/opengrep) 2.3.0 with [three rules for jetgate](../checks/rules.yaml) | A header line written without the check of its value, memory for a number that a client has sent, and a file opened for a request past the check of its folder |
| [Loom](https://github.com/tokio-rs/loom) 0.7 with [three models](../models/tests/threads.rs) | A mistake between threads that share something without a lock: the smaller forms of a page, the pages that come in during an update, and the proof for a new certificate. Loom tries the orders in which the steps of the threads can happen. |
| [CodeQL](https://github.com/github/codeql) with its rules for Rust | Data from a client that reaches a file name, a log or an allocation unchecked. It reads the whole `main` branch. On 2 January 2027, each of its 71 findings had been examined, and no alert was open. |
| [cargo-audit](https://github.com/rustsec/rustsec) 0.23.0 | A library with a known vulnerability, by the list of [RustSec](https://rustsec.org) |
| [Miri](https://github.com/rust-lang/miri) | Undefined behavior, in the tests that it can run |
| [Fuzzing](#fuzzing) with AddressSanitizer | Inputs that make the server read or write outside its memory, stop it or give a wrong result |
| Assertions | The tests run with overflow checks and debug assertions. A header value that could begin a line of its own ends the test. Rust's standard library then also checks the calls of its `unsafe` functions, as far as it can. |

On 1 January 2027, the three rules found seven places in the source code. All seven are right as they are, and
[`checks/read.txt`](../checks/read.txt) gives the reason for each. Every other place that a rule finds has to be read first.

On 2 January 2027, cargo-audit compared the 180 packages in `Cargo.lock` and those of the fuzz targets with 1,729 entries of that list and found
none of them.

Miri ran 123 tests of eight crates on 1 January 2027. 41 of them passed without undefined behavior, and none showed any. 58 call libraries
written in C, which Miri cannot run, 22 took longer than 45 minutes, and two measure time, which fails inside an interpreter. These crates have no
`unsafe` code of their own. `crates/jetgate` and `crates/lookaround` have, but Miri cannot run their calls to the kernel and to C. It has not
checked these two.

We have also broken the code behind the models in five ways, for example by leaving out the signal to a thread that waits. The models reported
all five.

```sh
cargo clippy --workspace --all-targets
cargo deny check bans licenses sources
cargo audit
cargo +nightly miri test -p http
python3 checks/run.py opengrep
(cd models && cargo test)
```

## Fuzzing

A fuzzer changes inputs at random and keeps those that reach new code. The folder [`fuzz/`](../fuzz) contains 21 targets for
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz). They cover parts of the server that read data from clients, applications, other servers, configuration files and rule updates.
Most of them also check the result, for example by reading the same input in several pieces.

On 31 December 2026, each target ran for about a minute with AddressSanitizer. The TLS target ran for two minutes, and the three targets
for HTTP/3 and QUIC connections in two processes each. The last six targets were added on 1 January 2027 and ran for a minute in four processes
each.

| Target | What it reads | Inputs tried |
| --- | --- | ---: |
| `http2_connection` | A connection with HTTP/2, with an application that answers, waits or cancels | 107,373 |
| `hpack` | Compressed headers of HTTP/2 | 176,164 |
| `qpack` | Compressed headers of HTTP/3 | 538,922 |
| `http3_connection` | Requests and control streams of HTTP/3, with an application that answers, waits or cancels | 21,053 |
| `quic_first_packets` | The first packets of a QUIC connection, in part with valid encryption | 68,940 |
| `quic_frames` | Frames of an established QUIC connection, also from another address | 21,099 |
| `client_hello` | The first message of a TLS handshake | 376,917 |
| `grpcweb` | Requests of browsers with gRPC-Web, and the responses to them | 433,544 |
| `fastcgi` | Responses from applications over FastCGI, SCGI and uwsgi | 1,450,091 |
| `cluster_message` | Messages between the servers of a cluster | 195,562 |
| `unpack` | Compressed bodies: gzip, deflate, Brotli and Zstandard | 13,207 |
| `dav_body` | Bodies and headers of WebDAV, and the responses that repeat them | 60,410 |
| `engine` | Requests that the engine of the firewall judges | 148,327 |
| `token` | Signed tokens (JWT) and the key sets for them | 346,226 |
| `rules_archive` | The archive of a rule update | 365,165 |
| `http1` | Requests and responses of HTTP/1.1, and what the application receives of a request over HTTP/2 | 1,484,814 |
| `websocket` | WebSocket frames from both sides, also compressed | 422,838 |
| `proxy_protocol` | The PROXY protocol, versions 1 and 2 | 1,214,551 |
| `certificate` | Certificates, keys and dates | 105,668 |
| `includes` | Pages with includes, and what visitors send to them | 59,793 |
| `configuration` | Configuration files of jetgate, nginx, Apache and HAProxy | 7,196 |

The runs found eight mistakes, which are corrected:

- A client that sent something other than TLS in pieces was not refused at once.
- The firewall did not see the readable part of a [damaged response](https://github.com/blackshrub/jetgate/security/advisories/GHSA-r295-4pq8-f6qc)
  in Brotli or Zstandard.
- A file in a drive lost its WebDAV properties when it had 128 or more.
- Over HTTP/2 and HTTP/3, the application [received the `Expect` header](https://github.com/blackshrub/jetgate/security/advisories/GHSA-3xx3-5pr4-xp39).
- Over HTTP/2 and HTTP/3, a length with many zeros in front kept an attack
  [out of the log of the firewall](https://github.com/blackshrub/jetgate/security/advisories/GHSA-hgwf-9hjw-grvp).
- The conditions of a page with includes could [keep a thread busy](https://github.com/blackshrub/jetgate/security/advisories/GHSA-9jmx-c4g2-xjrm).
- A translated configuration file lost the quotes around the first word of a line, for example `"#a"` in a `map` of nginx.
- The time to read a long `.htaccess` file grew with the square of its length.

The final runs ended without a crash or a difference. They are short. Longer runs follow every week.

To repeat a run, install a nightly Rust and cargo-fuzz:

```sh
mkdir -p fuzz/corpus/hpack
cargo +nightly fuzz run hpack fuzz/corpus/hpack fuzz/seeds/hpack -- -max_total_time=60
```

## Repeat the checks

### Reproduce the reliability tests

To verify the published counts against the log, run `python3 bench/reliability/check.py` from the repository root.
The script works offline. It verifies the test programs' source hashes, confirms that all three runs finished and checks that the
server and firewall counters match the client totals.

To repeat the measurements, use a dedicated x86-64 Linux machine with Python 3.12, iproute2, util-linux and a checkout containing both revisions.
The three `unshare` commands need permission to create network namespaces, bring up loopback and read process details in `/proc`.
The test programs refuse to send requests outside a private namespace with only loopback available.

Install Git, tar, a C build toolchain, Cargo, cargo-zigbuild, Zig and the `x86_64-unknown-linux-musl` target. We used rustc 1.97.1.
The build may download dependencies. Run the commands from a writable checkout with space for both builds on a filesystem that supports
executables and hard links. Use a temporary directory such as `/tmp` that the server workers can traverse.

```sh
set -eu
work=$(mktemp -d "$PWD/jetgate-test.XXXXXXXX")
for rev in fe04f01 3ff6553
do
  mkdir "$work/$rev"
  git archive "$rev" | tar -x -C "$work/$rev"
  (cd "$work/$rev" && OUT="$work/build-$rev" sh packaging/build.sh programs x86_64-musl)
  cp "$work/build-$rev/programs/x86_64-musl/jetgate" "$work/jetgate-$rev"
done
cp bench/reliability/*.py bench/reliability/verify.rs "$work/"
cd "$work"
rustc --edition 2024 -O -C panic=abort --target x86_64-unknown-linux-musl verify.rs
unshare --net sh -c 'ip link set lo up && python3 recovery.py ./jetgate-3ff6553'
unshare --net sh -c 'ip link set lo up && python3 upgrades.py ./jetgate-fe04f01 ./jetgate-3ff6553 1000'
unshare --net sh -c 'ip link set lo up && python3 endurance.py ./jetgate-3ff6553 full'
```

For a short check, add `--cycles 3` to the recovery command, replace `1000` with `2` for upgrades and use `smoke` in place of `full` for 4,096 requests.
The full endurance test targets two hours. The driver checks for a timeout after 13,500 seconds. The scripts stop on a failed check.
Keep the output and remove the temporary build directory when finished.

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
