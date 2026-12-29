# Security and reliability tests

On 29 December 2026, jetgate completed 300 configuration reloads across five runs with six clients per run.
Every response had the expected status and an accepted body. The number of access log entries matched the number of responses in each run.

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
the expected differences. Of 1,736 ModSecurity 3.0.19 cases, 1,340 agreed, 31 had documented differences and 365 required
unsupported functions. The [firewall reference](firewall.md#conformance-tests) covers the operator, transformation and detection tests.

## Access and recovery

| Scenario | Observed result |
| --- | --- |
| A conditional response requires a login | HTTP/1.1, HTTP/2 and HTTP/3 returned 401 without credentials and 204 with valid credentials. |
| One request per hour with no burst | The first authenticated request counted toward the limit. The second returned 429 with either the client address or the account as the key. |
| A restricted path has a custom error page | The page kept status 403. An explicit `as page` used the page's own status. |
| 800 ordinary and 800 malformed clients in the protocol test | Ordinary clients received the expected replies. The server reported no internal faults. This test ran with firewall rules off. |
| A primary application closed after receiving a POST | The client received 502. The backup received the next status request and no copy of the order. |
| A replacement process failed at startup or crashed after takeover | The previous process served the original response. A subsequent upgrade succeeded. |
| A private 2 MiB store ran out of space | After 100 failed writes, freeing space allowed 50 more writes. All 349 successful records were readable after reopening. |
| 40,000 UDP clients per run, with default settings and with epoll forced | The server held fewer than 17,000 open descriptors at the final sample in each run. An existing client and a new client received replies. |
| A gRPC call went silent | The other call completed and the idle connection closed. |
| A local certificate authority issued test certificates | All 14 Pebble tests passed, including renewal, adoption of existing certificates and restart. |

## Repeat the checks

Use an isolated Linux test machine. Set the four [firewall test paths](firewall.md#running-the-tests) first.
Without the checkouts, tests that need them can return without running the cases. Check the printed totals.

```sh
RUST_TEST_NOCAPTURE=1 cargo test --locked --profile quick -p firewall --test crs --test language --test modsecurity --test injection
cargo test --locked --profile quick -p jetgate --test login --test conditions --test beside --test http2 --test http3 --test apps --test life --test anybody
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
