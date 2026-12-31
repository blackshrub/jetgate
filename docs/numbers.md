# Test results and method

We tested 15 web servers. The tables separate results with the firewall on from those with it off.
You can inspect the [scripts, configurations and raw output](../bench) or [repeat the tests](#test-method).
If you know a faster configuration or want us to include another server, [open an issue](https://github.com/blackshrub/jetgate/issues).
We will test it and publish the result here.

<!-- places -->
jetgate leads in **1022 of 1033** comparisons. We recorded 7 ties. Other servers led in 4 comparisons. With the firewall on, jetgate leads
in **334 of 334**. For each workload, metric and core count (2, 4, 8, 16, 32), we compare jetgate
with the best result from any other server. For single runs, differences below 3% count as ties.
<!-- end -->

- Throughput is in requests per second. Higher is better.
- "99% within" shows how long it took to answer 99 out of every 100 requests at full load. Lower is better.
- The complete tables, one page for each number of cores, are in [`bench/results/field`](../bench/results/field).

## Throughput by workload

For each load and core count, we divided jetgate’s request rate by the highest rate among the other servers. The table shows
the range of those ratios. Below 1×, another server handled more requests per second.

<!-- leads -->
| Workload | jetgate peak (req/s) | Ratio range | Test with the lowest ratio |
| --- | ---: | ---: | --- |
| Firewall on | 1,157,129 | 10 to 49× | Every request different, 4 cores (Zentinel) |
| Firewall on, by connections | 520,685 | 7.0 to 43× | 1 connection, 32 cores (Zentinel) |
| Firewall on, HTTPS | 472,824 | 4.7 to 40× | 64 KB, 4 cores (Zentinel) |
| Reverse proxy | 1,737,396 | 1.17 to 2.2× | Few connections, 32 cores (Angie) |
| Reverse proxy, by connections | 1,761,307 | 0.91 to 1.65× | 4 connections, 2 cores (Angie) |
| Files | 3,973,632 | 1.09 to 2.5× | 1 KB, few connections, 4 cores (lighttpd) |
| Cache | 4,050,979 | 1.70 to 4.5× | 64 KB, 2 cores (OpenResty) |
| HTTPS | 1,479,119 | 1.06 to 1.88× | 64 KB, 2 cores (H2O) |
| HTTP/2 | 1,762,150 | 1.29 to 2.1× | 1 KB, few connections, 2 cores (H2O) |
| HTTP/3 | 1,617,787 | 1.45 to 2.2× | 1 KB, few connections, 2 cores (H2O) |
<!-- end -->

## With a web application firewall

Each server inspected every request with the OWASP Core Rule Set 4.32.0. Before the test, each had to block the same four attacks.

<!-- with -->
On 32 cores, the client used 1,015 of 1,024 requested connections, except for Traefik (116 of 128).

|  | Every request different | Remaining throughput | Same request | 99% within | Processor time | Memory | Firewall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| **jetgate** | **520,178** | **30.2%** | **1,157,129** | **2&nbsp;ms** | **63&nbsp;µs** | **64&nbsp;MB** | **built in** |
| Zentinel | 13,107 | 60.1% | 13,635 | 82&nbsp;ms | 1,053&nbsp;µs | 281&nbsp;MB | ZentinelSec, a separate program |
| OpenResty | 12,684 | 1.3% | 21,332 | 515&nbsp;ms | 2,589&nbsp;µs | 393&nbsp;MB | ModSecurity 3 |
| nginx | 12,476 | 1.3% | 21,075 | 506&nbsp;ms | 2,641&nbsp;µs | 393&nbsp;MB | ModSecurity 3 |
| Angie | 12,216 | 1.0% | 21,851 | 569&nbsp;ms | 2,683&nbsp;µs | 399&nbsp;MB | ModSecurity 3 |
| Envoy | 9,335 | 3.9% | 15,678 | 202&nbsp;ms | 3,138&nbsp;µs | 412&nbsp;MB | Coraza |
| HAProxy | 7,968 | 1.3% | 23,643 | 321&nbsp;ms | 3,935&nbsp;µs | 305&nbsp;MB | Coraza, a separate program |
| Caddy | 7,124 | 8.7% | 21,049 | 723&nbsp;ms | 4,411&nbsp;µs | 535&nbsp;MB | Coraza |
| Apache | 6,057 | 1.3% | 9,713 | 877&nbsp;ms | 5,455&nbsp;µs | 435&nbsp;MB | ModSecurity 2 |
| OpenLiteSpeed | 5,595 | 1.2% | 9,379 | 320&nbsp;ms | 2,959&nbsp;µs | 160&nbsp;MB | ModSecurity 3 |
| Traefik | 3,687 | 1.3%* | 5,246 | 176&nbsp;ms | 8,110&nbsp;µs | 33,868&nbsp;MB* | Coraza, as WebAssembly |

\* The memory of Traefik is no error. Its plugin loads one copy of the firewall, a WebAssembly module, for every request that is checked at
the same time, and each copy takes about 0.3 GB. Memory use grew with the number of connections (2.3 GB with 8, 4.1 GB with 16, 8.4 GB with
30, 18.9 GB with 63, 33.9 GB with 116). We requested 4 connections per core for Traefik and 32 for the other servers. [Other users report
similar memory use](https://github.com/jcchavezs/coraza-http-wasm-traefik/issues/9). For Traefik’s remaining throughput, we compared runs
with the same connection count. With the firewall on, every request used a different URL. With it off, the client repeated one URL. The
percentage reflects both changes.
<!-- end -->

### Why the gap is this wide

<!-- why -->
With the same rules enabled, jetgate used 0.063 ms of CPU time per request. OpenResty with ModSecurity 3 used 2.6 ms. At full CPU use, 32
cores provide 32 seconds of CPU time each second. That gives an estimate of 512,000 requests per second for jetgate and 12,400 for
OpenResty. We measured 520,178 and 12,684, respectively.
<!-- end -->

jetgate reads each value once and finds out in this one pass which rules could match it. It skips the others. Rules that always have the
same result run once, at the start. [How the firewall works](firewall.md)

When the same request is repeated, jetgate reuses the result of the rules for the same values.

The table shows throughput at each core count. Every request used a different URL.

<!-- sizes-with -->
|  | 2 cores | 4 cores | 8 cores | 16 cores | 32 cores |
| --- | ---: | ---: | ---: | ---: | ---: |
| **jetgate** | **37,692** | **68,764** | **133,737** | **262,460** | **520,178** |
| Zentinel | 3,602 | 6,865 | 12,229 | 15,419 | 13,107 |
| OpenResty | 855 | 1,660 | 3,321 | 6,246 | 12,684 |
| nginx | 838 | 1,613 | 3,247 | 6,162 | 12,476 |
| Angie | 854 | 1,634 | 3,303 | 6,252 | 12,216 |
| Envoy | 838 | 1,570 | 2,909 | 5,088 | 9,335 |
| HAProxy | 601 | 1,193 | 2,371 | 4,370 | 7,968 |
| Caddy | 606 | 1,175 | 2,276 | 4,074 | 7,124 |
| Apache | 494 | 905 | 1,762 | 3,096 | 6,057 |
| OpenLiteSpeed | 746 | 1,437 | 2,872 | 5,513 | 5,595 |
| Traefik | 309 | 597 | 1,168 | 2,122 | 3,687 |
<!-- end -->

Four servers have no result here. No free firewall that reads these rules was found for H2O and lighttpd. The free
[module for Varnish](https://github.com/xdecock/vmod-modsecurity) was last changed in 2023 and has not been tested. Pingora is a library
for building servers, and Zentinel is based on it.

## Without a web application firewall

The client kept the connections open. The application returned 1 KB per request, except in the 64 KB test.

<!-- without -->
On 32 cores, the client used 1,015 of 1,024 requested connections. For the lighter load it used 116 of 128.

|  | Every request different | Same request | 116 connections | 64 KB answer | 99% within | Processor time | Memory |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **jetgate** | **1,720,114** | **1,737,396** | **1,233,606** | **731,471** | **0.9&nbsp;ms** | **18&nbsp;µs** | **11&nbsp;MB** |
| Angie | 1,244,962 | 1,209,095 | 1,056,488 | 492,723 | 1.1&nbsp;ms | 26&nbsp;µs | 241&nbsp;MB |
| nginx | 992,523 | 1,214,381 | 1,042,142 | 497,995 | 1.4&nbsp;ms | 33&nbsp;µs | 244&nbsp;MB |
| OpenResty | 991,608 | 1,217,669 | 1,025,441 | 495,292 | 1.5&nbsp;ms | 33&nbsp;µs | 248&nbsp;MB |
| HAProxy | 635,303 | 644,384 | 743,526 | 236,310 | 12.8&nbsp;ms | 50&nbsp;µs | 179&nbsp;MB |
| H2O | 595,470 | 660,968 | 547,203 | 358,935 | 15.2&nbsp;ms | 50&nbsp;µs | 95&nbsp;MB |
| lighttpd | 532,911 | 521,881 | 389,173 | 55,009 | 3.2&nbsp;ms | 60&nbsp;µs | 20&nbsp;MB |
| Apache | 473,962 | 491,953 | 427,990 | 213,935 | 5.1&nbsp;ms | 70&nbsp;µs | 323&nbsp;MB |
| OpenLiteSpeed | 468,073 | 504,933 | 503,901 | 145,436 | 3.8&nbsp;ms | 35&nbsp;µs | 45&nbsp;MB |
| Pingora | 349,486 | 369,067 | 303,337 | 201,379 | 35.0&nbsp;ms | 89&nbsp;µs | 138&nbsp;MB |
| Envoy | 238,489 | 227,205 | 209,598 | 198,689 | 8.7&nbsp;ms | 136&nbsp;µs | 169&nbsp;MB |
| Traefik | 237,975 | 287,418 | 277,755 | 209,306 | 39.8&nbsp;ms | 122&nbsp;µs | 348&nbsp;MB |
| Caddy | 82,083 | 87,590 | 65,442 | 105,497 | 70.8&nbsp;ms | 276&nbsp;µs | 205&nbsp;MB |
| Varnish | 80,288 | 86,716 | 76,320 | 75,065 | 46.8&nbsp;ms | 170&nbsp;µs | 664&nbsp;MB |
| Zentinel | 21,809 | 22,833 | 23,346 | 10,479 | 51.2&nbsp;ms | 165&nbsp;µs | 463&nbsp;MB |
<!-- end -->

Every server in this table asks the application for each request. Varnish is a cache, so here it is told to forward (`return (pass)`). What it
does from memory stands in the table of the cache, next to the other servers with their caches on.

## Throughput by core count

With the firewall off, the client requested 32 connections per core and used a different URL for every request.

<!-- sizes -->
|  | 2 cores | 4 cores | 8 cores | 16 cores | 32 cores |
| --- | ---: | ---: | ---: | ---: | ---: |
| **jetgate** | **89,580** | **208,435** | **406,024** | **800,358** | **1,720,114** |
| Angie | 68,508 | 141,964 | 301,071 | 581,950 | 1,244,962 |
| nginx | 68,426 | 142,601 | 299,894 | 553,011 | 992,523 |
| OpenResty | 68,565 | 142,284 | 295,921 | 568,990 | 991,608 |
| HAProxy | 57,060 | 96,484 | 185,854 | 343,957 | 635,303 |
| H2O | 64,650 | 128,580 | 246,829 | 435,270 | 595,470 |
| lighttpd | 38,293 | 68,237 | 137,713 | 264,545 | 532,911 |
| Apache | 31,547 | 55,624 | 114,833 | 236,242 | 473,962 |
| OpenLiteSpeed | 62,298 | 124,210 | 249,048 | 466,298 | 468,073 |
| Pingora | 35,910 | 56,545 | 93,550 | 182,284 | 349,486 |
| Envoy | 21,767 | 40,151 | 71,451 | 136,622 | 238,489 |
| Traefik | 27,035 | 48,065 | 84,085 | 168,439 | 237,975 |
| Caddy | 15,699 | 28,034 | 46,172 | 87,158 | 82,083 |
| Varnish | 19,111 | 32,221 | 46,958 | 74,435 | 80,288 |
| Zentinel | 26,914 | 31,436 | 25,217 | 24,136 | 21,809 |
<!-- end -->

## Files, cache, HTTPS, HTTP/2 and HTTP/3

Each response contained 1 KB. An empty cell means the server lacks that feature or the test produced no result.

<!-- scenes -->
| 32 cores | File | Cache | HTTPS | HTTP/2 | HTTP/3 |
| --- | ---: | ---: | ---: | ---: | ---: |
| **jetgate** | **3,973,632** | **4,050,979** | **1,479,119** | **1,758,323** | **1,431,439** |
| lighttpd | 1,780,991 |  | 356,702 | 459,718 |  |
| nginx | 1,721,781 | 898,159 | 785,478 | 831,692 | 923,766 |
| Angie | 1,710,215 | 651,089 | 683,842 | 815,666 | 878,638 |
| OpenResty | 1,709,142 | 903,614 | 788,697 | 815,227 | 923,856 |
| H2O | 1,056,003 |  | 460,111 | 576,603 | 332,025 |
| OpenLiteSpeed | 1,009,024 | 317,893 | 356,338 | 424,917 | 309,072 |
| HAProxy |  | 814,710 | 427,153 | 523,274 | 453,397 |
| Apache | 574,272 | 688,795 | 292,617 | 141,733 |  |
| Varnish |  | 581,465 | 51,512 | 46,154 |  |
| Pingora |  |  | 249,024 | 259,685 |  |
| Traefik |  |  | 224,532 | 102,823 | 63,983 |
| Envoy |  |  | 198,119 | 206,293 | 99,477 |
| Caddy | 176,952 |  | 73,362 | 56,651 | 46,994 |
| Zentinel |  |  | 18,945 | 43,334 |  |
<!-- end -->

<!-- scenes-small -->
| 2 cores | File | Cache | HTTPS | New HTTPS connections | HTTP/2 | HTTP/3 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **jetgate** | **221,779** | **224,367** | **78,838** | **9,064** | **120,502** | **112,086** |
| lighttpd | 193,081 |  | 30,318 | 3,941 | 37,274 |  |
| nginx | 151,632 | 116,943 | 52,535 | 3,725 | 57,520 | 62,510 |
| OpenResty | 147,067 | 119,455 | 52,251 | 3,951 | 56,678 | 62,504 |
| Angie | 146,449 | 114,820 | 52,081 | 3,701 | 55,294 | 61,941 |
| OpenLiteSpeed | 136,180 | 56,594 | 52,213 | 2,716 | 74,144 | 56,691 |
| H2O | 134,276 |  | 54,962 | 5,827 | 90,824 | 25,207 |
| HAProxy |  | 108,146 | 46,046 | 3,267 | 50,133 | 36,270 |
| Varnish |  | 63,781 | 16,313 | 2,860 | 7,415 |  |
| Apache | 42,845 | 46,786 | 22,463 | 2,912 | 12,451 |  |
| Pingora |  |  | 26,728 | 3,458 | 27,985 |  |
| Traefik |  |  | 26,150 | 3,890 | 16,121 | 12,942 |
| Caddy | 24,220 |  | 14,101 | 3,479 | 9,638 | 9,315 |
| Zentinel |  |  | 24,102 | 2,350 | 21,617 |  |
| Envoy |  |  | 20,496 | 2,439 | 20,980 | 10,175 |
<!-- end -->

## From 1 to 10,240 connections

<!-- connections -->
On 32 cores, the client split the connections evenly across its threads. The first two columns show how many connections it requested and used.

With the firewall on, each request used a different URL.

| Requested | Used | jetgate (req/s) | 99% within | Memory | Fastest competitor (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 10,317 | 0.10&nbsp;ms | 42.8&nbsp;MB | 1,464 (Zentinel) |
| 4 | 4 | 36,590 | 0.12&nbsp;ms | 42.9&nbsp;MB | 4,994 (Zentinel) |
| 16 | 16 | 144,490 | 0.12&nbsp;ms | 43.3&nbsp;MB | 17,218 (Zentinel) |
| 64 | 58 | 405,324 | 0.20&nbsp;ms | 44.2&nbsp;MB | 12,995 (Zentinel) |
| 256 | 232 | 520,685 | 0.59&nbsp;ms | 47.6&nbsp;MB | 13,746 (Zentinel) |
| 1,024 | 1,015 | 512,077 | 2.40&nbsp;ms | 60.2&nbsp;MB | 12,535 (OpenResty) |
| 4,096 | 4,089 | 520,203 | 8.45&nbsp;ms | 96.6&nbsp;MB | 12,039 (OpenResty) |
| 10,240 | 10,237 | 461,291 | 23.31&nbsp;ms | 177.9&nbsp;MB | 12,202 (OpenResty) |

With the firewall off, the client repeated the same request.

| Requested | Used | jetgate (req/s) | 99% within | Memory | Fastest competitor (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 17,796 | 0.06&nbsp;ms | 2.3&nbsp;MB | 16,554 (Angie) |
| 4 | 4 | 60,251 | 0.08&nbsp;ms | 2.4&nbsp;MB | 56,125 (Angie) |
| 16 | 16 | 233,269 | 0.08&nbsp;ms | 2.8&nbsp;MB | 223,052 (Angie) |
| 64 | 58 | 854,170 | 0.09&nbsp;ms | 3.4&nbsp;MB | 726,513 (OpenResty) |
| 256 | 232 | 1,761,307 | 0.21&nbsp;ms | 4.8&nbsp;MB | 1,218,216 (Angie) |
| 1,024 | 1,015 | 1,745,506 | 0.78&nbsp;ms | 10.0&nbsp;MB | 1,214,733 (OpenResty) |
| 4,096 | 4,089 | 1,753,848 | 2.71&nbsp;ms | 30.5&nbsp;MB | 1,261,657 (Angie) |
| 10,240 | 10,237 | 1,341,254 | 8.11&nbsp;ms | 55.3&nbsp;MB | 1,028,124 (Angie) |
<!-- end -->

## Where another server leads

<!-- behind -->
|  | Measured | jetgate | Best | Difference | Server |
| --- | --- | ---: | ---: | ---: | --- |
| Reverse proxy, by connections, 4 connections, 2 cores | 99.9% of responses within | 0.089 ms | 0.072 ms | Angie 19.1% less | Angie |
| Reverse proxy, by connections, 4 connections, 2 cores | 99% of responses within | 0.079 ms | 0.067 ms | Angie 15.2% less | Angie |
| Reverse proxy, by connections, 4 connections, 2 cores | Requests per second | 62,280 | 68,470 | jetgate 9.0% fewer | Angie |
| Reverse proxy, by connections, 4 connections, 4 cores | Processor time per request | 27.9 µs | 26.1 µs | Angie 6.4% less | Angie |
<!-- end -->

## Zero-Loss Upgrades under load

| Measured for 60 seconds on 28 December 2026 | |
| --- | ---: |
| Requests answered | 1,880,880 |
| Changes of the configuration | 51 |
| Takeovers by a new process, as in an upgrade | 17 |
| **Requests lost** | **0** |
| Longest time for one response | 59 ms |
| Fewest responses in a tenth of a second | 869 |

[`bench/changes.py`](../bench/changes.py) changes the configuration of a running jetgate every half second, and every two seconds a new
process of the program takes over from the running one. Meanwhile 64 clients request a page over HTTP/1.1: a third without a pause, a third
with pauses of up to 50 ms, as in a browser, and a third over a new connection each time, 606,867 connections in all. A request counts as
lost when its connection is refused or closed early, or when the response is not the complete page. The clients set the pace, so the number
of requests is no measure of speed. A first run of the same length answered 2,100,503 requests with 57 changes and 18 takeovers, and lost
none either. The result of the second run is in [`bench/results/changes.json`](../bench/results/changes.json).

## Rebuild the tables and charts

From the repository root, run `python3 bench/report.py --check` to compare the published results with the recorded samples.
If a table or chart differs, run `python3 bench/publish.py bench/results/field` to rebuild it. This keeps the original samples
and measurement date. Run the check again to confirm the result.

Before replacing any table, the publisher checks the load names, the server results and all four latency percentiles
(p50, p90, p99 and p99.9) in each clean sample. Each pass must account for every server included in that load, even when it did
not answer or other programs disturbed every attempt. If a record is missing, the publisher names the server and the load and
leaves the published results unchanged.

The `pass` column in `all.csv` keeps the number from the sample file.
If a server first responds on pass 2, its first row for that load is numbered 2. Run `python3 bench/test_report.py`
to check these cases without running a benchmark.

## Test method

[`bench/field.sh`](../bench/field.sh) runs the tests. [`bench/publish.py`](../bench/publish.py) turns the output into the tables and charts on this page.
To repeat the tests, use a machine with no other workloads.

1. Install the servers with `bench/images.sh`, `bench/sources.sh` and `bench/loads.sh`.
2. Install the firewalls with `bench/firewalls.sh`.
3. Set `IMAGES` to the folder from steps 1 and 2 and run `IMAGES=/path/to/images bench/calm.sh bench/field.sh JETGATE`.
   See [`bench/servers.py`](../bench/servers.py) for each server’s configuration.

- **The tested program.** This is the released version 1.0.0 for x86-64 (SHA-256 `60968c46c826abe9…`). It was built with
  [`bench/learn.py`](../bench/learn.py), which builds it twice and lets the compiler learn from a run of the server in between
  (profile-guided optimization). A plain `cargo build --release` gives a slower program. The other servers are the official images, or were
  built by `bench/sources.sh` and `bench/firewalls.sh`, where the options of each build can be read.
- **Kernel interface.** jetgate ran over epoll in all tests (`JETGATE_WITHOUT_IO_URING=1`), as it does in containers, where io_uring is
  usually blocked. Without this setting it uses io_uring wherever the system permits it.
- **Servers that wait.** Three servers leave much of their processor time unused in some tests, because their requests wait for something else.
  - HAProxy sends 64 KB from its cache with pauses of up to 200 ms, because the response and its header do not fit into one buffer of our
    configuration (`tune.bufsize 65536`). In a trial with 128 KB the pauses were gone. Its results in this test are therefore too low, and we
    are measuring the cache tests of all servers again.
  - Zentinel is fastest on 4 cores with the firewall off and uses 11% of 32 cores. It runs with one thread for each core, as in the example of
    its makers. After each response, all threads update the state of the application behind one shared lock.
  - H2O uses 32% to 51% of its cores over HTTP/3 with 32 connections for each core. Half of its responses take 25 ms or longer. Five other
    settings of its QUIC options did not change that in a trial.
- **Requests.** Where every request is different, each one has an address, a cookie, a browser and a referrer that did not occur before.
  Elsewhere the same request is repeated, which favours servers that store something about it, as jetgate does. All requests are GET requests
  without a body. The size of every response is verified. HTTP/1.1 and HTTPS come from [wrk](https://github.com/wg/wrk), the steady load from
  wrk2, HTTP/2 and HTTP/3 from h2load, with 10 streams for each connection. [`bench/loads.sh`](../bench/loads.sh) builds all three with small
  patches against limits of their own: the threads of h2load waited for each other to write their log, wrk2 rounded its pauses to whole
  milliseconds, and the TLS library of wrk made its threads wait. When wrk2 paused while it opened its connections, a part of them sent
  their requests at the same moment for the rest of the sample, which slowed one server or another by chance. Each connection now has a
  moment of its own, drawn at random once and the same for every server. wrk also counted the time while thousands of connections open,
  which says little about the load itself, so with 1,024 connections or more every server gets three seconds of the same load before its
  sample.
<!-- machine -->
- **Machine.** Intel Xeon 6731E with 96 cores at 2.4 GHz, Linux 6.8.0, rented for these tests, with nothing else running. The last
  sample is of 31 December 2026.
<!-- end -->
- **Placement.** Client, server and application run on the same machine, each on cores of its own, and everything else on two further
  cores. Client and application together get 3.5 times the cores of the server, for new HTTPS
  connections 9 times or more, as far as the machine has them. With files and the cache the application is idle, so most of these cores
  go to the client. The clock of all cores is fixed at four fifths of the highest, so that no server gets a faster one while others work less.
  Idle cores do not enter their deepest sleep (C6). With it, the same server gave 3,300 or 9,400 requests per second over one connection.
- **Connections.** Each client thread opens the same number of connections. To divide them evenly, the client may use up to 10% fewer
  connections than requested. The charts group tests by the requested load. The complete tables give the actual count for each test.
- **Samples.** Every server starts afresh for each pass and a sample takes between one and five seconds. It counts only if other programs
  used at most 1% of the cores meanwhile. Otherwise it is repeated up to four times. If all attempts of another server are
  disturbed, the complete table says that it has no result. With more than one pass, we report median throughput, latency and
  processor time across the clean passes. When both servers have at least three clean passes, overlapping ranges count as a tie.
  With fewer passes for either server, differences below 3% count as a tie.
  Memory is the highest value (proportional set size). It is compared only between servers that sent at least as many
  responses as there were connections, because a server needs no memory for connections it has not accepted yet.
- **Attacks.** Before each test with a firewall every server has to answer four attacks with 403, over HTTPS too.
- **Servers that give no answer.** A server without a single response in a sample gets a second one with four times the time. If there is none
  again, the tables in `bench/results/field` say so.
- **Limits outside the server.** A few servers do not use all of their cores. The complete tables show for each result how busy the server, the
  client and the application were.
- **Versions without a firewall.** Angie 1.12.7, nginx 1.31.11, OpenResty 1.31.9.1, H2O 2.3.0-DEV, HAProxy 3.4.10, Envoy 1.36.13, Caddy
  2.11.9, Traefik 3.8.3, Apache 2.4.72, lighttpd 1.4.85, OpenLiteSpeed 1.9.6, Varnish 9.1.1, Zentinel 26.12_24, and the
  [smallest proxy](../bench/pingora/src/main.rs) that Pingora 0.9.1 allows.
- **Versions with a firewall.** Angie with ModSecurity 3.0.17, nginx 1.30.9 and OpenResty with 3.0.19, OpenLiteSpeed with 3.0.18, Apache
  with ModSecurity 2.9.17, Caddy with coraza-caddy 2.7.1, HAProxy with coraza-spoa 0.9.2, Envoy with coraza-envoy-go-filter 4.0.0 in its
  faster build, Traefik with coraza-http-wasm-traefik 0.3.0, and Zentinel with ZentinelSec 0.12.0. The firewalls of HAProxy and Zentinel
  are separate programs and share the cores of the server with them.
- **Configuration of the firewalls.** Every firewall uses the settings that its developers recommend, with `SecRuleEngine On` and
  `SecResponseBodyAccess Off`, and the Core Rule Set with its default settings (paranoia level 1). ZentinelSec and jetgate have no such
  recommendation and use the settings of ModSecurity.
- **Traefik.** With 64 connections and the firewall on it used more than 12 GB of memory. It is therefore tested by itself, with 4
  connections for each core, after 6 seconds of requests with 2 cores and up to 36 with 32. The developers of its plugin describe it as
  an early version.

### Comparing two versions

Before a release, [`bench/against.py`](../bench/against.py) runs the workloads above with just the two versions of jetgate.
On a dedicated test machine with the same tools and images, run
`IMAGES=/path/to/images bench/calm.sh python3 bench/against.py OLD NEW` as root. Use the paths to the two programs.
`bench/calm.sh` stops timers and changes CPU settings on the machine. Each workload checks that it has its own network
and mount namespaces before it changes TCP settings or mounts temporary storage.

The programs alternate starting order over three rounds on 2, 8 and 32 cores. We compare throughput, p99 and p99.9 latency,
CPU time per request and memory. We omit the fixed request rate at steady load and the response timers that start after a handshake.
If the median gets more than 3% worse and every new reading is worse than every old one, the tool repeats that workload.
The same rule across all six rounds determines whether the change blocks the release.

Run `python3 bench/against.py --read against` to review the saved results. A failed or missing pass, a missing measurement
or different loads stop the comparison. Check the logs in `against/old/results` and `against/new/results` before starting a new run.

## What these results do not show

- **The project measured its own server.** For this reason the scripts, the configuration of every server and all samples are public.
- **The application answers immediately,** so that the web server is the limit. If an application needs 50 ms for a page, a visitor hardly
  notices a faster web server. The difference is in how many visitors one machine can serve, and in what the firewall costs.
- **Rates from different tests cannot be compared.** The number of cores and their clock, the size of the response, several requests in one
  packet (pipelining) and a firewall each change a rate severalfold. This test uses no pipelining.
- **There is no network in between.** Client, server and application run on one machine with one type of processor.

## Servers that have not been tested

- **NGINX Plus, HAProxy Enterprise and LiteSpeed Enterprise.** They are commercial products with their own firewalls.
- **[Tempesta FW](https://github.com/tempesta-tech/tempesta).** It runs inside a modified Linux kernel. According to its developers, it is
  three times as fast as nginx or HAProxy. In that case it is faster than jetgate without a firewall.
- **[Sylvode WAF](https://github.com/sylvode/waf).** It stores the OWASP rules in its own format.

## Results published by others

- A developer of nginx [tested nginx with ModSecurity 3](https://github.com/defanator/modsecurity-performance/wiki) from 2017 to 2020. In
  September 2019 it processed 103,880 requests per second without the rules and 1,619 with them, which is 1.6%.
- LiteSpeed [tested a PHP page](https://blog.litespeedtech.com/2019/12/02/modsecurity-performance-apache-nginx-litespeed/) in 2019. With
  the rules enabled, nginx kept 4.9% of its throughput, OpenLiteSpeed 9.0% and the commercial LiteSpeed Enterprise 49.8%.
- The published benchmarks of [nginx](https://blog.nginx.org/blog/testing-the-performance-of-nginx-and-nginx-plus-web-servers),
  [HAProxy](https://www.haproxy.com/blog/haproxy-forwards-over-2-million-http-requests-per-second-on-a-single-aws-arm-instance),
  [H2O](https://h2o.examp1e.net/benchmarks.html) and [OpenResty](https://openresty.org/en/benchmark.html) do not include a firewall.

