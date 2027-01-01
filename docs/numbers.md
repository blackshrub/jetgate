# Test results and method

We tested 15 web servers. The tables separate results with the firewall on from those with it off.
You can inspect the [scripts, configurations and raw output](../bench) or [repeat the tests](#test-method).
If you know a faster configuration or want us to include another server, [open an issue](https://github.com/blackshrub/jetgate/issues).
We will test it and publish the result here.

<!-- places -->
jetgate leads in **1005 of 1033** comparisons. We recorded 26 ties. Other servers led in 2 comparisons. With the firewall on, jetgate leads
in **334 of 334**. For each workload, metric and core count (2, 4, 8, 16, 32), we compare jetgate
with the best result from any other server. With at least three clean passes per server, overlapping ranges count as ties. Otherwise, differences below 3% count as ties.
<!-- end -->

- Throughput is in requests per second. Higher is better.
- "99% within" shows how long it took to answer 99 out of every 100 requests at full load. Lower is better.
- The complete tables, one page for each number of cores, are in [`bench/results/field`](../bench/results/field).

## Charts for phones

Choose a chart for [throughput](pictures/every-rate-phone.svg), [99th percentile response time](pictures/every-p99-phone.svg),
[99.9th percentile response time](pictures/every-p999-phone.svg), [processor time](pictures/every-cpu-phone.svg) and
[memory](pictures/every-memory-phone.svg). Each column shows one core count.

## Throughput by workload

For each load and core count, we divided jetgate’s request rate by the highest rate among the other servers. The table shows
the range of those ratios. Below 1×, another server handled more requests per second.

<!-- leads -->
| Workload | jetgate peak (req/s) | Ratio range | Test with the lowest ratio |
| --- | ---: | ---: | --- |
| Firewall on | 1,157,129 | 10 to 49× | Every request different, 4 cores (Zentinel) |
| Firewall on, by connections | 520,685 | 7.0 to 43× | 1 connection, 32 cores (Zentinel) |
| Firewall on, HTTPS | 472,824 | 4.7 to 41× | 64 KB, 4 cores (Zentinel) |
| Reverse proxy | 1,737,396 | 1.19 to 2.2× | Few connections, 32 cores (Angie) |
| Reverse proxy, by connections | 1,712,549 | 0.99 to 1.70× | 4 connections, 2 cores (H2O) |
| Files | 3,973,632 | 1.10 to 2.5× | 1 KB, few connections, 2 cores (lighttpd) |
| Cache | 4,037,978 | 1.71 to 4.6× | 64 KB, 2 cores (OpenResty) |
| HTTPS | 1,479,119 | 1.07 to 1.88× | 64 KB, 2 cores (H2O) |
| HTTP/2 | 1,762,150 | 1.29 to 2.1× | 1 KB, few connections, 2 cores (H2O) |
| HTTP/3 | 1,585,149 | 1.46 to 2.2× | 1 KB, few connections, 2 cores (H2O) |
<!-- end -->

## With a web application firewall

Each server inspected every request with the OWASP Core Rule Set 4.32.0. Before the test, each had to block the same four attacks.

<!-- with -->
On 32 cores, the client used 1,015 of 1,024 requested connections, except for Traefik (116 of 128).

|  | Every request different | Remaining throughput | Same request | 99% within | Processor time | Memory | Firewall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| **jetgate** | **520,178** | **30.2%** | **1,157,129** | **2&nbsp;ms** | **63&nbsp;µs** | **64&nbsp;MiB** | **built in** |
| Zentinel | 12,989 | 59.6% | 13,577 | 83&nbsp;ms | 1,053&nbsp;µs | 281&nbsp;MiB | ZentinelSec, a separate program |
| OpenResty | 12,613 | 1.0% | 21,332 | 515&nbsp;ms | 2,598&nbsp;µs | 394&nbsp;MiB | ModSecurity 3 |
| nginx | 12,476 | 1.1% | 21,075 | 506&nbsp;ms | 2,642&nbsp;µs | 393&nbsp;MiB | ModSecurity 3 |
| Angie | 12,216 | 1.0% | 21,696 | 569&nbsp;ms | 2,683&nbsp;µs | 400&nbsp;MiB | ModSecurity 3 |
| Envoy | 9,335 | 4.4% | 15,580 | 213&nbsp;ms | 3,138&nbsp;µs | 416&nbsp;MiB | Coraza |
| HAProxy | 7,968 | 1.3% | 23,643 | 332&nbsp;ms | 3,935&nbsp;µs | 325&nbsp;MiB | Coraza, a separate program |
| Caddy | 7,124 | 9.8% | 19,909 | 827&nbsp;ms | 4,411&nbsp;µs | 535&nbsp;MiB | Coraza |
| Apache | 6,057 | 1.3% | 9,679 | 864&nbsp;ms | 5,429&nbsp;µs | 435&nbsp;MiB | ModSecurity 2 |
| OpenLiteSpeed | 5,521 | 1.2% | 9,379 | 305&nbsp;ms | 2,971&nbsp;µs | 163&nbsp;MiB | ModSecurity 3 |
| Traefik | 3,806 | 1.4%* | 5,444 | 154&nbsp;ms | 8,110&nbsp;µs | 33,868&nbsp;MiB* | Coraza, as WebAssembly |

\* The memory of Traefik is no error. Its plugin loads one copy of the firewall, a WebAssembly module, for every request that is checked at
the same time, and each copy takes about 0.3 GiB. Memory use grew with the number of connections (2.3 GiB with 8, 4.7 GiB with 16, 8.2 GiB
with 30, 18.4 GiB with 63, 33.1 GiB with 116). We requested 4 connections per core for Traefik and 32 for the other servers. [Other users
report similar memory use](https://github.com/jcchavezs/coraza-http-wasm-traefik/issues/9). For Traefik’s remaining throughput, we compared
runs with the same connection count. With the firewall on, every request used a different URL. With it off, the client repeated one URL. The
percentage reflects both changes.
<!-- end -->

### Why the gap is this wide

<!-- why -->
With the same rules enabled, jetgate used 0.063 ms of CPU time per request. OpenResty with ModSecurity 3 used 2.6 ms. At full CPU use, 32
cores provide 32 seconds of CPU time each second. That gives an estimate of 512,000 requests per second for jetgate and 12,300 for
OpenResty. We measured 520,178 and 12,613, respectively.
<!-- end -->

jetgate reads each value once and finds out in this one pass which rules could match it. It skips the others. Rules that always have the
same result run once, at the start. [How the firewall works](firewall.md)

When the same request is repeated, jetgate reuses the result of the rules for the same values.

The table shows throughput at each core count. Every request used a different URL.

<!-- sizes-with -->
|  | 2 cores | 4 cores | 8 cores | 16 cores | 32 cores |
| --- | ---: | ---: | ---: | ---: | ---: |
| **jetgate** | **37,692** | **68,438** | **133,737** | **262,460** | **520,178** |
| Zentinel | 3,602 | 6,865 | 12,229 | 15,419 | 12,989 |
| OpenResty | 855 | 1,646 | 3,301 | 6,240 | 12,613 |
| nginx | 838 | 1,613 | 3,247 | 6,162 | 12,476 |
| Angie | 854 | 1,634 | 3,303 | 6,178 | 12,216 |
| Envoy | 823 | 1,570 | 2,885 | 5,088 | 9,335 |
| HAProxy | 594 | 1,213 | 2,356 | 4,370 | 7,968 |
| Caddy | 606 | 1,175 | 2,274 | 4,043 | 7,124 |
| Apache | 494 | 881 | 1,732 | 3,072 | 6,057 |
| OpenLiteSpeed | 739 | 1,433 | 2,862 | 5,513 | 5,521 |
| Traefik | 309 | 597 | 1,162 | 2,092 | 3,806 |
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
| **jetgate** | **1,720,114** | **1,737,396** | **1,233,606** | **731,471** | **0.9&nbsp;ms** | **18&nbsp;µs** | **11&nbsp;MiB** |
| Angie | 1,244,962 | 1,213,237 | 1,037,461 | 492,723 | 1.2&nbsp;ms | 26&nbsp;µs | 241&nbsp;MiB |
| OpenResty | 1,219,369 | 1,210,283 | 1,005,364 | 494,526 | 1.4&nbsp;ms | 26&nbsp;µs | 248&nbsp;MiB |
| nginx | 1,167,521 | 1,197,928 | 1,011,911 | 490,103 | 1.4&nbsp;ms | 28&nbsp;µs | 244&nbsp;MiB |
| HAProxy | 633,173 | 645,101 | 743,526 | 236,310 | 15.2&nbsp;ms | 50&nbsp;µs | 179&nbsp;MiB |
| H2O | 594,660 | 660,968 | 547,203 | 357,967 | 15.2&nbsp;ms | 51&nbsp;µs | 95&nbsp;MiB |
| lighttpd | 514,516 | 514,811 | 389,173 | 55,009 | 3.0&nbsp;ms | 62&nbsp;µs | 23&nbsp;MiB |
| Apache | 474,788 | 495,032 | 429,700 | 214,780 | 5.2&nbsp;ms | 69&nbsp;µs | 325&nbsp;MiB |
| OpenLiteSpeed | 468,073 | 524,126 | 527,159 | 145,436 | 3.8&nbsp;ms | 35&nbsp;µs | 45&nbsp;MiB |
| Pingora | 345,734 | 354,413 | 303,337 | 201,379 | 26.5&nbsp;ms | 89&nbsp;µs | 143&nbsp;MiB |
| Traefik | 237,975 | 283,605 | 273,743 | 209,219 | 34.2&nbsp;ms | 122&nbsp;µs | 369&nbsp;MiB |
| Envoy | 210,676 | 224,500 | 209,598 | 196,848 | 11.0&nbsp;ms | 153&nbsp;µs | 169&nbsp;MiB |
| Varnish | 79,717 | 86,510 | 76,320 | 74,843 | 46.8&nbsp;ms | 170&nbsp;µs | 678&nbsp;MiB |
| Caddy | 72,647 | 79,501 | 59,497 | 93,100 | 74.3&nbsp;ms | 309&nbsp;µs | 220&nbsp;MiB |
| Zentinel | 21,806 | 22,833 | 23,346 | 10,479 | 51.0&nbsp;ms | 165&nbsp;µs | 495&nbsp;MiB |
<!-- end -->

Every server in this table asks the application for each request. Varnish is a cache, so here it is told to forward (`return (pass)`). What it
does from memory stands in the table of the cache, next to the other servers with their caches on.

## Throughput by core count

With the firewall off, the client requested 32 connections per core and used a different URL for every request.

<!-- sizes -->
|  | 2 cores | 4 cores | 8 cores | 16 cores | 32 cores |
| --- | ---: | ---: | ---: | ---: | ---: |
| **jetgate** | **89,208** | **208,435** | **405,101** | **794,078** | **1,720,114** |
| Angie | 68,418 | 141,417 | 291,165 | 581,950 | 1,244,962 |
| OpenResty | 68,533 | 141,176 | 295,921 | 576,245 | 1,219,369 |
| nginx | 68,426 | 142,601 | 299,894 | 553,011 | 1,167,521 |
| HAProxy | 55,666 | 96,484 | 185,037 | 343,957 | 633,173 |
| H2O | 64,650 | 128,201 | 246,829 | 434,695 | 594,660 |
| lighttpd | 38,274 | 67,056 | 136,073 | 263,586 | 514,516 |
| OpenLiteSpeed | 62,298 | 124,210 | 249,048 | 484,685 | 468,073 |
| Apache | 31,004 | 52,463 | 114,664 | 233,864 | 474,788 |
| Pingora | 35,699 | 55,771 | 92,748 | 177,803 | 345,734 |
| Traefik | 27,035 | 48,065 | 84,085 | 168,439 | 237,975 |
| Envoy | 21,767 | 39,663 | 71,451 | 136,622 | 210,676 |
| Caddy | 15,610 | 28,034 | 46,172 | 87,158 | 72,647 |
| Varnish | 19,021 | 32,044 | 45,974 | 73,748 | 79,717 |
| Zentinel | 26,773 | 31,436 | 25,217 | 23,829 | 21,806 |
<!-- end -->

## Files, cache, HTTPS, HTTP/2 and HTTP/3

Each response contained 1 KB. An empty cell means the server lacks that feature or the test produced no result.

<!-- scenes -->
| 32 cores | File | Cache | HTTPS | HTTP/2 | HTTP/3 |
| --- | ---: | ---: | ---: | ---: | ---: |
| **jetgate** | **3,973,632** | **4,037,978** | **1,479,119** | **1,753,475** | **1,431,439** |
| lighttpd | 1,775,391 |  | 356,702 | 465,623 |  |
| Angie | 1,710,215 | 681,287 | 732,249 | 799,633 | 878,638 |
| nginx | 1,685,545 | 898,159 | 776,565 | 830,935 | 923,766 |
| OpenResty | 1,679,285 | 903,614 | 788,697 | 815,227 | 923,856 |
| H2O | 1,056,003 |  | 451,201 | 570,693 | 337,742 |
| OpenLiteSpeed | 1,009,024 | 317,893 | 356,338 | 418,863 | 309,072 |
| HAProxy |  | 788,540 | 418,032 | 500,054 | 453,397 |
| Apache | 559,589 | 681,252 | 289,288 | 141,733 |  |
| Varnish |  | 580,421 | 51,512 | 46,265 |  |
| Pingora |  |  | 249,024 | 259,685 |  |
| Traefik |  |  | 224,532 | 112,299 | 59,605 |
| Envoy |  |  | 187,482 | 210,576 | 99,477 |
| Caddy | 176,952 |  | 73,362 | 55,053 | 46,994 |
| Zentinel |  |  | 18,945 | 41,668 |  |
<!-- end -->

<!-- scenes-small -->
| 2 cores | File | Cache | HTTPS | New HTTPS connections | HTTP/2 | HTTP/3 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **jetgate** | **221,779** | **223,586** | **78,783** | **9,064** | **119,012** | **112,086** |
| lighttpd | 193,081 |  | 30,149 | 3,929 | 37,059 |  |
| nginx | 148,278 | 116,943 | 51,501 | 3,732 | 56,363 | 62,510 |
| Angie | 147,651 | 114,820 | 52,070 | 3,701 | 55,294 | 61,491 |
| OpenResty | 147,067 | 119,317 | 52,251 | 3,951 | 56,678 | 62,504 |
| OpenLiteSpeed | 136,180 | 56,594 | 52,213 | 2,724 | 73,903 | 56,504 |
| H2O | 133,444 |  | 54,660 | 5,827 | 90,824 | 25,611 |
| HAProxy |  | 107,576 | 46,046 | 3,267 | 49,927 | 36,270 |
| Varnish |  | 63,781 | 16,313 | 2,824 | 7,415 |  |
| Apache | 42,051 | 46,786 | 21,864 | 2,908 | 12,743 |  |
| Pingora |  |  | 26,728 | 3,458 | 27,765 |  |
| Traefik |  |  | 26,150 | 3,886 | 15,965 | 12,894 |
| Caddy | 24,130 |  | 14,101 | 3,479 | 9,638 | 9,315 |
| Zentinel |  |  | 24,102 | 2,313 | 21,617 |  |
| Envoy |  |  | 20,496 | 2,434 | 20,570 | 10,175 |
<!-- end -->

## From 1 to 10,240 connections

<!-- connections -->
On 32 cores, the client split the connections evenly across its threads. The first two columns show how many connections it requested and used.

With the firewall on, each request used a different URL.

| Requested | Used | jetgate (req/s) | 99% within | Memory | Fastest competitor (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 10,291 | 0.10&nbsp;ms | 42.8&nbsp;MiB | 1,464 (Zentinel) |
| 4 | 4 | 36,590 | 0.12&nbsp;ms | 42.9&nbsp;MiB | 4,994 (Zentinel) |
| 16 | 16 | 144,490 | 0.12&nbsp;ms | 43.4&nbsp;MiB | 17,218 (Zentinel) |
| 64 | 58 | 405,324 | 0.20&nbsp;ms | 44.2&nbsp;MiB | 12,995 (Zentinel) |
| 256 | 232 | 520,685 | 0.59&nbsp;ms | 47.7&nbsp;MiB | 13,725 (Zentinel) |
| 1,024 | 1,015 | 512,077 | 2.36&nbsp;ms | 60.2&nbsp;MiB | 12,514 (OpenResty) |
| 4,096 | 4,089 | 517,063 | 8.48&nbsp;ms | 96.6&nbsp;MiB | 12,039 (OpenResty) |
| 10,240 | 10,237 | 465,762 | 22.96&nbsp;ms | 177.9&nbsp;MiB | 12,202 (OpenResty) |

With the firewall off, the client repeated the same request.

| Requested | Used | jetgate (req/s) | 99% within | Memory | Fastest competitor (req/s) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 17,762 | 0.06&nbsp;ms | 2.3&nbsp;MiB | 16,373 (nginx) |
| 4 | 4 | 58,966 | 0.08&nbsp;ms | 2.4&nbsp;MiB | 56,135 (OpenResty) |
| 16 | 16 | 232,349 | 0.08&nbsp;ms | 2.8&nbsp;MiB | 221,230 (Angie) |
| 64 | 58 | 855,259 | 0.09&nbsp;ms | 3.4&nbsp;MiB | 726,513 (OpenResty) |
| 256 | 232 | 1,712,549 | 0.22&nbsp;ms | 4.8&nbsp;MiB | 1,212,813 (Angie) |
| 1,024 | 1,015 | 1,669,857 | 0.86&nbsp;ms | 10.0&nbsp;MiB | 1,211,605 (Angie) |
| 4,096 | 4,089 | 1,675,271 | 2.89&nbsp;ms | 30.5&nbsp;MiB | 1,257,220 (Angie) |
| 10,240 | 10,237 | 1,334,534 | 8.17&nbsp;ms | 59.2&nbsp;MiB | 1,024,985 (Angie) |
<!-- end -->

## Where another server leads

<!-- behind -->
|  | Measured | jetgate | Best | Difference | Server |
| --- | --- | ---: | ---: | ---: | --- |
| Files, 64 KB, 32 cores | Memory | 6.66 MiB | 6.49 MiB | H2O 2.7% less | H2O |
| Files, 64 KB, 2 cores | Memory | 1.75 MiB | 1.71 MiB | lighttpd 2.3% less | lighttpd |
<!-- end -->

## Zero-Loss Upgrades under load

| Measured for 60 seconds on 28 December 2026 | |
| --- | ---: |
| Requests answered | 1,880,880 |
| Configuration reloads | 51 |
| Takeovers by a new process, as in an upgrade | 17 |
| **Requests lost** | **0** |
| Longest time for one response | 59 ms |
| Fewest responses in a tenth of a second | 869 |

[`bench/changes.py`](../bench/changes.py) waits half a second before each change. It writes a new configuration and runs `reload`
three times. On the fourth change it runs `restart`, so a new process takes over with the new configuration. The cycle then repeats.
The chart marks reloads with dots and takeovers with a change of color.

Meanwhile 64 clients request a page over HTTP/1.1. A third do so without a pause, a third with pauses of up to 50 ms, as in a browser,
and a third over a new connection each time, 606,867 connections in all. A request counts as
lost when its connection is refused or closed early, or when the response is not the complete page. The clients set the pace, so the number
of requests is no measure of speed. A first run of the same length answered 2,100,503 requests with 57 reloads and 18 takeovers, and lost
none either. The result of the second run is in [`bench/results/changes.json`](../bench/results/changes.json).
In this file, `changes` lists the times of the reloads and `upgrades` the times of the takeovers, in seconds from the start.
When you rebuild the pictures, the upgrade chart takes the duration from this file. Both the chart and the first picture
show how many requests were lost in that run.

For a new run, give `bench/changes.py` a positive whole number of seconds. It counts the outcome of each request
started during the run, even if the last answer arrives later. For a new connection the attempt starts when the
client begins to connect. The chart counts only answers completed in each tenth of a second. If a client misses the run or stops early, or a change fails or finishes after the run, the script
stops the test processes and writes no result.

## Rebuild the tables and charts

From the repository root, run `python3 bench/report.py --check` to compare the published results with the recorded samples.
If a table or chart differs, run `python3 bench/publish.py bench/results/field` to rebuild it. This keeps the original samples
and measurement date. Run the check again to confirm the result.

Before replacing any table, the publisher checks the load names, the server results and all four latency percentiles
(p50, p90, p99 and p99.9) in each clean sample. Each pass must account for every server included in that load, even when it did
not answer or other programs disturbed every attempt. If a record is missing, the publisher names the server and the load and
leaves the published results unchanged.

If workloads have different numbers of passes, the report gives the range at the top and the exact count for each workload.
If a server has both passes without an answer and passes disturbed by other programs, the report lists both counts.

The chart for a metric shows only workloads with a comparison for that metric. If one group remains, the wide chart puts it
in the first column. If none remain, the chart shows zero comparisons.

Memory is in MiB (1,048,576 bytes), including the `pss_mb` field in the samples and in `all.csv`.
One GiB is 1,024 MiB. The samples keep their original values and field names.

The `pass` column in `all.csv` keeps the number from the sample file.
If a server first responds on pass 2, its first row for that load is numbered 2. Run `python3 bench/test_report.py`
to check these cases without running a benchmark.

## Test method

[`bench/field.sh`](../bench/field.sh) runs the tests. [`bench/publish.py`](../bench/publish.py) turns the output into the tables and charts on this page.
To repeat the tests, use a machine with no other workloads.

1. Install the servers with `bench/images.sh`, `bench/sources.sh` and `bench/loads.sh`.
2. Install the firewalls with `bench/firewalls.sh`.
3. Set `IMAGES` to the folder from steps 1 and 2. To repeat the 1.0.0 measurements on this page with the current scripts, run
   `IMAGES=/path/to/images bench/calm.sh bench/field.sh --v1 JETGATE`. Use the path to the 1.0.0 program for `JETGATE`.
   See [`bench/servers.py`](../bench/servers.py) for each server’s configuration.

For a build with both firewall settings, omit `--v1`. Each firewall workload runs twice on the same cores, in reverse order on
alternate passes. One run compares jetgate using `rules owasp` with the other servers using OWASP. The second measures jetgate alone
with its own engine (`rules on`). Only the first run counts towards the comparison with other servers. The two measurements have
separate rows in `python3 bench/report.py --field results` and in `all.csv`. The raw engine samples are in `results/engine/`.
The report checks the rule settings, loads and CPU assignments before it pairs the samples. The 1.0.0 results contain only the
OWASP measurement.

- **The tested program.** This is the released version 1.0.0 for x86-64 (SHA-256 `60968c46c826abe9…`). It was built with
  [`bench/learn.py`](../bench/learn.py), which builds it twice and lets the compiler learn from a run of the server in between
  (profile-guided optimization). A plain `cargo build --release` gives a slower program. The other servers are the official images, or were
  built by `bench/sources.sh` and `bench/firewalls.sh`, where the options of each build can be read.
  When you build from current source, training stops if a visitor fails, the comparison client reports a difference or a fault, or a
  scheduled visit is missing. Training checks each host, HTTP version and page on both first and later visits. A duplicate
  cannot make up for a missing visit. The run must also leave counts for the site and for each forwarding mode. If a set
  is missing, check that the server can write to the counts directory. Correct the error and rerun `bench/learn.py`
  in a fresh output directory before measuring.
  [The comparison client](../bench/compare) checks how long a response remains fresh. When both reference responses give the
  same interval from `Date` to `Expires`, a response sent one second later can expire one second later. A change to the
  interval still counts as a difference.
  The client takes each page once per host in the order listed. For example, a second copy of `https://example.org/news`
  adds no visits. The client sends `/?year=2026` for `https://example.org?year=2026#news`. Use `--rounds` to repeat a
  comparison. With `--raw FOLDER`, `times.tsv` keeps the full times in milliseconds
  that decided each pair, including fractions smaller than a microsecond.
  Pass `--rounds 0` to compare answers without timing them. For a timed run, `--largest 128` leaves pages larger than 128 KiB
  out of the timings. In `times.tsv`, the first visit names the first page that fits. A tie gives neither server a win.
  If no pairs were timed, the table shows `no times`. A dash in the percentage column means the reference value was zero.
  Give `--protocols` one or more of `1`, `2` and `3`, for example `--protocols 12` for HTTP/1.1 and HTTP/2.
  Use at least one worker (`--at-once 1`) and list at least one HTTPS URL. The client checks these options and the list
  before writing the output files.
- **Pages for the compression test.** [`bench/visitors.py`](../bench/visitors.py) writes one file per visitor in each of four folders.
  The test reads every file in those folders. To go from 1,000 visitors to 100, choose a new output folder. If an extra file
  would change the input, the script names it and stops before replacing any pages.
- **Kernel interface.** jetgate ran over epoll in all tests (`JETGATE_WITHOUT_IO_URING=1`), as it does in containers, where io_uring is
  usually blocked. Without this setting it uses io_uring wherever the system permits it.
- **Servers that wait.** Three servers leave much of their processor time unused in some tests, because their requests wait for something else.
  - The original HAProxy buffer (`tune.bufsize 65536`) had no room for headers alongside a 64 KiB body. This understated HAProxy’s
    cache throughput. We [repeated all cache tests](../bench/results/cache-1.0.0/README.md) with a 128 KiB buffer for HAProxy.
    On 32 cores its median rate for 64 KiB rose from 25,411 to 438,722 requests/s. jetgate led all 20 throughput comparisons in the
    repeat. Peak memory for a 64 KiB response on 32 cores was a tie with OpenLiteSpeed. The tables above keep the original samples.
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
  On a machine with two sockets, the current runner puts the client and application together on the socket opposite the
  server when that socket has enough free cores for both. This applies to tests run one at a time. Check the CPU lists
  in the first line of each JSON Lines file before comparing runs. The results above come from a single socket.
- **Connections.** Each client thread opens the same number of connections. To divide them evenly, the client may use up to 10% fewer
  connections than requested. The charts group tests by the requested load. The complete tables give the actual count for each test.
- **Samples.** Every server starts afresh for each pass and a sample takes between one and five seconds. It counts only if other programs
  used at most 1% of the cores meanwhile. Otherwise it is repeated up to four times. If all attempts of another server are
  disturbed, the complete table says that it has no result. `bench/field.sh` lists these loads in `results/disturbed.txt`.
  The 1.0.0 run listed two such passes in [`failed.txt`](../bench/results/field/failed.txt). The report checks the
  attempts in the original samples and treats those two entries the same way.
  If a later attempt ends with no response or a refusal at the longer duration, `results/overloaded.txt` records that
  outcome for this server and load. Earlier disturbed attempts do not count as a second failure.
  A job that fails, an incomplete set of retries or a load without a clean jetgate result leaves `results/failed.txt`.
  Check the corresponding log and repeat the affected pass before publishing.
  With more than one pass, we report median throughput, latency and
  processor time across the clean passes. When both servers have at least three clean passes, overlapping ranges count as a tie.
  With fewer passes for either server, differences below 3% count as a tie.
  At each reading we add the proportional set size (PSS) of the server processes and the space allocated to open
  `memfd` files that none of these processes mapped. We count each file once and report the highest total.
  The full tables show the peak even if the server sent fewer responses than there were connections.
  The charts exclude such a series from memory comparisons. If it supplies a memory figure for the main comparison,
  `bench/publish.py` asks you to repeat the affected load before updating the table.
- **Memory in integration tests.** To check how much memory a slow client holds, the tests compare the running server's
  anonymous pages before and during a request. They read `Anonymous` in `/proc/<pid>/smaps_rollup` for the server process,
  including all its worker threads. The `RssAnon` counter in `/proc/<pid>/status` can still read zero after the first request.
  These checks are separate from the peak memory comparison above.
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

By default, both versions read the same external OWASP files. To compare their built-in rules, add `--rules` and the two settings
before the program paths. For example, `--rules on owasp OLD NEW` selects OWASP in both 1.0.0 and 2.0.0. To compare their respective
defaults, use `--rules on on OLD NEW`. In that comparison 1.0.0 uses OWASP and 2.0.0 uses the jetgate engine. Run each comparison
in a separate folder. Tests without a firewall stay the same.

The programs alternate starting order over three rounds on 2, 8 and 32 cores. We compare throughput, p99 and p99.9 latency,
CPU time per request and memory. We omit the fixed request rate at steady load and the response timers that start after a handshake.
If the median gets more than 3% worse and every new reading is worse than every old one, the tool repeats that workload.
The same rule across all six rounds determines whether the change blocks the release.

Run `python3 bench/against.py --read against` to review the saved results. A failed or missing pass, a missing measurement
or a difference in load, CPU assignments or the planned rule settings stops the comparison. Check the logs in `against/old/results` and `against/new/results` before starting a new run.

### HTTP/3 in version 2.0

Version 2.0 has a QUIC implementation of its own. Before, jetgate used a library. We compared the two on 31 December 2026 on a Xeon 6731E,
in turns on the same cores, nine rounds for each workload. The new one was faster in all nine rounds of every workload.

| Workload | Server time with the library | Server time in 1.1 | Difference |
| --- | ---: | ---: | ---: |
| 1 KB, 100 requests at once | 3.72 µs | 3.30 µs | -11.4% |
| 1 KB, one request at a time | 6.66 µs | 5.69 µs | -14.6% |
| Response of 1 MB | 992 µs | 741 µs | -25.3% |
| Upload of 1 MB | 1,025 µs | 831 µs | -18.9% |
| New connection | 1,089 µs | 355 µs | -67.4% |

Downloads over a simulated line with a round trip of 50 ms, as the mean speed of one connection:

| Line | Downloads | With the library | In 1.1 | Difference | 95% interval |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1% of the packets lost, 2 MB each | 192 | 6.3 Mbit/s | 8.6 Mbit/s | +35% | +13% to +63% |
| 0.1% of the packets lost, 4 MB each | 192 | 45.3 Mbit/s | 48.8 Mbit/s | +8% | -1% to +17% |
| 100 Mbit/s for 8 connections, 10 MB each | 48 | 12.7 Mbit/s | 13.5 Mbit/s | +6% | +1% to +12% |

With 0.1% loss, the difference can be chance. On the full line, 3,517 packets were lost instead of 9,067, about 1% of all instead of 2.7%.

In the first table, the client and the server exchange their packets in memory, so these times do not include the network functions of the
operating system.
Throughput over a network improves by less. To repeat that comparison, run this in the source of version 2.0
and at commit `3ecaaf8`, the last one we measured with the library:

```sh
cargo run --release -p http --example http3_speed
cargo run --release -p http --example http3_memory
```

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

