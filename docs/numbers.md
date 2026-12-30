# Test results and method

This page contains the results of 15 web servers on 2 to 32 processor cores, with the firewall off and with it on, the test method and its
limits. The scripts, the configuration of every server and the raw output are in [`bench`](../bench). If you find a faster configuration for
one of the servers, or a server that is missing here, please open an [issue](https://github.com/blackshrub/jetgate/issues). It will be tested
and the result published here.

<!-- places -->
jetgate leads in **788 of 793** comparisons, 5 are level and another server leads in 0. With the firewall on it leads
in **334 of 334**. A comparison is one load on 2, 4, 8, 16 or 32 cores in one measure, against the best of all other servers
in that load. Every value is one sample, and a difference below 3% counts as level.
With the firewall off, the values of the reverse proxy are the median of 3 passes, and two servers whose passes overlap count as level.

The tests with the firewall off are not complete yet. Still being measured: 1 to 10,240 connections, the steady load. The results
follow here.
<!-- end -->

- Columns without a unit are requests per second: higher is better.
- "99% within" is the time in which 99% of the requests are answered while the server is fully loaded.
- The complete tables, one page for each number of cores, are in [`bench/results/field`](../bench/results/field).

## With a web application firewall

Every server runs on two cores and inspects each request with the OWASP Core Rule Set 4.32.0. Before its test, every server had to block the
same four attacks.

<!-- with -->
|  | Every request different | Remaining throughput | Same request | 99% within | Processor time | Memory | Firewall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| **jetgate** | **38,310** | **42.7%** | **70,143** | **2&nbsp;ms** | **52&nbsp;µs** | **18&nbsp;MB** | **built in** |
| Zentinel | 3,648 | 13.5% | 5,650 | 32&nbsp;ms | 544&nbsp;µs | 70&nbsp;MB | ZentinelSec, a separate program |
| Angie | 861 | 1.3% | 1,580 | 409&nbsp;ms | 2,327&nbsp;µs | 70&nbsp;MB | ModSecurity 3 |
| OpenResty | 857 | 1.3% | 1,496 | 400&nbsp;ms | 2,335&nbsp;µs | 69&nbsp;MB | ModSecurity 3 |
| Envoy | 831 | 3.8% | 1,419 | 148&nbsp;ms | 2,372&nbsp;µs | 163&nbsp;MB | Coraza |
| nginx | 828 | 1.2% | 1,445 | 599&nbsp;ms | 2,422&nbsp;µs | 67&nbsp;MB | ModSecurity 3 |
| OpenLiteSpeed | 752 | 1.2% | 1,275 | 124&nbsp;ms | 2,664&nbsp;µs | 50&nbsp;MB | ModSecurity 3 |
| Caddy | 606 | 3.9% | 2,017 | 217&nbsp;ms | 3,278&nbsp;µs | 133&nbsp;MB | Coraza |
| HAProxy | 599 | 1.1% | 2,225 | 277&nbsp;ms | 3,288&nbsp;µs | 109&nbsp;MB | Coraza, a separate program |
| Apache | 487 | 1.6% | 945 | 595&nbsp;ms | 4,008&nbsp;µs | 80&nbsp;MB | ModSecurity 2 |
| Traefik | 309 | 1.1%* | 473 | 51&nbsp;ms | 6,471&nbsp;µs | 2,087&nbsp;MB | Coraza, as WebAssembly |
<!-- end -->

\* The firewall of Traefik needs about 150 MB for each concurrent request. It was therefore tested with 8 connections, and the remaining
throughput is relative to its own result with 8 connections.

When the same request is repeated, jetgate reuses the result of the rules for the same values.

The same test on larger servers, every request different:

<!-- sizes-with -->
|  | 2 cores | 4 cores | 8 cores | 16 cores | 32 cores |
| --- | ---: | ---: | ---: | ---: | ---: |
| **jetgate** | **38,310** | **68,931** | **134,261** | **264,082** | **522,992** |
| Zentinel | 3,648 | 6,984 | 12,364 | 15,678 | 13,108 |
| OpenResty | 857 | 1,660 | 3,318 | 6,334 | 12,622 |
| nginx | 828 | 1,586 | 3,256 | 6,152 | 12,455 |
| Angie | 861 | 1,629 | 3,293 | 6,158 | 12,317 |
| Envoy | 831 | 1,557 | 2,916 | 5,152 | 9,234 |
| HAProxy | 599 | 1,216 | 2,359 | 4,368 | 7,890 |
| Caddy | 606 | 1,181 | 2,288 | 4,047 | 7,570 |
| Apache | 487 | 912 | 1,767 | 3,000 | 5,970 |
| OpenLiteSpeed | 752 | 1,417 | 2,868 | 5,490 | 5,589 |
| Traefik | 309 | 587 | 1,160 | 2,062 | 3,805 |
<!-- end -->

Four servers have no result here. No free firewall that reads these rules was found for H2O and lighttpd. The free
[module for Varnish](https://github.com/xdecock/vmod-modsecurity) was last changed in 2023 and has not been tested. Pingora is a library
for building servers, and Zentinel is based on it.

## Without a web application firewall

Two cores, 64 connections that stay open. The application answers 1 KB at once.

<!-- without -->
|  | Every request different | Same request | 8 connections | 64 KB answer | 99% within | Processor time | Memory |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **jetgate** | **89,805** | **97,417** | **86,359** | **54,658** | **0.8&nbsp;ms** | **22&nbsp;µs** | **2&nbsp;MB** |
| OpenResty | 68,444 | 70,978 | 70,315 | 30,414 | 1.0&nbsp;ms | 29&nbsp;µs | 26&nbsp;MB |
| nginx | 67,976 | 71,208 | 70,344 | 30,217 | 1.2&nbsp;ms | 29&nbsp;µs | 24&nbsp;MB |
| Angie | 67,541 | 71,242 | 70,556 | 30,373 | 1.2&nbsp;ms | 30&nbsp;µs | 19&nbsp;MB |
| H2O | 63,970 | 69,173 | 63,471 | 24,393 | 1.4&nbsp;ms | 31&nbsp;µs | 9&nbsp;MB |
| OpenLiteSpeed | 62,196 | 64,651 | 62,783 | 19,293 | 1.6&nbsp;ms | 32&nbsp;µs | 11&nbsp;MB |
| HAProxy | 56,043 | 60,024 | 57,564 | 22,621 | 6.0&nbsp;ms | 35&nbsp;µs | 34&nbsp;MB |
| lighttpd | 37,965 | 38,328 | 34,933 | 12,176 | 1.9&nbsp;ms | 52&nbsp;µs | 2&nbsp;MB |
| Pingora | 35,823 | 36,565 | 36,865 | 16,742 | 11.6&nbsp;ms | 54&nbsp;µs | 19&nbsp;MB |
| Apache | 30,300 | 31,218 | 31,083 | 16,555 | 4.2&nbsp;ms | 65&nbsp;µs | 24&nbsp;MB |
| Zentinel | 26,930 | 28,056 | 27,435 | 15,490 | 11.8&nbsp;ms | 73&nbsp;µs | 34&nbsp;MB |
| Traefik | 26,721 | 30,372 | 28,605 | 15,900 | 16.6&nbsp;ms | 73&nbsp;µs | 134&nbsp;MB |
| Envoy | 21,917 | 23,832 | 20,999 | 14,823 | 16.9&nbsp;ms | 90&nbsp;µs | 64&nbsp;MB |
| Varnish | 18,902 | 19,335 | 20,843 | 13,006 | 10.7&nbsp;ms | 105&nbsp;µs | 134&nbsp;MB |
| Caddy | 15,504 | 16,698 | 17,223 | 11,850 | 17.9&nbsp;ms | 125&nbsp;µs | 58&nbsp;MB |
<!-- end -->

Every server in this table asks the application for each request. Varnish is a cache, so here it is told to forward (`return (pass)`). What it
does from memory stands in the table of the cache, next to the other servers with their caches on.

## From 2 to 32 cores

Requests per second without a firewall, every request different, with 32 connections for each core:

<!-- sizes -->
|  | 2 cores | 4 cores | 8 cores | 16 cores | 32 cores |
| --- | ---: | ---: | ---: | ---: | ---: |
| **jetgate** | **89,805** | **212,240** | **413,077** | **813,602** | **1,748,765** |
| nginx | 67,976 | 139,549 | 294,293 | 589,236 | 1,237,654 |
| OpenResty | 68,444 | 140,987 | 296,469 | 534,551 | 1,223,356 |
| Angie | 67,541 | 142,156 | 295,870 | 585,846 | 994,846 |
| HAProxy | 56,043 | 97,069 | 184,378 | 342,032 | 653,444 |
| H2O | 63,970 | 124,736 | 246,646 | 433,091 | 578,340 |
| lighttpd | 37,965 | 67,241 | 134,927 | 263,966 | 537,714 |
| OpenLiteSpeed | 62,196 | 126,242 | 257,693 | 487,577 | 459,569 |
| Apache | 30,300 | 52,875 | 113,461 | 237,923 | 484,622 |
| Pingora | 35,823 | 55,546 | 94,047 | 180,834 | 349,372 |
| Traefik | 26,721 | 48,050 | 84,920 | 172,261 | 241,219 |
| Envoy | 21,917 | 39,540 | 71,468 | 139,581 | 238,478 |
| Caddy | 15,504 | 28,183 | 46,808 | 88,894 | 74,341 |
| Varnish | 18,902 | 32,246 | 46,114 | 73,856 | 81,143 |
| Zentinel | 26,930 | 31,647 | 25,802 | 23,672 | 21,646 |
<!-- end -->

## Files, cache, HTTPS, HTTP/2 and HTTP/3

Requests per second for 1 KB on two cores. An empty cell means that the server has no such function or no result.

<!-- scenes -->
|  | File | Cache | HTTPS | New HTTPS connections | HTTP/2 | HTTP/3 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **jetgate** | **227,123** | **224,717** | **80,404** | **9,055** | **133,811** | **111,470** |
| lighttpd | 197,588 |  | 30,598 | 3,930 | 37,342 |  |
| Angie | 154,475 | 113,691 | 52,615 | 3,645 | 55,352 | 62,050 |
| nginx | 148,886 | 118,501 | 49,838 | 3,779 | 55,799 | 63,892 |
| OpenResty | 148,290 | 119,739 | 53,075 | 3,993 | 57,221 | 63,520 |
| OpenLiteSpeed | 137,155 | 56,334 | 52,161 | 2,728 | 74,655 | 56,411 |
| H2O | 134,069 |  | 55,645 | 5,842 | 91,813 | 25,176 |
| HAProxy |  | 107,856 | 46,814 | 3,258 | 50,207 | 36,497 |
| Varnish |  | 62,564 | 16,613 | 2,842 | 7,595 |  |
| Apache | 41,352 | 45,271 | 22,044 | 2,900 | 12,306 |  |
| Pingora |  |  | 26,908 | 3,457 | 28,348 |  |
| Traefik |  |  | 25,952 | 3,886 | 16,231 | 12,465 |
| Zentinel |  |  | 24,211 | 2,344 | 21,751 |  |
| Caddy | 23,877 |  | 14,277 | 3,507 | 10,049 | 8,728 |
| Envoy |  |  | 20,610 | 2,495 | 20,750 | 10,312 |
<!-- end -->

On 32 cores:

<!-- scenes-large -->
|  | File | Cache | HTTPS | HTTP/2 | HTTP/3 |
| --- | ---: | ---: | ---: | ---: | ---: |
| **jetgate** | **4,260,641** | **4,239,014** | **1,555,102** | **1,688,128** | **1,328,140** |
| lighttpd | 1,761,705 |  | 352,972 | 466,553 |  |
| Angie | 1,709,531 | 707,686 | 707,698 | 781,131 | 899,634 |
| OpenResty | 1,700,838 | 915,443 | 766,920 | 848,437 | 939,674 |
| nginx | 1,646,234 | 882,788 | 772,846 | 836,111 | 935,711 |
| H2O | 1,062,897 |  | 448,372 | 597,755 | 350,730 |
| OpenLiteSpeed | 998,253 | 329,623 | 357,738 | 432,534 | 295,056 |
| HAProxy |  | 720,238 | 404,316 | 493,105 | 287,497 |
| Apache | 553,867 | 688,007 | 290,188 | 140,927 |  |
| Varnish |  | 560,228 | 54,391 | 43,228 |  |
| Pingora |  |  | 240,654 | 258,961 |  |
| Traefik |  |  | 233,323 | 111,012 | 55,224 |
| Envoy |  |  | 197,873 | 212,196 | 100,480 |
| Caddy | 183,963 |  | 67,584 | 53,387 | 43,229 |
| Zentinel |  |  | 18,564 | 42,602 |  |
<!-- end -->

## From 1 to 10,240 connections

On two cores:

<!-- connections -->
With the firewall on, every request different:

| Connections | Requests per second | 99% within | Memory | Next best server |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 10,471 | 0.10&nbsp;ms | 17.2&nbsp;MB | 1,365 (Zentinel) |
| 4 | 32,959 | 0.13&nbsp;ms | 17.2&nbsp;MB | 2,484 (Zentinel) |
| 16 | 37,750 | 0.54&nbsp;ms | 17.4&nbsp;MB | 3,236 (Zentinel) |
| 64 | 38,304 | 2.00&nbsp;ms | 18.1&nbsp;MB | 3,606 (Zentinel) |
| 256 | 37,214 | 7.36&nbsp;ms | 20.6&nbsp;MB | 3,578 (Zentinel) |
| 1,024 | 36,366 | 28.79&nbsp;ms | 33.7&nbsp;MB | 3,719 (Zentinel) |
| 4,096 | 34,867 | 126.07&nbsp;ms | 45.9&nbsp;MB | 3,747 (Zentinel) |
| 10,240 | 29,906 | 368.47&nbsp;ms | 48.7&nbsp;MB | 3,692 (Zentinel) |
<!-- end -->

## Where another server leads

<!-- behind -->
None.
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

## Test method

[`bench/field.sh`](../bench/field.sh) runs the whole test, and [`bench/publish.py`](../bench/publish.py) writes the tables of this page and
the pictures from its output. To repeat it, rent or free a machine, install the servers with `bench/images.sh`, `bench/sources.sh` and
`bench/loads.sh` and their firewalls with `bench/firewalls.sh`, then start `bench/calm.sh bench/field.sh JETGATE`. The configuration of every
server is in [`bench/servers.py`](../bench/servers.py).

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
  sample is of 30 December 2026.
<!-- end -->
- **Placement.** Client, server and application run on the same machine, each on cores of its own, and everything else on two further
  cores. Client and application together get 3.5 times the cores of the server, for new HTTPS
  connections 9 times or more, as far as the machine has them. With files and the cache the application is idle, so most of these cores
  go to the client. The clock of all cores is fixed at four fifths of the highest, so that no server gets a faster one while others work less.
  Idle cores do not enter their deepest sleep (C6). With it, the same server gave 3,300 or 9,400 requests per second over one connection.
- **Connections.** Every thread of the client opens the same number of connections. Where the number in the title of a table cannot be
  divided that way, up to a tenth of them are left out, for all servers alike. The complete tables give the actual number.
- **Samples.** Every server starts afresh for each pass and a sample takes between one and five seconds. It counts only if other programs
  used at most 1% of the cores meanwhile. Otherwise it is repeated. With more than one pass, throughput, 99th percentile and processor time
  are the median. Memory is the highest value (proportional set size). It is compared only between servers that sent at least as many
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
  are separate programs and share the two cores with them.
- **Configuration of the firewalls.** Every firewall uses the settings that its developers recommend, with `SecRuleEngine On` and
  `SecResponseBodyAccess Off`, and the Core Rule Set with its default settings (paranoia level 1). ZentinelSec and jetgate have no such
  recommendation and use the settings of ModSecurity.
- **Traefik.** With 64 connections and the firewall on it used more than 12 GB of memory. It is therefore tested by itself, with 4
  connections for each core, after 6 seconds of requests with 2 cores and up to 36 with 32. The developers of its plugin describe it as
  an early version.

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

