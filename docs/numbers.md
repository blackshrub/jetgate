# Test results and method

jetgate has the highest throughput of the 15 web servers tested, with the firewall off and with it on. This page contains all results, the
test method and its limits. The scripts, the configuration of every server and the raw output are in [`bench`](../bench). If you find a faster configuration for one of the servers, or a server that is
missing here, please open an [issue](https://github.com/blackshrub/jetgate/issues). It will be tested and the result published here.

Measured on 26 December 2026. Every server runs on the same two processor cores and forwards requests to the same application, which
answers 1 KB at once. The requests arrive over HTTP/1.1 without TLS from [wrk](https://github.com/wg/wrk), over 64 connections that stay
open. No server writes an access log.

- Columns without a unit are requests per second: higher is better.
- "99% within" is the time in which 99% of the requests are answered while the server is fully loaded.

## With a web application firewall

Every server inspects each request with the OWASP Core Rule Set 4.32.0. Before its test, every server had to block the same four attacks.

<!-- with -->
|  | Every request different | Remaining throughput | Same request | 99% within | Processor time | Memory | Firewall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| **jetgate** | **31,763** | **36.0%** | **75,710** | **5&nbsp;ms** | **59&nbsp;µs** | **24&nbsp;MB** | **built in** |
| Zentinel | 2,554 | 14.5% | 3,955 | 49&nbsp;ms | 764&nbsp;µs | 63&nbsp;MB | ZentinelSec, a separate program |
| Angie | 755 | 1.3% | 1,221 | 398&nbsp;ms | 2,640&nbsp;µs | 71&nbsp;MB | ModSecurity 3 |
| OpenResty | 663 | 1.2% | 1,132 | 471&nbsp;ms | 2,991&nbsp;µs | 69&nbsp;MB | ModSecurity 3 |
| nginx | 640 | 1.2% | 1,013 | 417&nbsp;ms | 3,116&nbsp;µs | 67&nbsp;MB | ModSecurity 3 |
| OpenLiteSpeed | 615 | 1.5% | 945 | 179&nbsp;ms | 3,249&nbsp;µs | 52&nbsp;MB | ModSecurity 3 |
| Envoy | 583 | 3.7% | 823 | 190&nbsp;ms | 3,251&nbsp;µs | 157&nbsp;MB | Coraza |
| HAProxy | 452 | 1.2% | 1,388 | 326&nbsp;ms | 3,943&nbsp;µs | 115&nbsp;MB | Coraza, a separate program |
| Caddy | 446 | 4.5% | 1,317 | 241&nbsp;ms | 4,386&nbsp;µs | 136&nbsp;MB | Coraza |
| Apache | 336 | 1.9% | 592 | 538&nbsp;ms | 5,693&nbsp;µs | 74&nbsp;MB | ModSecurity 2 |
| Traefik | 260 | 2.4%* | 355 | 59&nbsp;ms | 7,646&nbsp;µs | 2,536&nbsp;MB | Coraza, as WebAssembly |
<!-- end -->

\* The firewall of Traefik needs about 150 MB for each concurrent request. It was therefore tested with 8 connections, and the remaining
throughput is relative to its own result with 8 connections.

When the same request is repeated, jetgate reuses the result of the rules for the same values and is more than twice as fast.

Four servers have no result here. No free firewall that reads these rules was found for H2O and lighttpd. The free
[module for Varnish](https://github.com/xdecock/vmod-modsecurity) was last changed in 2023 and has not been tested. Pingora is a library
for building servers, and Zentinel is based on it.

## Without a web application firewall

<!-- without -->
|  | Every request different | Same request | 8 connections | 64 KB answer | 99% within | Processor time | Memory |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **jetgate** | **88,197** | **81,524** | **78,832** | **32,927** | **1.7&nbsp;ms** | **22&nbsp;µs** | **8&nbsp;MB** |
| Angie | 56,846 | 58,724 | 54,445 | 15,988 | 2.1&nbsp;ms | 35&nbsp;µs | 19&nbsp;MB |
| OpenResty | 54,129 | 52,944 | 54,602 | 14,890 | 2.4&nbsp;ms | 36&nbsp;µs | 26&nbsp;MB |
| nginx | 53,536 | 51,963 | 55,644 | 15,951 | 2.2&nbsp;ms | 37&nbsp;µs | 24&nbsp;MB |
| H2O | 41,930 | 40,583 | 41,832 | 17,199 | 4.7&nbsp;ms | 47&nbsp;µs | 12&nbsp;MB |
| OpenLiteSpeed | 41,180 | 38,440 | 37,269 | 14,211 | 3.4&nbsp;ms | 48&nbsp;µs | 13&nbsp;MB |
| HAProxy | 37,166 | 33,427 | 37,844 | 15,085 | 2.8&nbsp;ms | 53&nbsp;µs | 30&nbsp;MB |
| Pingora | 23,508 | 23,408 | 18,716 | 15,916 | 5.9&nbsp;ms | 84&nbsp;µs | 14&nbsp;MB |
| Apache | 17,760 | 17,715 | 16,917 | 8,467 | 14.7&nbsp;ms | 111&nbsp;µs | 27&nbsp;MB |
| Zentinel | 17,613 | 18,595 | 12,868 | 11,230 | 7.1&nbsp;ms | 112&nbsp;µs | 36&nbsp;MB |
| Traefik | 16,960 | 17,781 | 10,953 | 10,518 | 14.0&nbsp;ms | 110&nbsp;µs | 134&nbsp;MB |
| Envoy | 15,901 | 14,520 | 12,919 | 9,088 | 7.2&nbsp;ms | 125&nbsp;µs | 63&nbsp;MB |
| lighttpd | 15,789 | 15,474 | 13,287 | 6,468 | 7.9&nbsp;ms | 124&nbsp;µs | 3&nbsp;MB |
| Varnish | 10,052 | 46,639 | 46,596 | 32,602 | 19.9&nbsp;ms | 191&nbsp;µs | 133&nbsp;MB |
| Caddy | 9,942 | 10,582 | 7,195 | 7,529 | 19.1&nbsp;ms | 188&nbsp;µs | 60&nbsp;MB |
<!-- end -->

Other servers lead in three results of this table. For the 64 KB response, Varnish is level with jetgate. With 8 connections, OpenResty
answers 99% of the requests within 0.74 ms and jetgate within 1.32 ms. lighttpd uses less memory. The network core of jetgate has been
replaced since. In its first test, the new core answers 99% within 0.16 ms with 8 connections, sends 47,577 of the 64 KB responses per
second and uses 1.7 MB. It is part of this repository, and the tables will be updated with the next complete test.

Varnish is a cache. It answers repeated requests from memory without contacting the application, but forwards every request that has a
cookie, as in the first column.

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

`bench/proxy.py` produced the table without a firewall and `bench/firewall.py` the table with one. Their output is in
[`bench/results`](../bench/results), and `bench/report.py` creates the tables and the chart from it. To repeat the tests, `bench/images.sh`
and `bench/sources.sh` install the servers, and `bench/firewalls.sh` installs their firewalls. The configuration of every server is in
[`bench/servers.py`](../bench/servers.py).

For new measurements, save each run’s console output and its individual rounds together. For example, set
`BENCH_SAMPLES=bench/results/without-1.jsonl` for the run that produces `bench/results/without-1.txt`. Use runs 1 to 3
for both `without` and `with`. The report takes the median of the individual rounds for throughput, latency and
processor time, and reports peak memory. The 26 December archive contains only the summaries of each run.

For a directory of field measurements, run `python3 bench/report.py --field results > field.md`. Keep the machine
records, logs and numbered passes together under `results/`. Each table groups one workload by server core count,
firewall mode and actual client load. For example, a request for 512 connections can yield 486 when 27 load threads
each open 18. Servers without a measurement at that load are listed below the table. This command leaves the
published tables and charts unchanged.

- **Requests.** In the first column, every request has an address, a cookie, a browser and a referrer that did not occur before. In the
  other columns the same request is repeated, which favours servers that store something about it, as jetgate does. All requests are GET
  requests without a body. The size of every response is verified.
- **System.** Xeon Gold 6138 at 2.0 GHz, Linux 6.12, a virtual machine that also runs other workloads. The scripts select the cores with the
  least load. Client, server and application run on the same machine in a separate network namespace.
- **Selection of results.** Other workloads can only reduce a result. Each value is therefore the best of nine rounds of one second, and
  with a firewall the best of six rounds of four seconds. Between the three runs, the first column differs by 20% for a typical server
  and by 38% at most. With the rules enabled, jetgate leads by a factor of more than 12, so this variation does not change the order.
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
- **Traefik.** With 64 connections it used more than 12 GB of memory. It was tested separately, after 15 seconds of requests. The
  developers of its plugin describe it as an early version.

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
