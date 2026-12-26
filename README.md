# jetgate

jetgate is a web server for Linux that stays fast with its security switched on. It checks every request for attacks with the
[OWASP Core Rule Set](https://coreruleset.org). Then it answers from a folder, or passes the request on to your application.

**With these rules on, nginx keeps about 1% of its speed and jetgate 36%.** In our tests jetgate is the fastest of 15 web
servers without the check, and of the 11 that we could test with it.

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/speed-dark-phone.svg">
  <source media="(max-width: 600px)" srcset="docs/speed-light-phone.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/speed-dark.svg">
  <img src="docs/speed-light.svg" alt="Requests per second of 15 web servers, as bars on one scale. Without a firewall jetgate reaches 88,197, Angie 56,846 and Caddy 9,942. With the same OWASP rules jetgate reaches 31,763, and none of the other ten more than 2,554. The tables below have every number.">
</picture>

These are early numbers. They come from a virtual machine that also does other work, and between runs they differ by 20% to 38%.
The application behind the servers does almost nothing, so you see the cost of the web server alone.
[The slower your application is, the smaller the difference.](#what-it-means-for-your-site)

> [!WARNING]
> **This is an early prototype. Do not put it on the internet yet.** jetgate speaks HTTP/1.1 over IPv4 and refuses every request
> with a body, so forms, logins, JSON and uploads do not work yet, and nothing in them is checked. TLS, HTTP/2, HTTP/3,
> WebSocket, time limits, a cache and a configuration file come next. It does less than the other servers so far, and its
> numbers will change when it can do more.

## A web server is only as fast as it is with its security on

Attacks come quicker than patches. When the hole in Log4j became public in December 2021, Cloudflare saw
[the first attack nine minutes later](https://blog.cloudflare.com/exploitation-of-cve-2021-44228-before-public-disclosure-and-evolution-of-waf-evasion-patterns/).
To close a hole that attackers already use takes
[43 days](https://www.helpnetsecurity.com/2026/05/20/verizon-2026-dbir-findings/), the median in Verizon's report of 2026.

A web application firewall does not replace the patch. It checks each request for known attacks, and
[one new rule](https://cheatsheetseries.owasp.org/cheatsheets/Virtual_Patching_Cheat_Sheet.html) can cover a hole until the patch
is in. Whoever takes card payments needs one: since 31 March 2025 PCI DSS
[has required](https://www.fastly.com/blog/pci-dss-4-0-demystified) an automated solution that detects and prevents attacks on
public web applications. In 2026 [a scan of 11,100 landing pages](https://www.zyte.com/sowa/2026/barriers/waf) found a firewall in
front of 92.4% of them, often as a part of a CDN.

Speed tests of web servers leave it out. The ones that
[nginx](https://blog.nginx.org/blog/testing-the-performance-of-nginx-and-nginx-plus-web-servers),
[HAProxy](https://www.haproxy.com/blog/haproxy-forwards-over-2-million-http-requests-per-second-on-a-single-aws-arm-instance)
and [H2O](https://h2o.examp1e.net/benchmarks.html) publish do not say that no firewall was on. We used to choose servers by such
numbers too. Then we switched the firewall on.

### One firewall, one speed

Angie, nginx, OpenResty and OpenLiteSpeed can all use the same firewall, ModSecurity 3. Without it they reach between 41,000 and
57,000 requests per second in our test. With it, and the OWASP rules, all four end between 615 and 755. Once the firewall is on,
it hardly matters which of them you chose.

Others have measured this before us:

- An nginx developer [tested nginx with ModSecurity 3](https://github.com/defanator/modsecurity-performance/wiki) from 2017 to
  2020. In September 2019 it was 103,880 requests per second without the rules and 1,619 with them. That is 1.6%.
- LiteSpeed [measured a PHP page](https://blog.litespeedtech.com/2019/12/02/modsecurity-performance-apache-nginx-litespeed/) in
  2019. nginx kept 4.9% of its speed, OpenLiteSpeed 9.0%, and LiteSpeed Enterprise 49.8%. That last one is commercial, and we
  have not tested it.

### What it means for your site

What counts is the time that the check adds to each request: 3.1 ms of processor time in nginx, 0.04 ms in jetgate.

- If your application needs 1 ms for an answer, the check leaves nginx 25% of its speed, and jetgate 96%.
- If it needs 50 ms, nginx keeps 94%, and you will hardly notice the check. On the mailing list of the Core Rule Set, a user with
  an application between the two [lost 40 to 60%](https://groups.google.com/a/owasp.org/g/modsecurity-core-rule-set-project/c/na7KW9gXXOg).
- In a flood it counts for every site. On two cores, 640 requests per second keep nginx busy with nothing but the check.

### If your firewall runs in a CDN

Then your web server has nothing to check, and the numbers without a firewall are the ones for you. They are the numbers of a
server that lets everything through that gets past the CDN. A CDN can do what no single server can: it takes floods of traffic,
and it answers from a cache near the visitor. It brings new problems too:

- **It can be passed by.** Whoever knows the address of your server goes straight to it, unless the server
  [accepts only the CDN](https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/). In 2015
  [a study](https://tom.vg/papers/cloudpiercer_ccs2015.pdf) of 17,877 protected websites could find the real address of 71.5%.
  In 2024 [another one](https://www.zafran.io/resources/breaking-waf) found 36,000 servers of large companies that answered
  directly, without the firewall they paid for.
- **Its faults become yours.** On [5 December 2025](https://blog.cloudflare.com/5-december-2025-outage/) Cloudflare changed how its
  firewall reads requests, to protect its customers from a new hole in React. The change stopped about 28% of its HTTP traffic
  for 25 minutes.
- **It reads everything.** To check a request, the CDN has to decrypt it, with the passwords in it.
- **The rules depend on the plan.** Cloudflare's free plan has a small set of rules. Its version of the OWASP rules
  [starts with the Pro plan](https://developers.cloudflare.com/waf/managed-rules/).

So keep the CDN if you like it, and check on your own server too. When the check costs 0.04 ms, there is little reason left to
leave it out.

## Try it

You need Linux 6.1 or newer (we test on 6.12) and Rust 1.88 or newer.

```sh
git clone https://github.com/blackshrub/jetgate && cd jetgate
git clone --depth 1 -b v4.32.0 https://github.com/coreruleset/coreruleset rules/crs
cargo build --release
mkdir -p /tmp/www && echo '<h1>It works</h1>' > /tmp/www/index.html
target/release/jetgate 127.0.0.1:8080 /tmp/www 2 rules/jetgate.conf
```

Then ask for the page in another terminal, and try an attack:

```sh
curl -i http://127.0.0.1:8080/
curl -i 'http://127.0.0.1:8080/?file=../../etc/passwd'
```

The second answer is `403 Forbidden`, and the first terminal says why.

The arguments are the address to listen on, a folder or the address of your application (such as `127.0.0.1:3000`), the number
of cores to use, and the file with the rules. Without that file nothing is checked.

**Your own application** may send requests that look like an attack, as with every firewall that uses these rules. Write
`SecRuleEngine DetectionOnly` into [`rules/jetgate.conf`](rules/jetgate.conf) first. jetgate then writes down what it would refuse
and lets it pass. Exceptions are written as for ModSecurity, for example with `SecRuleRemoveById` or `SecRuleUpdateTargetById`.

**A folder** is read once, at the start, and answered from memory. `index.html` answers for its folder. A browser that accepts it
gets `NAME.br` or `NAME.gz` in place of `NAME`. `404.html` and `403.html` are the pages for those answers, and `_headers` adds
headers in the format that Netlify and Cloudflare Pages use.

## The numbers

Every server runs on the same two processor cores and passes requests on to the same application, which answers 1 KB at once. The
requests come over HTTP/1.1 without TLS, from [wrk](https://github.com/wg/wrk) with 64 connections that stay open. No server
writes an access log. We measured on 26 December 2026. "99% within" is the time in which 99 of 100 requests are answered while
the server is as busy as it can be. The columns without a unit are requests per second, so more is better.

### Without a firewall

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

Not everything is ours. For the 64 KB answer Varnish is level with jetgate. With 8 connections OpenResty answers 99% of the
requests within 0.74 ms, and jetgate within 1.32 ms. lighttpd needs less than half the memory. Varnish is a cache: it answers the
same request from its memory, without the application, but it passes on every request that has a cookie, as in the first column.

### With a firewall

The same test, but now every server checks each request with the Core Rule Set 4.32.0. Before it started, each of them had to
stop the same four attacks.

<!-- with -->
|  | Every request different | Speed left | Same request | 99% within | Processor time | Memory | Firewall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| **jetgate** | **31,763** | **36.0%** | **75,710** | **5&nbsp;ms** | **59&nbsp;µs** | **24&nbsp;MB** | **built in** |
| Zentinel | 2,554 | 14.5% | 3,955 | 49&nbsp;ms | 764&nbsp;µs | 63&nbsp;MB | ZentinelSec, a program beside it |
| Angie | 755 | 1.3% | 1,221 | 398&nbsp;ms | 2,640&nbsp;µs | 71&nbsp;MB | ModSecurity 3 |
| OpenResty | 663 | 1.2% | 1,132 | 471&nbsp;ms | 2,991&nbsp;µs | 69&nbsp;MB | ModSecurity 3 |
| nginx | 640 | 1.2% | 1,013 | 417&nbsp;ms | 3,116&nbsp;µs | 67&nbsp;MB | ModSecurity 3 |
| OpenLiteSpeed | 615 | 1.5% | 945 | 179&nbsp;ms | 3,249&nbsp;µs | 52&nbsp;MB | ModSecurity 3 |
| Envoy | 583 | 3.7% | 823 | 190&nbsp;ms | 3,251&nbsp;µs | 157&nbsp;MB | Coraza |
| HAProxy | 452 | 1.2% | 1,388 | 326&nbsp;ms | 3,943&nbsp;µs | 115&nbsp;MB | Coraza, a program beside it |
| Caddy | 446 | 4.5% | 1,317 | 241&nbsp;ms | 4,386&nbsp;µs | 136&nbsp;MB | Coraza |
| Apache | 336 | 1.9% | 592 | 538&nbsp;ms | 5,693&nbsp;µs | 74&nbsp;MB | ModSecurity 2 |
| Traefik | 260 | 2.4%* | 355 | 59&nbsp;ms | 7,646&nbsp;µs | 2,536&nbsp;MB | Coraza, as WebAssembly |
<!-- end -->

\* Traefik's firewall needs about 150 MB for each request that runs at the same time. So it was tested with 8 connections, and
its speed left is compared with its own speed at 8 connections.

When the same request comes again, jetgate remembers which rules its values matched, and is more than twice as fast.

Four servers are missing here. We found no free firewall for H2O and lighttpd that reads these rules. The free
[one for Varnish](https://github.com/xdecock/vmod-modsecurity) last changed in 2023, and we have not tested it. Pingora is a
library for building servers, and Zentinel is built on it.

### Not tested yet

- LiteSpeed Enterprise, HAProxy Enterprise and NGINX Plus. They are commercial and have firewalls of their own.
- [Tempesta FW](https://github.com/tempesta-tech/tempesta), which runs inside a Linux kernel that it changes. Its makers say that
  it is three times as fast as nginx or HAProxy. If so, it is faster than jetgate without a firewall.
- [Sylvode WAF](https://github.com/sylvode/waf), which keeps the OWASP rules in a format of its own.

If you know another fast one, please tell us.

<details>
<summary>How this was measured, and what it leaves out</summary>

`bench/proxy.py` made the first table and `bench/firewall.py` the second. What they printed is in
[`bench/results`](bench/results), and `bench/report.py` makes the tables and the chart from it. To repeat the tests, get the
servers with `bench/images.sh` and `bench/sources.sh`, and their firewalls with `bench/firewalls.sh`. The settings of every
server are in [`bench/servers.py`](bench/servers.py). If one of them can be faster with other settings, please tell us.

- In the first column every request has an address, a cookie, a browser and a referrer that never came before. In the other
  columns the same request comes again and again, which helps a server that remembers something about it, as jetgate does.
- Xeon Gold 6138 at 2.0 GHz, a virtual machine that also runs other work, Linux 6.12. The scripts pick its quietest cores.
  Other work can only make a round slower, so each number is the best of nine rounds of one second, and with a firewall the
  best of six rounds of four seconds. Between the three runs the first column differs by 20% for a typical server and by 38% at
  most. The final numbers will come from a quiet machine.
- Without a firewall: Angie 1.12.7, nginx 1.31.11, OpenResty 1.31.9.1, H2O 2.3.0-DEV, HAProxy 3.4.10, Envoy 1.36.13, Caddy
  2.11.9, Traefik 3.8.3, Apache 2.4.72, lighttpd 1.4.85, OpenLiteSpeed 1.9.6, Varnish 9.1.1, Zentinel 26.12_24, and the
  [smallest proxy](bench/pingora/src/main.rs) that Pingora 0.9.1 allows.
- With a firewall: Angie with ModSecurity 3.0.17, nginx 1.30.9 and OpenResty with 3.0.19, OpenLiteSpeed with 3.0.18, Apache with
  ModSecurity 2.9.17, Caddy with coraza-caddy 2.7.1, HAProxy with coraza-spoa 0.9.2, Envoy with coraza-envoy-go-filter 4.0.0 in
  its faster build, Traefik with coraza-http-wasm-traefik 0.3.0, and Zentinel with ZentinelSec 0.12.0. The firewalls of HAProxy
  and Zentinel are programs of their own and share the two cores with them.
- Every firewall starts from the settings that its makers recommend, with `SecRuleEngine On` and `SecResponseBodyAccess Off`, and
  the Core Rule Set with its default settings. ZentinelSec and jetgate have no such settings and get those of ModSecurity.
- With 64 connections Traefik used more than 12 GB. It was tested on its own, after 15 seconds of requests. The makers of its
  plugin call it an early version.
- Client, server and application run on one machine in a network of their own, where its packet filter does not count.
- Every answer is checked for its size. Before that check, a server that sent empty answers looked like the fastest.
- The requests are GET requests without a body.

</details>

## What the security covers

- **Attacks in requests.** The Core Rule Set works unchanged: SQL injection, script injection, access to files outside the
  site, commands, known attack tools and more. Of its 5,484 official test requests, 5,471 end as the tests ask.
- **Requests that two programs could read differently,** such as one with two lengths. jetgate refuses them.
- **Requests made to be slow to check.** The time grows only with the size of a request. The worst 128 KB that we found take 40 ms.
- **Mistakes in our own code.** jetgate is written in Rust, and the part that checks requests has no unsafe code.

[How the firewall works, how we test it and what it leaves out](docs/firewall.md) has a page of its own.

Before the first release come TLS with automatic certificates, limits for each client, time limits for slow ones, an audit
log, and a process that gives up its rights after the start. [`PRODUCT.md`](PRODUCT.md) has the whole list.

## License

[Apache License 2.0](LICENSE). The tables of the injection detectors come from libinjection and keep
[its licence](crates/firewall/src/injection/LICENSE).
