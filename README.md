<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/pictures/hero-phone.svg">
  <img src="docs/pictures/hero.svg" width="100%" alt="jetgate, the fastest web server, complete in one program: load balancer, cache, firewall, web server and certificates. 520,178 requests per second on 32 processor cores with the firewall on, 40 times the second fastest server. 1,720,114 with the firewall off, the highest rate of 15 web servers. No requests lost in our planned upgrade test. Free, with the functions that others sell.">
</picture>
</p>

# jetgate

jetgate was the fastest of 15 web servers in our [reverse proxy benchmark](docs/numbers.md) with the firewall off. It also led the 11 we tested with the firewall on.
It combines a web server, load balancer, cache, firewall and certificate manager in one Linux program.
You can use the open source core commercially at no charge.

[Website](https://jetgate.io) | [Documentation](https://jetgate.io/docs/) | [Test results](docs/numbers.md) | [Getting started](#getting-started)

**Battle-tested under controlled load.** All **1 billion responses** passed verification in a single two-hour test, with the firewall enabled and no client retries.
[How we tested](docs/security-testing.md#reliability-under-load) · [Run log](bench/results/reliability.txt) · [Project status](#project-status)

> **A web that keeps working as we rebuild it**
>
> Whether you publish your first website or run a global enterprise, you should be free to change the technology behind your service without disrupting the people who depend on it.
>
> An airline should be able to move its booking service to a new region while passengers board with the passes they already have.
>
> [Read our vision for jetgate](https://jetgate.io/vision/)

## When would you choose jetgate?

A publisher can buy more servers for election night. A bank can reserve extra capacity for payday.
Both have a reason to ask how much traffic their existing machines can handle with the firewall on.
A developer running one site has another question. Who will keep that protection up to date?

| When you need to… | What changes with jetgate | What to check in a trial |
| --- | --- | --- |
| Run a site on your own | Give jetgate a public hostname. It can [renew the certificate](docs/certificates.md) and apply the [firewall rules](docs/firewall.md) without a separate renewal job or firewall module. | Verify the certificate and submit a real form with test data. |
| Publish breaking news | The [cache](docs/cache.md) can serve the last copy while jetgate fetches an update. Editors can [purge a correction across servers](docs/cluster.md). | Count calls to the publishing system and time how long the correction takes to reach every copy. |
| Keep a booking API responsive at peak demand | The firewall and proxy share one reading of each request. [Health checks and queues](docs/applications.md) let you limit how much work reaches each application instance. | Check CPU time per request and the slowest 1% of responses with inspection on. |
| Serve a course video on a limited connection | The [large-file cache](docs/cache.md#large-files) can fetch just the parts a student asks for when skipping to a lesson. | Measure bytes fetched from the application when several students open the same segment. |
| Give staff access to existing tools | [One-Line Sign-On](docs/access.md#one-line-sign-on) connects a route to your identity provider. Each tool can keep its own permissions. | Try an authorised account and one that should be refused. |
| Replace a busy service in stages | [Shadow Traffic](docs/copy.md) can copy selected requests to an isolated version while the original still answers visitors. | Compare application logs, keep test data separate and disconnect real payments and email. |

[Compare these decisions with other servers](https://jetgate.io/comparison/#decisions) · [Estimate CPU time for your traffic](https://jetgate.io/comparison/#capacity)

## Fourteen technologies, ten enabled by default

| Technology | What it does | How to enable it |
| --- | --- | --- |
| [**Always-On Firewall**](docs/firewall.md) | Check requests against the OWASP Core Rule Set by default, at 40 times the throughput of the second fastest server on 32 cores | On by default |
| [**Self-Updating Protection**](docs/firewall.md#self-updating-protection) | jetgate verifies the signature on each new rule set and tests it before enforcing it. Routine updates have a trial period of at least one day | On by default |
| [**Zero-Loss Upgrades**](docs/running.md) | Upgrade or reload while requests are in progress. No requests were lost in our upgrade test | On by default |
| [**One-Pass Engine**](docs/applications.md) | The firewall, cache and proxy share one reading of each request | On by default |
| [**Predictive Loading**](docs/order.md) | The browser can start fetching assets before the page arrives | On by default |
| [**Smart Compression**](docs/compression.md) | Reuse compressed content across visits and compress only the new parts of personalised pages | On by default |
| [**Paint-First Delivery**](docs/order.md) | Send the files a browser needs to display the page first | On by default |
| [**Zero-Touch Certificates**](docs/certificates.md) | jetgate obtains, installs and renews certificates for public hostnames | On by default |
| [**Quantum-Safe Encryption**](docs/certificates.md) | Use hybrid post-quantum key exchange with clients that support it | On by default |
| [**Fail-Safe Configuration**](docs/running.md) | If a new configuration fails validation, jetgate keeps the current one and suggests a fix | On by default |
| [**Self-Refreshing Cache**](docs/cache.md) | Serve the cached page while jetgate fetches a fresh copy | `cache 10m` |
| [**Self-Healing Load Balancing**](docs/applications.md) | Route requests away from a failed server until it recovers | `check /health` |
| [**Shadow Traffic**](docs/copy.md) | Send a copy of each request to a test version while the live application answers visitors | `copy 10.0.0.9:3000` |
| [**Shared Drive**](docs/drive.md) | Mount a server folder as a network drive on Windows, macOS or Linux | `webdav on` |

## Throughput with the firewall off and on

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/pictures/speed-phone.svg">
  <img src="docs/pictures/speed.svg" width="100%" alt="Requests per second of eleven web servers with the firewall off and with the OWASP Core Rule Set. jetgate has the longest bar in both: 1,720,114 and 520,178. The second fastest are Angie with 1,244,962 without and Zentinel with 12,989 with the firewall. All values are in docs/numbers.md.">
</picture>
</p>

<!-- speed -->
| On 32 processor cores | jetgate | Second best |
| --- | ---: | ---: |
| Requests per second, firewall off | **1,720,114** | 1,244,962 (Angie) |
| Requests per second, firewall on | **520,178** | 12,989 (Zentinel) |
| Extra CPU time per request with the firewall on | **0.044 ms** | 0.89 ms |
| 99th percentile response time at full load, firewall on | **2.4 ms** | 83 ms |

We compare servers with the firewall off in one test and with the same OWASP rules enabled in another. The runner-up can differ by metric.

**What explains the gap?** With the same rules enabled, jetgate used 0.063 ms of CPU time per request. OpenResty with ModSecurity 3
used 2.6 ms. At full CPU use, 32 cores provide 32 seconds of CPU time each second. That gives an estimate of 512,000 requests per second for
jetgate and 12,300 for OpenResty. We measured 520,178 and 12,613, respectively.
<!-- end -->

### How much CPU time would a billion requests take?

<!-- capacity -->
Estimated CPU core-hours for the reverse proxy on 32 cores, with a different URL for each request and a 1 KB response. Each row compares
jetgate with the next fastest server by throughput in that test.

| Firewall | jetgate | Next fastest server | Difference in core-hours |
| --- | ---: | ---: | ---: |
| On | **17.37** | 292.61 (Zentinel) | 275.24 |
| Off | **5.08** | 7.22 (Angie) | 2.14 |

With the firewall on, peak memory was **63.9 MiB** for jetgate and **229.9 MiB** for Zentinel. The figures include unmapped server files
held in memory. Only CPU time scales with request count in this estimate.
<!-- end -->

We used the same connection count for each pair. The application or the load generator can limit throughput.
Multiply the measured microseconds per request by your request count and divide by
3.6 billion to get CPU core-hours. A lower total can leave room for peak traffic on the same machines. Your bill falls only if
you can reduce paid capacity or avoid adding more. Repeat the test at your target traffic and response time before you budget.

**What if you can’t add capacity?** When [new data centre space is scarce](https://www.cbre.com/press-releases/fast-growing-north-american-data-center-market-set-records-in-2025),
check what runs out first. Compare peak process memory at the same connection count, then check network traffic and application latency.
If the network is full, faster request processing alone won’t help. Measure the bytes saved by [compression](docs/compression.md).
For a [disk cache](docs/cache.md#cache-on-disk), measure reads and writes separately. This proxy test tells us nothing about SSD savings.

[Compare traffic volumes and memory use](https://jetgate.io/comparison/#capacity) · [See the measurements for each workload](bench/results/field/32-cores.md)

### Every comparison in one picture

Compare throughput across workloads and processor counts. The largest difference appears with the firewall on.
Each ratio compares jetgate with the fastest competitor at the same load and core count.
Below 1×, the competitor handled more requests per second.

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

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/pictures/every-rate-phone.svg">
  <img src="docs/pictures/every-rate.svg" width="100%" alt="A map of every load on every number of processor cores. Each cell shows the ratio of jetgate throughput to the highest throughput among the other servers. All values are in docs/numbers.md.">
</picture>
</p>

<!-- every -->
jetgate leads in **1,005 of 1,033** comparisons across 2 to 32 cores. We recorded 26 ties. We tested 1 to 10,240 connections.

<details>
<summary>The 2 comparisons in which another server leads</summary>

| Load | Measured | jetgate | Best | Difference | Server |
| --- | --- | ---: | ---: | ---: | --- |
| Files, 64 KB, 32 cores | Memory | 6.66 MiB | 6.49 MiB | H2O 2.7% less | H2O |
| Files, 64 KB, 2 cores | Memory | 1.75 MiB | 1.71 MiB | lighttpd 2.3% less | lighttpd |

</details>
<!-- end -->

Compare the same workloads by [99th percentile response time](docs/pictures/every-p99.svg),
[99.9th percentile response time](docs/pictures/every-p999.svg), [processor time](docs/pictures/every-cpu.svg) and
[memory](docs/pictures/every-memory.svg). On a phone, use the [charts for small screens](docs/numbers.md#charts-for-phones).

The commercial editions NGINX Plus, HAProxy Enterprise and LiteSpeed Enterprise have not been tested.
[All results, the test method and its limits](docs/numbers.md)

### How to reproduce 4.19 million requests per second

We served a 1 KB file on 32 cores with the firewall off. Both jetgate builds used revision `08feda5`.

| Requests per second | Median of three runs | Lowest and highest |
| --- | ---: | ---: |
| jetgate, built with `bench/learn.py` | **4,190,741** | 4,164,826 to 4,192,725 |
| jetgate, built with `cargo build --release` | 3,467,198 | 3,452,643 to 3,476,888 |
| nginx 1.31.11 | 2,081,784 | 2,076,625 to 2,093,689 |

The faster build averaged 131,000 requests per second per core. We generated the load with Ubuntu’s `wrk` package on 60 other cores of the same machine.

```sh
git clone https://github.com/blackshrub/jetgate && cd jetgate
rustup component add llvm-tools
python3 bench/learn.py
bench/highest.sh target/learned/jetgate
```

## The One-Pass Engine replaces up to five programs

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/pictures/tier-phone.svg">
  <img src="docs/pictures/tier.svg" width="100%" alt="A load balancer, a cache, a firewall and a web server each parse the request before it reaches the application. The One-Pass Engine in jetgate parses it once for all four functions. jetgate also renews certificates.">
</picture>
</p>

With separate programs, each one needs its own updates and configuration. They may also disagree about where a request ends.
That disagreement can let a second request slip past the firewall, a problem known as
[request smuggling](https://portswigger.net/web-security/request-smuggling).
In jetgate the firewall, cache and proxy all use the same parsed request.

## The Always-On Firewall rejects attacks before they reach the application

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/pictures/inspection-phone.svg">
  <img src="docs/pictures/inspection.svg" width="100%" alt="Recorded decisions of jetgate: SQL injection, path traversal, Log4Shell and command injection are answered with 403 and the rules that matched, a regular request with 200.">
</picture>
</p>

The complete OWASP Core Rule Set 4.32.0 is part of jetgate and active without any configuration. With every rule switched on, 5,471 of its
5,484 official test requests end as expected. jetgate refuses twelve of the other thirteen earlier, because they are
[not valid HTTP](docs/firewall.md#conformance-tests). The requests above and their results were recorded with the default settings.

## Zero-Loss Upgrades: replaced 17 times in a minute, and no request was lost

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/pictures/upgrades-phone.svg">
  <img src="docs/pictures/upgrades.svg" width="100%" alt="In one minute jetgate answered 1,880,880 requests during 51 configuration reloads and 17 takeovers by a new process. No request was lost.">
</picture>
</p>

During an upgrade, the new process takes over open connections and the cache. If it fails within ten seconds, the previous version
takes over again automatically. The clients set the pace in [this test](bench/changes.py), so the chart measures continuity during
upgrades. For peak throughput, see the [performance results](docs/numbers.md).

## What the open source core includes

Other vendors sell a web application firewall, active health checks, a request queue, JSON Web Tokens, cache purging and protection against
password guessing with their commercial editions. The [open source core](#license) includes all these features at no charge.
There are no limits on sites, processor cores or memory. Security fixes reach every user on the same day.
[Who sells which function](https://jetgate.io/#editions)

## Getting started

Run the installer on your Linux server to set up an HTTPS site.

```sh
curl -fsSL https://jetgate.io/install.sh | sudo sh
```

The installer selects the package for your distribution and asks for your domain. It detects local applications and shows you the
configuration before writing it. Then it starts jetgate and tells you when the certificate is ready.

If you already know your domain and application port, pass both to the installer to skip the prompts.

```sh
curl -fsSL https://jetgate.io/install.sh | sudo sh -s shop.example.com 3000
```

[Installation](docs/install.md) shows the setup and describes every other way: PHP, the sites of an existing nginx, Apache, HAProxy or Caddy,
containers and the build from source.

This complete configuration serves files, forwards `/api/` requests to your application and redirects old links.

```jetgate
shop.example.com {
  files /var/www/shop
  /api/* app 127.0.0.1:3000
  /old/* redirect /new/
}
```

It includes a certificate from Let's Encrypt and its renewal, HTTP/1.1, HTTP/2 and HTTP/3, the redirect to HTTPS, compression, the headers
that tell the application who is asking, and the firewall. This request is answered with `403 Forbidden`, and the server logs the rule that
matched:

```sh
curl -i 'https://shop.example.com/?file=../../etc/passwd'
```

`jetgate words` lists every directive with an example, and [Configuration language](docs/configuration.md) explains how a configuration is
built.

## Functions

jetgate includes all the features in this table in one program.

| Area | Functions |
| --- | --- |
| [Websites and files](docs/configuration.md) | Static files with ranges and validation, index pages, [folder listings](docs/access.md#folder-listings), redirects, conditions, values from each request, [header fields, browser caching and character encoding](docs/headers.md) |
| [Load balancing](docs/applications.md) | Weights, active health checks, retries on another server, connection limits with a request queue, sticky sessions, [a share of the visitors for a new version](docs/applications.md#a-share-of-the-visitors-for-a-new-version), servers taken out of a group without a reload |
| [Web application firewall](docs/firewall.md) | OWASP Core Rule Set 4.32.0, updated automatically, own rules and exclusions in [SecRule, the language of the rule set](docs/rules.md), also with Lua, [profiles for applications](docs/firewall.md#application-profiles), [counters across requests](docs/firewall.md#counting-across-requests), detection mode, a trial for new rules, an audit log, [WebSocket messages](docs/firewall.md#websocket-messages) |
| [Certificates and TLS](docs/certificates.md) | Issue and renewal by ACME, also through DNS for wildcard names, certificates for names inside your network, TLS 1.2 and 1.3, client certificates, quantum-safe key exchange (X25519MLKEM768) |
| [Response cache](docs/cache.md) | In memory and on disk, one request to the application for simultaneous clients, stored responses while the application is unavailable, purging of single pages and whole branches |
| [Access control](docs/access.md) | Limits on requests, connections, size and time, protection against password guessing, names and passwords from a file, [One-Line Sign-On](docs/access.md#one-line-sign-on) with Keycloak, Entra ID, Google or any other OpenID Connect provider, JSON Web Tokens with the keys of the same providers, external authentication (Authelia, authentik, oauth2-proxy), address lists, [countries](docs/access.md#countries), links with an expiry date |
| [Applications](docs/applications.md) | HTTP, HTTPS with certificate verification, WebSocket, [gRPC](docs/applications.md#grpc), also [from web pages](docs/applications.md#calls-from-web-pages), [PHP-FPM, FastCGI, uWSGI and SCGI](docs/php.md), [includes in pages](docs/applications.md#includes), [changes to responses](docs/applications.md#response-rewriting), pages from memcached, Windows authentication, [a copy of each request](docs/copy.md) for a test system |
| [Delivery](docs/compression.md) | HTTP/1.1, HTTP/2 and HTTP/3, Zstandard, Brotli and gzip, [prioritised delivery and 103 Early Hints](docs/order.md) |
| [TCP and TLS forwarding](docs/tcp.md) | Databases, mail and other protocols, by port or by server name |
| [Containers](docs/running.md#sites-from-labels) | Sites from the labels of Docker and Podman containers, without a configuration file or a reload, and containers as applications by name |
| [Network drive](docs/drive.md) | A folder of the server as a drive on Windows, macOS and Linux (WebDAV), with locks for office documents |
| [Behind another server](docs/behind.md) | The address of the visitor from the PROXY protocol or a header, accepted only from servers that you name |
| [UDP services](docs/udp.md) | DNS, WireGuard and game servers: each client stays with its server, silent servers are left out, and no datagram is lost during an upgrade |
| [Act-as-One Cluster](docs/cluster.md) | Several servers share their rate limits, their blocked clients, sticky sessions, cache purges and the proofs for certificates, directly and without a database |
| [Operation](docs/running.md) | Configuration changes and upgrades without interrupting requests, [Prometheus metrics](docs/metrics.md), [error responses](docs/errors.md) for browsers and for programs, return to the previous version if a new one fails, [a history of the configuration](docs/running.md#returning-to-an-earlier-configuration) |
| [Troubleshooting](docs/help.md) | A reason for every refused request, a simulation of any visitor with `jetgate explain`, logs as text or JSON |

<details>
<summary><b>Comparison with HAProxy, Caddy, Angie, nginx and NGINX Plus</b></summary>

| Function | jetgate | HAProxy | Caddy | Angie | nginx | NGINX Plus |
| --- | --- | --- | --- | --- | --- | --- |
| Web application firewall with the OWASP Core Rule Set | **Yes** | Partial | Partial | Partial | Partial | Paid |
| Post-quantum key exchange | **Yes** | Partial | Yes | Partial | Partial | Partial |
| Certificates issued and renewed automatically | **Yes** | Yes | Yes | Yes | Partial | Partial |
| Validation of JSON Web Tokens | **Yes** | Yes | No | Partial | Paid | Yes |
| Single sign-on with OpenID Connect | **Yes** | Paid | Partial | Partial | Partial | Yes |
| Active health checks | **Yes** | Yes | Yes | Paid | Paid | Yes |
| Request queue when all servers are busy | **Yes** | Yes | Partial | Paid | Paid | Yes |
| Sticky sessions | **Yes** | Yes | Yes | Yes | Yes | Yes |
| gRPC proxying | **Yes** | Yes | Yes | Yes | Yes | Yes |
| Response cache | **Yes** | Partial | Partial | Yes | Yes | Yes |
| Purging single pages | **Yes** | No | Partial | Partial | Paid | Yes |
| HTTP/3 | **Yes** | Partial | Yes | Partial | Partial | Partial |
| Prometheus metrics | **Yes** | Yes | Yes | Yes | Partial | Partial |

*Partial:* works with a further component or a setting, or in part. *Paid:* only in the vendor's commercial edition. Status: 27 December
2026, HAProxy 3.4, Caddy 2, Angie 1.12.7, nginx 1.31.11 and NGINX Plus 37. The [comparison on the website](https://jetgate.io/comparison/)
has the details and a source for every entry. Please report errors in the [issue tracker](https://github.com/blackshrub/jetgate/issues).

</details>

## Security

- **Rule coverage.** jetgate contains every rule of the OWASP Core Rule Set 4.32.0, for all four paranoia levels. Level 1 is active from the
  start, as the rule set recommends, because higher levels also refuse legitimate requests. [One line](docs/firewall.md#rule-set-and-paranoia-level)
  raises the level. [What the firewall checks](docs/firewall.md#what-is-checked)
- **One parser.** Firewall, cache and proxy work on the same parsed request, and ambiguous requests are rejected. This prevents
  [request smuggling](https://portswigger.net/web-security/request-smuggling) between them.
  [Examples of refused requests](docs/access.md#ambiguous-requests)
- **Flood protection.** Limits for each connection stop HTTP/2 Rapid Reset, CONTINUATION floods and clients that send their headers endlessly
  slowly. They are active without configuration, also with the firewall off. When memory runs short, jetgate ends the slowest responses
  first. [All limits](docs/access.md#flood-protection)
- **Memory safety.** The request parser, firewall and cache forbid unsafe code in their own source. Optional custom rules can use
  native libraries for Lua scripts and extended regular expressions.
- **Bounded inspection time.** Inspection time with the built-in rules grows in proportion to the size of a request.
  See the [test results](docs/security-testing.md) and [limits for custom rules](docs/firewall.md#custom-rule-limits).
- **Encryption.** The hybrid post-quantum key exchange X25519MLKEM768 is active by default and does not depend on the OpenSSL version of
  the operating system. The keys with which returning clients resume their sessions
  [change every six hours](docs/certificates.md#keys-for-returning-clients).
- **Data protection.** Requests are inspected on your own server. jetgate sends no usage data and needs no licence server.
  It contacts the certificate authority and, once a day, `github.com` for new firewall rules. `rules update off` ends that query.

Please report vulnerabilities privately as described in the [security policy](SECURITY.md).

## Switching from another web server

jetgate also reads the configuration files of nginx, Angie, OpenResty, Apache, HAProxy and Caddy. One command shows what would be different,
and nothing on the server changes.

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/pictures/check-phone.svg">
  <img src="docs/pictures/check.svg" width="100%" alt="Output of jetgate check /etc/nginx: the configuration is valid, 2 sites in 4 files, followed by two notes with file and line.">
</picture>
</p>

1. **Check.** `jetgate check /etc/nginx` reads the existing files, changes none of them and names every difference with file and line.
2. **Observe.** In detection mode, requests that the firewall would reject are logged and passed on.
3. **Switch.** jetgate uses the same files and ports, and its command line knows `-t`, `-T`, `-c`, `-g` and `-s reload`.
4. **Return at any time.** You can restart the previous server with its original configuration.
5. **Convert the files (optional).** `jetgate convert /etc/nginx/nginx.conf` writes everything as one file in jetgate's own language.

[Switching from another web server](docs/switching.md) explains each step, and
[Lines that jetgate reads from other servers](docs/directives.md) lists every directive.
[`bench/compare`](bench/compare) requests the same pages from both servers and reports response times and differing answers.

## Project status

| | |
| --- | --- |
| Version | [1.0.1](https://github.com/blackshrub/jetgate/releases/tag/v1.0.1), with all changes in its [changelog](https://github.com/blackshrub/jetgate/blob/v1.0.1/CHANGELOG.md#101) |
| Security fixes | Version 1.0.1 contains the [corrections for version 1.0.0](CHANGELOG.md#security) |
| New in 1.0.1 | Moving single sites with [`jetgate switch`](docs/switching.md), profiles for [35 applications](docs/firewall.md#application-profiles) such as n8n, Grafana and Immich, [certificates through the DNS](docs/certificates.md#certificates-through-dns), [sites from Docker labels](docs/running.md#sites-from-labels), all sites at a glance with `jetgate top`, and the reason for each refusal with `jetgate why` |
| Coming with 2.0.0 | [Already in the source code](CHANGELOG.md#changes-since-100): a [firewall engine of its own](docs/firewall.md#how-the-engine-decides), an [HTTP/3 implementation of its own](docs/numbers.md#http3-in-version-20) that needs 67% less processor time for a new connection, and limits for [attempts on one account from many addresses](docs/access.md#attempts-on-one-account-from-many-addresses) |
| Internal tests | The official suites of the OWASP Core Rule Set and of ModSecurity, all 147 HTTP/2 checks of [h2spec](https://github.com/summerwind/h2spec), and more than 1,500 tests of its own |
| Security testing | [Test methods and results](docs/security-testing.md) |
| Threat model | [Who communicates with jetgate, which attacks the design expects, and what remains](docs/architecture.md) |
| Responsibility | [Who decides, who has access, and how secrets are kept](GOVERNANCE.md) |
| Standards | [PCI DSS, ISO 27001, HIPAA, GDPR and the standards of your country](docs/compliance.md): which functions are included, and which are missing |
| Independent audit | No independent audit to date |
| Compatibility | [What stays the same within a major version](docs/compatibility.md), how to update from version 1, and which versions receive fixes |
| Known limits | [What jetgate does not do](docs/limits.md), and what to use instead |
| Questions | [Discussions](https://github.com/blackshrub/jetgate/discussions) |
| Bug reports and ideas | [Issue tracker](https://github.com/blackshrub/jetgate/issues/new/choose), with separate forms for bugs and feature requests |
| Technical discussion | [engineering@jetgate.io](mailto:engineering@jetgate.io) |
| Security reports | [security@jetgate.io](mailto:security@jetgate.io), confidential, as the [security policy](SECURITY.md) describes |
| Partnerships and commercial agreements | [partners@jetgate.io](mailto:partners@jetgate.io) |
| Contributing | [How to take part](CONTRIBUTING.md), and [issues for a first contribution](https://github.com/blackshrub/jetgate/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) |

[`PRODUCT.md`](PRODUCT.md) has the plan and the decisions behind it.

## License

The code in this repository is available under the [GNU Lesser General Public License, version 3 only](LICENSE)
([incorporated GPLv3 terms](licenses/GPL-3.0.txt)), except where a separate license is identified. You can run it for a business,
including in front of a paid application, without publishing that application's source. Private changes can stay private.
You may redistribute or sell copies under the license. If you distribute binaries, provide the corresponding source as the license
requires, including your changes to jetgate.

Building and running jetgate requires no subscription, private repository or license key.
[Separate commercial agreements](COMM-LICENSE.txt) leave your rights under the public license intact.

The [model of the firewall](licenses/firewall-model.txt) is free to use as part of jetgate, also in a business, but not in other firewalls
or to train them.

The [OWASP Core Rule Set](crates/firewall/crs/LICENSE), [libinjection tables](crates/firewall/src/injection/LICENSE) and
[dependencies](packaging/files/LICENSE.dependencies) retain their own licenses. Copies previously distributed under
[Apache 2.0](https://github.com/blackshrub/jetgate/blob/a9409697ec9a6ef6d98573a1d9952d723bb6c9cb/LICENSE) or the
[Elastic License 2.0](https://github.com/blackshrub/jetgate/blob/0233fdbbaa381f3589bf07e5e268e9bd6a4e9cdc/LICENSE) retain those terms.
