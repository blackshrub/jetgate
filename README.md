<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/pictures/hero-phone.svg">
  <img src="docs/pictures/hero.svg" width="100%" alt="jetgate, the fastest web server, complete in one program: load balancer, cache, firewall, web server and certificates. 88,197 requests per second on two processor cores with the firewall off, the highest rate of 15 web servers. 12 times the throughput of the second fastest with the firewall on. No requests lost in our planned upgrade test. Free, with the functions that others sell.">
</picture>
</p>

# jetgate

jetgate is web server, load balancer, cache, firewall and certificate manager in one program for Linux. It is the fastest of the 15 web
servers in our benchmark, with the firewall off and with it on, and its open source core is free for commercial use.

[Website](https://jetgate.io) | [Documentation](https://jetgate.io/docs/) | [Test results](docs/numbers.md) | [Getting started](#getting-started)

**Battle-tested under controlled load.** We verified all 325,636 HTTP/1.1 responses across 1,000 planned upgrades and 1,000 rollbacks.
In 1,000 simulated application failures, all 4,000 requests returned the expected response.
[How we tested](docs/security-testing.md#reliability-under-load) · [Run log](bench/results/reliability.txt) · [Repeat the tests](docs/security-testing.md#reproduce-the-reliability-tests)

jetgate serves 87 hostnames on one production server. Version 1.0.0 is in preparation.
We ran the tests internally. There has been no [independent security audit](#project-status).

## Fourteen technologies, ten of them active from the first start

| Technology | What it does | Active |
| --- | --- | --- |
| [**Always-On Firewall**](docs/firewall.md) | The OWASP Core Rule Set from the first request on, at 12 times the throughput of the second fastest server | From the start |
| [**Self-Updating Protection**](docs/firewall.md#self-updating-protection) | New versions of the OWASP rules install themselves, after a signature check and a trial of at least one day | From the start |
| [**Zero-Loss Upgrades**](docs/running.md) | New versions and configurations take over while requests run, and none is lost | From the start |
| [**One-Pass Engine**](docs/applications.md) | Five functions work on one request that is read only once | From the start |
| [**Predictive Loading**](docs/order.md) | The browser fetches the files of a page before the page has arrived | From the start |
| [**Smart Compression**](docs/compression.md) | Compressed once for everybody, and in personal pages only what is new | From the start |
| [**Paint-First Delivery**](docs/order.md) | What a page needs to appear arrives before everything else | From the start |
| [**Zero-Touch Certificates**](docs/certificates.md) | Obtained, installed and renewed for every host name | From the start |
| [**Quantum-Safe Encryption**](docs/certificates.md) | Traffic recorded today stays closed to the quantum computers of tomorrow | From the start |
| [**Fail-Safe Configuration**](docs/running.md) | A mistake changes nothing, and jetgate says what to write instead | From the start |
| [**Self-Refreshing Cache**](docs/cache.md) | Visitors get the stored page at once while the next one is fetched | `cache 10m` |
| [**Self-Healing Load Balancing**](docs/applications.md) | A failed server leaves at once and returns when it has recovered | `check /health` |
| [**Shadow Traffic**](docs/copy.md) | A new version of your application gets a copy of every request, and no visitor notices | `copy 10.0.0.9:3000` |
| [**Shared Drive**](docs/drive.md) | A folder of the server opens as a network drive on Windows, macOS and Linux | `webdav on` |

## The fastest of 15 web servers, with the firewall off and on

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/pictures/speed-phone.svg">
  <img src="docs/pictures/speed.svg" width="100%" alt="Requests per second of eleven web servers with the firewall off and with the OWASP Core Rule Set. jetgate has the longest bar in both: 88,197 and 31,763. The second fastest are Angie with 56,846 without and Zentinel with 2,554 with the firewall. All values are in docs/numbers.md.">
</picture>
</p>

| On two processor cores | jetgate | Second best |
| --- | ---: | ---: |
| Requests per second, firewall off | **88,197** | 56,846 |
| Requests per second, firewall on | **31,763** | 2,554 |
| Processor time of the firewall for one request | **0.04 ms** | 0.65 ms |
| 99% of the responses at full load arrive within, firewall on | **4.5 ms** | 49 ms |

Most benchmarks leave security out. This one measures each server with the firewall off and on: jetgate keeps 36% of its throughput, the
others keep 1% to 15%. The commercial editions NGINX Plus, HAProxy Enterprise and LiteSpeed Enterprise have not been tested.
[All results, the test method and its limits](docs/numbers.md)

## The One-Pass Engine replaces up to five programs

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/pictures/tier-phone.svg">
  <img src="docs/pictures/tier.svg" width="100%" alt="Above: a request passes a load balancer, a cache, a firewall and a web server before it reaches the application, and each of them parses it again. A fifth program renews the certificates. Below: the request passes jetgate, which has all these functions, and is parsed once.">
</picture>
</p>

Load balancer, cache, firewall, web server and certificate tool usually come with a configuration and updates of their own. In jetgate all
five work on one request that is read only once. A single parser also leaves no room for hidden requests: programs in a row can disagree
about where a request ends, and attackers use this to bring a second one past the firewall
([request smuggling](https://portswigger.net/web-security/request-smuggling)).

## The Always-On Firewall rejects attacks before they reach the application

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/pictures/inspection-phone.svg">
  <img src="docs/pictures/inspection.svg" width="100%" alt="Recorded decisions of jetgate: SQL injection, path traversal, Log4Shell and command injection are answered with 403 and the rules that matched, a regular request with 200.">
</picture>
</p>

The OWASP Core Rule Set 4.32.0 is active without any configuration. Of its 5,484 official tests, 5,471 end with the expected result, and
the [exceptions are listed](docs/firewall.md). The requests above and their results were recorded with the default settings.

## Zero-Loss Upgrades: replaced 17 times in a minute, and no request was lost

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/pictures/upgrades-phone.svg">
  <img src="docs/pictures/upgrades.svg" width="100%" alt="One minute under load: jetgate answered 1,880,880 requests, while it was replaced 17 times by a new process and its configuration changed 51 times. No request was lost.">
</picture>
</p>

A new version takes over the connections and the cache while requests run. If it fails within its first ten seconds, the previous version is back by
itself. The clients of this test set the pace, so the height of the band is no measure of speed. The test is
[`bench/changes.py`](bench/changes.py).

## Median HTTP/3 response time fell from 53.7 to 44.5 ms across 87 hostnames

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/pictures/sites-phone.svg">
  <img src="docs/pictures/sites.svg" width="100%" alt="HTTP/3 response times for 87 hostnames. Rounded to tenths of a millisecond, 74 medians fell, four were unchanged and nine rose.">
</picture>
</p>

On 27 December 2026 we compared jetgate and the previous servers (H2O in front of Angie) on 322 URLs on one production server.
The [HTTP/3 chart](bench/results/sites.json) shows the median time to receive a full response on an existing connection.
Both servers used a simulated 20 Mbit/s link with a 40 ms round trip.

Of [261 comparisons](bench/results/next-page.csv) across HTTP/1.1, HTTP/2 and HTTP/3, 192 met the
[comparison threshold](docs/security-testing.md#production-deployment) for faster responses with jetgate. The other 69 were inconclusive.

## What the open source core includes

Other vendors sell a web application firewall, active health checks, a request queue, JSON Web Tokens, cache purging and protection against
password guessing with their commercial editions. The [open source core](#license) includes all these features at no charge.
There are no limits on sites, processor cores or memory. Security fixes reach every user on the same day.
[Who sells which function](https://jetgate.io/#editions)

## Getting started

jetgate is built from source on Linux with [`cargo`](https://rustup.rs) 1.88 or later. The build takes about five minutes.

```sh
git clone https://github.com/blackshrub/jetgate && cd jetgate
cargo build --release
mkdir -p /tmp/www && echo '<h1>It works</h1>' > /tmp/www/index.html
target/release/jetgate /tmp/www
```

The last command serves the folder on http://localhost:8080. The firewall is active from the first request. This one is answered with
`403 Forbidden`, and the server logs the rule that matched:

```sh
curl -i 'http://localhost:8080/?file=../../etc/passwd'
```

The following configuration is complete. It serves files, passes `/api/` on to an application and redirects old addresses:

```jetgate
example.com {
  files /var/www/example
  /api/* app 127.0.0.1:3000
  /old/* redirect /new/
}
```

It includes a certificate from Let's Encrypt and its renewal, HTTP/1.1, HTTP/2 and HTTP/3, the redirect to HTTPS, compression, the headers
that tell the application who is asking, and the firewall. `jetgate words` lists every directive with an example,
and [Configuration language](docs/configuration.md) explains how a configuration is built.

## Functions

All functions listed here run in one program and need no additional module.

| Area | Functions |
| --- | --- |
| [Load balancing](docs/applications.md) | Weights, active health checks, retries on another server, connection limits with a request queue, sticky sessions, servers taken out of a group without a reload |
| [Web application firewall](docs/firewall.md) | OWASP Core Rule Set 4.32.0, updated automatically, own rules and exclusions in SecRule, the language of the rule set, detection mode, [WebSocket messages](docs/firewall.md#websocket-messages) |
| [Certificates and TLS](docs/certificates.md) | Issue and renewal by ACME, TLS 1.2 and 1.3, client certificates, quantum-safe key exchange (X25519MLKEM768) |
| [Response cache](docs/cache.md) | In memory and on disk, one request to the application for simultaneous clients, stored responses while the application is unavailable, purging of single pages and whole branches |
| [Access control](docs/access.md) | Limits on requests, connections, size and time, protection against password guessing, names and passwords from a file, [One-Line Sign-On](docs/access.md#one-line-sign-on) with Keycloak, Entra ID, Google or any other OpenID Connect provider, JSON Web Tokens with the keys of the same providers, external authentication (Authelia, authentik, oauth2-proxy), address lists, links with an expiry date |
| [Applications](docs/applications.md) | HTTP, HTTPS with certificate verification, WebSocket, [gRPC](docs/applications.md#grpc), also [from web pages](docs/applications.md#calls-from-web-pages), [PHP-FPM, FastCGI, uWSGI and SCGI](docs/php.md), [includes in pages](docs/applications.md#includes), [a copy of each request](docs/copy.md) for a test system |
| [Delivery](docs/compression.md) | HTTP/1.1, HTTP/2 and HTTP/3, Zstandard, Brotli and gzip, [prioritised delivery and 103 Early Hints](docs/order.md) |
| [TCP and TLS forwarding](docs/tcp.md) | Databases, mail and other protocols, by port or by server name |
| [UDP services](docs/udp.md) | DNS, WireGuard and game servers: each client stays with its server, silent servers are left out, and no datagram is lost during an upgrade |
| [Act-as-One Cluster](docs/cluster.md) | Several servers share their rate limits, their blocked clients, sticky sessions, cache purges and the proofs for certificates, directly and without a database |
| [Operation](docs/running.md) | Configuration changes and upgrades without interrupting requests, [Prometheus metrics](docs/metrics.md), [error responses](docs/errors.md) for browsers and for programs, return to the previous version if a new one fails |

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

- **Rule coverage.** The firewall applies the OWASP Core Rule Set at paranoia level 1, the default of the rule set. Of its 5,484 official
  test requests, 5,471 end with the expected result. The [firewall documentation](docs/firewall.md) lists the exceptions and what the
  firewall does not cover.
- **One parser.** Firewall, cache and proxy work on the same parsed request, and ambiguous requests are rejected. This prevents
  [request smuggling](https://portswigger.net/web-security/request-smuggling) between them.
- **Memory safety.** The request parser, firewall and cache forbid unsafe code in their own source. Optional custom rules can use
  native libraries for Lua scripts and extended regular expressions.
- **Bounded inspection time.** Inspection time with the built-in rules grows in proportion to the size of a request.
  See the [test results](docs/security-testing.md) and [limits for custom rules](docs/firewall.md#custom-rule-limits).
- **Encryption.** The hybrid post-quantum key exchange X25519MLKEM768 is active by default and does not depend on the OpenSSL version of
  the operating system.
- **Data protection.** Requests are inspected on your own server. jetgate sends no usage data and needs no licence server.
  It contacts the certificate authority and, once a day, `github.com` for new firewall rules. `rules update off` ends that query.

Vulnerabilities are reported confidentially, as described in the [security policy](SECURITY.md).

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
4. **Return at any time.** The previous server starts again with its unchanged files.
5. **Convert, if wanted.** `jetgate convert /etc/nginx/nginx.conf` writes everything as one file in jetgate's own language.

[Switching from another web server](docs/switching.md) explains each step and lists the directives.
[`bench/compare`](bench/compare) requests the same pages from both servers and reports response times and differing answers.

## Project status

| | |
| --- | --- |
| Version | Available from source. Version 1.0.0 is in preparation. |
| Tests | The official suites of the OWASP Core Rule Set and of ModSecurity, all 147 HTTP/2 checks of [h2spec](https://github.com/summerwind/h2spec), and more than 1,000 tests of its own |
| Security testing | [What is tested, how, and with which result](docs/security-testing.md) |
| Independent audit | Not carried out yet |
| Compatibility | [What stays the same within version 1](docs/compatibility.md) and which versions receive fixes |
| Known limits | [What version 1 does not do](docs/limits.md), and what to use instead |
| Support | [Issue tracker](https://github.com/blackshrub/jetgate/issues) |
| Contributing | [How to take part](CONTRIBUTING.md), and [issues for a first contribution](https://github.com/blackshrub/jetgate/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) |

In development:

- Stable release with binary packages

[`PRODUCT.md`](PRODUCT.md) has the plan and the decisions behind it.

## License

The code in this repository is available under the [GNU Lesser General Public License, version 3 only](LICENSE)
([incorporated GPLv3 terms](licenses/GPL-3.0.txt)), except where a separate license is identified. You can run it for a business,
including in front of a paid application, without publishing that application's source. Private changes can stay private.
You may redistribute or sell copies under the license. If you distribute binaries, provide the corresponding source as the license
requires, including your changes to jetgate.

Building and running jetgate requires no subscription, private repository or license key.
[Separate commercial agreements](COMM-LICENSE.txt) leave your rights under the public license intact.

The [OWASP Core Rule Set](crates/firewall/crs/LICENSE), [libinjection tables](crates/firewall/src/injection/LICENSE) and
[dependencies](packaging/files/LICENSE.dependencies) retain their own licenses. Copies previously distributed under
[Apache 2.0](https://github.com/blackshrub/jetgate/blob/a9409697ec9a6ef6d98573a1d9952d723bb6c9cb/LICENSE) or the
[Elastic License 2.0](https://github.com/blackshrub/jetgate/blob/0233fdbbaa381f3589bf07e5e268e9bd6a4e9cdc/LICENSE) retain those terms.
