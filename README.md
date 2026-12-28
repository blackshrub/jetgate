<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/pictures/hero-phone.svg">
  <img src="docs/pictures/hero.svg" width="100%" alt="jetgate, the web server that inspects every request by default. Two streams of requests pass a gate, in proportion to the measured rates: nginx with ModSecurity inspects 640 requests per second, jetgate 31,763.">
</picture>
</p>

# jetgate

jetgate is an open source web server, reverse proxy and load balancer for Linux with the web application firewall built in. It reads your
nginx configuration and serves 49 times as many inspected requests as nginx with ModSecurity.

[Website](https://jetgate.io) | [Documentation](https://jetgate.io/docs/) | [Test results](docs/numbers.md) | [Getting started](#getting-started)

**Status:** version 0.0.1 of December 2026, built from source. There is no stable release and no independent audit yet
([details](#project-status)).

## One program for the entire web tier

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/pictures/tier-phone.svg">
  <img src="docs/pictures/tier.svg" width="100%" alt="Above: a request passes HAProxy, Varnish, Coraza and nginx before it reaches the application, and each of them parses it again. certbot renews the certificates. Below: the request passes jetgate, which has all these functions, and is parsed once.">
</picture>
</p>

Load balancing, caching, request inspection, content delivery and certificate renewal usually come from five products, each with its own
configuration and updates. Four of them parse the request one after the other, and an attacker can hide a second request in the differences
([request smuggling](https://portswigger.net/web-security/request-smuggling)). jetgate performs all of it on a request that it has parsed once.

## Attacks are rejected before they reach the application

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/pictures/inspection-phone.svg">
  <img src="docs/pictures/inspection.svg" width="100%" alt="Recorded decisions of jetgate: SQL injection, path traversal, Log4Shell and command injection are answered with 403 and the rules that matched, a regular request with 200.">
</picture>
</p>

The OWASP Core Rule Set 4.32.0 is active without any configuration. Of its 5,484 official tests, 5,471 end with the expected result, and
the [exceptions are listed](docs/firewall.md). The requests above and their results were recorded with the default settings.

## With inspection enabled, jetgate keeps 36% of its throughput and nginx 1.2%

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/pictures/speed-phone.svg">
  <img src="docs/pictures/speed.svg" width="100%" alt="Requests per second of eleven web servers without inspection and with the OWASP Core Rule Set. jetgate goes from 88,197 to 31,763, Angie from 56,846 to 755, nginx from 53,536 to 640, Zentinel from 17,613 to 2,554. All values are in docs/numbers.md.">
</picture>
</p>

| With the OWASP Core Rule Set | jetgate | nginx with ModSecurity |
| --- | ---: | ---: |
| Requests per second on two processor cores | **31,763** | 640 |
| Processor time for the inspection of a request | **0.04 ms** | 3.1 ms |
| 99% of responses at full load arrive within | **4.5 ms** | 417 ms |

Without inspection, jetgate was the fastest of the 15 servers tested as well. NGINX Plus, HAProxy Enterprise and LiteSpeed Enterprise have
not been tested. [All results, the test method and its limits](docs/numbers.md)

## 87 production websites measured, none slower

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/pictures/sites-phone.svg">
  <img src="docs/pictures/sites.svg" width="100%" alt="Response times of 87 production websites before and after the change to jetgate, one column for each. The points of jetgate lie below or level with those of the previous web servers.">
</picture>
</p>

The same pages of one production server were requested in turns from its previous web servers (H2O in front of Angie) and from jetgate, over
a line with a round trip of 40 ms. In 261 comparisons over HTTP/1.1, HTTP/2 and HTTP/3 (sign test), jetgate was faster in 192, equal in 69 and
slower in none.

## One edition: every user receives a security fix on the same day

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/pictures/updates-phone.svg">
  <img src="docs/pictures/updates.svg" width="100%" alt="A security fix reaches every user of jetgate and the subscribers of NGINX Plus on day 0, and the users of open source nginx on day 42.">
</picture>
</p>

The vendor of nginx [describes its commercial edition](https://www.f5.com/products/get-f5/nginx-open-source-vs-nginx-one-differences-in-features)
as follows: "Gives enterprise security teams a six-week head start to safely test and patch production systems before binaries are publicly
released. OSS users must wait for public disclosure to begin patching." jetgate has one edition, under the [Apache License 2.0](LICENSE).

## Evaluate jetgate with your nginx configuration

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/pictures/check-phone.svg">
  <img src="docs/pictures/check.svg" width="100%" alt="Output of jetgate check /etc/nginx: the configuration is fine, 2 sites in 4 files, followed by two notes with file and line.">
</picture>
</p>

1. **Check.** `jetgate check /etc/nginx` reads the existing files, changes none of them and names every difference with file and line.
2. **Observe.** In detection mode, requests that the firewall would reject are logged and passed on.
3. **Compare.** [`bench/compare`](bench/compare) requests the same pages from both servers and reports response times and differing answers.
4. **Switch.** jetgate uses the same files and ports. To return, stop jetgate and start nginx again.

`jetgate -t`, `-T`, `-c`, `-g` and `-s reload` work as in nginx. Configurations of Angie are read as well.

## Getting started

jetgate is built from source. It needs Linux and Rust 1.88 or later, and the build takes about five minutes.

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
that tell the application who is asking, and the firewall. `jetgate words` lists every directive with an example.

## Functions

All functions are part of the one program and need no additional module.

| Area | Functions |
| --- | --- |
| [Load balancing](docs/applications.md) | Weights, active health checks, retries on another server, connection limits with a request queue, sticky sessions, servers taken out of a group without a reload |
| [Web application firewall](docs/firewall.md) | OWASP Core Rule Set 4.32.0, own rules and exclusions in the rule language of ModSecurity, detection mode |
| [Certificates and TLS](docs/certificates.md) | Issue and renewal by ACME, TLS 1.2 and 1.3, client certificates, post-quantum key exchange |
| [Response cache](docs/cache.md) | One request to the application for simultaneous clients, stored responses while the application is unavailable, purging of single pages and whole branches |
| [Access control](docs/access.md) | Limits on requests, connections, size and time, protection against password guessing, JSON Web Tokens with the keys of Keycloak, Entra ID or any other OpenID Connect issuer, external authentication (Authelia, authentik, oauth2-proxy), address lists, links with an expiry date |
| [Applications](docs/applications.md) | HTTP, WebSocket, [PHP-FPM and FastCGI](docs/php.md), [a copy of each request](docs/copy.md) for a test system |
| [Delivery](docs/compression.md) | HTTP/1.1, HTTP/2 and HTTP/3, Zstandard, Brotli and gzip, [prioritised delivery and 103 Early Hints](docs/order.md) |
| [TCP and TLS forwarding](docs/tcp.md) | Databases, mail and other protocols, by port or by server name |
| [Operation](docs/running.md) | Configuration changes and upgrades without interrupting requests, [Prometheus metrics](docs/metrics.md), [error responses](docs/errors.md) for browsers and for programs, return to the previous version if a new one fails |

<details>
<summary><b>Comparison with nginx, NGINX Plus, Angie, HAProxy and Caddy</b></summary>

| Function | jetgate | nginx | NGINX Plus | Angie | HAProxy | Caddy |
| --- | --- | --- | --- | --- | --- | --- |
| Web application firewall with the OWASP Core Rule Set | **Yes** | Partial | Paid | Partial | Partial | Partial |
| Post-quantum key exchange | **Yes** | Partial | Partial | Partial | Partial | Yes |
| Certificates issued and renewed automatically | **Yes** | Partial | Partial | Yes | Yes | Yes |
| Validation of JSON Web Tokens | **Yes** | Paid | Yes | Partial | Yes | No |
| Single sign-on with OpenID Connect | Partial | Partial | Yes | Partial | Paid | Partial |
| Active health checks | **Yes** | Paid | Yes | Paid | Yes | Yes |
| Request queue when all servers are busy | **Yes** | Paid | Yes | Paid | Yes | Partial |
| Sticky sessions | **Yes** | Yes | Yes | Yes | Yes | Yes |
| gRPC proxying | No | Yes | Yes | Yes | Yes | Yes |
| Response cache | **Yes** | Yes | Yes | Yes | Partial | Partial |
| Purging single pages | **Yes** | Paid | Yes | Partial | No | Partial |
| HTTP/3 | **Yes** | Partial | Partial | Partial | Partial | Yes |
| Prometheus metrics | **Yes** | Partial | Partial | Yes | Yes | Yes |
| Reads nginx configuration files | **Yes** | Yes | Yes | Yes | No | Partial |

*Partial:* works with a further component or a setting, or in part. *Paid:* only in the vendor's commercial edition. Status: 27 December
2026, nginx 1.31.11, NGINX Plus 37, Angie 1.12.7, HAProxy 3.4 and Caddy 2. The [table on the website](https://jetgate.io/#comparison) has
the details and a source for every entry. Please report errors in the [issue tracker](https://github.com/blackshrub/jetgate/issues).

</details>

## Security

- **Rule coverage.** The firewall applies the OWASP Core Rule Set at paranoia level 1, the default of the rule set. Of its 5,484 official
  test requests, 5,471 end with the expected result. The [firewall documentation](docs/firewall.md) lists the exceptions and what the
  firewall does not cover.
- **One parser.** Firewall, cache and proxy work on the same parsed request, and ambiguous requests are rejected. This prevents
  [request smuggling](https://portswigger.net/web-security/request-smuggling) between them.
- **Memory safety.** jetgate is written in Rust. Nine of its ten components are compiled with unsafe code forbidden, among them those
  that parse requests, inspect them and keep the cache.
- **Bounded inspection time.** The time grows in proportion to the size of a request. The slowest request of 128 KB found in testing takes
  less than 40 ms.
- **Encryption.** The hybrid post-quantum key exchange X25519MLKEM768 is active by default and does not depend on the OpenSSL version of
  the operating system.
- **Data protection.** Requests are inspected on your own server. jetgate sends no usage data and needs no licence server.

Vulnerabilities are reported confidentially, as described in the [security policy](SECURITY.md).

## Project status

| | |
| --- | --- |
| Version | 0.0.1, built from source |
| Tests | The official suites of the OWASP Core Rule Set and of ModSecurity, all 147 HTTP/2 checks of [h2spec](https://github.com/summerwind/h2spec), and more than 650 tests of its own |
| Independent audit | Not carried out yet |
| Support | [Issue tracker](https://github.com/blackshrub/jetgate/issues) |

In development:

- gRPC proxying
- Single sign-on with OpenID Connect, without an external service
- Rate limits and cache purging across several servers
- Import of Apache, Caddy and HAProxy configurations (`jetgate convert`)
- Automatic updates of the OWASP rules
- Stable release with binary packages

Every function will be part of the same edition. [`PRODUCT.md`](PRODUCT.md) has the plan and the decisions behind it.

## License

[Apache License 2.0](LICENSE). The tables of the injection detectors come from libinjection and keep
[its licence](crates/firewall/src/injection/LICENSE).
