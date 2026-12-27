<img src="docs/logo.svg" width="64" height="64" alt="">

# jetgate

jetgate is an open source web server, reverse proxy and load balancer for Linux. A web application firewall, a response cache and
certificate management are part of the same program. It reads the configuration files of nginx and Angie, and it is published in one edition
under the [Apache License 2.0](LICENSE).

[Website](https://jetgate.io) | [Documentation](https://jetgate.io/docs/) | [Test results](docs/numbers.md) | [Security policy](SECURITY.md)

| | jetgate | For comparison |
| --- | --- | --- |
| Throughput with the OWASP Core Rule Set enabled | 31,763 requests per second | nginx with ModSecurity: 640 |
| Throughput without a firewall | 88,197 requests per second | nginx: 53,536 |
| Processor time for the inspection of a request | 0.04 ms | nginx with ModSecurity: 3.1 ms |

Reverse proxy on two processor cores, responses of 1 KB, 26 December 2026. [All 15 servers and the test method](docs/numbers.md)

**Status:** version 0.0.1, first published on 26 December 2026. There is no stable release and no independent audit yet. See
[Project status](#project-status).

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

## Migration from nginx and Angie

An existing server can be evaluated and replaced in four steps.

1. **Check.** `jetgate check /etc/nginx` reads all included files and changes none of them. It names every directive that is handled
   differently or not supported, with file and line.
2. **Observe.** Files of nginx that have no firewall rules start in detection mode: requests that the firewall would reject are logged and
   passed on. Exclusions use the rule language of ModSecurity.
3. **Compare.** [`bench/compare`](bench/compare) requests the same pages from both servers over HTTP/1.1, HTTP/2 and HTTP/3, and reports
   response times and differing answers for each host.
4. **Switch.** jetgate uses the same files and ports. To return, stop jetgate and start nginx again. Its files are unchanged.

`jetgate -t`, `-T`, `-c`, `-g` and `-s reload` work as in nginx. A mistake is reported with its line and a correction:

```text
jetgate.conf:3:10: there is no line "aap"
  3 |   /api/* aap 127.0.0.1:3000
    |          ^^^
  Write this instead:
    |   /api/* app 127.0.0.1:3000
```

## Functions

All functions are part of the one program and need no additional module.

| Area | Functions |
| --- | --- |
| [Load balancing](docs/applications.md) | Weights, active health checks, retries on another server, connection limits with a request queue, sticky sessions, servers taken out of a group without a reload |
| [Web application firewall](docs/firewall.md) | OWASP Core Rule Set 4.32.0, own rules and exclusions in the rule language of ModSecurity, detection mode |
| [Certificates and TLS](docs/certificates.md) | Issue and renewal by ACME, TLS 1.2 and 1.3, client certificates, post-quantum key exchange |
| [Response cache](docs/cache.md) | One request to the application for simultaneous clients, stored responses while the application is unavailable, purging of single pages and whole branches |
| [Access control](docs/access.md) | Limits on requests, connections, size and time, protection against password guessing, external authentication (Authelia, authentik, oauth2-proxy), address lists, links with an expiry date |
| [Applications](docs/applications.md) | HTTP, WebSocket, [PHP-FPM and FastCGI](docs/php.md), [a copy of each request](docs/copy.md) for a test system |
| [Delivery](docs/compression.md) | HTTP/1.1, HTTP/2 and HTTP/3, Zstandard, Brotli and gzip, [prioritised delivery and 103 Early Hints](docs/order.md) |
| [TCP and TLS forwarding](docs/tcp.md) | Databases, mail and other protocols, by port or by server name |
| [Operation](docs/running.md) | Configuration changes and upgrades without interrupting requests, [Prometheus metrics](docs/metrics.md), [error responses](docs/errors.md) for browsers and for programs, return to the previous version if a new one fails |

## Comparison with other servers

| Function | jetgate | nginx | NGINX Plus | Angie | HAProxy | Caddy |
| --- | --- | --- | --- | --- | --- | --- |
| Web application firewall with the OWASP Core Rule Set | **Yes** | Partial | Paid | Partial | Partial | Partial |
| Post-quantum key exchange | **Yes** | Partial | Partial | Partial | Partial | Yes |
| Certificates issued and renewed automatically | **Yes** | Partial | Partial | Yes | Yes | Yes |
| Validation of JSON Web Tokens | No | Paid | Yes | Partial | Yes | No |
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

## Editions and security updates

A vendor with a commercial edition decides when functions and security fixes reach the users of its free edition. F5
[describes this for nginx](https://www.f5.com/products/get-f5/nginx-open-source-vs-nginx-one-differences-in-features) as follows:

> Gives enterprise security teams a six-week head start to safely test and patch production systems before binaries are publicly released.
> OSS users must wait for public disclosure to begin patching.

jetgate has one edition. Every user receives each function and each fix at the same time.

## Performance

<picture>
  <source media="(max-width: 600px)" srcset="docs/speed-phone.svg">
  <img src="docs/speed.svg" width="100%" alt="Requests per second of 15 web servers without a firewall and with the OWASP Core Rule Set. Without a firewall jetgate reaches 88,197, Angie 56,846 and nginx 53,536. With the rules jetgate reaches 31,763, Zentinel 2,554, Angie 755 and nginx 640. All values are in the tables of docs/numbers.md.">
</picture>

| With the OWASP Core Rule Set enabled | nginx with ModSecurity | jetgate |
| --- | ---: | ---: |
| Requests per second on two processor cores | 640 | 31,763 |
| 99% of responses at full load | within 417 ms | within 5 ms |
| Processor time for the inspection of a request | 3.1 ms | 0.04 ms |

Every server ran on the same two processor cores of a virtual machine that also ran other workloads, and individual results differ by up to
38% between runs. NGINX Plus, HAProxy Enterprise and LiteSpeed Enterprise have not been tested. [All results, the test method and its
limits](docs/numbers.md) are documented, and the scripts and server configurations are in [`bench`](bench).

## Security

- **Rule coverage.** The firewall applies the OWASP Core Rule Set at paranoia level 1, the default of the rule set. Of its 5,484 official
  test requests, 5,471 end with the expected result. The [firewall documentation](docs/firewall.md) lists the exceptions and what the
  firewall does not cover.
- **One parser.** Firewall, cache and proxy work on the same parsed request, and ambiguous requests are rejected. This prevents
  [request smuggling](https://portswigger.net/web-security/request-smuggling) between them.
- **Memory safety.** jetgate is written in Rust. Eight of its nine components are compiled with unsafe code forbidden, among them those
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
- Validation of JSON Web Tokens, single sign-on with OpenID Connect
- Rate limits and cache purging across several servers
- Import of Apache, Caddy and HAProxy configurations (`jetgate convert`)
- Automatic updates of the OWASP rules
- Stable release with binary packages

Every function will be part of the same edition. [`PRODUCT.md`](PRODUCT.md) has the plan and the decisions behind it.

## License

[Apache License 2.0](LICENSE). The tables of the injection detectors come from libinjection and keep
[its licence](crates/firewall/src/injection/LICENSE).
