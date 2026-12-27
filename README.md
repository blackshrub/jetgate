<picture>
  <source media="(max-width: 600px)" srcset="docs/banner-phone.svg">
  <img src="docs/banner.svg" width="100%" alt="Nothing held back. A gate with a jet on its back breaks through a wall of bricks that say PRO, PLUS and ENTERPRISE. Out fly firewall, health checks, live metrics, cache purge and security fixes. jetgate, the web server with one edition. Everything is in it.">
</picture>
<picture>
  <source media="(max-width: 600px)" srcset="docs/facts-phone.svg">
  <img src="docs/facts.svg" width="100%" alt="1 program does what usually takes five. 49 times the speed of nginx, both with the OWASP rules on. 0.04 ms to check a request, 3.1 ms in nginx. 0 functions kept back for a paid edition.">
</picture>

# jetgate: the web server with nothing held back

F5 sells a six-week head start on the security fixes of nginx. Everybody else, in
[F5's own words](https://www.f5.com/products/get-f5/nginx-open-source-vs-nginx-one-differences-in-features), "must wait for public
disclosure to begin patching". Health checks, the firewall, cache purging and the dashboard are kept for those who pay, too.

**jetgate is one free program, and everything it can do is in it.** It is web server, load balancer, cache, firewall and certificate tool
in one. With the complete OWASP rules on, it answers 31,763 requests per second on two processor cores. nginx answers 640.

## Run it

You need Linux and Rust 1.88 or newer.

```sh
git clone https://github.com/blackshrub/jetgate && cd jetgate
cargo build --release
mkdir -p /tmp/www && echo '<h1>It works</h1>' > /tmp/www/index.html
target/release/jetgate /tmp/www
```

Ask for the page in another terminal, and then try an attack:

```sh
curl -i http://localhost:8080/
curl -i 'http://localhost:8080/?file=../../etc/passwd'
```

The second answer is `403 Forbidden`, and the first terminal says why. The OWASP rules are a part of the program. There is nothing to
download and nothing to switch on.

**A site is a few lines.** Write them into `jetgate.conf` and start `jetgate jetgate.conf`:

```jetgate
example.com {
  files /var/www/example
  /api/* app 127.0.0.1:3000
  /old/* redirect /new/
}
```

That is the whole file. It gets you the certificate from Let's Encrypt and its renewal, HTTP/1.1, HTTP/2 and HTTP/3, the way from `http://`
to `https://`, post-quantum encryption, compression with Zstandard, Brotli and gzip, the headers that tell your application who is asking,
and the OWASP rules in front of all of it.

<details>
<summary><b>The same for nginx takes 43 lines, and four more things beside them</b></summary>

```nginx
load_module modules/ngx_http_modsecurity_module.so;
events {}
http {
    include mime.types;
    modsecurity on;
    modsecurity_rules_file /etc/nginx/modsec/main.conf;
    gzip on;
    gzip_vary on;
    gzip_proxied any;
    gzip_types text/css text/javascript application/json application/xml image/svg+xml;

    server {
        listen 80;
        listen [::]:80;
        server_name example.com;
        location /.well-known/acme-challenge/ { root /var/www/certbot; }
        location / { return 301 https://$host$request_uri; }
    }

    server {
        listen 443 ssl;
        listen [::]:443 ssl;
        listen 443 quic reuseport;
        listen [::]:443 quic reuseport;
        http2 on;
        server_name example.com;

        ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
        ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
        ssl_protocols       TLSv1.2 TLSv1.3;
        ssl_session_cache   shared:tls:10m;
        ssl_ecdh_curve      X25519MLKEM768:X25519:prime256v1;
        add_header          Alt-Svc 'h3=":443"; ma=86400' always;

        root /var/www/example;
        rewrite ^/old/(.*)$ /new/$1 permanent;
        location /api/ {
            proxy_pass http://127.0.0.1:3000;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
        }
    }
}
```

Beside it you need an nginx that has the ModSecurity module, the OWASP rules with their updates, a program that gets the certificate,
renews it, and has nginx load it, and modules for Brotli and Zstandard, because nginx comes with gzip only. jetgate reads this file too, and
tells you which of its lines you can leave out.

</details>

**Or keep the file you have.** `jetgate /etc/nginx` reads the configuration of nginx or Angie as it is.
[Moving one site at a time](#move-in-one-site-at-a-time) is further down.

## Three things they cannot fix

The others can get faster, and we hope they do. These three things they are built on. Changing one of them would cost them their income,
their structure, or the files of all their users.

### Too expensive to fix: the paywall

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/six-weeks-phone.svg">
  <img src="docs/six-weeks.svg" width="100%" alt="A hole is found, and the fix is ready. Who can install it? With the paid nginx: you, from the first day. With the free nginx: you wait six weeks, until it is public. With jetgate: everybody, from the first day.">
</picture>
</p>

F5 has [a page that compares the free nginx with the paid one](https://www.f5.com/products/get-f5/nginx-open-source-vs-nginx-one-differences-in-features).
In 34 of its 75 rows the free one gets 0%, for the firewall, active health checks, cache purging and log messages as JSON among others. A
company that sells these functions cannot give them away. jetgate has one edition:

| What the others sell | In jetgate, for everybody |
| --- | --- |
| Security fixes six weeks before the rest ([F5](https://www.f5.com/products/get-f5/nginx-open-source-vs-nginx-one-differences-in-features)) | On the same day for all |
| Health checks that find a dead server before your visitors do ([NGINX Plus](https://nginx.org/en/docs/http/ngx_http_upstream_hc_module.html)) | [`check /health`](docs/applications.md) |
| A firewall ([F5](https://www.f5.com/products/get-f5/nginx-open-source-vs-nginx-one-differences-in-features), [HAProxy Enterprise](https://www.haproxy.com/products/haproxy-enterprise)) | [Always on](docs/firewall.md), with the complete OWASP rules |
| Taking one page out of the cache, or a whole branch ([NGINX Plus](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_purge)) | [`jetgate purge`](docs/cache.md) |
| More than 200 numbers about your server, where the free nginx "only offers six metrics" ([F5](https://www.f5.com/products/get-f5/nginx-open-source-vs-nginx-one-differences-in-features)) | [`metrics`](docs/metrics.md) for every site, application, cache and certificate |
| Taking a server out while people use it ([NGINX Plus](https://nginx.org/en/docs/http/ngx_http_api_module.html)) | [`jetgate pause`](docs/applications.md) |
| A waiting line for requests when every server is full ([NGINX Plus](https://nginx.org/en/docs/http/ngx_http_upstream_module.html#queue)) | [`queue 50 10s`](docs/applications.md) |
| An end to guessing passwords ([F5](https://docs.nginx.com/waf/policies/brute-force-attacks/)) | [`limit 5/m per client for 401`](docs/access.md) |
| Your own text in every page ([HAProxy Enterprise](https://www.haproxy.com/documentation/haproxy-enterprise/enterprise-modules/response-body-injection/)) | [`replace`](docs/applications.md) |
| More sites, memory and worker processes ([LiteSpeed](https://docs.litespeedtech.com/licenses/products/lsws/)) | No licence and no limit |

**And jetgate asks nobody for permission.** NGINX Plus reports its use to F5. If the first report does not arrive,
[its manual says](https://nginx.org/en/docs/ngx_mgmt_module.html), "nginx will stop processing traffic". jetgate reports nothing, and
there is no licence that can run out.

Some of what the others sell is still missing here, such as logins with OpenID Connect. [It is being built](#in-the-works), and
everybody gets it.

### Too complex to fix: the chain

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/one-program-phone.svg">
  <img src="docs/one-program.svg" width="100%" alt="A common way to protect a site: HAProxy shares the load, Varnish caches, nginx serves, Coraza checks, and certbot renews the certificates. Four programs read every request, each in its own way, with five configurations, five logs and five updates. jetgate reads a request once, with one configuration, one log and one update.">
</picture>
</p>

A protected site often runs on five programs. Each was made for one job and brings its own configuration, its own log and its own
updates. Four of them read the same request from the beginning, each in its own way. Where two of them understand it differently,
[attackers slip a second request through the gap](https://portswigger.net/web-security/request-smuggling).

To make one program out of five, somebody has to start over. We did. jetgate reads a request once, and what the firewall has
checked is what your application gets.

- **A change reaches everybody.** After a reload, [old processes of nginx](https://nginx.org/en/docs/control.html) go on serving those who
  are still connected. In jetgate [the same connections](docs/running.md) go on with the new configuration, over HTTP/2, HTTP/3 and
  WebSocket too. A mistake in the file changes nothing.
- **Certificates need no second program.** jetgate asks the issuer when it is time, and uses the new one at once. That matters soon: those
  of Let's Encrypt last 90 days today, and [45 days from February 2028](https://letsencrypt.org/2025/12/02/from-90-to-45).
- **Whole kinds of holes are gone.** jetgate is written in Rust. Eight of its nine parts are built with unsafe code forbidden, among them
  those that read requests, check them and keep the cache. The ninth talks to the kernel, and the cryptography is AWS-LC.

### Too big to fix: the old files

```nginx
server {
    server_name example.com;
    root /var/www/example;
    add_header Strict-Transport-Security "max-age=31536000";

    location /downloads/ {
        add_header Cache-Control "public";
    }
}
```

Which of the two headers do your downloads get? Only the second. nginx hands headers down
["if and only if there are no `add_header` directives defined on the current level"](https://nginx.org/en/docs/http/ngx_http_headers_module.html),
so one harmless line takes the protection away, and nothing tells you. Since version 1.29.3 there is a second directive that repairs this.
Its default is still the old way, because too many files rely on it.

jetgate had no old files to protect. Here the downloads get both:

```jetgate
example.com {
  files /var/www/example
  header Strict-Transport-Security "max-age=31536000"
  /downloads/* header Cache-Control public
}
```

- **A name that no site has gets no site.** nginx [answers with the first server in the file](https://nginx.org/en/docs/http/request_processing.html).
  jetgate says `421 Misdirected Request`.
- **What jetgate does not understand, it refuses.** It never skips a line in silence.
- **You see a mistake before your visitors do.** `jetgate check` says which line is wrong and what to write instead:

```text
jetgate.conf:3:10: there is no line "aap"
  3 |   /api/* aap 127.0.0.1:3000
    |          ^^^
  Write this instead:
    |   /api/* app 127.0.0.1:3000
```

## The fastest one with its security on

Open the speed tests of [nginx](https://blog.nginx.org/blog/testing-the-performance-of-nginx-and-nginx-plus-web-servers),
[HAProxy](https://www.haproxy.com/blog/haproxy-forwards-over-2-million-http-requests-per-second-on-a-single-aws-arm-instance),
[H2O](https://h2o.examp1e.net/benchmarks.html) and [OpenResty](https://openresty.org/en/benchmark.html), and search for the word
"firewall". You will find it zero times. We switched it on.

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/speed-phone.svg">
  <img src="docs/speed.svg" width="100%" alt="Requests per second of 15 web servers, as bars on one scale. Without a firewall jetgate reaches 88,197, Angie 56,846 and Caddy 9,942. With the same OWASP rules jetgate reaches 31,763, and none of the other ten more than 2,554. The tables below have every number.">
</picture>
</p>

Nine of the ten others lose more than 95% of their speed. Without a firewall Angie, nginx, OpenResty and OpenLiteSpeed reach between 41,000
and 57,000 requests per second. With the same rules on, all four end between 615 and 755.

| With the OWASP rules on | nginx | jetgate |
| --- | ---: | ---: |
| Requests per second on two cores | 640 | **31,763** |
| 99 of 100 answers at full load | within 417 ms | **within 5 ms** |
| Processor time that the check adds to a request | 3.1 ms | **0.04 ms** |
| Cores for 30,000 requests per second | 94 | **2** |

With the firewall off, jetgate is the fastest of all 15 as well: 88,197 requests per second, and Angie as the next best 56,846.
[Every number](#the-numbers) on this page comes from a script in this repository, so you can run it yourself.

### Nine minutes against 43 days

When the hole in Log4j became public in December 2021, Cloudflare saw
[the first attack nine minutes later](https://blog.cloudflare.com/exploitation-of-cve-2021-44228-before-public-disclosure-and-evolution-of-waf-evasion-patterns/).
Closing a hole that attackers already use takes
[43 days](https://www.helpnetsecurity.com/2026/05/20/verizon-2026-dbir-findings/), the median in Verizon's report of 2026.

Something has to stand in front of your application on those 43 days. The rules know how attacks look, and
[one new rule](https://cheatsheetseries.owasp.org/cheatsheets/Virtual_Patching_Cheat_Sheet.html) covers a hole until the patch is in. At
0.04 ms there is no reason left to go without them.

<details>
<summary><b>"Cloudflare does that for me"</b></summary>

A CDN is good at two things that no single server can do: it swallows floods of traffic, and it answers from a cache near the
visitor. As your only firewall it brings four new problems.

- **It can be passed by.** Whoever knows the address of your server walks around it, unless the server
  [accepts only the CDN](https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/). In 2024
  [a study](https://www.zafran.io/resources/breaking-waf) found 36,000 servers of large companies that answered directly, without the
  firewall they paid for.
- **Its bad day is your bad day.** On [5 December 2025](https://blog.cloudflare.com/5-december-2025-outage/) Cloudflare changed how its
  firewall reads requests, to protect its customers from a new hole in React. The change stopped about 28% of its HTTP traffic for
  25 minutes.
- **It reads everything.** To check a request it has to decrypt it, with the passwords in it.
- **The good rules cost extra.** Cloudflare's free plan has a small set of rules. Its version of the OWASP rules
  [starts with the Pro plan](https://developers.cloudflare.com/waf/managed-rules/).

Keep the CDN for what it does best, and check on your own server too.

</details>

<details>
<summary><b>Others have seen the same fall</b></summary>

- An nginx developer [tested nginx with ModSecurity 3](https://github.com/defanator/modsecurity-performance/wiki) from 2017 to
  2020. In September 2019 it was 103,880 requests per second without the rules and 1,619 with them. That is 1.6%.
- LiteSpeed [measured a PHP page](https://blog.litespeedtech.com/2019/12/02/modsecurity-performance-apache-nginx-litespeed/) in
  2019. nginx kept 4.9% of its speed, OpenLiteSpeed 9.0%, and LiteSpeed Enterprise 49.8%. That last one is commercial, and we
  have not tested it.

</details>

## Recorded today, read tomorrow

Whoever records your encrypted traffic today can keep it and wait. In March 2026 Google
[estimated](https://research.google/blog/safeguarding-cryptocurrency-by-disclosing-quantum-vulnerabilities-responsibly/) that a
quantum computer with fewer than 500,000 qubits breaks a 256-bit elliptic curve in a few minutes. TLS has relied on such curves for
years. Nobody has that machine yet. On the day somebody does, everything recorded before can be read.

<p>
<picture>
  <source media="(max-width: 600px)" srcset="docs/quantum-phone.svg">
  <img src="docs/quantum.svg" width="100%" alt="Two connections, recorded today and opened by a quantum computer tomorrow. The first has one lock, X25519, as before: it is open, and everything can be read. The second has two locks, X25519 and ML-KEM-768: one opens, the other stays shut. That is jetgate.">
</picture>
</p>

**jetgate puts a second lock on the connection, and you do not have to know about it.** It agrees on the key in two ways at once: with
the curve X25519, as before, and with ML-KEM-768, [the standard of NIST](https://csrc.nist.gov/pubs/fips/203/final) against quantum
computers. Whoever wants to read along has to break both.

- **Your visitors are ready.** 73% of the connections that people make to Cloudflare
  [are encrypted like this](https://blog.cloudflare.com/project-quantum-leap/) in December 2026.
- **It does not depend on your system.** nginx has it if it was built with OpenSSL 3.5, and
  [Ubuntu 24.04 comes with 3.0](https://blog.nginx.org/blog/pqc-nginx). jetgate brings its own cryptography, the same on every Linux.
- **An old line cannot switch it off.** In nginx, `ssl_ecdh_curve X25519:prime256v1:secp384r1`
  [takes the second lock away](https://blog.nginx.org/blog/pqc-nginx), and nothing tells you. jetgate reads the same file and keeps both.
- **You can demand it.** `tls quantum-safe` lets nobody in who has only one lock.

The signature in a certificate is still of the old kind, on every public website. It only has to hold while the visitor connects, so
nothing that is recorded today depends on it.

## Move in, one site at a time

1. **Start with the files you have.** `jetgate /etc/nginx` reads the configuration of nginx or Angie as it is, with every file it includes.
   More than 700 directives that nginx lists for its web server have an answer in our tests: jetgate does the same, or does it without the
   line, or stops and names the file, the line, and what to write instead.
2. **Watch before you refuse.** Your own application may send requests that look like an attack, as with every firewall that uses these
   rules. With `rules watch` jetgate writes down what it would refuse and lets it pass. Files of nginx without rules of their own begin
   that way by themselves. Exceptions are written as for ModSecurity, for example `SecRuleRemoveById 942100`.
3. **Measure your own pages.** [`bench/compare`](bench/compare) asks your old server and jetgate for the same pages in turns, over HTTP/1.1,
   HTTP/2 and HTTP/3. For each host it says which one was faster and where an answer was not the same. Move only those that win.
4. **Keep your certificates.** Those that [certbot](docs/certificates.md) got stay in use, and jetgate renews them from then on.
5. **Let the build learn.** `python3 bench/learn.py` builds jetgate, has visitors of its own use it for half a minute, and builds it again
   with what they needed most lying side by side. First visits gain most.

What your hands know from nginx works as well: `jetgate -t`, `-T`, `-c`, `-g` and `-s reload`. `jetgate explain https://example.com/api/users`
says which line answers an address, and `jetgate words` shows everything that you can write, with an example for each.

## Everything in it

| | |
| --- | --- |
| **Protocols** | HTTP/1.1, HTTP/2 and HTTP/3 without a switch, all 147 checks of [h2spec](https://github.com/summerwind/h2spec) passed, and WebSocket over all three. [Connections that do not speak HTTP](docs/tcp.md), such as a database or a mail server, get a port or a name of their own |
| **Encryption** | [Certificates](docs/certificates.md) that come and renew by themselves, TLS 1.2 and 1.3, post-quantum keys, sessions that go on without a full handshake, certificates of visitors |
| **Applications** | [Groups](docs/applications.md) with weights, health checks and a second try, servers that go out and come back while people use them, [PHP](docs/php.md) in two lines, [a copy of every request](docs/copy.md) for the version you want to try next |
| **Cache** | [One question to your application](docs/cache.md) however many visitors come, the last good page when the application is down, and a page is gone the moment you say so |
| **Faster pages** | [Compression](docs/compression.md) without a line of configuration, once for all visitors. What a page needs first [leaves first](docs/order.md), and 103 Early Hints work without a list to write |
| **Security** | [The complete OWASP rules](docs/firewall.md) with your exceptions, [a login](docs/access.md) in front of any application with Authelia, authentik, oauth2-proxy or your own, links that run out, limits on requests, connections, sizes and time, access by address |
| **Every day** | [Changes and new versions](docs/running.md) while everybody stays connected, [numbers for Prometheus](docs/metrics.md), [errors](docs/errors.md) that tell people what to do and programs what happened, [headers](docs/headers.md) without those that give away what your application runs on, logs in your format |
| **Around it** | [Another server in front](docs/behind.md) that says with the PROXY protocol who comes, `io_uring` where the kernel allows it and `epoll` where it does not, as in a Docker container |

If a new version falls over, the one before takes its place back by itself.

## What the security covers

- **Attacks in requests.** The Core Rule Set works unchanged: SQL injection, script injection, access to files outside the
  site, commands, known attack tools and more. Of its 5,484 official test requests, 5,471 end as the tests ask.
- **Requests that two programs could read differently,** such as one with two lengths. jetgate refuses them.
- **Requests made to be slow to check.** The time grows only with the size of a request. The worst 128 KB that we found take 40 ms.
- **Mistakes in our own code.** The part that checks requests has no unsafe code.

[How the firewall works, how we test it and what it leaves out](docs/firewall.md) has a page of its own.

## The numbers

**Do not take our word for it.** The scripts, the settings of every server and the raw output are in [`bench`](bench). If you can make one
of these servers faster, or know one that beats jetgate with the same rules on, open an issue. We will test it and print the result
here, whoever wins.

Every server runs on the same two processor cores and passes requests on to the same application, which answers 1 KB at once. The
requests come over HTTP/1.1 without TLS, from [wrk](https://github.com/wg/wrk) with 64 connections that stay open. No server
writes an access log. We measured on 26 December 2026. "99% within" is the time in which 99 of 100 requests are answered while
the server is as busy as it can be. The columns without a unit are requests per second, so more is better.

### With a firewall

Every server checks each request with the Core Rule Set 4.32.0. Before the test started, each of them had to stop the same four
attacks.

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

Three results in this table belong to others. For the 64 KB answer Varnish is level with jetgate, with 8 connections OpenResty answers
99% of the requests within 0.74 ms and jetgate within 1.32 ms, and lighttpd needs less memory. So we built a new core. In its first
test it answers 99% within 0.16 ms with 8 connections, sends 47,577 of the 64 KB answers per second, and needs 1.7 MB. It is already in this
repository, and the tables follow with the next full run.

Varnish is a cache: it answers the
same request from its memory, without the application, but it passes on every request that has a cookie, as in the first column.

### Not tested yet

- LiteSpeed Enterprise, HAProxy Enterprise and NGINX Plus. They are commercial and have firewalls of their own.
- [Tempesta FW](https://github.com/tempesta-tech/tempesta), which runs inside a Linux kernel that it changes. Its makers say that
  it is three times as fast as nginx or HAProxy. If so, it is faster than jetgate without a firewall.
- [Sylvode WAF](https://github.com/sylvode/waf), which keeps the OWASP rules in a format of its own.

Know another fast one? Open an issue, and it gets its row.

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
  most. With the rules on, jetgate leads by 12 times and more, so the noise does not decide anything there.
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

## In the works

In this order:

- `jetgate convert`. After nginx and Angie, jetgate will also read the files of Apache, Caddy and HAProxy.
- OWASP rules that keep themselves up to date on your server.
- The rest of what the others sell: visitors who stay with one server, JSON Web Tokens, OpenID Connect, and limits, blocks and purges that
  several machines share.

[`PRODUCT.md`](PRODUCT.md) has the whole plan.

## License

[Apache License 2.0](LICENSE). The tables of the injection detectors come from libinjection and keep
[its licence](crates/firewall/src/injection/LICENSE).
