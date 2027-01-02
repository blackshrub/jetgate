# jetgate

jetgate combines a web server, load balancer, cache, firewall and certificate manager in one program for Linux.

## Who it is for

You run a website or an application on servers you manage. A single change, such as adding a domain,
can mean editing several configuration files and checking that the certificate, firewall and application still work together.

## The job

You describe the site once. jetgate checks each incoming request, blocks attacks and serves the response from
the application, a file or the cache. Our goal is to make this the fastest way to serve a site, even with the firewall on.

## What it must have

- TLS, HTTP/1.1, HTTP/2 and HTTP/3
- Hybrid post-quantum key exchange by default for clients that support it
- Uploads and WebSocket
- Static files, PHP through FastCGI and a high-performance cache for files and pages
- A reverse proxy that can distribute traffic across applications, check their health, queue requests,
  drain connections before removing a server and let two machines share one address
- Short configuration files and support for existing nginx, Angie, Caddy, Apache and HAProxy configurations
- Automatic certificate issuance and renewal through Let's Encrypt or another ACME service
- Built-in protection
  - A firewall that runs the OWASP Core Rule Set unchanged and keeps the rules up to date
  - Rejection of requests that two programs could interpret differently
  - Secure TLS defaults
  - Per-client limits on request rates, connections and sizes, with timeouts for slow clients
  - Access controls by address, password or client certificate for a site or a single path
  - An audit log that omits personal data by default
  - A process that drops privileges after startup and runs in a sandbox
- The open source core includes health checks, cache purging, metrics, session persistence,
  logins with JSON Web Tokens and OpenID Connect, and limits, blocks and purges that several machines share
- Packages that users can install with their Linux distribution’s package manager

## Out of scope

- Systems other than Linux.
- Modules loaded at run time, and application code inside the server.
- Mail.

## Words

| Word | Meaning |
| --- | --- |
| application | The program behind the server that answers requests. Not "upstream", "backend" or "origin". |
| client | Whoever sends the request. |
| rule | One `SecRule` with everything chained to it. |
| phase | One of the five moments at which rules run: request head, request body, response head, response body, end. |
| verdict | What the firewall decides: pass, deny, drop or redirect. |
| event | A rule that matched and has something to log. |
| worker | One thread with its own ring and its own connections. There is one per core. |

## Decisions

- 2026-12-25: one program instead of a web server with a firewall module. That is where the time goes: with ModSecurity
  a request costs 51 to 84 times the processor time of the same request without it (numbers of 2026-12-26).
- 2026-12-25: rules are written in the ModSecurity language, so the OWASP Core Rule Set works as it is. A rule that is
  not understood stops the start. It is never skipped in silence.
- 2026-12-25: every shortcut in the firewall can be switched off, and tests compare both ways. A shortcut that changes a
  result is a bug.
- 2026-12-25: the work for a request grows with its size and no faster, whatever it holds. Everything that reads a request
  has to keep to this, code from others included. That is why the detectors for SQL and script injection are our own.
- 2026-12-25: what two programs could read differently is refused, such as a request with two lengths.
- 2026-12-25: io_uring and one worker per core. Between 73 and 91% of what a proxy costs is spent in the kernel, so the server
  saves system calls first.
- 2026-12-25: every number in the README comes from a script in `bench/`.
- 2026-12-26: the server has to lead in every kind of benchmark against every popular web server. The scripts in `bench/` run all
  of them the same way, in a network of their own, and refuse an answer that is too short. A test that this server does not
  lead stays in the README.
- 2026-12-26: the comparison has two parts, and no table mixes them: every server without a firewall, and every server that has
  one with the same OWASP rules. A server that checks requests does more work, so its numbers say nothing next to one that does
  not. Every server gets the fastest setup we can find, also when that makes our lead smaller.
- 2026-12-26: the name is jetgate. It is presented as a web server, the fastest one, with full security built in. It is not
  presented as a firewall.
- 2026-12-26: the two comparisons are the main message, on GitHub and on the website: first how web servers are compared, then
  how fast they are when they check requests. One chart shows both on the same scale, and the headline is how much of its speed
  each server keeps. What we say about other servers has a source or a script behind it, their good results too. "Fastest" stays
  only as long as the tests show it, and names what was tested.
- 2026-12-26: in the main load every request has an address, a cookie, a browser and a referrer that never came before. An
  earlier version of the test sent every visitor eight times, once from each thread of the client. jetgate remembers values, so
  it looked a fifth faster than it is.
- 2026-12-26: another programming language would not make it faster. About 90% of the processor time of a forwarded request is spent in the kernel, and one empty system call costs more than a microsecond on processors that need all the protections. So the ring does
  the work for many requests in one call. In the next version long bodies move from socket to socket inside the kernel.
- 2026-12-26: people install the server from a package and never have to build it. The first release comes with a signed
  repository of our own for apt, dnf, zypper, apk and pacman, and with a container image. After that it goes to the archives of
  the distributions, which decide themselves and take months. Debian packages every library separately, so the list of
  libraries stays short.
- 2026-12-26: io_uring where the system allows it, epoll where it does not. Red Hat Enterprise Linux and Docker switch io_uring
  off by default, because attacks on the kernel have often used it. The server has to start there too, and it never asks anyone
  to switch that protection off.
- 2026-12-26: small files are answered from memory, and the system sends large ones by itself. File changes take effect within a
  second without a restart.
- 2026-12-26: the OWASP rules are a part of the program, so there is nothing to download, and nobody starts without them by accident.
- 2026-12-26: make migration easy. Each configuration reader translates settings into the same internal model of a site.
  If jetgate cannot interpret a line, it reports the file and line number.
- 2026-12-26: bundle cryptography, rules and tables in the Linux binary. Provide a fallback for features a kernel or container disables.
- 2026-12-26: enable HTTP/2, HTTP/3, certificates, compression, request inspection and sensible limits by default.
  Users should only need to describe what is specific to their site.
- 2026-12-26: the words on GitHub and on the website are as strong as the numbers allow. The claim comes first and the proof
  right below it.
- 2026-12-26: prefer hybrid key exchange that combines an elliptic curve with ML-KEM. Warn if an older configuration would
  disable it. Operators can require clients to support it.
- 2026-12-26: the first release waits until one jetgate has replaced nginx, Angie, H2O, HAProxy and Envoy on a server in production,
  and is faster there than each of them and than the best combination of them. Until then the code is public and the packages wait.
- 2026-12-29: the public repository contains the open source core under LGPL-3.0-only. All current server features and
  security fixes stay available for commercial use. Builds, tests and benchmarks need no private dependencies.
- 2026-12-27: The README and the website open with what the others cannot change:
  what they live from, how they are built, and what all their users rely on. The speed is the proof.
- 2026-12-27: website, README and documentation use formal words, in the terms that the industry uses, for somebody who has to decide.
  They convince by showing: every section has a picture of a real measurement or a real recording, and little text around it. Charts
  carry their unit, conditions and source, and what is missing is named. There is no slogan.
- 2027-01-02: a public table shows for each standard and each country what jetgate does and what is still open. The name that people know
  comes first, the article is the evidence. It says "audit-ready" or "partly", and "certified" only with the number of a certificate.
