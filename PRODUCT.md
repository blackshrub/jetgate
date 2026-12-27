# jetgate

A web server, reverse proxy and load balancer with an integrated web application firewall, cache and certificate management, in one free
program, made to be the fastest one there is.

## Who it is for

People who run websites and applications on their own servers and put Angie, nginx, Caddy or HAProxy in front of them. The
check for attacks is often missing there, because it is a separate module and slows every request down.

## The job

One program takes the requests from the internet, refuses attacks, and answers the rest from the application, the
disk or the cache.

## What it must have

- TLS, HTTP/1.1, HTTP/2 and HTTP/3
- Encryption that holds against a quantum computer, on by default and for every visitor whose browser can do it
- Uploads and WebSocket
- Static files, PHP through FastCGI, and a cache for files and pages that is the fastest of all
- To stand in front of any other web server, and to keep a service up when parts of it fail: many applications behind one name, health
  checks, waiting lines, moving a member out without an error, and two machines that share one address
- A configuration that is short enough to read at a glance. It also reads the files of nginx, Angie, Caddy, Apache and HAProxy
- Certificates that come and renew themselves, from Let's Encrypt or any other ACME service
- Security that is complete without another program:
  - a check for attacks that is always on, reads the OWASP Core Rule Set unchanged, and costs so little that nobody turns it off
  - rules that keep themselves up to date
  - a refusal of requests that two programs could read differently
  - automatic certificates and safe TLS settings without a choice to make
  - limits for each client on requests, connections and sizes, and time limits for slow ones
  - access by address, password or client certificate, for a whole site or a part of it
  - an audit log that leaves out personal data unless you ask for it
  - a process that gives up its rights after the start and runs in a sandbox
- What others keep for a paid edition, for everybody: health checks, purging, numbers for everything, visitors who stay with one member,
  logins with JSON Web Tokens and OpenID Connect, and limits, blocks and purges that several machines share
- Packages, so that `apt install` or its equal on any common Linux distribution is all it takes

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
- 2026-12-25: Rust, io_uring and one worker per core. Between 73 and 91% of what a proxy costs is spent in the kernel, so
  the server saves system calls first.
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
- 2026-12-26: Rust stays, C would not make it faster. About 90% of the processor time of a forwarded request is spent in the
  kernel, and one empty system call costs more than a microsecond on processors that need all the protections. So the ring does
  the work for many requests in one call. In the next version long bodies move from socket to socket inside the kernel.
- 2026-12-26: people install the server from a package and never have to build it. The first release comes with a signed
  repository of our own for apt, dnf, zypper, apk and pacman, and with a container image. After that it goes to the archives of
  the distributions, which decide themselves and take months. Debian packages every library separately, so the list of
  libraries stays short.
- 2026-12-26: io_uring where the system allows it, epoll where it does not. Red Hat Enterprise Linux and Docker switch io_uring
  off by default, because attacks on the kernel have often used it. The server has to start there too, and it never asks anyone
  to switch that protection off.
- 2026-12-26: small files are answered from memory, and the system sends large ones by itself. A change on the disk shows within a
  second, without a restart. Our own website runs on it.
- 2026-12-26: the OWASP rules are a part of the program, so there is nothing to download, and nobody starts without them by accident.
- 2026-12-26: whoever comes to jetgate comes from another web server, so moving has to be easy. There is one model of sites inside
  and several languages that fill it: our own short one, and those of the servers people come from. A line that is not understood
  is named with its file and number. It is never skipped in silence.
- 2026-12-26: jetgate takes nothing from the system it runs on: one file with its own cryptography, rules and tables, for any Linux.
  What a kernel or a container does not allow, it does in another way.
- 2026-12-26: what is good for everyone is on without a line in the configuration: HTTP/2, HTTP/3, certificates, compression, the
  check for attacks and sensible limits. The configuration says only what is special about a site.
- 2026-12-26: the words on GitHub and on the website are as strong as the numbers allow. The claim comes first and the proof
  right below it.
- 2026-12-26: post-quantum encryption is on for everyone and costs nothing. The key exchange always has two locks, a curve and
  ML-KEM, and no line of an old configuration takes the second one away without a word. Whoever wants can refuse visitors without it.
- 2026-12-26: the first release waits until one jetgate has replaced nginx, Angie, H2O, HAProxy and Envoy on a server in production,
  and is faster there than each of them and than the best combination of them. Until then the code is public and the packages wait.
- 2026-12-27: there is one edition, and everything is in it. What others keep for a paid edition is built here for everybody, each piece
  so that it is better in its foundation than the one that is sold. The README and the website open with what the others cannot change:
  what they live from, how they are built, and what all their users rely on. The speed is the proof.
- 2026-12-27: website, README and documentation use formal words, in the terms that the industry uses, for somebody who has to decide.
  They convince by showing: every section has a picture of a real measurement or a real recording, and little text around it. Charts
  carry their unit, conditions and source, and what is missing is named. There is no slogan.
