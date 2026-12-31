# Changelog

jetgate follows [semantic versioning](https://semver.org/). [Versions and compatibility](docs/compatibility.md) describes what stays the same
within version 1.

## Changes since 1.0.0

### Building from source

- The [source archive](docs/install.md#build-from-source) now includes the exact dependencies of the client used to train the release build.
  Packaging from the extracted archive preserves the commit time without Git.

### Measurements

- [Throughput by workload](docs/numbers.md#throughput-by-workload) now labels the lowest ratio even when another server leads.
  The connection tables identify the fastest competitor and show both rates in requests per second.
- The [benchmark tables](docs/numbers.md#throughput-by-core-count) and charts now use the core count from the current samples.
  The [connection tests](docs/numbers.md#from-1-to-10240-connections) show how many connections the client requested and how many it used.
- [Rebuilding the tables and charts](docs/numbers.md#rebuild-the-tables-and-charts) from `bench/results/field` now preserves the
  original samples. Previously, the command deleted its input and stopped.
- All [benchmark results](docs/numbers.md) now come from the released version 1.0.0. They include the reverse proxy with 1 to 10,240 connections
  and the firewall off, and the page lists the four comparisons in which another server leads.
- [Comparing two versions](docs/numbers.md#comparing-two-versions) now runs only jetgate as the server under test, checks
  p99.9 latency and rejects incomplete or mismatched runs. The workloads verify network and mount isolation before setup.

### Moving from another web server

- [`jetgate switch`](docs/switching.md#change-over) lists the sites it finds on this machine. Choose which ones to move.
  The rest continue to run on nginx, Angie or Caddy behind jetgate. jetgate compares responses before and after the move
  and rolls back if the comparison fails. To return to the previous servers, run `jetgate switch back`.
- Each site now has its own configuration file. Previously, `jetgate setup FILE` wrote one file for all sites.

### Firewall

- The [firewall](docs/firewall.md#what-is-checked) now accepts common application traffic without extra rules. Previously, you had to
  allow methods such as `PUT`, `PATCH` and `DELETE`, most content types, compressed request bodies and many header fields explicitly.
- The firewall recognises legitimate requests to language models and MCP tools, as well as Prometheus, Loki and OData queries
  that contain code or commands.
- jetgate checks JSON, XML and form data even when a request specifies the wrong content type.
- The inspection limits rose from 1 MB and 10,000 values to 8 MB and 100,000 values. Separate threads handle large documents
  so other clients can continue to make requests.
- People can now mention system files in prose, paste HTML from editors and email, and include code blocks and tables in Markdown.
  The firewall continues to reject scripts and commands.
- The [test suite](crates/jetgate/tests/traffic) now includes 265 requests from browsers, applications and devices, along with 95 attack cases.
- Application profiles such as [`profile immich`](docs/firewall.md#application-profiles) let users submit code, queries and templates
  that might otherwise trigger the firewall. We tested each of the 35 profiles with its application, including n8n, Grafana, Gitea,
  Forgejo, Vaultwarden, Jellyfin, Home Assistant and Ghost. The firewall still checks login requests.

### Certificates through the DNS

- [`certificates letsencrypt you@example.com dns cloudflare FILE`](docs/certificates.md) verifies domain ownership through a DNS record.
  This works for wildcard certificates and servers where port 80 is closed. `hetzner` and `digitalocean` work the same way, and `dns run` calls a program of yours.

### Sites from labels of containers

- [`jetgate.site=shop.example.com`](docs/running.md#sites-from-labels) as a label gives a container its site, with a certificate. Sites come
  and go with their containers, without a reload. `docker` in the configuration switches this on, and in the container image it is enough
  to mount the socket of Docker.

### All sites at a glance

- [`jetgate top`](docs/running.md#all-sites-at-a-glance) shows current problems, errors and response times for the busiest sites,
  and the most recent rejected requests.

### When somebody is refused

- The page of a refused visitor shows a reference number. [`jetgate why`](docs/help.md#a-visitor-is-refused) names the reason, the line of
  the configuration, and what to write if that was a mistake.
- [`jetgate allow`](docs/help.md#the-firewall-was-wrong) lets a request through that the firewall refused by mistake: this rule, this field,
  this address, and nothing else. Exceptions work beside the files of nginx, Apache, HAProxy and Caddy as well.
- While the firewall only watches, `jetgate why` lists what it would have refused, so the exceptions can be there before it refuses anything.
- [`jetgate explain`](docs/help.md#try-it-as-this-visitor) tries the request of one visitor and shows which line decides.

### Changes of the configuration

- The [configuration guide](docs/configuration.md) explains how to name a file such as `access` where a keyword is also valid.

- [`jetgate changes`](docs/running.md#returning-to-an-earlier-configuration) lists saved configurations and backups. After a rejected
  reload, `jetgate back` gives separate commands to inspect the rejected edits and restore the previous running configuration.

### Reliability and HTTP

- The [health check tests](docs/applications.md#self-healing-load-balancing) give gRPC and HTTPS servers time to respond on busy machines.
  The gRPC test also verifies that the expected server returns to service.
- Conditional requests use entity tags before dates. A client that already has the file can receive a 304 even if its copy is newer than
  the file on the server. Range requests with a different validator return the entire file.
- The [cache](docs/cache.md#time-to-live) accounts for time already spent in other caches and respects the revalidation required by
  `s-maxage`. A successful revalidation starts a new age calculation.
- `respond` omits content for 204, 205 and 304. The configuration check rejects an interim status as a final response.
- Enabling health checks during a failure no longer keeps a recovered application out of service.
- Requests in the [queue](docs/applications.md#connection-limits-and-request-queue) keep their place when a reload changes
  connection limits or disables the queue. Each free slot goes to the first request that can use it.
- Imports from Caddy preserve upload and buffer limits in bytes. Configuration history shows when a link points to a different file with
  identical contents.
- Certificate renewal checks calendar dates and time zone offsets. Request duration totals in metrics and `jetgate top` stay accurate on
  busy servers that run for weeks.
- During a graceful shutdown, jetgate finishes complete HTTP/1.1 requests it has already read on the same connection.
- An interim response from an application lets an upload continue. If the application sends its final response in parts, the
  remaining headers use the configured response timeout.
- A cache purge counts each stored variant once, even when it is present both in memory and on disk.
- WebDAV reports all active shared locks. A shallow copy of a folder preserves its properties without copying its children.
- Imports from nginx and Apache keep temporary redirects temporary when the destination site also serves HTTPS.

### On the command line

- [A manual page, and commands and options with the Tab key](docs/running.md#manual-page-and-shell-completion) in bash, zsh and fish.
- [Colors for the configuration](editors/README.md) in VS Code, Vim and Neovim.

## 1.0.0

The first stable version: web server, load balancer, cache, firewall and certificate manager in one program. From now on, an update never
requires a change to your configuration, as [Versions and compatibility](docs/compatibility.md) describes.

### Installation

`curl -fsSL https://jetgate.io/install.sh | sudo sh` leads from an empty server to a finished HTTPS site. It installs a package for Debian,
Ubuntu, Red Hat, Rocky, Alma, Fedora, openSUSE, Alpine or Arch Linux, on x86_64 and aarch64, and opens the guided setup.

`jetgate setup` asks for the domain and what the site serves, finds the applications on the machine by itself, and shows the file before it
writes it. It also takes over the sites of nginx, Apache, HAProxy and Caddy. `jetgate setup shop.example.com 3000` works without questions.

The container image is `ghcr.io/blackshrub/jetgate:1`. [Installation](docs/install.md) has all ways.

### Included

- **[Always-On Firewall](docs/firewall.md):** the OWASP Core Rule Set inspects every request from the first start and stays up to date by
  itself.
- **[Certificates](docs/certificates.md):** issued and renewed automatically, with a key exchange that is safe from quantum computers.
- **[Zero-Loss Upgrades](docs/running.md#zero-loss-upgrades):** a new version takes over open ports and running requests.
- **[Cache](docs/cache.md):** in memory and on disk. Large files are kept in parts, and a new version starts with a filled cache.
- **[Load balancing](docs/applications.md):** health checks, sticky sessions and a queue, for HTTP, gRPC, WebSocket, PHP, uWSGI and SCGI,
  and also for [TCP](docs/tcp.md) and [UDP](docs/udp.md).
- **[Access control](docs/access.md):** sign-on with OpenID Connect, JSON Web Tokens, limits, networks and countries.
- **[Act-as-One Cluster](docs/cluster.md):** 2 to 64 servers share limits, sessions, purges and the proofs for certificates.
- **[Switching](docs/switching.md):** jetgate starts from the configuration files of nginx, Angie, OpenResty, Apache, HAProxy and Caddy, and
  `jetgate check` names every difference with its line. This includes `zone_sync` and `auth_oidc` of nginx, PHP and `.htaccess` of Apache,
  `mode tcp` and `userlist` of HAProxy, and `forward_auth` of Caddy.

### Security

Both entries concern versions built from source before 1.0.0. They were reported by Zer0Down.

- **[GHSA-wpjx-m8v2-w6qc](https://github.com/blackshrub/jetgate/security/advisories/GHSA-wpjx-m8v2-w6qc):** the file of `pid-file` and the
  log files no longer follow a symbolic link that another user has created. Before, a user with write access to that folder could have a
  server that runs as `root` overwrite another file.
- **[GHSA-c5vw-v9xp-9mh9](https://github.com/blackshrub/jetgate/security/advisories/GHSA-c5vw-v9xp-9mh9):** messages about mistakes no longer
  show the passwords, hashes, tokens and keys of the line. They show `****` instead, in `jetgate check`, with `--json`, in `jetgate reload`
  and in the journal.

An examination before this version led to further changes:

- **Permissions:** a server that `root` starts keeps eight of the 41 permissions of `root`, and its unit for systemd keeps it away from
  devices, kernel settings and system folders. [User and permissions](docs/running.md#user-and-permissions) describes this.
- **Headers:** an application receives headers such as `X-Real-IP`, `X-Original-URL` or `Remote-User` only from
  [servers that you trust](docs/behind.md#what-the-application-learns). A request with other characters than a name and a port in `Host` is
  answered with 400.
- **Blocks for a part of a name:** a block such as `/img*` with `files` or `webdav` no longer leads to the folder above its own. This also
  applies to `location /img` in the configuration of nginx.
- **Passwords:** a rate limit is applied before a password is checked, and guesses from one network no longer delay the logins of others.
  `cache-purge if` no longer answers without the login of its block.
- **Signing out** ends a session on the server too, so a copy of the cookie is no longer accepted.
- **Cache:** a response to headers that only one visitor has sent, such as `Remote-User` from a trusted proxy, is not stored for others.
- **Signed links:** a line whose signature does not cover the time after `until` is refused.
- **Firewall:** forms that applications read in different ways, forms and JSON documents for gRPC applications, and requests that a `rewrite`
  leads from a block without rules to one with rules are inspected.
- **Files that stay closed:** backups, keys, copies of databases and the source of PHP scripts are not sent, and scripts in upload folders do
  not run. [One line](docs/access.md#files-that-stay-closed) permits it.
- **Risky settings:** `jetgate check` and `jetgate setup` report them, for example a firewall that is off, passwords over `http://` or a key
  that every user can read. `trust` for every address, `app` with an address from the request, `files` for a system folder and a password file
  in the folder of the site are mistakes.
- **Limits:** a connection that never takes its answers, a body that hardly moves and a client that ignores the end of its connection are
  ended. One address can hold an eighth of the places for HTTP/3. Bodies that wait for the firewall have a common limit in memory.
- **Configurations of nginx:** a `location /docs` with `root` also sends `/docs.html` and other files whose names begin like it.
- **WebDAV:** of two uploads for the same version of a file, only one succeeds. A replaced file keeps its permissions, and a
  folder that is replaced stays in place until the new one is complete.

### License

The code is available under [LGPL-3.0-only](LICENSE), also for commercial use.

### Changes for those who built an earlier version from source

- A site whose first name is `ask`, `token` or `php` needs a comma before its next name.
- `set` with a value that only the answer has is a mistake now, and so is a condition that depends on such a value through `map`.
- The name of a value in `set` or `map` has no dot. Names with a dot belong to jetgate.
- A file is written with its path, for example `log ./syslog`. A single word such as `syslog` is a mistake.
- `limit … per`, `pick by` and `cache-key` need a value that differs between requests. A fixed text belongs in quotes.
- `{client} is …` accepts addresses and networks only.
- A site with Windows sign-in needs `http3 off`.
- An application no longer receives `Upgrade: h2c`. `app h2c://…` reaches it over HTTP/2.
- A folder with `{user}`, `{login.…}` or `{token.…}` in its path is not found for a visitor without a name, or with a name that contains a
  slash.
- Visitors of a cluster with `sticky` receive a new cookie once.
- Two different lines `login`, `token` or `ask` in one block are a mistake now. Before, only the last one counted.
- In a block with `login`, `token`, `ask`, `allow`, `deny` or `limit`, these lines are checked before a `respond` or `redirect` inside `if`.
  With `match like nginx` the order stays as it was.
