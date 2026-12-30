# Changelog

jetgate follows [semantic versioning](https://semver.org/). [Versions and compatibility](docs/compatibility.md) describes what stays the same
within version 1.

## 1.0.0

In preparation. The packages, the container image and `install.sh` appear with this version.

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
