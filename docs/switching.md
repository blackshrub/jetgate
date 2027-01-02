# Switching from another web server

jetgate reads configuration files from nginx, Angie, OpenResty, Apache, HAProxy and Caddy without conversion.
Your original files stay intact, so you can switch back to the previous server at any time.

## Check the existing configuration

```text
$ jetgate check /etc/nginx/nginx.conf
/etc/nginx/nginx.conf is valid: 2 sites in 3 files.

  api.example.com, *  https  app 10.0.0.7:8080
  shop.example.com    https  app shop

Notes:
  /etc/nginx/nginx.conf:8: the cache "shop" has a folder of its own here, /var/cache/nginx/shop-jetgate, with up to 10GB
  /etc/nginx/conf.d/shop.conf:9: "server" is not needed: visitors of port 80 are sent to HTTPS without it

Not needed here, because the server does it by itself: events, http2, proxy_http_version, sendfile

Start it with: jetgate /etc/nginx/nginx.conf
```

The command makes no changes. Add `--all` to list every site and display long names in full. Each difference includes the file and
line number. If jetgate cannot apply a directive, it reports an error so no site loses a rule without warning.

| Previous server | Command |
| --- | --- |
| nginx | `jetgate check /etc/nginx/nginx.conf` |
| Angie | `jetgate check /etc/angie/angie.conf` |
| OpenResty | `jetgate check /usr/local/openresty/nginx/conf/nginx.conf` |
| Apache on Debian and Ubuntu | `jetgate check /etc/apache2/apache2.conf` |
| Apache on Red Hat, Rocky Linux and AlmaLinux | `jetgate check /etc/httpd/conf/httpd.conf` |
| HAProxy | `jetgate check /etc/haproxy/haproxy.cfg` |
| Caddy | `jetgate check /etc/caddy/Caddyfile` |

For OpenResty or an nginx built from source, you can also pass the installation folder, as in
`jetgate check /usr/local/openresty/nginx`. If jetgate finds no other main file or `.conf` files at the top level,
it reads `conf/nginx.conf`. The same applies to `jetgate convert`. Relative includes start in the folder of the main file.

The check also names what is risky in the existing configuration, for example a database copy in the folder of a site. jetgate sends the
[source of PHP scripts](access.md#files-that-stay-closed) in no case. After the change to the language of jetgate, backups and keys stay closed
too.

## Try it first

This command shows how jetgate would answer for the sites of this machine, without moving any of them.

```text
$ sudo jetgate try

  nginx  /etc/nginx/nginx.conf
  ✓ blog.example.com                         the same, 14 addresses compared
  ! shop.example.com, www.shop.example.com   different at 1 of 18 addresses
      https://shop.example.com/version
        the header content-type is "text/plain; charset=utf-8", nginx says "application/octet-stream"

  2 sites: 1 the same, 1 different. Nothing was changed, all sites stay with nginx.
  Move what is the same: jetgate switch blog.example.com
  The way back, at any time: jetgate switch back
  What each result means: https://jetgate.io/docs/switching/#try-it-first
```

jetgate finds the servers and their configuration files by itself. It starts a second time beside each of them, on ports that only this
machine reaches, and requests the same addresses from both:

- the first page, and the files and pages of the site that it links to,
- the addresses that visitors requested most, according to the access log,
- an address that does not exist.

At most 24 addresses are compared for each site, and up to 4 differences are shown. An address may take 10 seconds, and a site 20 seconds.

It compares the status, the headers and the content. If the answers differ, jetgate asks the current server again.
It skips a header that comes and goes between those two visits. Some headers are always left out of the comparison,
including `Date`, `Server`, `Age`, `ETag`, `Content-Length` and `Vary`. From status 300 on, it also skips `Content-Type` and
`Last-Modified`. For headers such as `Set-Cookie` and `X-Request-Id`, only their presence counts.

If the current server sends `Cache-Control` on both visits and jetgate omits it, the comparison reports a difference.
If the current server sends the same two `Link` lines on both visits, jetgate reports a missing second link even when the first
agrees. It compares the lines in order. If their order or number changes between visits, jetgate checks which values occur
both times and whether the new count falls outside the two counts it saw.
For pages that change, jetgate compares the parts that stay the same.

All requests are `GET` requests without cookies. Addresses with a query, and those with words such as `logout`, `delete` or `confirm`, are
left out, except for files such as images and scripts. The requests appear in the access log of the current server with the name
`jetgate try`. While it compares, jetgate orders no certificates and writes neither logs nor cached pages.

| Result | Meaning |
| --- | --- |
| the same | Every address had the same response. The site can move. |
| different | The lines below the site name the address and what differs. The site can move, but first look at each line: a header that is missing or has another value can be [set with `header`](headers.md) afterwards. A different status or content needs a correction of the configuration. |
| cannot move | jetgate cannot apply a line of the configuration. The message names the line. |
| does not answer here | The current server is stopped, or it does not serve this site on this machine. There is nothing to compare with. |

To compare single sites, name them: `jetgate try shop.example.com`. A file works as well, for example `jetgate try /etc/caddy/Caddyfile`.
For scripts, `--json` lists every address. If a configuration file cannot be read or lists no sites, its entry includes the reason in
`why`. Both forms of the command return 0 only when at least one site was compared and all comparisons matched. A missing file, an
empty configuration or a difference returns 1, even if another file matched.

## Change over

Run the following command to find web servers on this machine and list their sites. Choose which sites to move.
The dotted line shows which requests still go to nginx. With reduced motion on, the dots stay still.

<p>
<picture>
  <source media="(max-width: 600px)" srcset="pictures/switching-phone.svg">
  <img src="pictures/switching.svg" width="100%" alt="Before: nginx answers for shop.example.com, blog.example.com and intern.example.com. After: jetgate answers for shop and blog. It passes intern, which was not ticked, on to nginx without opening it, and nginx keeps the certificate. jetgate switch back returns to the state before.">
</picture>
</p>

```text
$ sudo jetgate switch

  ? Which sites should jetgate take over?
    nginx  /etc/nginx/nginx.conf
  › [x] shop.example.com, www.shop.example.com   app on port 3000
    [x] blog.example.com                         files /var/www/blog
    [ ] intern.example.com                       app on port 8000
    Caddy  /etc/caddy/Caddyfile
    [x] docs.example.com                         files /var/www/docs

    3 of 4 ticked
    Arrows move. Space ticks. A selects all or none. Enter continues.
```

Use the arrow keys to read why a site or a whole server cannot move when the list extends beyond the screen.
When the list is long, the arrows also take you to each server name. The bottom line shows the keys that fit.
Space ticks or unticks a site. A selects all available sites or clears the selection. Enter continues.
Move to a shortened site, file or container name to see it in full. When a message takes more than one screen,
the down arrow shows the next part and the up arrow goes back.
A dash marks a site you cannot tick. Pressing Space there leaves your choices alone.

Before making any changes, the command identifies which servers will stop and which will keep running, then asks for your approval.
It requests each site's first page before and after the move. For sites that returned a 2xx, 3xx or 4xx status, it compares the final status class over
HTTP and HTTPS where configured. On a nonstandard port it includes the port in the Host header, as in `shop.example.com:8443`.
It skips interim responses such as 103 Early Hints. If a site stops answering or changes status class, jetgate retries for a few
seconds and then reverses the move if the difference persists. Raw TCP, TLS and UDP services and local sockets receive no page request.

- **The files of the other servers stay as they are.** jetgate writes a file for each site to `/etc/jetgate/sites`.
  Each installation keeps its shared settings in a separate file. For example, two nginx installations can have
  `shared-nginx.conf` and `shared-nginx-2.conf`. If they define different groups with the same name, the check stops
  the move. Give one group a different name and update the sites that use it before trying again.
  A folder and its main file count as the same installation. For example, you can move one site from `/etc/nginx`
  and the next from `/etc/nginx/nginx.conf`. A link to the same main file counts too.
  A setting such as `dns` already in use takes precedence. If you edit `dns` in `sites/shared-nginx.conf`,
  moving another site from that installation keeps your choice. A backup such as `sites/old.conf.bak` only
  counts if the configuration loads it.
  It saves the list needed by `jetgate switch back` before it stops any service. A failed move restores the previous list.
- **You can stop a move at any time.** After Ctrl+C, jetgate starts the previous servers again and only then ends. If you lose the SSH
  connection in the middle, the move goes on to its end. Later, `jetgate status` shows whether jetgate has the sites.
- **Sites that you do not tick go on.** With nginx, Angie and Caddy 2.7 or newer, jetgate takes ports 80 and 443 and hands these sites on by
  their names, still encrypted. The other server keeps their certificates and sees the address of the visitor. A change in its files is
  live as soon as you save it, if that server finds no mistake in it. If jetgate cannot read the new site list or refuses to reload
  it, the previous list stays in use. Correct the reported error and repeat the `jetgate switch follow` command in the message.
  For this purpose, the other server reads a copy of its main file with the ending `.jetgate`, which jetgate renews whenever the original files
  change. Edit only the originals.
  In the temporary nginx configuration, `switch` also handles a `listen` or `include` directive that continues after a comment.
  With Apache, HAProxy and OpenResty, all sites move or none.
- **A site that cannot move is in the list with the reason**, and with the line in its file. With nginx, Angie and Caddy, the others can
  move without it.
- **Certificates move along.** jetgate renews those of Let's Encrypt from then on.

Return to the previous servers at any time, with their files as they are now:

```sh
sudo jetgate switch back
```

The command copies all site files before replacing any saved copy. It then stops jetgate.
If a move recreated a site file that you removed after an earlier move, the command saves that file once.
If copying fails, the earlier copies, active files and services stay in place.
Correct the file permissions or free the disk space indicated by the error, then run the same command again.
If the saved list of moved sites is empty or ends in the middle of an entry, restore the file named in the message from
the last successful move before trying again. The list and the saved site files are in `/var/lib/jetgate-switch`, which only root can open.

You can select a site by any of its names, including an alias that appears only in the HTTPS block.
For scripts, `jetgate switch --json` prints the list, `jetgate switch shop.example.com --yes` moves one site, and `jetgate switch --all --yes`
moves all eligible sites. If a name you give cannot move, the command reports the reason and leaves the other sites in place too.
If two servers have the same name, give the file first, for example `jetgate switch /etc/nginx/nginx.conf shop.example.com`.
You can also name the file of a server that is currently stopped. Relative paths start in the folder where you ran the command.
Both `jetgate try` and `jetgate switch` take each path once, in the order given. For example, `site.conf` and `./site.conf` count as one file.
jetgate reads the selected configurations again before writing files. If the list has changed or cannot be read, correct the files
and run `jetgate switch` again.

In new site file names, `+` stands for a wildcard. For example, `*.shop.example.com` goes into `+.shop.example.com.conf`
and `any.shop.example.com` goes into `any.shop.example.com.conf`. The names inside the files stay unchanged.
If a site uses a regular expression for a name or alias, or its file name would exceed 255 bytes, `switch` writes
each of its blocks separately. The file name starts with the line number in the converted configuration, for
example `~0000000012-z.example.conf`.
When two expressions match the same host and port, the first still wins. A long name may be shorter in the file name only.

To keep the file of the previous server in use instead:

1. Correct the lines that `jetgate check` reports as mistakes.
2. Stop the previous server. Both use ports 80 and 443, so only one of them can run.
3. Start jetgate with the same file: `jetgate /etc/nginx/nginx.conf`.
4. If something is wrong, stop jetgate and start the previous server again.

## Nginx Proxy Manager

The same two commands move the sites of Nginx Proxy Manager. They find its container by themselves. `jetgate try` compares the sites
while the container goes on answering, and `jetgate switch` moves them:

```text
$ sudo jetgate try

  Nginx Proxy Manager  container npm
  ✓ shop.example.com, www.shop.example.com   the same, 4 addresses compared
  ✓ office.example.com                       the same, 2 addresses compared
  ! npm.example.com                          cannot move: it shows the pages of Nginx Proxy Manager, which end with it

$ sudo jetgate switch
```

- **All sites move together.** Redirections, access lists, custom locations and streams come along. A site that jetgate cannot serve is in
  the list with the reason, and the others wait until you have removed or changed it.
- **Applications keep their names.** jetgate finds the containers behind the sites through the line
  [`docker`](running.md#containers-as-applications), and follows them to a new address.
- **Certificates and passwords are copied** to `/etc/jetgate/from-NAME`, with the name of the container, and only root can read the keys. jetgate
  renews the certificates of Let's Encrypt from then on. For a certificate through DNS, such as `*.example.com`, tell jetgate your DNS
  service with [one line](certificates.md#certificates-through-dns).
- **Names without a site get 404** in place of the start page of Nginx Proxy Manager.
- **The page on port 81 ends with the container.** If the container publishes TCP port 81 as port 8181, the message names
  port 8181. A UDP port with the same number belongs to another service.
  From then on each site is a short file in `/etc/jetgate/sites`. Edit it and run
  `sudo jetgate reload`.
- **Symbolic links in the folders of a container are not followed**, because outside the container they can lead to other files.
- **Nothing is deleted.** The container and its volumes stay. It is stopped, and Docker no longer starts it by itself. Do not run
  `docker compose up` for it while jetgate has its ports.

`sudo jetgate switch back` starts the container again, with all its sites and settings.

Any other nginx in a container with ports of this machine moves in the same way, if its files and applications can be reached from outside
the container. jetgate reads the published TCP and UDP ports separately and skips other protocols such as SCTP.
A DNS server can publish port 53 for both TCP and UDP. The move keeps both listeners whichever one comes first in the file.
With Podman, jetgate uses the socket `/run/podman/podman.sock`.

## Switch the firewall on

When you use an nginx configuration, the firewall starts in detection mode. It checks every request
and logs those that it would block. All requests pass through, so a rule cannot interrupt service during the switch.

Once the log shows only genuine attacks, add the following line to the `http` block to start blocking them.

```nginx
http {
    modsecurity on;

    server {
        server_name shop.example.com;
        location / { proxy_pass http://127.0.0.1:3000; }
    }
}
```

With this line in the `server` block of some sites only, the firewall blocks requests to those and stays in detection mode for all others.
`modsecurity off;` switches it off.

If a rule matches a request that belongs to an application, let it through with [`jetgate allow`](help.md#the-firewall-was-wrong).
`modsecurity_rules_file` is read as well, and rules written in SecRule need no change.

A configuration of Apache starts in detection mode too. There, this line switches the firewall on, for the whole server or for one
`<VirtualHost>`:

```apache
SecRuleEngine On

<VirtualHost *:80>
    ServerName shop.example.com
    DocumentRoot /var/www/shop
</VirtualHost>
```

If ModSecurity is already part of the Apache configuration, jetgate uses the same rule files and the same `SecRuleEngine`. Rules have to be
in files of their own, which `Include` names, as on Debian and Red Hat.

With a file of HAProxy or Caddy, the firewall starts in detection mode as well. These files have no line for it, so
[convert the file](#convert-the-files) first. The result contains `rules watch` with a comment: remove that line to switch the firewall on.

## Directives of nginx

[Lines that jetgate reads from other servers](directives.md) lists every directive. The pages in this table name the points that differ.
For switches such as `autoindex` and `proxy_buffering`, `ON` and `OFF` work the same as `on` and `off`.
`add_header_inherit MERGE` works like `add_header_inherit merge`. Header values keep their spelling.
A value in a `map` keeps its spelling.

A file with only an `upstream` or a `map` is still read as nginx, even if the opening brace stands on the next line.
Run `jetgate check` on the main file that includes it to check the sites that use the group or the table.
A group needs at least one server, for example `server 127.0.0.1:3000;` if the application listens there.
When a folder has no main file, jetgate looks at the first `.conf` file with a setting. Empty files and comments
before it do not decide the language. An nginx block such as `otel_exporter`, `acme_issuer` or `match` can come before
the file with the first `server`. A jetgate setting such as `header X-Shop yes;` still uses jetgate syntax
when you end the line with a semicolon. A site named `mgmt` or `otel_exporter` can start with a path such as
`= /health { respond 204 }` or `"/store news" { respond 204 }`. Quotes keep a path with spaces together.
In an nginx `if` block, the comparison can span several lines. The opening
brace can go on the next line. A condition in jetgate belongs inside a site. If your site fits on one line,
open a block for it before adding the condition.

| Subject | Directives | Details |
| --- | --- | --- |
| Reverse proxy and load balancing | `proxy_pass`, `upstream`, `proxy_next_upstream`, `sub_filter`, `ssi` | [Applications](applications.md#migrating-from-nginx) |
| PHP, uWSGI and SCGI | `fastcgi_pass`, `uwsgi_pass`, `scgi_pass`, their `_param` and `_cache` | [PHP](php.md#migrating-from-nginx) |
| Pages from memcached | `memcached_pass`, `memcached_gzip_flag` | [Applications](applications.md#pages-from-memcached) |
| Cache | `proxy_cache_path`, `proxy_cache`, `proxy_cache_valid`, `proxy_cache_purge` | [Cache](cache.md#migrating-from-nginx) |
| Access | `allow`, `deny`, `auth_request`, `satisfy`, `limit_req`, `limit_conn`, `secure_link` | [Access control](access.md#migrating-from-nginx) |
| Compression | `gzip`, `gzip_types`, the lines of the Brotli and Zstandard modules | [Compression](compression.md#migrating-from-nginx) |
| Headers | `add_header`, `expires`, `proxy_hide_header`, `source_charset` | [Headers](headers.md#migrating-from-nginx) |
| Error pages | `error_page`, `proxy_intercept_errors` | [Error pages](errors.md#migrating-from-nginx) |
| Client addresses | `set_real_ip_from`, `real_ip_header`, `listen ... proxy_protocol` | [Client addresses](behind.md#migrating-from-nginx) |
| Copies of requests | `mirror`, `mirror_request_body` | [Shadow Traffic](copy.md#migrating-from-nginx) |
| Files that can be changed | `dav_methods`, `dav_ext_methods`, `dav_access`, `create_full_put_path`, `min_delete_depth` | [Shared Drive](drive.md#migrating-from-nginx) |
| Metrics | `stub_status`, Angie's `prometheus` and `api` | [Metrics](metrics.md#coming-from-nginx) |
| TCP and TLS by server name | `stream`, `ssl_preread` | [TCP](tcp.md#migrating-from-nginx) |
| UDP | `listen ... udp`, `proxy_responses`, `proxy_timeout` | [UDP](udp.md#migrating-from-nginx) |
| Signals and command line | `-t`, `-T`, `-c`, `-g`, `-s reload` | [Operation](running.md#migrating-from-nginx) |

A quoted file name may contain a `#`. For example, you can keep `pid "/tmp/a#b.pid";` and the opening `http {`
on the same line. The comment sign inside the quotation marks is part of the name.

## Apache

jetgate reads virtual hosts, folders, access rules, logins, redirects, headers, expiry times, error pages and `.htaccess` files. The
`.htaccess` files are read together with the configuration, so a change to one of them takes effect with `jetgate reload`.

If the file in `AuthUserFile` is missing, nobody gets in where a section of the configuration requires it, and everything else is served.

A virtual host can turn [Early Hints](order.md#predictive-loading) back on with `H2EarlyHints On` even when the main file says
`H2EarlyHints Off`. A host without that line keeps the choice from the main file.

An `httpd.conf` or `apache2.conf` with only `Listen` and `Include` can point to Apache sites in other files.
If you keep the file name when you switch to jetgate syntax, a site such as `shop.example.org { files shop }`
or `shop.example.org files shop` identifies the new format even when it fits on one line. A file with just
`include sites/*.conf` can also point to jetgate sites in those files.
If a site is missing its closing brace, `jetgate check` points to the start of that block in the included file.

`Include sites` reads all files in that folder and its subfolders in name order. To read only files ending in `.conf` in that
folder, use `Include sites/*.conf`. If the pattern matches nothing, the check stops at that line. Use `IncludeOptional sites/*.conf`
if the folder can be empty. Keep a path that contains spaces in quotes, as in `IncludeOptional "Extra Sites/*.conf"`.

`ProxyPass` is read with the lines that belong to it, in a site and in `<Location>`:

```apache
<VirtualHost *:443>
  ServerName shop.example.com
  DocumentRoot /var/www/shop
  ProxyPreserveHost On
  ProxyPass /static !
  ProxyPass / http://127.0.0.1:3000/ timeout=120
  ProxyPassReverse / http://127.0.0.1:3000/
</VirtualHost>
```

- **Order:** Apache uses the first `ProxyPass` that matches, and jetgate the longest address. If a line is never reached in Apache,
  `jetgate check` names it.
- **Applications with HTTPS:** Apache does not verify their certificates by default. jetgate keeps this and recommends `checked` instead.
- **Pages with includes:** `AddOutputFilter INCLUDES .shtml` applies in the folders that allow it with `Options +Includes`, as before. A page
  cannot start programs with `exec`, and `XBitHack` is not supported.
- **PHP:** `SetHandler "proxy:unix:/run/php/php-fpm.sock|fcgi://localhost"` in `<FilesMatch "\.php$">`, `ProxyPassMatch` with `fcgi://`,
  `FallbackResource`, `php_value` and `php_flag` are read. The WordPress rules in `.htaccess` work without changes. If PHP runs inside
  Apache (`mod_php`), install PHP-FPM first. In folders with `php_flag engine off` or `RemoveHandler .php`, and in sites with an `index.php`
  but no line for PHP, scripts are refused with status 403, so that nobody sees their source.
- **Folders:** `<Directory>` counts with `*`, `?` and `[...]` in its name, and the deepest folder has the last word, as in Apache. A path
  without a slash at its start is a mistake, because Apache then looks in the folder in which somebody started it. As in Apache, rules for the
  target of a symbolic link do not count for an address that leads through the link. `jetgate check` names sections that no address leads to.
- **Symbolic links:** `Options` with or without `FollowSymLinks` and `SymLinksIfOwnerMatch` becomes the line
  [`links`](access.md#symbolic-links), which begins to count at the folder of its section. `Options None` and `Options Indexes` also switch links
  off, as in Apache. If a folder is named with `*` and lies below the folder of the site, links on the way to it do not count either.
  A section for a folder behind a link does not open that link, because Apache asks for it before. jetgate looks for such links when it reads
  the configuration. A section with `*` below the folder of the site opens no links that a line around it forbids, and `jetgate check` says so.
- **Names of sites:** Apache uses the first site with a matching name, including names with `*`. If `ServerAlias *.example.com` stands in an
  earlier site, `shop.example.com` in a later one is never used. jetgate does the same, and `jetgate check` names the site to move up.
- **Groups of rules:** a `<RequireAll>` that is empty or only has lines with `Require not` lets nobody in with Apache. It stops the start, and the
  message says what to add.
- **Encoded slashes:** Apache answers an address with `%2F` with status 404, unless `AllowEncodedSlashes` allows it. jetgate does this on sites with
  a `RewriteCond` for `%{THE_REQUEST}`, because such a condition sees the address before it is decoded. With `NoDecode`, only the addresses of
  `ProxyPass` lead to the application with `%2F`.
- **Rules for specific methods:** jetgate reads `<Limit>`, `<LimitExcept>`, `AllowMethods` and `SSLRequireSSL`, including in `.htaccess` files.
  If another directive grants everyone access and makes a `<Limit>` ineffective, jetgate explains how to correct it.
- **Patterns and shared settings:** `ProxyPassMatch` with a pattern about beginnings, such as `^/(app|api)/(.*)$`, `ProxySet`, and the
  rules and settings in `<Proxy>` count for the addresses that lead to the application. A pattern about endings needs lines of its own.
- **Health checks:** `hcmethod`, `hcuri`, `hcinterval`, `hcpasses`, `hcfails` and `hcexpr` behind `BalancerMember`, also from a
  `ProxyHCTemplate`, become the `check` of the group.
- **Server status:** a `<Location>` with `SetHandler server-status` shows the [metrics](metrics.md) of jetgate. The access rules around it
  stay. `server-info` answers with 404, because the configuration is not shown to visitors.
- **Servers in front:** `RemoteIPHeader`, the lists of internal and trusted proxies and `RemoteIPProxyProtocol` become
  [`trust` and `listen ... proxy`](behind.md). Without a list, Apache accepts the address from every client. jetgate accepts it from nobody
  and uses the address of the connection. If the configuration also has a rule by address, such as `Require ip`, `Require local` or a
  `RewriteCond` with `%{REMOTE_ADDR}`, jetgate does not start until `RemoteIPInternalProxy` names the servers. A
  `RemoteIPTrustedProxy` becomes [`trust ... public`](behind.md#header-in-each-request): as in Apache, private addresses count only from a
  `RemoteIPInternalProxy`.
- **Files that can be changed:** `Dav On` opens the folder as a [Shared Drive](drive.md#migrating-from-apache).

Balancers (`balancer://`) are translated if the site has `ProxyPreserveHost On`. Rewrite rules (`RewriteRule`, `RewriteCond`) become steps
at the beginning of the site, whether they stand in a `.htaccess` file, in `<Directory>` or in `<VirtualHost>`. `RewriteMap`, rules that hand
a request to another server (`[P]`), CGI programs and values from `SetEnv` for PHP are not translated yet. `jetgate check` reports each of
them with file and line. In the language of jetgate, a site with an application and PHP needs four lines:

```jetgate
shop.example.com {
  files /var/www/shop
  php /run/php/php-fpm.sock
  /api/* app 127.0.0.1:3000
}
```

## HAProxy

jetgate reads `frontend`, `backend`, `listen` and `defaults`, with `mode http` and with `mode tcp`: servers with their checks and weights,
conditions (`acl`), redirects, headers, access by address, logins from a `userlist`, limits from a `stick-table`, and cookies that keep a
visitor with one server. [Migrating from HAProxy](applications.md#migrating-from-haproxy) lists its lines beside those of jetgate.

In an HTTP backend, `retries 2` allows two more attempts after the first. jetgate counts the first one too, so the line becomes
`retry failure tries 3`. With `retry-on conn-failure 503`, it becomes `retry failure 503 tries 3`. `retries 0` turns retries off.
Each `retry-on` line needs at least one condition. Write `retry-on none` on its own to disable retries. jetgate reports and skips
`0rtt-rejected`. With no other condition on that line, the result is `retry off`.
In `mode tcp`, jetgate tries each available server once and tells you that `retries` and `retry-on` have no effect.

With `setenv SHOP_PATHS "/api /v2"` in `global`, the condition `acl is_api path_beg "${SHOP_PATHS[*]}"` matches paths beginning
with either `/api` or `/v2`. A list containing only spaces adds no argument. Without `[*]` the value is one argument,
including the spaces. A comment may follow a section name
directly, as in `defaults#common`.

- **Limits:** `http_req_rate(10s)` above 100 becomes a limit of 10 requests per second that lets 100 pass at once. Nobody is refused who was
  let in before.
- **Logins:** `http-request auth` with a `userlist` becomes `login` with the same usernames. Rules above it still apply to every visitor.
  Rules below it apply only to visitors who have signed in.
- **Same server for a visitor:** `stick on src` becomes `pick by {client}`. jetgate selects a server by client address without a table.
- **Choice of a server:** `use-server` becomes an `if` with a separate group. The selected server comes first and the others use
  `backup`. If the selected server is down, the other servers take over.
- **Parameters and cookies:** a condition with `url_param` or `cook` looks at every value of that name, also when a request has the name
  twice. `-m found` also holds for a header, a parameter or a cookie without a value.
- **Changes to the path:** jetgate cleans a path before it changes it, so `/app/./x` becomes `/app/x`. If a condition above
  `replace-path` has another answer for the cleaned path, the visitor gets the status 400.
- **Statistics page:** jetgate has no such page. The address in `stats uri`, or `/haproxy?stats` without that line, answers 404 and does not
  reach the application.
- **Changes to a response:** jetgate reports `http-response set-status` and `http-response deny` as errors. The application must send
  the required status code.
- **Runtime socket:** `jetgate pause`, `jetgate resume` and `jetgate apps` take the place of `set server` and `show stat`.

## Caddy

jetgate reads the `Caddyfile`, including snippets, imports and global options. Caddy applies directives in a predefined order.
jetgate uses the longest matching path. The conversion preserves the response that Caddy gives for each path.
For example, `handle_path /docs/` with `file_server` serves the folder index at `/docs/`. It does not add a second slash.
For a folder such as `/news/`, `try_files {path} /about.html` selects an existing `/about.html` before the index.
Use `try_files {path}/ /about.html` to try the folder first.

A relative path starts in the folder of the file that names it. For example, in a file imported from `sites/shop`,
`root * ./books` and `root * .//books` both refer to `sites/books`.

| Caddyfile | jetgate |
| --- | --- |
| `root * /var/www` with `file_server` | `files /var/www` |
| `try_files {path} /index.html` | `try exact {path} /index.html` |
| `reverse_proxy /api/* 127.0.0.1:3000` | `/api/* app 127.0.0.1:3000` |
| `reverse_proxy a:80 b:80 { lb_policy least_conn; health_uri /health }` | a [server group](applications.md#server-groups) with `pick least-busy` and `check /health` |
| `php_fastcgi unix//run/php/php-fpm.sock` | `php /run/php/php-fpm.sock` |
| `redir /old /new permanent` | `/old redirect 301 /new` |
| `handle /api/* { uri strip_prefix /api; reverse_proxy 127.0.0.1:3000 }` | `/api/* app 127.0.0.1:3000/` |
| `uri strip_suffix .html` | `rewrite ^(/.*)(?i:\.html)$ {1}` |
| `uri path_regexp ^/old/ /new/` | `rewrite ^/old/(.*)$ /new/{1}` |
| `header X-Frame-Options DENY` | `header X-Frame-Options DENY` |
| `@post method POST` with `respond @post 405` | `if {method} is POST { respond 405 }` |
| `respond "Hello {remote_host}"` | `respond 200 "Hello {peer}"` |
| `basic_auth /admin/* { alice HASH }` | `/admin/* { login { user alice HASH } }` |
| `forward_auth 127.0.0.1:9091 { uri /verify; copy_headers Remote-User }` | `ask 127.0.0.1:9091/verify { pass Remote-User }` |
| `handle_errors 404 { rewrite * /404.html; file_server }` | `errors 404 /404.html` |
| `tls /etc/ssl/shop.pem /etc/ssl/shop.key` | `certificate /etc/ssl/shop.pem /etc/ssl/shop.key` |
| `nas.lan { tls internal }` | `https://nas.lan { ... }` |

- **Certificates:** `jetgate switch` uses those that Caddy obtained, so no site waits for a new one, and renews them from then on. If you start
  jetgate with the file itself, as in `jetgate /etc/caddy/Caddyfile`, it obtains new ones for the same names.
- **`localhost` and other local names:** as in Caddy, they use HTTPS with a certificate of this server. Its certificate authority is new, so run
  [`sudo jetgate trust`](certificates.md#names-inside-your-network) once in place of `caddy trust`. A site that has `tls internal` with a public
  name cannot move, because this authority signs local names only.
- **Changed paths:** `uri strip_suffix` and `uri path_regexp` are read for a whole site without lines for single paths. The check names every other `uri` line and says what to do about it. With
  `handle_path` and `uri strip_prefix`, `%2F` in an address reaches the application as a slash, and capitals count in the prefix.
- **Upper and lower case:** Caddy treats `/Admin` and `/admin` as the same path. jetgate preserves this behavior on paths that require
  a login so changing the case cannot bypass it. Other paths match the case you specify. A note lists those paths.
- **Headers in a matcher:** if a request repeats a header, `header` and `header_regexp` look at each of its lines, as Caddy does.
  `header X-Role *` also matches an empty header.
- **Query fields in a matcher:** `query role=guest` also matches `?role=%67uest`, and every field named `role` counts. `query role=*` matches
  a field without a value too. With a value to fill in, as in `query shop={host}`, only the first field counts, as it was sent.
- **Client certificates:** jetgate does not read `client_auth` in `tls`. Write such a site in the language of jetgate, with
  [`client-certificates`](certificates.md#client-certificates). Without one of the two lines, everybody gets in without a certificate.
- **Hidden files:** jetgate does not read `hide` in `file_server`. `jetgate check` shows two lines of Caddy that answer 404 for the same files.
- **The Caddyfile itself:** visitors get 404 for it and for the files that it imports, as with Caddy. `jetgate convert` writes a block for
  each of them that lies in the folder of a site, so they stay closed under the new file. It writes none for a symbolic link to them or
  for a name with special characters. Move the old files out of the folder when you no longer need them.
- **Values that are read:** `{host}`, `{uri}`, `{path}`, `{query}`, `{?query}`, `{method}`, `{scheme}`, `{orig_uri}`, `{remote_host}`,
  `{remote_port}`, `{client_ip}`, `{system.hostname}`, headers, cookies, and the names of `vars` and `map`.
  The name of a cookie has to be written with the same capital letters as in the browser.
- **Values with another form:** `{port}`, `{remote}`, `{uuid}`, `{file}`, `{query.NAME}`, `{time.now.unix}` and the values of TLS differ from
  those of jetgate. `jetgate check` reports each one as a mistake and says what the value of jetgate contains.
- **Two logins for one path:** where two `basic_auth` or two `forward_auth` apply to the same path, Caddy requires both. `jetgate check`
  reports this as a mistake, because one block has one login.
- **Compression:** jetgate compresses text without `encode`. `compress off` turns this off.

Modules that are not part of Caddy itself, and the JSON configuration, are not read.

## Convert the files

You can keep using the original files. To edit the configuration in jetgate's own language, convert the files with this command.

```text
$ jetgate convert /etc/nginx/nginx.conf > jetgate.conf
$ jetgate check jetgate.conf
```

A shop behind nginx, for example, becomes this:

```jetgate
shop.example.com, https://* {
    match like nginx
    certificate /etc/letsencrypt/live/shop.example.com/fullchain.pem /etc/letsencrypt/live/shop.example.com/privkey.pem renew
    respond 404

    /* {
        app-header X-Real-IP {client}
        app 127.0.0.1:3000
    }

    /static/* {
        expires 30d
        files /var/www/shop/static
    }
}
```

- **One file:** it holds everything that the first file includes, with its comments. Its paths begin with `/`, so it may lie in any folder.
- **Differences:** the file begins with a list of them, each with the file and line where it comes from.
- **Checked twice:** jetgate reads the result again and compares it with the original. If anything differs, or if the original has a
  mistake, it writes nothing and says why.
- **Originals:** they stay unchanged.

[Configuration](configuration.md) describes the language. A path that begins with a value, such as `$folder/index.html`, stays as it is.
Without `/` at the beginning of that value it counts from the folder of the new file.

## Without a counterpart

These functions do not exist in jetgate, and `jetgate check` reports every line that asks for one of them. A line that is in none of the
[tables of directives](directives.md) is reported too.

- programs inside the server: Lua, JavaScript and Perl
- changes to pictures and XML
- mail proxying
