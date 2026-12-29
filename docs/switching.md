# Switching from nginx or Apache

jetgate reads the configuration files of nginx, Angie, OpenResty, Apache, HAProxy and Caddy. Nothing has to be converted first, and the
previous server can return at any time, because its files stay as they are.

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

The command changes nothing. It lists every site that it finds and names each difference with file and line. A line that jetgate cannot
follow is reported as a mistake and is never skipped, so a site cannot lose a rule without notice.

| Previous server | Command |
| --- | --- |
| nginx | `jetgate check /etc/nginx/nginx.conf` |
| Angie | `jetgate check /etc/angie/angie.conf` |
| OpenResty | `jetgate check /usr/local/openresty/nginx/conf/nginx.conf` |
| Apache on Debian and Ubuntu | `jetgate check /etc/apache2/apache2.conf` |
| Apache on Red Hat, Rocky Linux and AlmaLinux | `jetgate check /etc/httpd/conf/httpd.conf` |

## Change over

1. Correct the lines that `jetgate check` reports as mistakes.
2. Stop the previous server. Both use ports 80 and 443, so only one of them can run.
3. Start jetgate with the same file: `jetgate /etc/nginx/nginx.conf`.
4. If something is wrong, stop jetgate and start the previous server again.

## Switch the firewall on

With a configuration of nginx, the firewall starts in detection mode. It checks every request with the OWASP Core Rule Set, writes what it
would reject to the log, and lets it pass. This way, a site cannot be interrupted by a rule on the day of the change.

When the log shows only real attacks, add one line to the `http` block. From then on, the firewall rejects them:

```nginx
http {
    modsecurity on;

    server {
        server_name shop.example.com;
        location / { proxy_pass http://127.0.0.1:3000; }
    }
}
```

If a rule matches a request that belongs to an application, exclude it with [a rule file](firewall.md#custom-rules-and-exceptions).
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

## Directives of nginx

Each page of this documentation names the directives that jetgate reads unchanged, and the points that differ.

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
| TCP and TLS by server name | `stream`, `ssl_preread` | [TCP](tcp.md#coming-from-nginx) |
| UDP | `listen ... udp`, `proxy_responses`, `proxy_timeout` | [UDP](udp.md#migrating-from-nginx) |
| Signals and command line | `-t`, `-T`, `-c`, `-g`, `-s reload` | [Operation](running.md#migrating-from-nginx) |

## Apache

jetgate reads virtual hosts, folders, access rules, logins, redirects, headers, expiry times, error pages and `.htaccess` files. The
`.htaccess` files are read together with the configuration, so a change to one of them takes effect with `jetgate reload`.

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

## HAProxy and Caddy

jetgate also starts from `haproxy.cfg` or from a `Caddyfile`, and `jetgate check` names every line that needs attention:

```sh
jetgate check /etc/haproxy/haproxy.cfg
jetgate check /etc/caddy/Caddyfile
```

Matchers of a `Caddyfile` become blocks for paths and conditions. `@post method POST` with `respond @post 405`, for example, is
`if {method} is POST { respond 405 }`.

[Migrating from HAProxy](applications.md#migrating-from-haproxy) lists its directives beside those of jetgate.

## Convert the files

The previous files work as they are. To go on in jetgate's own language, let it write them anew:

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

These functions do not exist in jetgate, and `jetgate check` reports every line that asks for one of them:

- programs inside the server: Lua, JavaScript and Perl
- changes to pictures and XML
- mail proxying
