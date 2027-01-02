# Configuration language

The jetgate configuration is a text file that lists your sites and tells jetgate how to handle requests for each path. This guide
shows how to write one from scratch. You can follow it without experience configuring other web servers.

## A first example

```jetgate
# The shop of Example Ltd.
example.com {
    files /var/www/shop

    /cart/*, /account/* app 127.0.0.1:3000
    /images/* expires 30d
    /old-shop redirect /
}

www.example.com {
    redirect https://example.com{uri}
}
```

- `example.com { ... }` defines a site. The lines inside the braces apply to that host name. `files` serves files from a folder.
- Requests below `/cart/` and `/account/` go to the application on port 3000 of the same machine. Browsers keep images for 30 days.
- `/old-shop` redirects to the home page. Visitors to `www.example.com` are redirected to the same path on `example.com`.

Both names are public, so both sites use HTTPS. jetgate [obtains and renews their certificates automatically](certificates.md) with
Zero-Touch Certificates and redirects HTTP requests to HTTPS. Run `jetgate explain https://example.com/cart/1` to see which site,
block and [Always-On Firewall](firewall.md) rules apply to that URL. Add `--from`, `--method` or `--header` to [simulate a visitor's
request](help.md#try-it-as-this-visitor) before a change goes live.

## Files and folders

The main file, `/etc/jetgate/jetgate.conf`, contains server-wide settings. Its `include sites/*.conf` line loads one file per site,
for example `/etc/jetgate/sites/example.com.conf`. Relative paths start in the folder containing the file with that line. An asterisk
(`*`) matches any part of a name. A question mark matches one character, so `sites/?.conf` matches `sites/é.conf`.
`[a-c]` matches `a`, `b` or `c`. Put a dash first or last to include it, as in `[a-c-]`. Use `[!a-c]` to exclude a range.
If the disk fails while jetgate lists such a folder, the check reports an error and the running configuration stays in use. A folder that
jetgate may not open is named in the check and skipped. So is a broken one that an asterisk has found, if
jetgate can see that it belongs to another user.

Run these commands after each change.

```sh
jetgate check     # looks for mistakes and changes nothing
jetgate reload    # applies the configuration while visitors stay connected
```

Fail-Safe Configuration keeps the previous settings in effect if a file contains an error. The message shows where the error occurred
and what to write instead. Run `jetgate words` for a list of directives with examples, or `jetgate words expires` for details about
one directive. See [Operation and updates](running.md) for other commands.

### How files are delivered

`files /var/www/example` is enough for the following.

- **Changes are visible at once.** A new or changed file is delivered within one second. No reload and no purge is necessary.
- **Small files come from memory.** jetgate keeps files of up to 256 KB in memory once for all workers, up to 64 MB together with their
  [compressed versions](compression.md). Larger files are sent directly from the disk.
- **Downloads continue.** A request for one part of a file receives this part with status 206. A request for several parts at once receives
  the whole file with status 200.
- **Unchanged files are not sent again.** Each file has an `ETag` made from the time of its last change and its size. Several servers give the
  same `ETag` only if the files were copied with their times, for example with `rsync -a` or `cp -p`.

## How a line is written

Start a line with the directive name. Separate its arguments with spaces. These characters have special meanings.

| Sign | Meaning |
| --- | --- |
| `;` | Ends a line. Put a space before the next setting, as in `expires 1d; header X-Shop yes`. Inside a word, as in `one;two`, the semicolon stays in the value. |
| `{` and `}` | Enclose a block, which holds the lines that belong to a site, a path or a condition |
| `,` | Separates the entries of a list. After a comma the list may continue in the next row |
| `"` or `'` | Enclose a word that contains spaces or signs of this table. `\"` is a quotation mark inside of `"..."` |
| `#` | Begins a remark, up to the end of the row, if it stands at the start of a word |
| `\` | Continues the line in the next row, if it stands at the end |
| `{path}` | A name in braces is a [value](#values). `\{` is an ordinary brace |

In a quoted argument, `jetgate check` marks an unknown value in the line as written. For example, in
`log-format common "{\"stamp\":\"{time.isa}\"}"` the suggested correction changes only `time.isa` to `time.iso`.

Some directives accept either a keyword or a file name, as in `log off` and `log access.log`. jetgate reserves unquoted
bare words for current and future keywords. For a file named `access`, write `log ./access`.

jetgate ignores indentation and blank lines. A block for a path needs no braces if it contains a single line, such as `/images/* expires 30d`
in the example above.

[Syntax highlighting](../editors/README.md) is available for Visual Studio Code, Vim, Neovim and other editors. It marks the directive
after a quoted path, such as `expires` in `"/my files/*" expires 30d`, and shows the boundaries of nested `if` and `else` blocks.
It also marks options such as `down` after a server address, `at` in `expires at 03:00`, `after` in `speed 1MB after 10MB` and `ok` at the end
of a `header` line.

## Sites and their names

Start a site block with its host name. For multiple names, separate them with commas, as in `example.com, www.example.com { ... }`.

| Name | Requests that the site answers |
| --- | --- |
| `example.com` | This name over HTTPS. Requests over HTTP are sent there |
| `*.example.com` | Every name that ends with `.example.com`. `example.com` itself is not included |
| `www.example.*` | Every name that begins with `www.example.` |
| `~^shop[0-9]+\.example\.com$` | Every name that matches this [pattern](#paths), on port 80 |
| `http://example.com` | This name over HTTP, on port 80 |
| `example.com:8080` | This name on port 8080, over HTTP unless the site has a line `certificate` |
| `https://example.com:8443` | This name on port 8443, over HTTPS |
| `*`, `:8080` | Every name on port 80, and every name on port 8080 |

Names that exist only inside a network, such as `localhost`, `shop.lan` or `192.168.1.10`, use HTTP on port 80. With `https://` in front, they
use HTTPS with [a certificate that jetgate makes itself](certificates.md#names-inside-your-network). A site with the line
`listen` uses the addresses and ports given there, and HTTPS only where the line has the word `tls`: `listen 127.0.0.1:8443 tls`. Use `tcp://` or `tls://` for [TCP services](tcp.md) that forward whole connections.
Use `udp://` for [UDP services](udp.md) that
forward datagrams.

A port without TLS also accepts HTTP/2 from a client that begins with it, for example a gRPC client inside your network or
`curl --http2-prior-knowledge`. No line is necessary.

`listen unix:/run/jetgate/shop.sock` opens a Unix socket for programs on the same machine. Every user who can enter its folder can connect,
so the permissions of the folder decide who may use it. The folder has to exist before jetgate starts.

When several sites match, jetgate looks for an exact name first, then the longest matching suffix (`*.example.com`), then the longest
matching prefix (`www.example.*`). It tries patterns in file order before falling back to the site that matches every name. If no site
matches, jetgate returns 421.

## Paths

Within a site block, start a line with a path to apply the setting only to that path.

| Path | Requests |
| --- | --- |
| `/login` | Exactly this path |
| `/api/*` | Every path that begins with `/api/`. `/api` itself is not included, except for [access rules](access.md#other-spellings-of-a-path) in front of an application |
| `*.png` | Every path that ends with `.png` or `.PNG` |
| `*.{css,js}` | Every path with one of these endings |
| `~ ^/user/([0-9]+)$` | Every path that matches this regular expression. `^` is the start of the path and `$` its end |
| `~* ^/photos/` | The same, without a difference between capital and small letters |

Write a path as it is after decoding. The address `/my%20files/a.pdf` in the browser is the path `/my files/a.pdf`, so its line begins with
`"/my files/*"`. The question mark and the query are not part of the path. `jetgate check` names every path that no request can have. The space
after `~` is optional.

Separate multiple paths with commas, as in `*.png, *.jpg expires 30d`. jetgate chooses one block for each request, in this order.

1. An exact path match.
2. The longest matching prefix.
3. The first matching suffix or pattern in file order.
4. The site block itself.

A block inherits settings from the site and all shorter matching paths. Its own response or time setting overrides the inherited one.
A header replaces an inherited header with the same name. Other headers and access rules are cumulative.

```jetgate
example.com {
    files /var/www/shop
    header X-Frame-Options DENY
    /images/* {
        expires 30d
        *.svg expires 1d
    }
    /admin/* allow 10.0.0.0/8
    /admin/reports/* app 127.0.0.1:3000
}
```

A rule for an ending or a pattern does not apply inside a block for a folder. With `*.key deny all` and `/downloads/* expires 30d`,
`/downloads/a.key` can be read, until the block contains the line too: `/downloads/* { expires 30d; *.key deny all }`. `jetgate check` names such
rules.

In the example above, every response includes the header. Only clients on `10.0.0.0/8` can access the reports. Because `/images/*` takes
precedence over any suffix, put the `*.svg` rule for this folder inside that block. Write paths in full even inside a block.

### Index pages

With `files /var/www/shop`, the line `index welcome.html` tells jetgate to look for `welcome.html` in each requested folder.
For `/guide/` it looks for `/var/www/shop/guide/welcome.html`. To use one page for every folder, write `index /welcome.html`.
jetgate follows that path from the site root, applies its settings and keeps the original query. The browser address stays the same.

### Named blocks and internal paths

Clients cannot request a block whose name starts with `@` directly. Directives such as `try` and `errors` can send requests there. In
this example, jetgate serves the requested file immediately if it exists and forwards all other requests to the application.

```jetgate
example.com {
    files /var/www/shop
    try {path} @shop
    @shop app 127.0.0.1:3000
}
```

`internal` closes a path to visitors in the same way. With `/404.html internal` they receive 404 at this address, and `errors 404 /404.html`
may still send the file.

An application can open such a path for a client, for example after it has checked an order. It responds with the header
`X-Accel-Redirect: /files/plan.pdf`, and jetgate sends the file in place of the response:

```jetgate
example.com {
    files /var/www/shop
    /files/* internal
    /download/* app 127.0.0.1:3000
    /partner/* {
        app 10.0.0.9:3000
        cache-ignore X-Accel-Redirect
    }
}
```

- **Paths with `..`:** if the path in this header contains `..`, also in the form `%2e%2e`, the client receives 404, as with nginx. A file
  name from a request can therefore not lead out of the folder. The application must still check which files a client may have.
- **Headers of the application:** each `Set-Cookie` reaches the client, whatever the path returns. `Content-Type`, `Content-Disposition`,
  `Cache-Control` and `Expires` apply to the file. If the path leads to another application, the values that it sends itself come first.
  Only a `Cache-Control` with `private`, `no-store` or `no-cache` from the first application stays beside them. If the path returns an
  error such as 404, the response does not receive these four headers.
- **Your own `header` lines** for the path replace or remove those four headers too. With `header Content-Type text/csv` the file leaves
  with this type, whatever the application has said. Only a `Cache-Control` with `private`, `no-store` or `no-cache` stays beside your
  line, so that a cache never gives the file of one client to another.
- **Applications of others:** with `cache-ignore X-Accel-Redirect`, jetgate sends the response of the application and does not follow the
  header. In files of nginx, `proxy_ignore_headers X-Accel-Redirect` does the same.

## Conditions

`if` applies its block only to some requests. `else if` and `else` continue the condition directly before them. Several `if` lines in one
block are all examined.

```jetgate
example.com {
    app 127.0.0.1:3000
    if {cookie.beta} is 1 { app 127.0.0.1:3001 }
    else if {method} is not GET POST { respond 405 }
    else { header X-Version stable }
}
```

| Condition | Met if |
| --- | --- |
| `{query.page}` | The value is neither empty nor `0` |
| `{method} is GET POST` | The value equals one of these words, with the same capital letters. With `is not` it equals none of them |
| `{client} is 10.0.0.0/8 private` | The address lies in one of these networks. The word `private` stands for private networks |
| `{path} ~ ^/shop/` | The value matches the pattern. `~*` ignores capital letters, `!~` and `!~*` mean the opposite |
| `file /var/www/closed.html` | The file exists. `folder` asks for a folder, `program` for a file that can be run, and `exists` for any of them |
| `not {cookie.session}` | The condition behind `not` is not met |
| `{scheme} is http and {query.id}` | Both conditions are met |
| `{client} is 192.0.2.7 or {cookie.beta} is 1` | At least one of them is met |

`and` takes precedence over `or`. The expression `A and B or C` is true when both `A` and `B` are true, or when `C` is true.

## Values

A name in braces represents a value from the request, connection or response. You can use these values in headers, redirects,
conditions, addresses and log formats, including inside quotation marks. Run `jetgate values` to list them all.

| Group | Values | Content |
| --- | --- | --- |
| Request | `{host}`, `{path}`, `{uri}` | The name in small letters, the decoded path without the query, and path and query as they were sent |
| | `{path.raw}` | The current path without the query, with percent escapes and repeated slashes preserved. After a rewrite, the encoded path sent to the application |
| | `{query}`, `{?query}`, `{?}` | The query, the query with its question mark, and only this mark if there is a query |
| | `{method}`, `{scheme}`, `{protocol}`, `{https}`, `{http2}`, `{http3}` | For example `GET`, `https` and `HTTP/2.0`. The last three are `on`, `h2` and `h3`, or nothing |
| | `{request}`, `{request.size}`, `{id}` | The first line of the request, its size in bytes, and its own number with 32 characters |
| | `{header.user-agent}`, `{cookie.session}`, `{query.page}` | A header, a cookie and a field of the query by name |
| | `{header-lines.x-role}` | Every line of this header in its order, with a line break after each one. An empty header gives one line break, a missing one gives nothing. `is guest` asks each line by itself, and so does the pattern `(?m)^guest$` |
| | `{form.username}` | A field of a form or of a JSON document that the client sends. Only [a limit](access.md#attempts-on-one-account-from-many-addresses) can use it |
| | `{1}` to `{9}` | What the round brackets of the last pattern have matched. `(?<year>[0-9]+)` names it `{year}` |
| Visitor | `{client}`, `{client.port}`, `{client.network}` | The address, its port, and the address reduced to its network of 64 bits for IPv6 |
| | `{client.country}`, `{client.country-name}`, `{client.continent}`, `{client.region}`, `{client.region-name}`, `{client.city}`, `{client.postcode}` | For example `ID`, `Indonesia`, `AS`, `JK`, the name of this region, the city and the postcode. This row and the next one require the line `countries` |
| | `{client.time-zone}`, `{client.latitude}`, `{client.longitude}`, `{client.network-number}`, `{client.network-owner}` | For example `Asia/Jakarta`, the position in degrees, and the number (AS number) and the owner of the network |
| | `{user}`, `{login.email}`, `{token.sub}`, `{token-header.kid}` | Who has logged in, what the provider of the login says, and a claim and a header parameter of a JSON Web Token |
| | `{signed}`, `{signed.until}` | `1` for a link with a valid signature, `0` after its time, and the end of this time |
| Connection | `{connection}`, `{connection.requests}`, `{peer}`, `{forwarded-for}` | Its number, the requests on it, the address it comes from, and `X-Forwarded-For` with this visitor added |
| | `{server.address}`, `{port}`, `{front.address}`, `{front.port}` | Address and port that the connection came to, and those that the visitor reached, also at a server in front |
| | `{front.client}`, `{front.client.port}` | The visitor as a server in front names it with the PROXY protocol |
| Encryption | `{tls}`, `{tls.cipher}`, `{tls.group}`, `{tls.quantum}` | For example `TLSv1.3`, the cipher, the key exchange, and `yes` if it is safe from quantum computers |
| | `{tls.name}`, `{tls.resumed}`, `{tls.early}` | The name given in TLS, and `r` for a resumed session. `{tls.early}` is always empty, because jetgate [accepts no early data](certificates.md#fast-and-safe-start-of-a-connection) |
| | `{tls.client}`, `{tls.client.name}`, `{tls.client.issuer}`, `{tls.client.serial}`, `{tls.client.print}` | The result for the certificate of the visitor, its name, issuer, serial number and fingerprint |
| Server | `{site}`, `{server.name}`, `{version}`, `{process}` | The first name of the site, the machine, the version of jetgate and the number of its process |
| | `{root}`, `{root.real}`, `{file}`, `{script}`, `{script.rest}` | The folder of the site, the same with all links followed, the file for the path, the PHP script in the path and what follows it |
| | `{time}`, `{time.iso}`, `{time.unix}` | `31/Dec/2026:23:59:59 +0000`, `2026-12-31T23:59:59+00:00`, and seconds since 1970 |
| Answer | `{status}`, `{seconds}`, `{sent}`, `{sent.body}`, `{answer.content-type}`, `{cache}` | Its number, its duration, its bytes with and without the head, a header, and `HIT`, `MISS` or `STALE` |
| Application | `{app}`, `{app.port}`, `{app.address}` | The application as the line names it, its port, and the address that was used |
| | `{app.status}`, `{app.size}`, `{app.header.content-type}`, `{app.connect}`, `{app.head}`, `{app.seconds}` | The number, the bytes and a header of its answer, and the time to the connection, to the head and to the end |

`set {name} {header.x-name}` assigns a value to a name. Outside site blocks, use `map` to derive one value from another. For example,
`map {mobile} from {header.user-agent} { ~*phone 1 }` sets `{mobile}` to `1` for a phone browser. Choose names without dots. jetgate
reserves names with dots for built-in values.

`{defined.name}` is `yes` once a `set` line or a named group has assigned a value to `{name}` for this request, even if the
value is empty. It is `no` before that. For example, after `set {name} ""`, a plain text access log writes an empty field for
`{name}`. It writes a dash if the request never reached the line.

## Several servers for one application

Outside site blocks, `group shop { 10.0.0.5:8080; 10.0.0.6:8080 }` gives two application servers a shared name. Use `app shop` to send
requests to the group. See [Applications](applications.md) for request distribution and Self-Healing Load Balancing.

## Units

| Unit | Notation | Examples |
| --- | --- | --- |
| Time | `ms`, `s`, `m`, `h`, `d`, `w`, `M` (30 days), `y` (365 days). Without a unit: seconds | `500ms`, `10m`, `1h30m` |
| Size | `k`, `m`, `g`, `t`, each 1,024 times the one before. Without a unit: bytes | `64k`, `10m` |
| Rate | Per `s`, `m`, `h` or `d` | `20/s`, `5/m` |

## Where a line may stand

| Place | Lines |
| --- | --- |
| Only outside of sites | `include`, `group`, `map`, `log-format`, `cache-store`, `countries`, `docker`, `dns`, `workers`, `memory`, `user`, `cluster`, `messages`, `pid-file`, `temporary-files`, `finish-within` |
| Only in a site | `listen`, `certificate`, `tls`, `tls-ciphers`, `http3`, `client-certificates`, `idle` for `tcp://` and `tls://`, and `answers` for `udp://` |
| In a site or in a block | `files`, `file`, `app`, `php`, `fastcgi`, `uwsgi`, `scgi`, `memcached`, `redirect`, `respond`, `metrics`, `purge`, `set`, `rewrite`, `if`, `else`, `break` |
| Everywhere | All others, for example `header`, `compress` and `log`. Outside of sites they apply to all sites |

jetgate can also read configuration files from nginx, Apache, HAProxy and Caddy. See [Switching](switching.md) for details about these
formats and the `match` directive.
