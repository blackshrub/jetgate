# Configuration language

A configuration of jetgate is a text file. It names the websites, the paths in them and what a visitor gets there. This page explains how
such a file is built. It requires no experience with other web servers.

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

- `example.com { ... }` is a site: the lines between its braces apply to this name. `files` answers with the files of a folder.
- Requests below `/cart/` and `/account/` go to the application on port 3000 of the same machine. Browsers keep images for 30 days.
- `/old-shop` leads to the start page, and visitors of `www.example.com` are sent to the same address at `example.com`.

Both names are public, so both sites use HTTPS. jetgate obtains and renews the certificates itself ([Zero-Touch
Certificates](certificates.md)) and sends requests over HTTP to HTTPS. `jetgate explain https://example.com/cart/1` shows the site and the
block that answer an address, and the rules of the [Always-On Firewall](firewall.md) that apply to it.
With `--from`, `--method` or `--header` it tries [the request of one visitor](help.md#try-it-as-this-visitor) before a change goes live.

## Files and folders

The main file is `/etc/jetgate/jetgate.conf`. It contains what applies to the whole server, and the line `include sites/*.conf`. This line
inserts one file for each site, for example `/etc/jetgate/sites/example.com.conf`. A relative path starts at the folder of the file that
contains the line, and `*` stands for any part of a name. After each change:

```sh
jetgate check     # looks for mistakes and changes nothing
jetgate reload    # applies the configuration while visitors stay connected
```

With Fail-Safe Configuration, a file that contains a mistake is never applied. The server continues with the previous configuration, and the
message names the place of the mistake and what to write instead. `jetgate words` lists all lines with an example for each, and `jetgate
words expires` explains one of them. [Operation and updates](running.md) describes the other commands.

## How a line is written

A line consists of its name and further words, with spaces between them. These signs have a meaning:

| Sign | Meaning |
| --- | --- |
| `;` | Ends a line, as the end of the row does: `expires 1d; header X-Shop yes` |
| `{` and `}` | Enclose a block, which holds the lines that belong to a site, a path or a condition |
| `,` | Separates the entries of a list. After a comma the list may continue in the next row |
| `"` or `'` | Enclose a word that contains spaces or signs of this table. `\"` is a quotation mark inside of `"..."` |
| `#` | Begins a remark, up to the end of the row, if it stands at the start of a word |
| `\` | Continues the line in the next row, if it stands at the end |
| `{path}` | A name in braces is a [value](#values). `\{` is an ordinary brace |

Where a file or a word may stand, as in `log off` and `log access.log`, a single word is always a word of the language. A file with such a
name is written with its folder: `./access`.

Indentation and empty rows have no meaning. A block for a path needs no braces if it contains a single line, such as `/images/* expires 30d`
in the example above.

[Syntax highlighting](../editors/README.md) is available for Visual Studio Code, Vim, Neovim and other editors.

## Sites and their names

A site begins with its name. Several names are separated by commas: `example.com, www.example.com { ... }`.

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

Names that exist only inside a network, such as `localhost`, `shop.lan` or `192.168.1.10`, use HTTP on port 80. A site with the line
`listen` uses the addresses and ports given there. Names with `tcp://` or `tls://` forward whole connections: [TCP services](tcp.md).
A port with `udp://` forwards datagrams: [UDP services](udp.md).

If several sites match, the complete name comes first, then the longest ending (`*.example.com`), the longest beginning (`www.example.*`),
the first pattern in the file, and finally the site for every name. A name without a site receives the answer 421.

## Paths

A line in a site that begins with a path applies to that path only:

| Path | Requests |
| --- | --- |
| `/login` | Exactly this path |
| `/api/*` | Every path that begins with `/api/`. `/api` itself is not included |
| `*.png` | Every path that ends with `.png` or `.PNG` |
| `*.{css,js}` | Every path with one of these endings |
| `~ ^/user/([0-9]+)$` | Every path that matches this regular expression. `^` is the start of the path and `$` its end |
| `~* ^/photos/` | The same, without a difference between capital and small letters |

Several paths are separated by commas: `*.png, *.jpg expires 30d`. One block answers a request:

1. the block with exactly this path,
2. otherwise the one with the longest beginning,
3. otherwise the first ending or pattern in the order of the file,
4. otherwise the site itself.

A block takes over the lines of the site and of every shorter path. Its own answer or time, or a header with the same name, replaces what it
has taken over. Other headers and access rules are added.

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

Here every answer has the header, and only the network `10.0.0.0/8` reaches the reports. `/images/*` comes before every ending, so the line
for `*.svg` in this folder stands inside of its block. Paths inside of a block are written in full.

### Named blocks and internal paths

No address leads to a block whose name begins with `@`. Other lines, such as `try` and `errors`, send requests there. In this example a file
that exists is sent at once, and all other requests go to the application:

```jetgate
example.com {
    files /var/www/shop
    try {path} @shop
    @shop app 127.0.0.1:3000
}
```

`internal` closes a path to visitors in the same way. With `/404.html internal` they receive 404 at this address, and `errors 404 /404.html`
may still send the file.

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

`and` joins more closely than `or`: `A and B or C` is met if both `A` and `B` are, or if `C` is.

## Values

A name in braces stands for a value of the request, the connection or the answer. It may stand in headers, redirects, conditions, addresses
and log formats, also inside of quotation marks. `jetgate values` lists all of them.

| Group | Values | Content |
| --- | --- | --- |
| Request | `{host}`, `{path}`, `{uri}` | The name in small letters, the decoded path without the query, and path and query as they were sent |
| | `{path.raw}` | The current path without the query, with percent escapes and repeated slashes preserved. After a rewrite, the encoded path sent to the application |
| | `{query}`, `{?query}`, `{?}` | The query, the query with its question mark, and only this mark if there is a query |
| | `{method}`, `{scheme}`, `{protocol}`, `{https}`, `{http2}`, `{http3}` | For example `GET`, `https` and `HTTP/2.0`. The last three are `on`, `h2` and `h3`, or nothing |
| | `{request}`, `{request.size}`, `{id}` | The first line of the request, its size in bytes, and its own number with 32 characters |
| | `{header.user-agent}`, `{cookie.session}`, `{query.page}` | A header, a cookie and a field of the query by name |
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
| | `{tls.name}`, `{tls.resumed}`, `{tls.early}` | The name given in TLS, `r` for a resumed session, and `1` for a request with the first bytes |
| | `{tls.client}`, `{tls.client.name}`, `{tls.client.issuer}`, `{tls.client.serial}`, `{tls.client.print}` | The result for the certificate of the visitor, its name, issuer, serial number and fingerprint |
| Server | `{site}`, `{server.name}`, `{version}`, `{process}` | The first name of the site, the machine, the version of jetgate and the number of its process |
| | `{root}`, `{root.real}`, `{file}`, `{script}`, `{script.rest}` | The folder of the site, the same with all links followed, the file for the path, the PHP script in the path and what follows it |
| | `{time}`, `{time.iso}`, `{time.unix}` | `31/Dec/2026:23:59:59 +0000`, `2026-12-31T23:59:59+00:00`, and seconds since 1970 |
| Answer | `{status}`, `{seconds}`, `{sent}`, `{sent.body}`, `{answer.content-type}`, `{cache}` | Its number, its duration, its bytes with and without the head, a header, and `HIT`, `MISS` or `STALE` |
| Application | `{app}`, `{app.port}`, `{app.address}` | The application as the line names it, its port, and the address that was used |
| | `{app.status}`, `{app.size}`, `{app.header.content-type}`, `{app.connect}`, `{app.head}`, `{app.seconds}` | The number, the bytes and a header of its answer, and the time to the connection, to the head and to the end |

`set {name} {header.x-name}` gives a name to a value. `map`, outside of sites, derives one value from another. This line sets `{mobile}` to
`1` for a browser on a phone: `map {mobile} from {header.user-agent} { ~*phone 1 }`. A name of your own has no dot, because names with a dot
are kept for the values of jetgate.

`{defined.name}` is `yes` once a `set` line or a named group has assigned a value to `{name}` for this request, even if the
value is empty. It is `no` before that. For example, after `set {name} ""`, a plain text access log writes an empty field for
`{name}`. It writes a dash if the request never reached the line.

## Several servers for one application

`group shop { 10.0.0.5:8080; 10.0.0.6:8080 }`, outside of sites, gives two servers of an application one name, and `app shop` uses it.
[Applications](applications.md) describes the distribution of requests and Self-Healing Load Balancing.

## Units

| Unit | Notation | Examples |
| --- | --- | --- |
| Time | `ms`, `s`, `m`, `h`, `d`, `w`, `M` (30 days), `y` (365 days). Without a unit: seconds | `500ms`, `10m`, `1h30m` |
| Size | `k`, `m`, `g`, `t`, each 1,024 times the one before. Without a unit: bytes | `64k`, `10m` |
| Rate | Per `s`, `m`, `h` or `d` | `20/s`, `5/m` |

## Where a line may stand

| Place | Lines |
| --- | --- |
| Only outside of sites | `include`, `group`, `map`, `log-format`, `cache-store`, `countries`, `docker`, `dns`, `workers`, `user`, `cluster`, `messages`, `pid-file`, `temporary-files`, `finish-within` |
| Only in a site | `listen`, `certificate`, `tls`, `tls-ciphers`, `http3`, `client-certificates`, `idle` for `tcp://` and `tls://`, and `answers` for `udp://` |
| In a site or in a block | `files`, `file`, `app`, `php`, `fastcgi`, `uwsgi`, `scgi`, `memcached`, `redirect`, `respond`, `metrics`, `purge`, `set`, `rewrite`, `if`, `else`, `break` |
| Everywhere | All others, for example `header`, `compress` and `log`. Outside of sites they apply to all sites |

jetgate also reads the configurations of nginx, Apache, HAProxy and Caddy: [Switching](switching.md) describes this and the line `match`.
