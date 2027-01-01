# Reverse proxy and load balancing

Use jetgate as a reverse proxy to forward requests to one application server or distribute them across a group. The application can
listen on a TCP port or a Unix socket. The One-Pass Engine reads each request once. The load balancer, cache, firewall and web server
all use the result, so no other program needs to parse the request again.

```jetgate
example.com {
  app 127.0.0.1:3000
}
```

For most applications, this is all you need. jetgate sends the client's address and the requested host name to the application server.
It also supports WebSocket connections and uploads, and compresses responses.

Over HTTP/2 and HTTP/3, a request that opens a WebSocket has no body. jetgate refuses one with a `Content-Length`.

## Server groups

A group lists several application servers for the same site:

```jetgate
group shop {
  10.0.0.5:8080 weight 2
  10.0.0.6:8080
  10.0.0.7:8080 backup
}

shop.example.com {
  app shop
}
```

- **Retries:** if a server does not respond, jetgate sends the request to the next one in the group and does not use the failed server for
  10 seconds.
- **Requests that change data:** `GET`, `HEAD` and `OPTIONS` requests can be repeated. A request with another method, such as `POST`, is not
  sent a second time, because the first server may already have processed it.
  There is one exception: if no connection to the first server could be made, it has received nothing, and the next server gets the `POST`.
- **Backup servers:** a server marked `backup` receives requests only when no other server in the group is available.
- **Names:** jetgate looks up the name of a server in DNS again every 10 seconds. When the address changes, for example that of a container,
  no reload is required.

## Load balancing methods

The `pick` line selects the server for the next request:

```jetgate
group shop {
  10.0.0.5:8080 failures 3 pause 30s
  10.0.0.6:8080
  pick least-busy
}

shop.example.com {
  app shop
}
```

- Without `pick`, the servers take turns (round robin).
- `pick least-busy` selects the server with the fewest requests in progress across all workers, in relation to its weight.
  Servers tied on that count take turns according to their weights. For example, if requests finish one at a time, two servers with
  weights 3 and 1 receive three requests and one request in every four on one worker. A server in `slow-start` shares the work
  with the least busy servers even when it is the only idle one.
- `pick fastest` selects the server that is likely to respond first. It measures the usual response time of each server in the last seconds
  and also counts the requests in progress across all workers.
- `pick random` draws twice, each time in proportion to the weights. It takes the server with fewer requests in progress on this
  worker in relation to its weight. The same server can come up twice.
- `pick by {client}` always selects the same server for the same client address.
- `failures 3 pause 30s` takes a server out of use for 30 seconds after three consecutive requests without a response.
- `slow-start 30s`, behind an address, gives a server that returns after a failure or a pause only a few requests at first. After 30 seconds
  it has its full share again. An application that has just started can fill its caches in this time.

## Self-Healing Load Balancing

jetgate removes a failed server from the group immediately and puts it back when it recovers. A server can still accept connections
when its database is down. To detect failures like this, configure jetgate to request a status page at regular intervals and stop
sending traffic to servers that fail the check.

```jetgate
group shop {
  10.0.0.5:8080
  10.0.0.6:8080
  check /health every 2s
}

shop.example.com {
  app shop
}
```

jetgate requests `/health` from each server every 2 seconds. After two consecutive failures the server receives no more requests, and after
two consecutive successes it returns to service. If a client request is the first to find that a server cannot be reached, this takes effect
immediately and for all workers.

After a failed check, jetgate does not wait for the whole interval. It asks again after a quarter of it, and continues at this pace while the
server is out of service. With `every 2s`, a failure is therefore certain after about 2.5 seconds, and a server that has recovered is back
soon. A server that is new in the configuration receives no requests from its first failed check on.

Reloading the configuration keeps the count for the same group, server and check. For example, if `fails 2` is set, one failure
before a reload and one after it take the server out of service. Changing the check starts a new count.

The log says why a server is out of service, and when it is back:

```text
10.0.0.5:8080 in the group shop gets no requests until its checks pass: GET /health was answered with 500
```

The checks arrive as `GET` with the header `User-Agent: jetgate-check`, so the application can leave them out of its statistics.

- A check succeeds with a status from 200 to 399. `check /health status 200 204` names the accepted codes.
- `within 1s` allows one second for a response. Without `within`, the time limit equals the interval set by `every`.
- `fails 3 passes 1` sets the number of consecutive results that change the state, and
  `host shop.example.com` the host name in the request.
- `check every 5s` without a path only opens a connection. Use it for PHP-FPM, which does not speak HTTP, and for groups that are used only
  by sites with `tcp://` and `tls://`.
- `check grpc shop.Cart every 2s` asks a [gRPC application](#grpc) for the health of a service.
- If no server in the group is healthy, jetgate still forwards requests to one of them instead of rejecting them.

A single page that never responds, or that ends the application, can put every server of a group out of use for 10 seconds, because jetgate
tries the next server and counts a failure for each. The `backup` server then receives all requests. `failures 0` leaves the decision to the
checks alone:

```jetgate
group shop {
  10.0.0.5:8080 failures 0
  10.0.0.6:8080 failures 0
  10.0.0.7:8080 backup
  check /health every 2s
}

shop.example.com {
  app shop
}
```

Without checks, `failures 3` has a similar effect: a server is put out of use only after three consecutive requests without a response.

## Connection limits and request queue

Applications can slow down as they handle more requests at once. Use `limit` to cap the number of concurrent requests per server and
`queue` to set how many requests can wait.

```jetgate
group shop {
  10.0.0.5:8080 limit 100
  10.0.0.6:8080 limit 100
  queue 50 10s
}

shop.example.com {
  app shop
}
```

- `limit 100` applies to all workers together. A WebSocket connection counts for as long as it is open.
- When a reload adds a limit, requests already running on that server count toward it. For example, if 12 requests are running
  when you set `limit 10`, all 12 continue. The server receives another request once fewer than 10 remain active.
- When both servers have reached 100 requests, up to 50 more wait for a maximum of 10 seconds, in the order of their arrival. Any further
  request receives status 503 immediately. Once the waiting time expires, the request receives 503 even if a place opens before the
  worker next checks the queue. [Sticky sessions](#sticky-sessions) can try a different server at that point. Without `queue`, no new request waits.
- A client that disconnects gives up its place in the queue.
- After a reload, waiting requests keep their original servers and limits. Each free place goes to the first request that can use it.
  For example, if the limit rises from 100 to 120, new requests can use the extra capacity. Earlier requests wait until fewer than 100
  requests are active on that server. Removing `queue` stops new requests from joining the line. Those already waiting keep their place
  even if you remove the last `limit` at the same time.
- A `backup` server receives requests when all other servers have reached their limit.

## Sticky sessions

Some applications keep session data, such as a shopping cart or an unfinished upload, in the memory of one server. Sticky sessions send each
client to the server that answered its first request:

```jetgate
group shop {
  10.0.0.5:8080
  10.0.0.6:8080
  sticky shop-server 1h
}

shop.example.com {
  app shop
}
```

- **Assignment:** `pick` selects the server for a new client. The response sets a cookie named `shop-server`, which is valid for 1 hour.
  After that, the client is assigned again. Without a time, the cookie ends with the browser session.
- **Replicas:** the cookie selects one entry in the group. If one name points to several servers, any of them can answer. For a cart
  kept in memory, list each server separately. For example, list the [containers](running.md#containers-as-applications)
  `shop-web-1:3000` and `shop-web-2:3000` on separate lines in place of `web:3000`.
- **Content of the cookie:** the cookie contains a keyed hash, which does not reveal the address of the server. The key is stored in
  `/var/lib/jetgate/sticky.key`, so assignments remain valid after a restart.
- **Several jetgate servers:** in an [Act-as-One Cluster](cluster.md), the key is derived from the key file of the cluster, and
  `sticky.key` is not used. A client stays on its application server, whichever jetgate server receives the request. List the application
  servers with the same addresses on every jetgate server, in any order. Do not use `127.0.0.1` or a `unix:`
  address, because they refer to a different machine on each of them. When the line `cluster` is added or removed, all clients are assigned again.
- **Visibility:** the cookie is not forwarded to the application server, and scripts in the page cannot read it.
- **Attributes:** the cookie has `Path=/`, `HttpOnly` and `SameSite=Lax`, and over HTTPS also `Secure`. Browsers do not send such a cookie from
  a frame on another website. A visitor there is assigned again with each request.
- **Paused servers:** a paused server continues to serve the clients assigned to it. New clients are assigned to other servers.
  `jetgate pause 10.0.0.5:8080 --end` ends requests in progress there. Its clients reach another server on their next request.
- **Failed or removed servers:** the clients of a server that fails or is no longer in the group are assigned to another server and receive
  a new cookie.
- **Servers at their limit:** if the assigned server has reached its `limit`, its clients wait for as long as `queue` allows and are then
  sent to another server. Without `queue`, this happens immediately. The cookie does not change, so the next request goes to the assigned
  server again.
- **Shared responses:** a response that other clients may receive carries no cookie. This applies to responses for the `cache` and to
  responses with `cache-control: public`.
- **Several groups:** two groups under one host name require two different cookie names.
- **TCP sites:** sites with `tcp://` cannot read cookies. Use `pick by {client}` there.

## Draining a server

To replace a version of an application without interruption, run the new version next to the previous one, with both in the group. Then move
the requests:

```sh
jetgate resume 10.0.0.6:8080 --wait 1m   # activates the new version once it is healthy
jetgate pause 10.0.0.5:8080 --wait 5m    # drains the previous version
```

After the second command, the previous version is no longer in use and can be stopped. Both commands return exit code 0 only on success, so
scripts can rely on them.

- Requests in progress include WebSocket connections and downloads. `--wait 5m` allows them five minutes and then reports how many remain.
- `jetgate pause 10.0.0.5:8080 --wait 5m --end` closes every request, WebSocket connection and event stream that remains after five minutes
  and reports how many were closed. Clients that connect again reach another server of the group.
- If the application server closes a WebSocket connection and the client does not respond, the connection ends after ten seconds.
  `timeout half-closed 5s` changes this time.
- A server stays paused until `jetgate resume`, including after a restart of jetgate or of the machine. If a pause or a resume
  takes effect but cannot be saved, the command returns exit code 1. Restore write access to the named folder and repeat the command
  before restarting.
- The last available server of a group is paused only with `--force`, so a typing error does not interrupt the service.
- If no other application server uses the same port, the port is sufficient: `jetgate pause 8080`.

`jetgate apps` shows the state of all application servers:

```text
  Application    Group  State     Requests
  10.0.0.5:8080  shop   paused           3  for 12 seconds
  10.0.0.6:8080  shop   well            41
```

The command returns exit code 1 if a group has no available server. `jetgate apps --json` prints the same data for scripts. The number of
requests includes WebSocket connections and event streams. After a restart of jetgate, it also includes those that the previous process still
serves.

## A share of the visitors for a new version

`map` with `by share` sends a part of the client addresses to a new version of an application. The same address always gets the same
version. When the share grows, every address that has the new version keeps it. With few addresses, the actual share can deviate from the
number:

```jetgate
map {release} from {client} by share {
  10% new
  else old
}

group old {
  10.0.0.5:8080
  10.0.0.6:8080
}

group new {
  10.0.0.7:8080
}

shop.example.com {
  app {release}
}
```

[Shadow Traffic](copy.md) tries a new version before the first visitor sees it.

## An address that depends on the request

A value of the request can be a part of the address, for example to give each customer an application of their own:

```jetgate
example.com {
  ~ ^/(?<customer>[a-z0-9-]+)/ app {customer}.internal:8080
}
```

A client that chose the host or the port freely would reach every address of your network through the server. The configuration therefore has
to fix the end of the host name, and the port:

| Address | Permitted |
| --- | --- |
| `{customer}.internal:8080`, `{customer}-web:3000` | Yes. The client chooses only among the names with this end. |
| `unix:/run/apps/{customer}.sock` | Yes. The client chooses only among the sockets in this folder. |
| `127.0.0.1:8080{uri}` | Yes. Only a path or a query can follow an address with a port. |
| `{host}:8080` | If the block names its hosts. In a block for all names, such as `http://:8080`, the client chooses the host. |
| `{query.to}`, `{customer}:8080`, `127.0.0.1:{query.port}` | No. jetgate does not start and names the line. |

`set`, `map` and the groups of a pattern make no difference: the value is traced back to its source. If none of the permitted forms fits, list
the addresses in a `map`:

```jetgate
map {backend} from {cookie.region} {
  eu 10.0.1.5:8080
  asia 10.0.2.5:8080
  else 10.0.0.5:8080
}

shop.example.com {
  app {backend}
}
```

jetgate looks up such a name when the first request needs it. After 10 seconds the next request starts another lookup, even when a
connection is already open. When the addresses change, new requests go to the new addresses. Requests in progress can finish on the
old connection. If the lookup fails, jetgate keeps the last answer.
During a lookup, requests use the known addresses for up to 60 seconds, so they do not wait for the DNS.

Only requests for this name wait for the DNS, and no longer than `timeout connect`. Up to 64 new names are looked up at the same time. A request
for one more name receives status 502, while names that had an address before keep working.

If a value contains `/` or another character that would change the host, the port or the folder, the client receives status 502 and the log
names the line. In configuration files of nginx, lines such as `proxy_pass http://$arg_to;` continue to work, and `jetgate check` lists them.

## Slow clients

Most application servers can handle only a limited number of requests at once. PHP handles one per process and Puma one per thread.
jetgate buffers requests and responses so a slow client does not tie up a process or thread.

- **Requests** are forwarded once they have been received completely, up to 1 MB. PHP always receives complete requests.
- **Slow uploads** receive status 408 if the body arrives at an average rate below 100 bytes per second after `timeout body`. This rule
  excludes gRPC. With `buffer requests off`, only the interval between consecutive chunks counts.
- **Responses** are buffered, up to 1 MB, when a client reads more slowly than the application server sends. The application server is
  released within 250 milliseconds. A fast client receives the response directly.
- **Responses that a client does not accept** end after `timeout send`, which is 60 seconds by default. Over HTTP/2 and HTTP/3, a client has to
  accept at least 100 bytes per second on average from then on. A response that waits behind others of the same connection keeps its time as
  long as those move. They end sooner when the [memory](running.md#memory-limit) of the server runs short.

Larger requests and responses can be buffered in temporary files:

```jetgate
temporary-files /var/tmp

example.com {
  app 127.0.0.1:3000
  buffer requests 100MB
  buffer answers 1GB

  /live/* buffer off
}
```

- The temporary files have no name in the file system, so no other user can open them. They are removed when the client disconnects and when
  jetgate ends, also after a crash.
- Buffers in memory are limited to about 64 MB for each worker. Temporary files leave the last 10 percent of the disk free, no matter how many
  clients are slow at the same time. When this space is used up, the application server waits for the client, as it would without jetgate.
- If jetgate has no write access to the folder, it reports this at startup and in `jetgate -t`, together with the command that corrects it.
- Event streams (`text/event-stream`) are always forwarded immediately. An application can request the same for any response with the header
  `X-Accel-Buffering: no`.
- `buffer off` is intended for applications that process an upload while it is being received.

## Limiting the speed of a response

`speed` limits how many bytes of each response are sent per second, so that large downloads do not use all of the bandwidth. It applies to
files as well as to applications.

```jetgate
example.com {
  files /var/www
  /downloads/* speed 1MB after 10MB
}
```

- The first 10 MB are sent at full speed, and the rest at 1 MB per second. Without `after`, the limit applies from the first byte.
- For example, `speed 5B` sends one byte every 200 milliseconds, starting with the first byte.
- Each response has its own limit. Other responses on the same HTTP/2 or HTTP/3 connection are not slowed down.
- An application can set the limit for a single response with the header `X-Accel-Limit-Rate`, in bytes per second. `0` removes the limit.
  With `cache-parts`, the header on the first part of a new file version sets the rate for that download.
  Headers on later parts do not change it. Subsequent cache hits use the configured speed.
- When a response streams straight from the application, a speed limit keeps jetgate from reading ahead. The connection to the application
  can stay busy until the last byte. With `cache-parts`, jetgate can fetch the next part while sending the current one.

## Client disconnects

When a client disconnects before the response is complete, jetgate closes the connection to the application server immediately, so that the
application can stop its work. Node.js reports this with `req.on("close")`, Go with the context of the request, and PHP ends the script at
its next output.

Use `app-finishes on` for work that has to be completed, such as an import:

```jetgate
example.com {
  app 127.0.0.1:3000

  /import app-finishes on
}
```

- A response that will be stored in the [cache](cache.md) is always completed, because it is used for later requests.
- A client that closes only its sending direction is still connected and receives the response. Over HTTP/1.1 this cannot be distinguished
  from a disconnect, so jetgate sends `100 Continue` after one second. A connected client ignores it, and the connection of a disconnected
  client rejects it.

## Response rewriting

`replace` changes text in the responses of an application, for example an internal address that clients cannot reach, or to add a script to
every page:

```jetgate
example.com {
  app 127.0.0.1:3000
  replace http://localhost:3000 https://example.com in text/html text/css
  replace "</head>" "<script defer src=\"/extra.js\"></script></head>" once
}
```

- Without `in`, only responses of the type `text/html` are changed. `in *` selects all types.
- The search ignores case for the letters `A` to `Z`. Other bytes must match exactly.
  For example, `café` matches `CAFé`. To match `CAFÉ` as well, add a second `replace` line for `CAFÉ`.
- The new text can contain variables such as `{client}`, which are filled in for each client. The cache stores the response as the
  application server sent it.
- Rewriting also applies to files and works with compression: jetgate requests an uncompressed response from the application server and
  compresses the result.
- A response that may be changed has no `ETag` and no `Last-Modified` header, and range requests are not available for it.
  If the application sends only a part of such a page although jetgate asked for all of it, the client receives status 502.
  Some rows of a list, such as a response of PostgREST with `Content-Range: 0-24/573`, are a whole text and are changed like one.

## Includes

Write a shared menu or footer once, then include it in each page with a command inside an HTML comment.

```html
<!--#include virtual="/menu.html" -->
<!--#block name="empty" -->Cart unavailable<!--#endblock -->
<!--#include virtual="/shop/cart" stub="empty" -->
```

Here the menu comes from a file and the cart from the application. If the cart is unavailable or the response is empty, the page shows
`Cart unavailable`. Define the block before the command that uses it.

`includes on` expands the commands as jetgate sends the page. The file and the cached copy retain the original text.

```jetgate
example.com {
  files /var/www
  includes on
  /shop/* {
    app 127.0.0.1:3000
    includes responses on
  }
}
```

`includes on` applies to files. `includes responses on` also applies to the responses of an application. Use it only for applications that
encode `<` in the text of their users, because a comment in such a text would be a command as well.

| Command | Effect |
| --- | --- |
| `include virtual="/menu.html"` | Inserts the response to this address of the same site: a file, or the response of an application. `file="menu.html"` counts from the folder of the page |
| `… set="menu"`, `… wait="yes"` | Keeps the text in a variable instead, or waits for it before the page continues |
| `block name="empty"` … `endblock`, `… stub="empty"` | The text between them replaces an included part that is empty or not available |
| `echo var="client" default="none"` | Writes a [value](configuration.md), encoded for HTML. `encoding="url"` and `encoding="none"` select another form |
| `set var="title" value="Shop"` | Sets a variable. An included page can read it, and what an included file sets is available afterwards |
| `if expr="$arg_lang = de"`, `elif`, `else`, `endif` | Conditions, also with patterns: `$arg_lang = /^(de\|at)$/` |
| `config timefmt="%d.%m.%Y" errmsg=""` | The form of dates, and the text that appears instead of a part that is not available |

- Each included page reads its own address. If `/index.html?lang=en` includes `/menu.html?lang=de`, the menu reads `menu.html` for
  `DOCUMENT_NAME` and `de` for `arg_lang`. The outer page still reads `index.html` and `en`.
- An application response reads the variables in effect at the instruction that included it. A later change on the outer page does
  not affect the response. Changes in the response stay local to it.
- jetgate fetches up to eight parts from applications at the same time for one request. Parts inside another response and parts in a
  replacement block share that limit. The browser receives the parts in page order and gets the text before the first part at once.
- A page shows its visitor only what the visitor may open: `deny`, `login` and `ask` also apply to included addresses. A path with
  `internal` can be included and not be opened.
- If a part is unavailable, the log names the page, the part and the reason. Without a `stub` or an error message, the part leaves a gap.
  With `wait="yes"` the page can use the variables set in the replacement block. Choose either `stub` to show a block or `set` to keep
  a response in a variable. Using both in one `include` gives an error.
- Without `in`, only the type `text/html` is searched. `includes on in text/html text/xml` selects other types, `in *` all of them.
- A page with commands has no `ETag` and no `Last-Modified` header, and range requests are not available for it. Compression works.
  If the application sends only a part of a page although jetgate asked for all of it, the client receives status 502.
- Pages include each other up to 10 deep, with at most 500 parts for one request. A part has up to 8 MB. A page of more than
  1 MB is sent as it is.
- The conditions of a page and of all pages in it compare up to 16 MB together. Patterns compare up to 1 MB of that, counted anew
  for each part that an application sends. A pattern has up to 1,024 bytes.
  Of a condition beyond these limits, or with a wrong pattern, no part is sent, not even the one behind `else`. The log names the reason.
- A page cannot start programs: `exec` is refused.

## Redirects and cookies

An application may be unaware of the host name and path visitors use. By default, jetgate replaces the application server's address in
redirects with the site's address. An empty path counts as `/`. For example, if `/shop/` maps to `http://shop/`, a redirect to
`http://shop?lang=en#cart` becomes `/shop/?lang=en#cart`. Use `app-redirect` for other addresses and `app-cookie` to adjust cookies.

```jetgate
example.com {
  /shop/* {
    app http://10.0.0.5:8080/webshop/
    app-redirect http://shop.internal/webshop/ /shop/
    app-cookie path /webshop/ /shop/
    app-cookie domain shop.internal example.com
    app-cookie flags session secure http-only same-site lax
    app-cookie flags * secure
  }
}
```

| Line | Effect |
| --- | --- |
| `app-cookie path /webshop/ /shop/` | Replaces the beginning of `Path`. `/webshop` and `/webshop/cart` match, `/webshops` does not |
| `app-cookie domain shop.internal example.com` | Replaces `Domain`. The new text `""` removes it, and the cookie is only valid for the host name of the request |
| `app-cookie flags session secure http-only same-site lax` | Adds `Secure`, `HttpOnly` and `SameSite` to the cookie `session`. A minus removes a flag, for example `-secure`. `*` selects all cookies |

- Path, domain and flags are independent of each other. For each of them, the first matching line applies, so a line for one cookie stands
  above the line for all of them.
- `~` before the first text makes it a pattern, and `~*` a pattern that ignores case: `app-cookie path ~ ^/v[0-9]+(/.*) {1}`. The new text
  then replaces the whole value. This also works in `app-redirect`.
- The lines of a path block replace those of the site. `app-cookie off` disables them.
- A redirect stays on the site unless the configuration names another host. If an application redirects to `http://10.0.0.5:8080//example.net/`,
  the browser receives `/.//example.net/`, which is the same path on the same host. Without `/.`, it would open `example.net`. The same
  applies to `redirect /{query.to}`. An address that the configuration itself begins with `//`, such as `redirect //cdn.example.com/x`,
  leads to the other host.

## Applications behind HTTPS

An address with `https://` is reached over TLS 1.2 or 1.3:

```jetgate
example.com {
  app https://10.0.0.5:8443
  app-certificate checked as shop.internal
}
```

`app-certificate` defines which certificate the application must present:

| Line | Accepted certificates |
| --- | --- |
| `app-certificate checked` | Valid certificates of the authorities that browsers trust. This is the default |
| `app-certificate /etc/ssl/own-ca.pem` | Valid certificates of the authorities in this file |
| `app-certificate /etc/ssl/own-ca.pem revoked /etc/ssl/revoked.pem` | The same, except those on the [list of revoked certificates](certificates.md#client-certificates) |
| `app-certificate any` | All, including self-signed and expired ones: the connection is encrypted, but the identity of the application is not verified |

If the application wants to know who connects (mutual TLS), jetgate presents a certificate of its own:

```jetgate
example.com {
  app https://10.0.0.5:8443
  app-client-certificate /etc/ssl/jetgate.pem /etc/ssl/jetgate.key
}
```

The first file contains the certificate followed by the intermediate certificates. The second contains the private key. If a single
file contains both, specify just that file. When you replace either file, jetgate uses the new contents within one minute without a
reload. The same applies to `app-certificate` files.

- **Name:** the certificate must be issued for the host in the `app` line, or for the name of the group. If it is issued for another name,
  add that name with `as`. jetgate also sends the name to the application (SNI). An IP address is not sent, and the certificate must
  contain the address.
- **Health checks:** a group that receives requests only over HTTPS is checked over HTTPS.
- **Errors:** if the TLS connection fails, the next server in the group receives the request. If no server is left, the client receives the
  status 502, and the log states the reason.
- **Quantum computers:** the connection uses the same [key exchange](certificates.md#quantum-safe-encryption) as the ones to browsers, if the
  application supports it.
- **Protocol:** HTTP/1.1. With `h2://` in place of `https://` it is [HTTP/2](#applications-over-http2).

## Applications over HTTP/2

jetgate connects to most applications over HTTP/1.1, the fastest option for an application on the same machine. Use HTTP/2 if the
application requires it or if you want to send many requests over a few connections. Prefix the address with `h2c://` for a cleartext
connection or `h2://` for HTTP/2 over TLS.

```jetgate
example.com {
  app h2c://10.0.0.5:8080
}
```

- **Everything else stays the same:** the cache, compression, health checks, retries, limits, includes and the firewall work as with
  HTTP/1.1. All addresses of a group are reached in the same way.
- **Connections:** requests share a connection, up to the number that the application allows at the same time. If the application closes it
  before it has seen a request, the request is sent again.
  A connection without requests closes after 60 seconds.
- **WebSocket:** these connections go to the same address over HTTP/1.1.
- **Early Hints:** a 103 response of the application is forwarded to the browser.

A visitor cannot switch to HTTP/2 with the application itself: jetgate removes `Upgrade: h2c` from every request, whatever the protocol
of the application. Otherwise the requests that follow would pass by the login and the firewall.

## Source address and PROXY protocol

On a machine with several addresses, the operating system chooses the address from which connections to an application originate.
`app-from` sets it, for example because a firewall between the machines admits only this address:

```jetgate
example.com {
  app 10.0.0.5:8080
  app-from 10.0.0.9
}
```

The address must belong to this machine. It can also come from a value: with `app-from {server.address}`, jetgate uses the address that the
client has reached. If the value is not an address, the operating system chooses.

An application usually learns the address of the client from `X-Forwarded-For`. If it expects the PROXY protocol instead, as other proxies
often do, `app-proxy` provides it:

```jetgate
example.com {
  app 10.0.0.5:8080
  app-proxy v2
}
```

`v1` is the older version in plain text. Configure the application for the same version, and let it accept this information only from the
address of jetgate.

- **Connections:** the information applies to a whole connection. Each HTTP request therefore uses a connection of its own, which takes more
  time than a header field. The gRPC calls of a client share one connection.
- **HTTPS:** the information precedes the TLS handshake, as other servers expect it.
- **Health checks:** they state that no client is behind the connection (`PROXY UNKNOWN` or `LOCAL`).
- **PHP:** scripts receive the address of the client as `REMOTE_ADDR` and do not need this line.

If a load balancer in front sends the PROXY protocol to jetgate, see [Client addresses behind a load balancer or
CDN](behind.md#proxy-protocol).

## Windows authentication

NTLM, and often Negotiate, sign in a connection and not a single request. jetgate recognizes applications that work this way, such as IIS,
without a line in the configuration, and reserves one connection to the application for each client connection that signs in. No other
client receives it, it ends together with the connection of the client, and the cache stores no response that comes over it.

If a proxy or a load balancer stands in front of jetgate, it also has to reserve a connection for each client. If it sends the requests of
several clients over one connection, those with the same IP address, such as the computers of one office, can count as the user who signed in.

The sign-in requires HTTP/1.1. A browser that asks over HTTP/2 is told to repeat the request over HTTP/1.1. Over HTTP/3 the sign-in is not
possible, so such a site needs the line `http3 off`.

## gRPC

An application with `grpc://` receives gRPC calls over HTTP/2, one with `grpcs://` over HTTP/2 and TLS. Calls and web pages can share a host
name:

```jetgate
group cart {
  10.0.0.5:50051
  10.0.0.6:50051
  check grpc shop.Cart every 2s
}

shop.example.com {
  app 127.0.0.1:3000
  /shop.Cart/* app grpc://cart
}
```

All four kinds of calls are supported: single messages, streams from the client, streams from the server, and streams in both directions.
Each message is forwarded as soon as it arrives. Clients connect over HTTP/2 or HTTP/3, and a client with HTTP/1.1 receives status 505.
[Web pages](#calls-from-web-pages) can use every protocol.

| Subject | Behaviour |
| --- | --- |
| Load balancing | Each call is distributed separately, also when a client sends all its calls over one connection. The [methods](#load-balancing-methods), [limits and the queue](#connection-limits-and-request-queue) of the group apply. |
| Connections | Up to 100 concurrent calls share a connection to the application server. jetgate closes it after 60 seconds without a call. With `app-proxy v1` or `app-proxy v2`, only calls from the same client can share it and the idle time is 5 seconds. |
| Retries | If a server cannot be reached or rejects the call before it processes it, the next server of the group receives the call, provided that the request is not larger than 64 KB. |
| Deadlines | The deadline of the client applies. `timeout answer` applies only if it is in the configuration. |
| Quiet streams | A stream may remain without messages for hours. jetgate verifies in the background that both sides are still reachable: after 20 seconds of silence it asks the application, which has 10 seconds to reply. |
| Size | `upload 10MB` limits the size of all messages that a call sends. Without this line there is no limit. |
| Errors | The client receives a gRPC status that its library understands: 14 (`UNAVAILABLE`), 4 (`DEADLINE_EXCEEDED`), 8 (`RESOURCE_EXHAUSTED`) or 13 (`INTERNAL`). The access log contains 502, 504 or 413. |
| Firewall | The rules inspect the address and the header fields. The messages are binary and are not inspected. |
| Trailers | Those of the application reach the client. gRPC defines none for requests, so fields that a client sends after the body are not passed on. |

- **Health checks:** `check grpc shop.Cart` calls the standard service `grpc.health.v1.Health` and asks for the service `shop.Cart`. Without a
  name it asks for the server as a whole. If the application does not implement the health service, add `status 12`: the server then counts
  as healthy as long as it answers calls.
- **Not supported:** a path for calls does not store, copy or buffer responses, so `cache`, `copy` and `buffer` are rejected there.

### Calls from web pages

A browser does not let a page send gRPC calls. Libraries such as `grpc-web` and Connect therefore use gRPC-Web: the same messages in an ordinary
`POST` request. An address with `grpc://` accepts these calls too. jetgate translates them, so the application receives ordinary gRPC calls and
needs neither an extension nor another proxy beside it. No line has to be added to the configuration.

- **Forms:** the binary form (`application/grpc-web`) and the text form (`application/grpc-web-text`), over HTTP/1.1, HTTP/2 and HTTP/3.
  A page can send one form and receive the other: the header `Accept` decides.
- **Kinds of calls:** single messages and streams from the server, where the page receives each message at once. gRPC-Web has no streams from
  the client.
- **Requests:** the application receives a request when it is complete. One that cannot be decoded is refused with status 400. `upload` limits
  the size, to 100 MB if the line is absent.
- **Another host name:** a page may call its own host name without further lines. For the pages of another one, the browser asks for
  permission first (CORS):

```jetgate
calls.example.com {
  app grpc://10.0.0.5:50051
  header Access-Control-Allow-Origin https://shop.example.com
  header Access-Control-Expose-Headers "grpc-status, grpc-message"

  if {method} is OPTIONS {
    header Access-Control-Allow-Headers "content-type, grpc-timeout, x-grpc-web, x-user-agent"
    header Access-Control-Max-Age 7200
    respond 204
  }
}
```

## Pages from memcached

An application can store completed pages in memcached. jetgate serves them directly and forwards requests to the application only when
memcached cannot supply the page.

```jetgate
shop.example {
    /product/* {
        memcached 127.0.0.1:11211 page:{uri}
        default-type text/html
        errors 404 502 504 as page @shop
    }
    @shop app 127.0.0.1:3000
}
```

For `/product/12`, jetgate asks memcached for the key `page:/product/12`. If memcached has no such page or does not answer, the line `errors` leads the request to the application.

The key is a string that can include variables. It defaults to `{uri}`. jetgate encodes spaces, control characters and `%` as `%XX`.
For example, `/a%20b` becomes `/a%2520b` with `{uri}` and `/a%20b` with `{path}`. memcached limits keys to 250 bytes. jetgate returns
404 for longer keys.

As with a file, jetgate determines the content type from the path extension. Use `default-type` for pages with no matching extension.

An application may store pages compressed with gzip and mark them with a bit in their flags. With `gzip 2` at the end of the line, every page that has the bit 2 is sent with `content-encoding: gzip`.

Only `GET` and `HEAD` are answered from memcached. Other methods get 405. A page may have up to 1 GB. Groups, time limits, the cache and the firewall work as for any other application.

## Directive reference

For a site or a path:

| Line | Description | Default |
| --- | --- | --- |
| `app 127.0.0.1:3000` | The application server: an address, a group or a Unix socket such as `unix:/run/app.sock`. With `h2c://` or `h2://` in front, it is reached [over HTTP/2](#applications-over-http2). With `grpc://`, it receives [gRPC calls](#grpc). | |
| `timeout connect 5s` | Maximum time to establish a connection. | `5s` |
| `timeout answer 5m` | Maximum time without data from the application server before the client receives [an error](errors.md). | `60s` |
| `timeout websocket 1h` | Maximum time without data in both directions on a WebSocket connection. Each piece of a message counts as data, even while the rules wait for the rest. | the longer of `timeout answer` and `5m` |
| `timeout half-closed 5s` | Maximum time without data once the client or the application server has closed its side of a WebSocket connection. The connection then ends. | `10s` |
| `timeout app-send 2m` | Maximum time for which the application server accepts no data of a request. | `60s` |
| `timeout head 5s` | Maximum time for the headers of a request to arrive. For a site, not for a path. | `15s` |
| `timeout body 2m` | Time after which a [slow upload](#slow-clients) ends. | `60s` |
| `timeout idle 30s` | Maximum time for which a client keeps a connection open without a request. For a site, not for a path. | `60s` |
| `timeout send 2m` | Time after which a response ends that [the client does not accept](#slow-clients). | `60s` |
| `retry failure timeout 502 503` | Conditions for a retry with the next server of the group. `off` disables retries. A server without a page (`404`) stays in use. With `429` and from `500` on, its answer counts as a failure. | `failure timeout` |
| `retry failure tries 2 within 10s` | `tries` limits the number of attempts, and `within` the time in which a further attempt can begin. | every server once |
| `retry failure timeout unsafe` | Also repeats requests that change data, such as `POST`. The application can then receive the same request twice. | not repeated |
| `buffer requests 100MB` | Requests up to this size are received completely before they are forwarded. Also `unlimited` and `off`. | `1MB` if the length is known, no limit for PHP |
| `buffer answers 1GB` | Amount of a response that is buffered for a slow client. Also `unlimited` and `off`. | `1MB` |
| `speed 1MB after 10MB` | Bytes per second for each response, and how much of it is sent at full speed first. Also `off`. | no limit |
| `temporary-files /var/tmp` | Folder for buffered data above 1 MB. This line stands above all sites. | `/var/tmp` |
| `app-finishes on` | The application server completes its work after the client has disconnected. | `off` |
| `early-hints off` | `off`: browsers learn [which files a page needs](order.md#predictive-loading) only from the page itself. | `on` |
| `app-header X-Real-IP {client}` | An additional request header, besides [the standard ones](behind.md#what-the-application-learns). | |
| `app-underscore on` | Forward headers whose names contain `_`, subject to the restrictions below. | `off` |
| `app-certificate /etc/ssl/own-ca.pem` | The certificates that an application with `https://` may present: `checked`, `any` or a file with the certificate of the authority. With `as NAME`, the name in the certificate. With `revoked FILE`, the list of revoked certificates. | `checked` |
| `app-client-certificate cert.pem key.pem` | The certificate that jetgate [presents to an application](#applications-behind-https) with `https://`, and its private key. `password FILE` after them opens a key that is protected by a password. Also `off`. | none |
| `app-from 10.0.0.9` | The address of this machine from which [connections to the application](#source-address-and-proxy-protocol) originate. Also `off`. | chosen by the operating system |
| `app-proxy v2` | Sends the address of the client in the [PROXY protocol](#source-address-and-proxy-protocol), version `v1` or `v2`. Also `off`. | `off` |
| `app-redirect http://localhost:3000/ /` | Replaces the beginning of the address in [redirects from the application server](#redirects-and-cookies). | its own address |
| `app-cookie path /webshop/ /shop/` | Changes path, domain or flags of the [cookies of the application server](#redirects-and-cookies). Also `off`. | |
| `hide X-Cache-Status` | A response header that is [not sent to clients](headers.md). | |
| `includes on` | Fills in [parts of other pages](#includes), `<!--#include virtual="/menu.html" -->`. `includes responses on` also in responses of the application. | `off` |
| `replace old new once` | Replaces text in responses. `off` disables the replacements of the site. | |

Request headers whose names contain characters other than letters, digits and hyphens are not forwarded. Many application servers treat
`X_Forwarded_For` and `X-Forwarded-For` as the same variable, so a client could forge its address. With `app-underscore on`, names containing
`_` are permitted, except for those that correspond to a header set by jetgate, and `{header.api-key}` also stands for a header named
`api_key`.

For a group:

| In its block | Description | Default |
| --- | --- | --- |
| `10.0.0.5:8080 weight 2` | The server receives twice as many requests as a server with `weight 1`. | `weight 1` |
| `10.0.0.5:8080 backup` | The server receives requests only when no other server is available. | |
| `10.0.0.5:8080 down` | The server receives no requests. For a temporary change, use `jetgate pause`. | |
| `10.0.0.5:8080 failures 3 pause 30s` | Number of consecutive failures after which the server is not used, and the duration. | `failures 1 pause 10s` |
| `10.0.0.5:8080 slow-start 30s` | Time in which a server that has returned reaches its full share of the requests. | its full share at once |
| `10.0.0.5:8080 limit 100` | Maximum number of [concurrent requests](#connection-limits-and-request-queue). | no limit |
| `queue 50 10s` | Number of requests that wait when all servers have reached their limit, and the maximum waiting time. | no request waits |
| `sticky shop-server 1h` | Name and lifetime of the cookie for [sticky sessions](#sticky-sessions). | no cookie; without a time, the cookie ends with the browser session |
| `pick least-busy` | [Load balancing method](#load-balancing-methods). Also `fastest`, `turns`, `random`, and `by` with a value. | `turns` |
| `keep 64 60s` | Number of idle connections that each worker keeps open, and for how long. More than that stay open for one second, so that many concurrent requests can use them again. Responses that arrive in small parts are acknowledged immediately, so that reusing a connection does not delay them. | `keep 64 60s` |
| `check /health every 2s` | Path and interval of the [health checks](#self-healing-load-balancing). `check grpc` asks a [gRPC application](#grpc). | only client requests detect failures |

## Migrating from nginx

jetgate reads `proxy_pass`, `upstream`, `proxy_next_upstream`, `proxy_ignore_client_abort`, `proxy_buffering`, `limit_rate`,
`limit_rate_after`, `sub_filter`, `ssi` and the related directives unchanged. Three differences apply:

- **Buffering:** nginx holds a response back until a buffer is full, so event streams require `proxy_buffering off`. jetgate forwards data
  as it arrives and buffers only for slow clients. The nginx sizes are kept: complete requests, and up to 1 GB of a response.
- **Rewriting:** `sub_filter` in nginx does not find text in a compressed response, so `Accept-Encoding` has to be removed in the
  configuration. jetgate requires no such line.
- **Includes:** the pages can stay as they are, with the names of the nginx variables in them. In such a configuration, `deny` and a login
  do not apply to included addresses, as in nginx. In the language of jetgate they do.

`sticky cookie` is translated to [`sticky`](#sticky-sessions). `sticky route` and `sticky learn` recognize a session by the cookie of the
application. jetgate uses its own cookie for both, which assigns the client with the first response.

`max_conns` and `queue` are translated to [`limit` and `queue`](#connection-limits-and-request-queue). The limit applies to all workers
together, also without `zone`. A request that finds no capacity receives status 503, where nginx sends 502. A `queue` without a time waits
for 60 seconds, as in nginx.

`least_time` is translated to `pick fastest`, and `slow_start` to `slow-start`. The response time counts up to the header of the response,
also with `last_byte`.

`proxy_redirect`, `proxy_cookie_domain`, `proxy_cookie_path` and `proxy_cookie_flags` are translated to
[`app-redirect` and `app-cookie`](#redirects-and-cookies). A path is compared in whole segments: `proxy_cookie_path /app /` does not change
the path `/apple`.

`underscores_in_headers on;` is translated to `app-underscore on`.

`proxy_ssl_verify`, `proxy_ssl_trusted_certificate`, `proxy_ssl_crl` and `proxy_ssl_name` are translated to
[`app-certificate`](#applications-behind-https),
`proxy_ssl_certificate`, `proxy_ssl_certificate_key` and `proxy_ssl_password_file` to `app-client-certificate`.
Without `proxy_ssl_verify on`, an application with `https://` may present any certificate, as in nginx.

`proxy_bind`, `fastcgi_bind` and `grpc_bind` are translated to [`app-from`](#source-address-and-proxy-protocol). A fixed port and
`transparent` are not supported, and `jetgate check` reports them.

`proxy_http_version 2` is translated to [`h2c://`](#applications-over-http2) in the `app` line, and to `h2://` for an application with
`https://`. The versions 1.0 and 1.1 need no line.

`grpc_pass` is translated to an `app` line with [`grpc://`](#grpc), and the related directives such as `grpc_set_header` and
`grpc_read_timeout` are supported. As in nginx, `client_max_body_size` limits a call to 1 MB unless the configuration sets another value.

`ntlm` is accepted and not needed: [Windows authentication](#windows-authentication) works without it.

`health_check` and `match` of NGINX Plus are supported, also with `type=grpc`. A health check evaluates the status code and not the body of
the response. `jetgate check` reports the lines that require more.

## Migrating from HAProxy

`jetgate check /etc/haproxy/haproxy.cfg` reads the file of HAProxy itself and names every line that needs attention, and
`jetgate convert /etc/haproxy/haproxy.cfg` translates it.

A frontend, backend or listener inherits the preceding `defaults` section unless `from` names another one.
The last `enabled` or `disabled` setting applies, including inherited settings. If a route names a disabled backend,
`check` and `convert` stop and identify the route. Choose an active backend or remove the route before switching.

Each backend sets its own WebSocket idle timeout with `timeout tunnel`. If the backend neither sets nor inherits it,
jetgate uses the longer of `timeout server` and five minutes. For example, a backend with `timeout server 15m` keeps
idle WebSocket connections open for 15 minutes even if the default backend sets `timeout tunnel 1h`.

| HAProxy | jetgate |
| --- | --- |
| `server a 10.0.0.5:8080 check inter 2s fall 3 rise 2` | `10.0.0.5:8080`, and for the group `check every 2s fails 3 passes 2` |
| `option httpchk GET /health` | the path after `check` |
| `http-check expect status 200` | `check /health status 200` |
| `balance leastconn`, `balance source` | `pick least-busy`, `pick by {client}` |
| `server a 10.0.0.5:8080 slowstart 30s` | `10.0.0.5:8080 slow-start 30s` |
| `server a 10.0.0.5:8080 maxconn 100` with `timeout queue 30s` | `10.0.0.5:8080 limit 100`, and for the group `queue 10000 30s` |
| `server a 10.0.0.5:8080 proto h2`, also with `ssl` | `app h2c://10.0.0.5:8080`, `app h2://10.0.0.5:8080`: [HTTP/2](#applications-over-http2) |
| the same in a backend whose name or lines contain `grpc`, or with port 50051 | `app grpc://10.0.0.5:50051`, `app grpcs://10.0.0.5:50051`, for [gRPC calls](#grpc) only. A note names the other choice |
| `server a 10.0.0.5:8443 ssl crt /etc/ssl/jetgate.pem` | `app https://10.0.0.5:8443` and `app-client-certificate /etc/ssl/jetgate.pem` |
| `source 10.0.0.9` in a backend or behind a server | `app-from 10.0.0.9` |
| `send-proxy-v2`, `send-proxy` | [`app-proxy v2`, `app-proxy v1`](#source-address-and-proxy-protocol) |
| `cookie SHOP insert indirect nocache` | `sticky SHOP` |
| `timeout connect 5s`, `timeout server 60s`, `timeout tunnel 1h` | `timeout connect 5s`, `timeout answer 60s`, `timeout websocket 1h` |
| `http-request set-header X-Shop 1` | `app-header X-Shop 1` |
| `http-response set-header X-Shop 1` | `header X-Shop 1` |
| `http-response add-header X-Shop 1`, `http-response del-header X-Shop` | `header +X-Shop 1`, `header -X-Shop` |
| `http-after-response set-header X-Shop 1` | `header X-Shop 1` |
| `http-response replace-header Set-Cookie (.*) "\1; Secure"` | `app-cookie flags * secure` |
| `tcp-request connection reject if { src 10.0.0.9 }` | `deny 10.0.0.9` |
| `stick-table type ip size 100k expire 30s store http_req_rate(10s)`, `http-request track-sc0 src`, `http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }` | `limit 10/s per client burst 99` |
| `userlist team`, `user alice password $6$...`, `http-request auth realm Team unless { http_auth(team) }` | `login "Team" { user alice $6$... }` |
| `stick-table type ip size 200k expire 30m`, `stick on src` | `pick by {client}` |
| `use-server a if { path_beg /reports }` | `if {path.raw} ~ ^/reports { app shop-a; }`, with a group `shop-a` that has the other servers as `backup` |
| `set server shop/a state maint` | `jetgate pause 10.0.0.5:8080` |
| `set server shop/a state ready` | `jetgate resume 10.0.0.5:8080` |
| `show stat` | `jetgate apps --json` and the [metrics](metrics.md) |
