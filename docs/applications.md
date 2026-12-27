# Your application behind jetgate

```jetgate
example.com {
  app 127.0.0.1:3000
}
```

This is enough for nearly every application. It gets the address and the name that the visitor used, WebSocket and uploads work, and its
answers are compressed. The rest of this page is for those that need something else.

## More than one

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

If one of them does not answer, the visitor gets the answer of the next one, and jetgate leaves the first alone for 10 seconds. A request
that changes something, such as a POST, is never sent twice, because it may have arrived. `backup` is for the one that only works when all
others are gone. With `pick`, the group says who gets the next request:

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

- Without it, they take turns. `pick random` is one of them by chance, and `pick by {client}` always the same one for the same visitor.
- `failures 3 pause 30s` leaves an application alone for 30 seconds after three requests in a row without an answer.

## Who is well

An application can take connections and still be of no use, for example without its database. Most have an address that says how they are:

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

jetgate asks each of them for `/health` every 2 seconds. After two bad answers in a row nobody is sent there any more, and after two good
ones it is back. If a request finds out first that nobody is there, this counts at once, and all workers know it.

- A good answer has a status from 200 to 399. You can say it more exactly: `check /health status 200 204`.
- `within 1s` is how long an answer may take, `fails 3 passes 1` how many it takes to change something, and `host shop.example.com` the
  name in the question.
- `check every 5s` without a path only opens a connection. This is for PHP-FPM, which does not speak HTTP, and for groups that only
  sites with `tcp://` and `tls://` use.
- When none of them is well, visitors still get to one. A bad answer may be better than none.

## No more than it can do

Many applications get slower with each request that they work on at the same time, until nobody gets an answer. You can say how many
each of them takes, and how many may wait:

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

- `limit 100` holds for all workers together. A WebSocket counts for as long as it is open.
- When both have 100 requests, 50 more wait for up to 10 seconds, and whoever came first is next. All others get 503 at once, and so does
  a request whose time is over. Without `queue`, nobody waits.
- Whoever closes the page makes room for the next one.
- A `backup` gets requests when all others are at their limit.

## A visitor stays with one of them

Some applications keep a basket or a half finished upload in their own memory. Each visitor then has to come back to the same one:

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

- Whoever is new goes where `pick` says, and gets a cookie named `shop-server` with the answer. It lasts for 1 hour, and then the visitor
  is new again. Without a time, it ends with the browser.
- The cookie holds a hash, and only your server has the key to it, so nobody can find out an address with it. The key is in
  `/var/lib/jetgate/sticky.key`, so visitors stay after a restart as well.
- The application does not get this cookie, and scripts in the page cannot read it.
- An application that is paused still answers its own visitors, and new ones go elsewhere.
- If one fails, or is no longer in the group, its visitors go to another one and get a new cookie.
- If one is at its `limit`, its visitors wait for it as long as `queue` allows, and then go to another one. Without `queue` they do that
  at once. They keep their cookie, so the next request goes to their own one again.
- An answer that others may get too comes without the cookie: one for the `cache`, or one with `cache-control: public`.
- Two groups behind one name need two names for their cookies.
- With `tcp://` nobody reads a cookie. Write `pick by {client}` there.

## A new version of your application

Run the new one next to the old one, with both in the group. Then say who gets the requests:

```sh
jetgate resume 10.0.0.6:8080 --wait 1m   # the new one, as soon as it is well
jetgate pause 10.0.0.5:8080 --wait 5m    # the old one finishes what it has begun
```

After the second line, nobody uses the old one any more, and you can stop it. Both end with 0 only if it worked, so a script can rely on
them.

- WebSocket and downloads count too. `--wait 5m` gives them five minutes, and after that says how many are left.
- It stays paused until you say `resume`, also when jetgate or the whole machine starts again.
- The last one that can answer is only paused with `--force`. A typing mistake does not take your site down.
- If no other application has the same port, the port is enough: `jetgate pause 8080`.

`jetgate apps` shows all of them:

```text
  Application    Group  State     Requests
  10.0.0.5:8080  shop   paused           3  for 12 seconds
  10.0.0.6:8080  shop   well            41
```

It ends with 1 when a group has nobody who can answer. `jetgate apps --json` is for scripts.

## When a visitor is slow

Most applications can only do a few things at a time: PHP one in each process, Puma one in each thread. A phone on a train should not take
such a place for a minute, so jetgate does the waiting.

- **A request** reaches your application once all of it is here, up to 1 MB. PHP gets every request as a whole.
- **An answer** is taken off its hands within a quarter of a second if the visitor cannot keep up, also up to 1 MB. A fast visitor gets
  everything straight from the application.

More than that can wait in a file. You say how much:

```jetgate
temporary-files /var/tmp

example.com {
  app 127.0.0.1:3000
  buffer requests 100MB
  buffer answers 1GB

  /live/* buffer off
}
```

- Nobody else can open these files, because they have no name. They are gone with the visitor, and with the server, however it ends.
- All slow visitors together take about 64 MB of memory for each worker at most, and the last tenth of the disk stays free. When there is
  no more room, the application waits for its visitors as it would without jetgate.
- If jetgate may not write into the folder, it says so when it starts, and `jetgate -t` does too, with the command that changes it.
- Live events (`text/event-stream`) always go on at once. Your application can say the same about any answer with the header
  `X-Accel-Buffering: no`.
- `buffer off` is for an application that wants to see an upload while it comes in.

## When a visitor leaves

People close pages that take too long. jetgate then ends its connection to your application at once, and most of them can stop their work
early: Node.js has `req.on("close")` for that, Go has the context of the request, and PHP ends the script as soon as it writes something.

Some work has to be finished all the same, such as an import that somebody has begun with a click:

```jetgate
example.com {
  app 127.0.0.1:3000

  /import app-finishes on
}
```

An answer that goes into [the cache](cache.md) is finished without that line, because the next visitor gets it.

Somebody who only says that nothing more will come has not left, and gets the answer as usual. Over HTTP/1.1 the two look the same, so
jetgate sends `100 Continue` after a second. Clients skip that, and whoever has left does not take it.

## Another text in its answers

Some applications write an address into their pages that nobody can reach from outside. Others have no place for the one script that you
need in every page:

```jetgate
example.com {
  app 127.0.0.1:3000
  replace http://localhost:3000 https://example.com in text/html text/css
  replace "</head>" "<script defer src=\"/extra.js\"></script></head>" once
}
```

- Without `in`, only pages change, which have the type `text/html`. `in *` stands for all types.
- Small and capital letters are the same when jetgate looks for the text.
- The new text can have values in it, such as `{client}`, and each visitor gets their own. The cache keeps the page as your application has
  sent it.
- It works in files too, and with compression: jetgate asks the application for the plain text, and compresses what comes out.
- A page in which something may change has no `ETag` and no `Last-Modified`, and nobody can ask for a part of it.

## All lines

| Line | What it does | Without it |
| --- | --- | --- |
| `app 127.0.0.1:3000` | Where the application is: an address, a group, `unix:/run/app.sock`. | |
| `timeout connect 5s` | How long it may take to reach it. | `5s` |
| `timeout answer 5m` | How long it may be silent before the visitor gets [an error](errors.md). | `60s` |
| `retry failure timeout 502 503` | When the next one of a group is asked. `off`: never. | `failure timeout` |
| `buffer requests 100MB` | It gets a request once all of it is here, up to this size. Also `unlimited` and `off`. | `1MB` if the length is known, and all for PHP |
| `buffer answers 1GB` | So much of an answer waits here for a slow visitor. Also `unlimited` and `off`. | `1MB` |
| `temporary-files /var/tmp` | The folder for what is more than 1 MB of these. It stands above all sites. | `/var/tmp` |
| `app-finishes on` | It finishes its work when the visitor has left. | `off` |
| `early-hints off` | Browsers hear [what a page needs](order.md#before-the-page) only from the page itself. | `on` |
| `app-header X-Real-IP {client}` | A header that it gets, more than [the usual ones](behind.md#what-the-application-learns). | |
| `app-redirect http://localhost:3000/ /` | Another start for the redirects that it sends. | its own address |
| `hide X-Cache-Status` | A header of its answers that [stays inside](headers.md). | |
| `replace old new once` | Another text in its answers. `off` ends those of the site. | |

In a group:

| In its block | What it does | Without it |
| --- | --- | --- |
| `10.0.0.5:8080 weight 2` | It gets twice as many requests as one with `weight 1`. | `weight 1` |
| `10.0.0.5:8080 backup` | It only gets requests when no other one can answer. | |
| `10.0.0.5:8080 down` | It gets none. For a while, `jetgate pause` is easier. | |
| `10.0.0.5:8080 failures 3 pause 30s` | How many failures in a row it takes, and how long it is left alone then. | `failures 1 pause 10s` |
| `10.0.0.5:8080 limit 100` | [So many requests at a time](#no-more-than-it-can-do) at most. | any number |
| `queue 50 10s` | So many requests wait while all are at their limit, and for how long. | nobody waits |
| `sticky shop-server 1h` | A visitor stays with the one that answered first. The cookie has this name, and lasts so long. | no cookie; without a time it ends with the browser |
| `pick least-busy` | Who gets the next request: also `turns`, `random`, and `by` with a value. | `turns` |
| `keep 64 60s` | So many connections stay open for each worker, for so long. | `keep 64 60s` |
| `check /health every 2s` | How jetgate finds out [who is well](#who-is-well). | requests find out |

## Coming from nginx

jetgate reads `proxy_pass`, `upstream`, `proxy_next_upstream`, `proxy_ignore_client_abort`, `proxy_buffering`, `sub_filter` and what belongs
to them as they are. Two things are better here:

- nginx holds an answer back until a buffer is full, so whoever sends live events has to find `proxy_buffering off`. jetgate passes on what
  comes at once, and only collects something when a visitor is slow. The sizes stay those of nginx: whole requests, and up to 1 GB of an
  answer.
- nginx finds nothing in an answer that is compressed, and you have to take `Accept-Encoding` away yourself.

`max_conns` and `queue` become [`limit` and `queue`](#no-more-than-it-can-do). The number holds for all workers together here, also without
`zone`, and a request that finds no room gets 503 and not 502. A `queue` without a time waits for a minute, as in nginx.

`health_check` and `match` of NGINX Plus work too. A check looks at the status and not at the text, and `jetgate check` names the lines
that say more.

## Coming from HAProxy

| HAProxy | jetgate |
| --- | --- |
| `server a 10.0.0.5:8080 check inter 2s fall 3 rise 2` | `10.0.0.5:8080`, and for the group `check every 2s fails 3 passes 2` |
| `option httpchk GET /health` | the path behind `check` |
| `http-check expect status 200` | `check /health status 200` |
| `balance leastconn`, `balance source` | `pick least-busy`, `pick by {client}` |
| `set server shop/a state maint` | `jetgate pause 10.0.0.5:8080` |
| `set server shop/a state ready` | `jetgate resume 10.0.0.5:8080` |
| `show stat` | `jetgate apps --json`, and [the numbers](metrics.md) |
