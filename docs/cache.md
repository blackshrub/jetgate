# The cache in jetgate

One line, and your application answers once for all who want the same. Over HTTP/1.1, HTTP/2 and HTTP/3, with nothing else to install:

```jetgate
example.com {
  files /var/www/example
  /api/* {
    app 127.0.0.1:3000
    cache 10m
    cache-private {cookie.session}
    header X-Cache {cache}
  }
}
```

## What it does without being asked

- **A thousand visitors, one request.** When many want a page that is not there yet, one request goes to the application. The others get
  the page while it still comes in, not after its last byte.
- **Nobody waits for a renewal.** When a page is old, visitors get the one that is there, and jetgate fetches the new one behind it. If the
  application sent an `ETag` or a `Last-Modified`, jetgate only asks whether the page has changed.
- **Your site stays up when your application does not.** If the application is down or takes too long, the last good page stands in.
- **Ranges and conditions are answered from the whole page.** The first visitor may ask for a part of a video. The application sends
  all of it once, and everybody gets the part they want. What must not be shared is asked for exactly as the visitor asked.
- **Nobody can poison a page.** Headers that make an application write another page than the address says, such as `X-Original-URL`,
  `X-Rewrite-Url` or `Forwarded`, do not reach it when the answer is meant for everybody. The OWASP rules judge a request before the
  cache is asked, and an answer before it is kept.

## How long a page is kept

The first of these that is there counts, as in nginx:

1. `X-Accel-Expires` from the application
2. `Cache-Control: s-maxage`, then `max-age`
3. `Expires`
4. the line `cache`: `cache 10m` for 200, 301 and 302, `cache 200 10m 404 1m any 10s` to say it for each status

`stale-while-revalidate` and `stale-if-error` add to what `cache-stale` allows. `must-revalidate` forbids old pages, whatever the line says.

## What is never kept

- An answer with `Set-Cookie`, `Cache-Control: private`, `no-store` or `no-cache`, or `Vary: *`.
- The answer to a request with `Authorization`, unless the application says `public`, `s-maxage` or `must-revalidate`.
- An answer to anything but `GET` and `HEAD`, a part of a page, and an answer that broke off.

An application with `Vary` gets a copy for each kind of visitor. `Vary: Accept-Encoding` does not make a copy for each spelling.

**An application that knows its visitors by a cookie and says nothing about it needs one more line.** `cache-private {cookie.session}`
gives those who have this cookie answers of their own, and never shows them to anybody else. In nginx this takes `proxy_cache_bypass` and
`proxy_no_cache` together, and with only one of them the page of one visitor can go to all others.

## Taking pages out before their time

A page has changed, and nobody should see the old one any more. On the server:

```sh
jetgate purge https://example.com/news/today
jetgate purge 'https://example.com/news/*'
```

A star at the end stands for all that begin so, and `jetgate purge '*'` empties the cache. The next visitor gets the new page, whichever
worker answers.

An application can say it with a request. One line allows that:

```jetgate
example.com {
  app 127.0.0.1:3000
  cache 10m
  cache-purge
}
```

```sh
curl -X PURGE https://example.com/news/today
curl -X PURGE 'https://example.com/news/*'
```

The answer says how many pages were taken out. Only this machine may ask, over HTTP as well as HTTPS. `cache-purge from 10.0.0.0/8` lets
others do it, and everybody else gets a 403. **If a proxy, a tunnel or a load balancer runs on the same machine, say so with
[`trust` or `proxy`](behind.md).** Without that line, its visitors look like this machine and can empty your cache.

An application that knows only the keys of its pages gets an address of its own for them:

```jetgate
example.com {
  app 127.0.0.1:3000
  cache 10m
  cache-key {host}{uri}
  /purge {
    allow 127.0.0.0/8 10.0.0.0/8
    purge default {header.x-purge-key} or 404
  }
}
```

`curl -H 'X-Purge-Key: example.com/news/*' https://example.com/purge` takes out the news. `default` is the usual store, and `or 404` is the
answer if there was nothing to take out.

## All lines

| Line | What it does | Without it |
| --- | --- | --- |
| `cache 10m` | Keeps answers this long if they do not say it themselves. | nothing is kept |
| `cache off` | Switches it off again for a part of the site. | |
| `cache-private {cookie.session}` | Visitors with one of these get answers of their own that nobody else sees. | |
| `cache-key {host}{uri}` | What makes two requests the same. | scheme, host, path, query and application |
| `cache-stale failure timeout updating 500` | When an old page is good enough. `off`: never. | `updating failure timeout` |
| `cache-together 5s` | So long, others wait for the one who fetches the page. | `5s` |
| `cache-ignore Set-Cookie` | Headers of the application that the cache does not listen to. The cookie itself is never kept. | |
| `cache-uses 2` | Keeps a page only once it was asked for so often. | `1` |
| `cache-skip {query.fresh}` | Asks the application, and keeps its answer for all. | |
| `cache-leave-out {cookie.session}` | Does not keep the answer. What is there is still sent. | |
| `cache-purge from private` | Who may take pages out with the method `PURGE`. | `PURGE` goes to the application |
| `cache-purge if {header.x-gone}` | Takes the page out if one of these is there, whatever the method. The answer is an empty 204. | |
| `purge default {header.x-key}` | In a block: takes out the page with this key. | |
| `cache-store pictures 1GB idle 7d` | Above the sites: a store of its own, for `cache 7d in pictures`. | one of 256 MB for all sites |

A value counts as there when it is neither empty nor `0`.

## What happened to a request

`{cache}` says it, in a header as above or in the log:

| Value | Meaning |
| --- | --- |
| `HIT` | From the cache. |
| `MISS` | From the application, and kept if it may be. |
| `EXPIRED` | The old page was too old. This one is new. |
| `REVALIDATED` | The application said that the old page is still right. |
| `STALE` | An old page: a new one is fetched behind it, or the application has failed. |
| `UPDATING` | An old page, because somebody else is fetching the new one. |
| `BYPASS` | `cache-private` or `cache-skip` sent this request to the application. |
| empty | The cache has nothing to do with this request. |

## Coming from nginx

jetgate reads `proxy_cache_path`, `proxy_cache`, `proxy_cache_valid`, `proxy_cache_key`, `proxy_cache_bypass`, `proxy_no_cache`,
`proxy_cache_use_stale`, `proxy_cache_lock`, `proxy_cache_min_uses`, `proxy_cache_purge` and `proxy_ignore_headers`, and their `fastcgi_`
relatives, as they are. `proxy_cache_purge` is read in the three ways in which people write it: with `PURGE from`, with a zone and a key,
and with a variable, as in NGINX Plus. Three things are different:

- Pages are kept in memory only, at most 256 MB for each `proxy_cache_path`. After a restart the cache is empty.
- What nginx does only with a line, jetgate always does: one request at a time for a page, renewal in the background, and `If-Modified-Since`
  to the application.
- Answers from the cache have an `Age` header, as RFC 9111 wants.

`jetgate check` names every line that has no effect here.
