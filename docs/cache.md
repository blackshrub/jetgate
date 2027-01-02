# Self-Refreshing Cache

Use the cache to reduce the load on your application and keep pages available during an outage. jetgate stores application responses
in memory and, if you specify a folder, on disk. Clients requesting the same content share the stored response. When a page expires,
jetgate can serve it immediately while fetching a fresh copy. The cache works over HTTP/1.1, HTTP/2 and HTTP/3 without additional
software.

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

## Default functions

Add `cache` to enable these features.

- **Request coalescing:** if several clients request a page that is not in the cache, jetgate sends one request to the application server.
  Other clients start receiving the response as soon as it arrives.
- **Background updates:** when a stored response has expired, clients receive the stored response while jetgate fetches a new one. If the
  application server sent an `ETag` or a `Last-Modified` header, jetgate only asks whether the content has changed.
- **Stale content:** if the application server cannot be reached or exceeds its time limit, clients receive the last valid response.
- **Range and conditional requests** are answered from the complete stored response. If the first client requests a part of a video, the
  application server sends the whole video once, and each client receives the requested part. Requests for content that must not be shared
  are forwarded exactly as the client sent them.
- **Forced reloads stay harmless:** a client that sends `Cache-Control: no-cache`, for example with Ctrl+F5, still receives the stored
  response. So nobody can push requests past the cache to the application. `cache-skip` permits it where you need it.
- **Robots do not empty the cache:** pages that were requested only once fill about a tenth of a full store at most. If a robot reads every
  page of a shop once, the pages that customers return to remain.
- **Waiting for the same page.** If the first request fails, one of the waiting requests tries again for the others.
  If two attempts fail, the remaining requests go to the application without waiting for a third attempt.
- **Protection against cache poisoning:** headers that cause an application to return a page other than the one in the address, such as
  `X-Original-URL`, `X-Forwarded-Prefix` or `Forwarded`, are not forwarded if the response is intended for all clients. The firewall checks
  a request before the cache is consulted, and with `rules responses on` a response before it is stored.

Workers keep response headers ready for pages they serve frequently. Each worker reserves space for the headers and references
to [compressed versions](compression.md) of a page only when it needs them. For example, clients that request the original
response can use the cache without reserving space for the gzip, Brotli and Zstandard versions on every worker.
When the cache has a compressed version the client accepts, `HEAD` reports the encoding that `GET` would deliver.
For example, if only gzip is stored and the client accepts gzip and Zstandard, both requests select gzip.

## Time to live

A hit on any worker resets the `idle` timer for that response. For example, with `cache-store pictures 1GB idle 1m`,
an image requested every 40 seconds stays in use even when different workers answer.
When the cache needs space, it skips pages that are still being sent. Skipping a page leaves its last request time unchanged.
The response still expires at its original freshness limit.

To determine how long a response stays fresh, jetgate uses the first available setting in this list.

1. `X-Accel-Expires` from the application server
2. `Cache-Control: s-maxage`, then `max-age`
3. `Expires`
4. the `cache` line: `cache 10m` applies to status 200, 301 and 302, and `cache 200 10m 404 1m any 10s` sets the time for each status

`X-Accel-Expires: 600` means 600 seconds from now. With an `@`, the value is a moment in seconds since 1970, as in `@1798761600`.

For `s-maxage`, `max-age` and `Expires`, jetgate accounts for the age of a response when it arrives. For example, a response with
`max-age=60` and `Age: 20` that takes 900 milliseconds to arrive stays fresh for at most 39.1 more seconds. The `Age` header reports
whole seconds. jetgate keeps fractions of a second when it saves a page to disk or sends it to another server.

`stale-while-revalidate` and `stale-if-error` extend what `cache-stale` permits. With `must-revalidate`, `proxy-revalidate` or `s-maxage`,
jetgate must validate an expired response with the application server before using it again.

## Responses that are not stored

- Responses with `Set-Cookie`, with `Cache-Control: private`, `no-store` or `no-cache`, or with `Vary: *`. An `X-Accel-Expires` header
  from the application server takes precedence over `Cache-Control`.
- Responses to requests with `Authorization`, unless the application server sends `public`, `s-maxage` or `must-revalidate`. The same applies
  if jetgate sets this header with a value from the request, as in `app-header Authorization "Bearer {cookie.token}"`.
- Responses to clients whose name jetgate has told the application server, even with `public`, unless the key contains this name. The name can
  come from a [password](access.md#names-and-passwords), an [external authentication service](access.md#external-authentication), or a
  [client certificate](certificates.md#client-certificates). `jetgate check` reports each block to which this applies.
- Responses to methods other than `GET` and `HEAD`, partial responses, and responses that were interrupted.
- Responses for which the store has no room, because clients are still receiving the pages in it. Each client then receives its own response
  from the application server.

## Which requests share a response

Requests with the same key receive the same stored response. The key contains the scheme, the host, the path, the query and the application,
or what `cache-key` names in their place. jetgate adds what the configuration itself decides about a request, also to a key of your own:

- **Headers and other lines for the application**, if they depend on a condition, on a `map` or on `set`:

  ```jetgate
  example.com {
    app 127.0.0.1:3000
    cache 10m
    if {cookie.role} is admin {
      app-header X-Role admin
    }
  }
  ```

  Administrators and all others receive separate responses. No further line is needed.
- **The way to the response.** A page for an error, a page that the application selects with `X-Accel-Redirect`, and a path that a condition
  selects are stored separately. A client who receives the login page for `/report` with status 401 never receives the report from the cache.
- **The port**, if sites with the same name on different ports use the same application or the same key.

Values that come from the client, such as `{client}`, `{cookie.theme}` or `{header.x-device}`, are not part of the key, because most of them
do not change the page. If the application responds differently to such a value, there are two ways to separate the responses:

- The application sends `Vary` with the name of the header. The cache then stores one copy for each value of the header that the application
  has received, also if jetgate has set it. Different spellings of `Accept-Encoding` do not create additional copies.
  For example, `gzip, br` and `BR, gzip, gzip` share a copy. The cache can compare lists of up to eight entries
  without allocating a separate array for the list. Longer lists work the same way.
- The key contains the value: `cache-key {host}{uri}{cookie.theme}`. jetgate notes how long each value is, so the page `/` for the theme
  `login` is never delivered as `/login`.

If the application could read a cookie or a query parameter of `cache-key`, `cache-private`, `cache-skip`, `cache-leave-out` or a condition
differently from jetgate, jetgate does not store the response for others:

- **Different values or similar names:** the request bypasses the cache if the name occurs twice with different values, or if a similar name
  occurs that some applications treat as the same. PHP, for example, reads the cookie `user.id` as `user_id`.
- **Empty values:** a client with an empty value, as in `Cookie: user_id=`, receives the stored response for clients without this value. Its
  own response is not stored. If the key contains the cookie or the parameter, jetgate stores a separate copy instead.

When `Vary` names `Accept-Encoding` or `Accept-Language`, a space or a tab before a weight such as `q=0.8` selects the same response.
For each key, the memory cache and the disk index each hold up to 64 responses that differ by `Vary`. At that limit,
the memory cache replaces the least recently used response. The disk index replaces the earliest one stored.

## Personalized content

**If your application uses a cookie to identify users without indicating this in its response headers, you must set
`cache-private {cookie.session}`.** A response for a client with this cookie is never shared with other clients. A trailing `*`
matches any suffix.
For example, `{cookie.wordpress_logged_in_*}` matches the WordPress login cookie, whose name ends differently on each site.

A cookie that others can guess does not protect a stored page. With `cache-key {host}{uri}{cookie.user_id}`, everybody who sends the number of
a user receives the stored page of this user. Use `cache-private` for such pages.

## Cache purge

To remove cached responses before they expire, run the purge command on the server.

```sh
jetgate purge https://example.com/news/today
jetgate purge 'https://example.com/news/*'
```

A trailing asterisk selects all addresses starting with the given text. `jetgate purge '*'` empties the cache. A purge removes all
[separate responses](#which-requests-share-a-response) of an address together. It affects every worker and, in an
[Act-as-One Cluster](cluster.md), every server. The next client receives a fresh response.

If the disk of the cache cannot record a purge within ten seconds, the command fails, and a `PURGE` request receives the status 500. Repeat it
in this case.

To let an application purge the cache with an HTTP request, add the following line.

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

The response tells you how many pages jetgate removed. By default, jetgate accepts purge requests over HTTP and HTTPS only from the
same machine. Use `cache-purge from 10.0.0.0/8` to allow other addresses. All other requests receive status 403.

**If a proxy, a tunnel or a load balancer runs on the same machine, declare it with [`trust` or `proxy`](behind.md).** Otherwise requests
from its clients appear to come from the same machine, and these clients can purge the cache.

For an application that knows only the cache keys of its pages, configure a separate address:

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

`curl -H 'X-Purge-Key: example.com/news/*' https://example.com/purge` removes all pages below `/news/`. `default` is the name of the
standard store, and `or 404` sets the status of the response if no page was found.

## Cache on disk

To cache more than fits in memory, specify a folder and a size limit for the disk cache.

```jetgate
cache-store pictures 1GB disk /var/cache/jetgate/pictures 200GB

example.com {
  app 127.0.0.1:3000
  cache 7d in pictures
}
```

jetgate serves pages from memory while they fit. When a page leaves memory, jetgate reads it from disk on the next request without
contacting the application. After a crash, power failure or restart, jetgate recovers the pages that fit within the disk limit.

- **Removed pages stay removed.** jetgate confirms a purge only after recording it on disk. The page stays out of the cache even if
  the server crashes immediately
  afterward.
- **Damaged files:** each page has a checksum. If the checksum fails when jetgate reads the page from disk, it fetches the page again.
- **A full disk or a missing folder** does not stop the site. The pages remain in memory, jetgate reports the reason and
  tries again every 60 seconds, without a reload.
- **A slow disk** does not slow the site down. If a page does not arrive from the disk within two seconds, jetgate asks the application. If more
  than 4,096 pages wait to be written, further pages stay in memory only.
- jetgate removes the oldest files first when a new write needs space or the cache exceeds the disk limit at startup.
  The limit includes the index in each file. A page that would not fit even in an empty disk cache stays in memory only.
- Pages with a remaining time to live of less than ten seconds are kept in memory only.
- Each page on the disk uses about 250 bytes of memory, more if its address is long. This memory is part of the first size in the line.
- Use a separate folder for each `cache-store` on each server. jetgate creates the folder for the account that runs its workers.
- Removing `disk` from the line retires the pages in that folder. If you add it back on a later reload, the removal
  applies to the old pages, even if the disk was unavailable when you removed it. If jetgate could not write to the
  folder, delete the old files before restarting the server. You can also delete the unused folder to reclaim space.

The metrics `jetgate_cache_disk_bytes`, `jetgate_cache_disk_pages` and `jetgate_cache_disk_hits_total` show the use of the disk.
A purge writes a record to disk. If jetgate removes a file to make room for that record, the page count drops by all the
pages lost with the file. The count at startup also reflects removals that arrived while the cache was opening.

## Large files

Videos, installers and archives can exceed the memory available to the cache. Large-File Cache splits them into parts.

```jetgate
example.com {
  app 127.0.0.1:3000
  cache 7d
  cache-parts on
}
```

For a file larger than 1 MB, jetgate reads the first part to learn the file size and version. It fetches the remaining parts on demand.
For example, when the first viewer jumps to the middle of a video, jetgate fetches the first 1 MB and the parts the viewer requests.
It skips the parts in between. Smaller responses stay in one piece.

- **One request per part.** Any number of clients can request the same file at the same time. The application server delivers each part once.
- **One version per file.** All parts must belong to the version that was current when the download began. If the file changes during
  a download, jetgate ends the
  download with an error to avoid mixing versions. The next request receives the new file.
- **Requirements:** the application server delivers parts of a file on request (`Range`) and sends an `ETag` or `Last-Modified` header, as file
  servers and object stores do. A weak `ETag` (`W/"…"`) is not enough, so the application has to send
  `Last-Modified` with it. If the application does not meet these requirements, jetgate handles its responses as if this line were absent.
- A file with a compressed form that fits into the store as a whole is stored as a whole, and so is a page in which jetgate
  [replaces text](applications.md#response-rewriting). Larger text files are compressed during delivery.
- `cache-parts 4MB` sets the size, from 64 KB. A part uses at most a sixteenth of the memory of the store, so a store of less than 1 MB
  contains no parts.
- Rules for responses inspect the first part of a file.
- A file that is removed by its address counts as one page. A request with `*` also counts its parts.

## Upgrades and restarts

During an upgrade, jetgate transfers cached pages to the new process. When you stop the server completely, jetgate saves as many pages
as the time and space limits allow.

| Event | What happens to the cache |
| --- | --- |
| Upgrade with `jetgate restart` | The new process receives the pages and their compressed forms, and knows which pages are on the disk, before it answers the first request. If a large cache takes more than two seconds, the remaining pages follow while it already works. |
| Stop and start, for example when the machine restarts | The server writes the pages into a file when it ends, and reads them when it starts. |
| Crash or power failure | A cache [on disk](#cache-on-disk) is available again at once. A cache in memory is empty and fills again. |

- An upgrade from version 1.0.0 begins with an empty cache once, so that no page remains that was
  [stored for others](#which-requests-share-a-response).
- The pages requested most recently are transferred first. Each page keeps its time to live.
- A page that is removed during the change does not return.
- The file is in the folder `/var/lib/jetgate/cache`. Only the user who starts the server can read it, and it is deleted as soon as the next
  server has opened it. The server allows three seconds to save pages. It reserves 10% of the disk for other files and budgets half
  of the remaining free space for pages. If the next page does not fit, the log names the file and asks you to free disk space.
- `jetgate purge '*'` before the stop empties the cache, so that nothing is written.

## Directive reference

| Line | Description | Default |
| --- | --- | --- |
| `cache 10m` | Time to live of responses that do not specify one. | responses are not stored |
| `cache off` | Disables the cache for a part of the site. | |
| `cache-private {cookie.session}` | Clients with one of these values receive responses of their own, which are not delivered to others. | |
| `cache-key {host}{uri}` | The cache key, which determines [which requests share a response](#which-requests-share-a-response). | scheme, host, path, query and application |
| `cache-stale failure timeout updating 500` | Conditions for the delivery of stale content. `off` disables it. | `updating failure timeout` |
| `cache-together 5s` | Maximum time for which requests wait for another request that fetches the same page. | `5s` |
| `cache-ignore Set-Cookie` | Response headers that the cache disregards. The cookie itself is never stored. `X-Accel-Redirect`, `X-Accel-Limit-Rate` and `X-Accel-Buffering` then have no effect at all, [also without a cache](configuration.md#named-blocks-and-internal-paths). | |
| `cache-uses 2` | Number of requests for a page after which it is stored. | `1` |
| `cache-parts on` | Stores [large files](#large-files) in parts of 1 MB. Fetches the first part and those requested. Set a size from `64KB`. | `off` |
| `cache-skip {query.fresh}` | With one of these values, the request is sent to the application server, and the new response is stored for all clients. | |
| `cache-leave-out {cookie.session}` | With one of these values, the response is not stored. A response that is already stored is still delivered. | |
| `cache-purge from private` | Addresses that may remove pages with the method `PURGE`. | `PURGE` is forwarded to the application server |
| `cache-purge if {header.x-gone}` | Removes the page if one of these values is present, for any method. The response is an empty 204. Every client can send such a header: restrict the block with `allow` or `login`, or compare with a secret. | |
| `purge default {header.x-key}` | In a block: removes the page with this cache key. | |
| `cache-store pictures 1GB idle 7d` | Above the sites: a separate store, used by `cache 7d in pictures`. A page that nobody requests leaves the memory after the time behind `idle`. | one store of 256 MB for all sites, `idle 1h` |
| `cache-store pictures 1GB disk /var/cache/pictures 200GB` | The same store, with a folder for up to 200 GB of pages. | in memory only |

A value is present if it is neither empty nor `0`. Your application should therefore treat a cookie with the value `0` like a missing one.
Otherwise, add the cookie to the key.

To let a response header decide, use `cache-leave-out {answer.x-once}`. An answer with `X-Once: 1` reaches the client
without going into the cache. This also works when `header X-Once 1` sets the field on the site.
If `hide X-Once` removes the header, use `cache-leave-out {app.header.x-once}` to read
the value sent by the application anyway. The same test applies when the application confirms a stored page with
`304 Not Modified`. The current visitor gets the page, and the next request checks with the application again if
the page is still stale.

## Cache status

The value `{cache}` contains the cache status of a request. Use it in a response header, as in the first example, or in the log:

| Value | Meaning |
| --- | --- |
| `HIT` | The response came from the cache. For a [large file](#large-files), this refers to its first part. |
| `MISS` | The response came from the application server and was stored if permitted. |
| `EXPIRED` | The stored response had expired. The client received a new one. |
| `REVALIDATED` | The application server confirmed that the stored response is still valid. |
| `STALE` | Stale content, delivered during a background update or because the application server failed. |
| `UPDATING` | Stale content, delivered while another request fetches the new response. |
| `BYPASS` | `cache-private` or `cache-skip` sent the request to the application server, or the application could read [a cookie or a query parameter](#which-requests-share-a-response) differently from jetgate. |
| empty | The cache is not used for this request. |

## Migrating from nginx

jetgate reads `proxy_cache_path`, `proxy_cache`, `proxy_cache_valid`, `proxy_cache_key`, `proxy_cache_bypass`, `proxy_no_cache`,
`proxy_cache_use_stale`, `proxy_cache_lock`, `proxy_cache_min_uses`, `proxy_cache_purge`, `proxy_ignore_headers`, `slice` and the corresponding
`fastcgi_` directives unchanged. `proxy_cache_purge` is supported in its three forms: with `PURGE from`, with a zone and a key, and with a
variable. Three differences apply:

- Each `proxy_cache_path` defines a store with up to 256 MB in memory. jetgate uses the configured folder and `max_size` for disk
  storage. It appends `-jetgate` to the folder name so neither server deletes the other's files. Without `max_size`, the disk limit is
  10 GB.
- Request coalescing, background updates and conditional requests to the application server are always enabled. In nginx, each requires a
  directive.
- Responses from the cache have an `Age` header, as specified in RFC 9111.

`cache-private` replaces the pair of `proxy_cache_bypass` and `proxy_no_cache`. If you use only one of these two directives, one user
may receive another user's page.

`jetgate check` reports every line that has no effect in jetgate.
