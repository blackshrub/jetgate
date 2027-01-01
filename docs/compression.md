# Smart Compression

Smart Compression compresses shared text once for all visitors. On personalized pages, jetgate reuses common sections and compresses
only the parts that change. This speeds up delivery of pages, scripts, style sheets, JSON and other text with little processing time
on the server. Zstandard, Brotli and gzip are enabled by default over HTTP/1.1, HTTP/2 and HTTP/3. You need no extra module or
configuration.

Configure exceptions only. For example, you can disable compression for one part of a site.

```jetgate
example.com {
  app 127.0.0.1:3000

  /download compress off
}
```

## Default functions

- **Cached versions.** jetgate keeps compressed copies of files and pages in the [response cache](cache.md). If several clients request
  a version that does not yet exist, jetgate compresses it once and sends it to all of them. Later requests reuse that copy.
- **Frequently requested content.** The first client gets the version jetgate can compress fastest. On the second request, jetgate
  creates a smaller version. After about 16 requests, it creates the smallest version with Brotli level 11. In a test of 101 texts
  from real websites, this version was 19 to 22% smaller than the first. Low-priority threads do this work in the background so
  clients never wait for it.
  Clients that do not accept Brotli receive Zstandard level 19 or gzip level 9 in its place. The smallest version is made for texts of up to
  4 MB, and for cached pages only if they stay fresh for ten more seconds.
- **Long texts:** jetgate keeps compressed versions of texts of up to 16 MB. Longer ones are compressed for each client during delivery.
- **Load:** a worker compresses up to 64 responses at the same time. Further ones are sent uncompressed, so that nobody has to wait.
- **Unchanged pages.** When a cached page expires, most applications return the same text. jetgate detects this and keeps the compressed
  versions.
- **Personalized pages.** Most of a personalized page is the same for every client. Once jetgate identifies the common sections, it
  compresses [only the parts that are new](#personalized-pages).
- **Application responses.** If the application sends the response in one piece, jetgate compresses it immediately and sets
  `Content-Length`. For streaming responses, jetgate sends the data whenever the application pauses without waiting for more.
- **Conditional requests:** a compressed response needs an `ETag` of its own. If a server marks the value as weak for this purpose, the
  application must reject it in `If-Match` ([RFC 9110](https://www.rfc-editor.org/rfc/rfc9110#name-if-match)), and a user who saves a change
  receives "412 Precondition Failed". jetgate returns the original value to the application, so saving works.
  When a browser checks a file or cached page with `If-Modified-Since` or `If-None-Match: *`, a `304` carries the same `ETag` as a `200`
  for the compression method the browser requested.
- **Protection against BREACH:** the length of an encrypted response can reveal a secret in it if the response is compressed. The first
  recommendation against this attack was [to disable compression](https://www.djangoproject.com/weblog/2013/aug/06/breach-and-django/).
  jetgate keeps it, with two protections that are always active:
  - If another website makes a browser request something in the background, for example as an image or in a frame, and the browser sends the
    cookies or the password of its user with the request, the response is not compressed. There is one exception: the response allows this
    website to read it (`Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials`). All current browsers say where a request comes
    from ([`Sec-Fetch-Site`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-Site)).
  - jetgate extends every compressed response for a single client by 9 to 108 random bytes, and in a stream it does so for each part. To
    detect a difference of one byte, an attacker needs several thousand responses for each guess instead of one.

  An application that writes its secrets differently in each response remains the best protection.

## Personalized pages

Online stores, forums and account pages often generate a separate response for each client. A shared cache cannot reuse the entire
page. The head, navigation menu, scripts and most of the markup are usually identical across responses.

jetgate compares the responses sent to the first 24 clients and compresses each common section once to the smallest possible size. For
later pages, it reuses those sections and compresses only the rest, such as a name, shopping cart or form token. The result is
standard gzip, which every browser supports.

- **Scope:** pages, JSON and other texts are compared separately, in each part of the configuration that has an application. jetgate waits
  one minute at most for the 24 clients. If the site changes and more of the content is new than before, the comparison starts again.
  All names of a block, such as `*.example.com`, are compared together. If they belong to customers who must learn nothing about each
  other, write `compress-learn off` there.
- **Personal data:** jetgate reuses a section only after at least five clients have received exactly the same text. Clients on the same network count as
  one. The section must also contain `<` or `"`, which applications do not leave unchanged in text from users.
- **Storage:** jetgate keeps the responses it compares in memory for at most one minute and never writes them to disk. This includes responses with
  `Cache-Control: no-store`, because [PHP sends this header with every
  page](https://www.php.net/manual/en/function.session-cache-limiter.php) as soon as a session exists. To prevent jetgate from
  comparing responses even briefly, use `compress-learn off`.

## Selection of the method

The `Accept-Encoding` header lists the compression methods a client supports. jetgate honors the client's preference when it specifies
one. Current browsers support all three methods without a preference, so they receive the smallest available version. When no
compressed version exists, jetgate chooses the fastest method. Once it knows the [common sections of the pages](#personalized-pages),
it uses gzip. Until then, the order of preference is Zstandard, Brotli, then gzip.

If a client sends `Cache-Control: no-transform`, jetgate skips automatic compression of the application's response, even on a cache hit.
Other requests for the same URL can still receive a compressed version.

## Content types

jetgate compresses responses of 1,000 bytes or more. This applies to all types that begin with `text/`, to JSON, XML, JavaScript, SVG,
WebAssembly, icons and fonts that are not compressed yet, and to all types that end in `+json`, `+xml`, `+text` or `+yaml`.

The following responses are sent unchanged:

- content that is already compressed: images, videos, archives, responses that the application has compressed itself, and responses with a
  `Content-Encoding` from a `header` line
- parts of a file, so that an interrupted download can be continued
- responses with `Cache-Control: no-transform` or a digest (`Content-Digest`, `Repr-Digest`, `Digest` or `Content-MD5`).
  This also applies to fields set by a `header` line. For example, `header Cache-Control no-transform` keeps the original bytes of
  a file even when a precompressed copy is available. With `header Cache-Control no-transform ok`, an application's `404`
  response can still be compressed because the header does not apply to it.

  A value from the application also counts on cache hits. For example, `header Cache-Control {answer.x-policy}`
  keeps the original bytes when the visible `X-Policy` says `no-transform`. To use that field even when you hide
  it from the client, write `header Cache-Control {app.header.x-policy}`. A `map` can also use fixed headers you set
  on the site, the status, the file's type or modification date, or the age of a cached response.
  When jetgate adds `Vary: accept-encoding` and the site adds `Vary: Origin`, `{answer.vary}` reads them in that order.
  For `Cache-Control`, `{answer.content-length}`, `{answer.content-encoding}` and `{answer.accept-ranges}` refer
  to the response before compression. The content type includes any charset that jetgate adds. On a `206` response,
  `{answer.content-range}` and `{answer.content-length}` describe the requested part.
  When the response can vary by encoding, `Vary: Accept-Encoding` is available to the same rule on a file, a response
  from the application and a cache hit. When jetgate confirms that the response has not changed, it uses
  the same status and fields for this rule as for a full response. Other headers still see `{status}` as `304`.
- event streams (`text/event-stream`, including `text/event-stream; charset=utf-8`). Other text types with a longer name, such as
  `text/event-stream-log`, can be compressed.
- responses that compression would make longer

## Precompressed files

If you store `style.css.br`, `style.css.zst` or `style.css.gz` alongside `style.css`, jetgate serves the precompressed file without
compressing it again. If you forget to rebuild the compressed file, jetgate ignores it whenever it is older than the original so
clients still receive the current style sheet.

The `compress` line controls compression while serving a response. Precompressed files have a separate switch. For example,
with `compress zstd`, a client that asks for gzip can still get `style.css.gz`. Set `ready-made off` to skip these files.
To serve the original files without compression, use both `compress off` and `ready-made off`.

## Directive reference

These lines are valid above the sites, in a site and in a part of a site.

| Line | Description | Default |
| --- | --- | --- |
| `compress off` | Stops compression while serving a response. | `compress on` |
| `compress brotli gzip` | Compresses responses with only the named methods. | `zstd brotli gzip` |
| `compress zstd 6 brotli 6 gzip 9` | Sets the level for responses that a client is waiting for. Zstandard: 1 to 19, Brotli: 0 to 11, gzip: 1 to 6 with the engine of jetgate, 7 to 9 with zlib-rs. | `zstd 3 brotli 5 gzip 5` |
| `compress over 4KB` | Sets the minimum size of a response. | `over 1000` |
| `compress types application/x-own` | Adds content types. | |
| `compress-learn off` | Compresses every response completely and does not compare responses. | `compress-learn on` |
| `ready-made off` | Ignores `.br`, `.zst` and `.gz` files. | `ready-made on` |

## Migrating from nginx

jetgate reads `gzip`, `gzip_types` and the lines of the Brotli and Zstandard modules without changes. The following points differ:

- **Activation:** jetgate offers all three methods by default. If you turn compression off with `gzip off`, `brotli off` or
  `zstd off`, it stops when no other method is on. Turning any one of them on in a `location` enables all three there.
  If switches disagree, even across blocks, `jetgate check` tells you which methods to name in the converted file.
  For example, with `gzip on` and `brotli off`, write `compress gzip` to compress with gzip alone. Keep extra `types` on that line.
- **Content types:** `gzip_types` can only add types. The types that jetgate knows need no line.
- **Lines without effect:** `gzip_comp_level`, `gzip_min_length`, `gzip_vary`, `gzip_proxied`, `gzip_buffers` and `gzip_disable`. `Vary` is
  always present if a response exists in more than one form.
- **Precompressed files:** jetgate looks for all three forms even if `gzip_static`, `brotli_static` or `zstd_static` says `off`.
  To skip these files, write `ready-made off` after conversion. The original file must be present even with `always`.
- **ETag:** nginx [changes the value to a weak one](https://nginx.org/en/CHANGES) when it compresses a response. jetgate returns the
  original value to the application.
