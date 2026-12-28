# Smart Compression

Smart Compression compresses a text once for everybody, and in personal pages only what is new. Pages, scripts, style sheets, JSON and other
texts arrive sooner, and the server spends almost no time on them. Zstandard, Brotli and gzip are active by default over HTTP/1.1, HTTP/2 and HTTP/3 and require neither an additional module nor a
configuration line.

A line is necessary only for exceptions, for example for a part of a site that is not to be compressed:

```jetgate
example.com {
  app 127.0.0.1:3000

  /download compress off
}
```

## Default functions

- **Stored forms:** files and pages from the [response cache](cache.md) keep their compressed forms. If many clients request a form that
  does not exist yet, it is created once and sent to all of them. After that, these responses require no compression.
- **Smaller forms for frequent content:** the first client receives the form that can be created fastest. With the second request, jetgate
  creates a smaller form, and after about 16 requests the smallest one, with Brotli level 11. On 101 texts of real websites it was 19 to 22%
  smaller than the first form. This work runs in threads with low priority, so no client waits for it.
- **Unchanged pages:** when a page in the cache expires, most applications return the same text again. jetgate recognizes this and keeps the
  compressed forms.
- **Personalized pages:** most of the content of a page for one client is identical for all clients. jetgate determines this content and
  from then on compresses [only the parts that are new](#personalized-pages).
- **No changes to the application:** a response that the application sends in one piece is compressed immediately and has a `Content-Length`
  header. A stream remains a stream: the data is sent whenever the application pauses, and jetgate does not wait for more.
- **Conditional requests:** a compressed response needs an `ETag` of its own. If a server marks the value as weak for this purpose, the
  application must reject it in `If-Match` ([RFC 9110](https://www.rfc-editor.org/rfc/rfc9110#name-if-match)), and a user who saves a change
  receives "412 Precondition Failed". jetgate returns the original value to the application, so saving works.
- **Protection against BREACH:** the length of an encrypted response can reveal a secret in it if the response is compressed. The first
  recommendation against this attack was [to disable compression](https://www.djangoproject.com/weblog/2013/aug/06/breach-and-django/).
  jetgate extends every compressed response for a single client by a random number of bytes, up to 107. An attack then requires [thousands
  of times as many requests](https://en.wikipedia.org/wiki/BREACH). It does not become impossible: an application that writes its secrets
  differently in each response remains the best protection.

## Personalized pages

Shops, forums and user accounts create a separate page for each client, which a cache cannot store. The head, the menu, the scripts and most
of the markup are nevertheless identical in all of these pages.

jetgate compares the responses to the first 24 clients, determines the identical parts and compresses each of them once, as small as
possible. In all later pages it copies these parts and compresses only the rest, for example the name, the shopping cart and the token of a
form. The result is standard gzip, which every browser supports.

- **Scope:** pages, JSON and other texts are compared separately, in each part of the configuration that has an application. jetgate waits
  one minute at most for the 24 clients. If the site changes and more of the content is new than before, the comparison starts again.
- **Personal data:** a part is reused only if at least five clients have received it character for character, and clients from the same
  network count as one. It must also contain `<` or `"`, which applications do not leave unchanged in text from users.
- **Storage:** the compared responses remain in memory for one minute at most and are never written to a disk. This includes responses with
  `Cache-Control: no-store`, because [PHP sends this header with every
  page](https://www.php.net/manual/en/function.session-cache-limiter.php) as soon as a session exists. If responses must not be evaluated
  even for this minute, use `compress-learn off`.

## Selection of the method

A client names the methods that it supports in the `Accept-Encoding` header. If it prefers one of them, jetgate uses that method. Current
browsers support all three without a preference and receive the smallest form that is available. If no form is available yet, jetgate uses
the method with the shortest compression time: gzip as soon as the [identical parts of the pages](#personalized-pages) are known, and before
that Zstandard, then Brotli, then gzip.

## Content types

jetgate compresses responses of 1,000 bytes or more. This applies to all types that begin with `text/`, to JSON, XML, JavaScript, SVG,
WebAssembly, icons and fonts that are not compressed yet, and to all types that end in `+json`, `+xml`, `+text` or `+yaml`.

The following responses are sent unchanged:

- content that is already compressed: images, videos, archives, responses that the application has compressed itself, and responses with a
  `Content-Encoding` from a `header` line
- parts of a file, so that an interrupted download can be continued
- responses with `Cache-Control: no-transform` or with a digest of their content, such as `Content-Digest`
- event streams (`text/event-stream`)
- responses that compression would make longer

## Precompressed files

If `style.css.br`, `style.css.zst` or `style.css.gz` is stored beside `style.css`, jetgate sends this file and compresses nothing itself. A
compressed file that is older than the original is ignored, so no client receives an outdated style sheet after a forgotten build step.

## Directive reference

These lines are valid above the sites, in a site and in a part of a site.

| Line | Description | Default |
| --- | --- | --- |
| `compress off` | Disables compression. | `compress on` |
| `compress brotli gzip` | Uses only the named methods. | `zstd brotli gzip` |
| `compress zstd 6 brotli 6 gzip 9` | Sets the level for responses that a client is waiting for. Zstandard: 1 to 19, Brotli: 0 to 11, gzip: 1 to 6 with the engine of jetgate, 7 to 9 with zlib-rs. | `zstd 3 brotli 5 gzip 5` |
| `compress over 4KB` | Sets the minimum size of a response. | `over 1000` |
| `compress types application/x-own` | Adds content types. | |
| `compress-learn off` | Compresses every response completely and does not compare responses. | `compress-learn on` |
| `ready-made off` | Ignores `.br`, `.zst` and `.gz` files. | `ready-made on` |

## Migrating from nginx

jetgate reads `gzip`, `gzip_types` and the lines of the Brotli and Zstandard modules without changes. The following points differ:

- **Activation:** nginx compresses only what a line specifies. jetgate compresses unless the file contains `gzip off`, and always with all
  three methods.
- **Content types:** `gzip_types` can only add types. The types that jetgate knows need no line.
- **Lines without effect:** `gzip_comp_level`, `gzip_min_length`, `gzip_vary`, `gzip_proxied`, `gzip_buffers` and `gzip_disable`. `Vary` is
  always present if a response exists in more than one form.
- **Precompressed files:** `gzip_static` is always active. The original has to be present beside the compressed file, also where nginx has
  `gzip_static always`.
- **ETag:** nginx [changes the value to a weak one](https://nginx.org/en/CHANGES) when it compresses a response. jetgate returns the
  original value to the application.
