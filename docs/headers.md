# Response headers

Use response headers to set security policies, control browser caching or specify a character encoding. jetgate also removes headers
that identify the software your application runs on.

```jetgate
example.com {
  app 127.0.0.1:3000
  header Referrer-Policy strict-origin-when-cross-origin
  header +Link "</style.css>; rel=preload; as=style"
  header -X-Old
  /assets/* header Cache-Control "public, max-age=604800" ok
}
```

- Values can include request variables such as `{host}` or `{cache}`.
- A variable in a header value can read a header with a fixed value. For example, with `header Content-Type text/csv`,
  `header X-Format {answer.content-type}` sends `X-Format: text/csv`. jetgate reads those values before it adds headers
  that use variables.
- If two `header +Link` lines give the same value, the response contains it once. This also applies when the value
  comes from a variable. Different links are kept.
- A path block inherits the site's `header` lines. Add `header none` to the block to discard them.
- The lines also apply to built-in error pages, folder listings and metrics. For example, `header Vary *` replaces the default
  `Vary` on a folder listing. If you set `Vary` yourself, keep the fields that distinguish the responses. By default a listing
  varies by `Accept` and an HTML error page by both `Accept` and `Accept-Language`. A `hide` line removes a header from
  the application's response and leaves these defaults in place.
- `hide Content-Type` leaves the type of a local file or a `respond` answer in place. To remove the type on those answers too,
  use `header -Content-Type`. Likewise, `hide Vary` keeps the `Vary: Accept-Encoding` that jetgate adds for compression.
- On a file that supports ranges, `header -Accept-Ranges` removes the announcement. The server still handles range requests.

## Headers removed by default

Many applications send their software name and version in response headers. This can reveal whether a site uses a version with known
vulnerabilities. By default, jetgate removes these headers from application responses.

`Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator`, `X-Runtime`, `X-Pad`, `X-Accel-Buffering`,
`X-Accel-Charset`, `X-Accel-Expires`, `X-Accel-Limit-Rate` and `X-Accel-Redirect`.

`hide` removes further headers. A minus sign before the name allows a header again:

```jetgate
example.com {
  app 127.0.0.1:3000
  hide X-Debug-Token
  hide -X-Generator
}
```

jetgate sends its own name instead, in `Server: jetgate` and `X-Powered-By: jetgate`. It never sends its version. To leave out these two
headers:

```jetgate
example.com {
  app 127.0.0.1:3000
  header -Server
  header -X-Powered-By
}
```

## Content types that a browser may not change

`X-Content-Type-Options: nosniff` tells a browser to use a style sheet or a script only if its content type is right. jetgate does not send this
header by default: an application that states a wrong type for such a file would lose its design or its functions. If the types of your
application are right, add the header:

```jetgate
example.com {
  app 127.0.0.1:3000
  header X-Content-Type-Options nosniff
}
```

Files that jetgate delivers have the type that belongs to their ending. Set this header for sites on which visitors can upload files.

## Browser caching

`expires` states how long a browser may use its copy of a file. Errors do not receive this header, so a missing page is not stored for 30
days.

## Character encoding

`charset utf-8` adds the encoding to the content type of texts that do not state one. This applies to files and to the responses of an
application. Without an encoding, a browser may guess and display `Ã©` instead of `é`.

For example, with `type "text/html; Charset=koi8-r" koi`, a `.koi` file keeps its encoding. jetgate recognizes both `Charset` and `charset`.

### Texts in another encoding

Older sites have files or applications in windows-1251, iso-8859-1, shift_jis or gbk. One line delivers these texts as UTF-8:

```jetgate
example.com {
    files /var/www/example
    charset utf-8 from windows-1251
}
```

| Text | What the visitor receives |
| --- | --- |
| A file, or a response that states no encoding | UTF-8, converted from windows-1251 |
| A response with `charset=koi8-r` | UTF-8, converted from koi8-r |
| A response with `charset=utf-8` | The same text |
| A response with an encoding that jetgate does not know | The same text. The log names the encoding. |
| A response that the application compresses without being asked to | The same text with `charset=windows-1251`. The log names the cause. |

If an application or a file type reports the wrong encoding, use `charset utf-8 from windows-1251 always` to override it.
For files that are already in UTF-8, `charset utf-8 from utf-8 always` corrects the label without changing the text.

- **Names:** all encodings of the [Encoding Standard](https://encoding.spec.whatwg.org/#names-and-labels) are available as the source.
  Visitors always receive UTF-8.
- **Types:** `text/...` except `text/event-stream`, `application/javascript` and `application/rss+xml`, the same as for `charset utf-8`.
- **Pages:** `<meta charset="windows-1251">` may remain in a page, because a browser gives precedence to the header.
- **Forms:** a browser sends the form of a converted page in UTF-8. For an application that expects its own encoding, add
  `replace "<form" "<form accept-charset=windows-1251"`.
- **Order:** `replace` and `includes` process the converted text, so write the text in your configuration in UTF-8.
- **Caching:** jetgate caches the original application response and converts it for each visitor. As with any modified response, jetgate
  sends the entire response without an `ETag`.

## Directive reference

| Line | Description |
| --- | --- |
| `header NAME VALUE` | Sets a header. It replaces the headers of the application with the same name. |
| `header +NAME VALUE` | Adds a header. Those of the application are kept, and an identical line is not sent twice. |
| `header -NAME` | Removes a header. |
| `header NAME VALUE ok` | Sets the header only for responses that are not errors. An error keeps the header of the application. |
| `hide X-Debug-Token` | Removes a header of the application. `hide -X-Generator` allows it again. |
| `expires 30d` | The browser may use its copy for 30 days. |
| `expires at 03:00` | The browser may use its copy until the next 03:00 in the server's time zone. If the clock skips the chosen time, the copy expires the next day. If it occurs twice, the next occurrence counts. |
| `expires never` | The browser may use its copy for 10 years. Intended for files that receive a new name when they change. |
| `expires always` | The browser asks before every use whether the file has changed. |
| `expires off` | jetgate adds no such header, for example in a path of a site with `expires 30d`. The header of the application remains. |
| `charset utf-8` | The encoding of texts that do not state one. |
| `charset utf-8 from windows-1251` | Converts texts from this encoding, or from the one that a response states. |
| `charset utf-8 from windows-1251 always` | Converts texts from this encoding, whatever a response states. |

## Migrating from nginx

jetgate reads `add_header`, `add_header_inherit`, `expires`, `charset`, `source_charset`, `override_charset`, `proxy_hide_header` and `proxy_pass_header`
unchanged. By default, a location inherits its parent’s `add_header` lines only when it has none of its own.
With `add_header_inherit merge`, local headers come first, followed by the parent’s headers. With `off`, only local headers apply.
Child locations inherit the mode until they set a different one.

An `add_header` line leaves application headers in place. Three differences apply.

- **Removed headers:** `X-Powered-By` and the other headers listed above are removed. `proxy_pass_header X-Powered-By` allows the header
  again.
- **Identical headers:** if the application sends the same line as an `add_header`, clients receive it once.
- **Encodings:** texts always leave as UTF-8. A response that states another encoding is converted from that one, as with
  `override_charset on`. A `charset_map` is left out, because jetgate has the tables of all encodings that browsers read.
