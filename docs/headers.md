# Response headers

jetgate removes response headers that disclose the software of an application, and sets the headers that you define. Use the lines on this
page for security policies, browser caching and character encoding:

```jetgate
example.com {
  app 127.0.0.1:3000
  header Referrer-Policy strict-origin-when-cross-origin
  header +Link "</style.css>; rel=preload; as=style"
  header -X-Old
  /assets/* header Cache-Control "public, max-age=604800" ok
}
```

- A value can contain variables of the request, such as `{host}` or `{cache}`.
- The block of a path also uses the `header` lines of its site. `header none` in the block discards them.

## Headers removed by default

Many applications disclose the software that they run on, often with its version. This information only helps those who search for a version
with a known vulnerability. jetgate removes the following headers of an application without configuration:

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

jetgate does not disclose its own name either.

## Browser caching

`expires` states how long a browser may use its copy of a file. Errors do not receive this header, so a missing page is not stored for 30
days.

## Character encoding

`charset utf-8` adds the encoding to the content type of texts that do not state one. This applies to files and to the responses of an
application. Without an encoding, a browser may guess and display `Ã©` instead of `é`.

## Directive reference

| Line | Description |
| --- | --- |
| `header NAME VALUE` | Sets a header. It replaces the headers of the application with the same name. |
| `header +NAME VALUE` | Adds a header. Those of the application are kept, and an identical line is not sent twice. |
| `header -NAME` | Removes a header. |
| `header NAME VALUE ok` | Sets the header only for responses that are not errors. An error keeps the header of the application. |
| `hide X-Debug-Token` | Removes a header of the application. `hide -X-Generator` allows it again. |
| `expires 30d` | The browser may use its copy for 30 days. |
| `expires never` | The browser may use its copy for 10 years. Intended for files that receive a new name when they change. |
| `expires always` | The browser asks before every use whether the file has changed. |
| `expires off` | jetgate adds no such header, for example in a path of a site with `expires 30d`. The header of the application remains. |
| `charset utf-8` | The encoding of texts that do not state one. |

## Migrating from nginx

jetgate reads `add_header`, `expires`, `charset`, `proxy_hide_header` and `proxy_pass_header` unchanged. An `add_header` line does not
replace the headers of the application, as before. Two differences apply:

- **Removed headers:** `X-Powered-By` and the other headers listed above are removed. `proxy_pass_header X-Powered-By` allows the header
  again.
- **Identical headers:** if the application sends the same line as an `add_header`, clients receive it once.
