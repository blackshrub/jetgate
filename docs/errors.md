# Error pages

jetgate reports every error in a form that the client can use: a page for people, JSON for programs. This requires no configuration, and
`errors` replaces the default pages with your own:

```jetgate
example.com {
  files /var/www/example
  errors 404 /not-found.html
  errors 500 502 503 504 /sorry.html
}
```

## Default responses

The `Accept` header of the request determines the format:

- **Browsers** receive a small page. It states what has happened and what to do next, and offers one way to continue. After a form has been
  sent, the page explains whether the data may have arrived and what to check before sending it again, so that no order is placed twice. The
  page follows the light or dark colours of the device, works without scripts and does not name the server software. It is available in
  English and German. The `Accept-Language` header of the request determines the language, and all other visitors receive English.
- **Programs that request JSON** receive the format of [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) with the content type
  `application/problem+json`:

  ```json
  {"title":"Not Found","status":404}
  ```

- **All other clients**, such as `curl`, receive one line of text: `404 Not Found`.

An error response of the application itself is passed on unchanged.
[When something is wrong](help.md) explains for each status where to look for the cause.

## Custom error pages

Place a file with the status code in its name in the folder of the site, such as `404.html` or `503.html`. jetgate uses it without a line in
the configuration. `errors` is intended for pages with other names and for several status codes at once, as in the example above.

The status code of the response does not change. `as` sets a different one. Applications that run in the browser require this, because they
evaluate the address themselves:

```jetgate
app.example.com {
  files /var/www/app
  errors 404 as 200 /index.html
}
```

`errors 404 https://example.com/search` redirects clients to another address. A name with `@` refers to a block, which can contain
everything that the block of a path can contain:

```jetgate
example.com {
  app 127.0.0.1:3000
  errors 502 504 @down

  @down {
    respond 503 "We are moving the shop to a new server. Come back at 10."
  }
}
```

## Size of the request headers

The headers of a request can have a total size of 32 KB, including the address and all cookies. Beyond this limit, jetgate responds with
status 414 if the address is too long, and with status 431 in all other cases.

## Directive reference

| Line | Description |
| --- | --- |
| `errors 404 /404.html` | Shows this page. The status code does not change. |
| `errors 404 as 200 /index.html` | Shows this page with status 200. |
| `errors 404 as page /find` | Shows this page with the status code of the page itself. |
| `errors 404 https://example.com/` | Redirects clients to this address with status 302. `as 301` makes the redirect permanent. |
| `errors 502 @down` | Continues in the block `@down`. |
| `errors-from-app on` | Uses your pages for the errors of the application as well. |

## Migrating from nginx

jetgate reads `error_page` in all its forms, and `proxy_intercept_errors`. Three differences apply:

- **Default page:** without a custom page, nginx responds with a page that shows the status code and the name nginx, also to programs.
- **Size of the headers:** nginx accepts the same total size, but no single line of more than 8 KB.
- **Client certificates:** jetgate refuses a client without a valid certificate during the handshake, so the pages for 495 and 496 are not
  used.
