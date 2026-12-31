# Error pages

By default, jetgate returns an error page to browsers and a JSON response to programs that request JSON.
Use `errors` to replace the default pages with your own.

```jetgate
example.com {
  files /var/www/example
  errors 404 /not-found.html
  errors 500 502 503 504 /sorry.html
}
```

## Default responses

jetgate chooses the response format from the request's `Accept` header.

- **Browsers** receive a small page that explains what happened, what to do next and how to continue. After a form submission, the page
  explains whether the server may have received the data and what to check before trying again. This helps prevent duplicate orders.
  The page uses the device's light or dark theme, works without scripts and does not identify the server software. jetgate uses the
  `Accept-Language` header to choose English or German and defaults to English for other languages.
- **Programs that request JSON** receive a response in [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) format with the content type
  `application/problem+json`.

  ```json
  {"title":"Not Found","status":404}
  ```

- **All other clients**, such as `curl`, receive one line of text: `404 Not Found`.

jetgate passes through error responses from the application unchanged.
[When something is wrong](help.md) explains where to look for the cause of each status code.

## Custom error pages

To customize an error page, put a file named after the status code in the site folder, such as `404.html` or `503.html`.
jetgate uses it automatically. Use `errors` to choose another filename or to use one page for several status codes, as shown above.

jetgate keeps the original status code unless you change it with `as`. Applications that handle routing in the browser need this
option because they interpret the URL themselves.

```jetgate
app.example.com {
  files /var/www/app
  errors 404 as 200 /index.html
}
```

`errors 404 https://example.com/search` redirects clients to another address. A name starting with `@` refers to a block that accepts
the same directives as a path block.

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
