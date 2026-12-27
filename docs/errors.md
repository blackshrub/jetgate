# Errors

You do not have to set up anything. Whoever runs into an error hears what has happened in the form that they can use:

- **People in a browser** get a small page. It says what has happened and what to do now, and it shows one way to go on. Whoever has sent
  a form reads what may have become of it, and what to look for before they send it again, so nobody orders twice. The page follows the
  light or dark colours of the device, works without a script, and does not say which server has sent it.
- **Programs that ask for JSON** get the form of [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457), with the type
  `application/problem+json`:

  ```json
  {"title":"Not Found","status":404}
  ```

- **All others**, such as `curl`, get one line of text: `404 Not Found`.

The `Accept` header of the request decides. An error that your application answers itself goes to the visitor as it is.

## Pages of your own

Put a file with the number in its name into the folder of the site, such as `404.html` or `503.html`. jetgate finds it without a line.

`errors` is for pages with other names, and for several numbers at once:

```jetgate
example.com {
  files /var/www/example
  errors 404 /not-found.html
  errors 500 502 503 504 /sorry.html
}
```

The number of the answer stays what it was. With `as` you choose another one. An application that runs in the browser wants this, because
it looks at the address itself:

```jetgate
app.example.com {
  files /var/www/app
  errors 404 as 200 /index.html
}
```

`errors 404 https://example.com/search` sends people to another address. A name with an `@` leads to a block, and the block can do
everything that a path can do:

```jetgate
example.com {
  app 127.0.0.1:3000
  errors 502 504 @down

  @down {
    respond 503 "We are moving the shop to a new server. Come back at 10."
  }
}
```

## All lines

| Line | What it does |
| --- | --- |
| `errors 404 /404.html` | Shows this page. The number stays. |
| `errors 404 as 200 /index.html` | Shows this page and answers with 200. |
| `errors 404 as page /find` | Shows this page and answers with the number that the page itself has. |
| `errors 404 https://example.com/` | Sends people there, with 302. `as 301` for good. |
| `errors 502 @down` | Goes on in the block `@down`. |
| `errors-from-app on` | Uses your pages for the errors of the application too. |

## Coming from nginx

jetgate reads `error_page` with all its forms, and `proxy_intercept_errors`. nginx answers an error without a page with a page that shows
the number and the name nginx, for programs too.

A request may have 32 KB of headers, its address and all cookies among them. That is as much as nginx takes in all, but there no single
line may be longer than 8 KB. If there is more, jetgate says so with 414 when the address is to blame, and with 431 when it is the rest.
