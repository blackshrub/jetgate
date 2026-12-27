# Headers

What visitors get beside a page, what stays inside, and the lines that change it.

## What stays inside

Many applications tell everybody which software they run on, often with its version. That helps only those who look for a version with a
known hole. These headers of an application end at jetgate, without a line from you:

`Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator`, `X-Runtime`, `X-Pad` and all that begin with
`X-Accel-`.

`hide` takes out more, and a minus before the name shows one again:

```jetgate
example.com {
  app 127.0.0.1:3000
  hide X-Debug-Token
  hide -X-Generator
}
```

jetgate does not say its own name either.

## Headers of your own

```jetgate
example.com {
  app 127.0.0.1:3000
  header Referrer-Policy strict-origin-when-cross-origin
  header +Link "</style.css>; rel=preload; as=style"
  header -X-Old
  /assets/* header Cache-Control "public, max-age=604800" ok
}
```

| Line | What it does |
| --- | --- |
| `header NAME VALUE` | Sets a header. Those of the application with this name make way for it. |
| `header +NAME VALUE` | Adds a header. Those of the application stay, and the same line is not sent twice. |
| `header -NAME` | Takes a header out. |
| `header NAME VALUE ok` | Only for answers that are no error. An error keeps what the application has said. |

A value can contain what jetgate knows about a request, such as `{host}` or `{cache}`. The block of a path has the lines of its site too,
and `header none` in it starts anew.

## How long a browser keeps something

| Line | What browsers hear |
| --- | --- |
| `expires 30d` | Keep it for 30 days. |
| `expires never` | Keep it for 10 years. For files that get a new name when they change. |
| `expires always` | Ask every time whether it has changed. |

Errors do not get this line, so nobody keeps a missing page for 30 days.

## How a text is written

`charset utf-8` is added to the type of a text that does not say it, from a file or from an application. Without it a browser may guess,
and show `Ã©` where `é` stands.

## Coming from nginx

jetgate reads `add_header`, `expires`, `charset`, `proxy_hide_header` and `proxy_pass_header` as they are. An `add_header` stands beside
what the application says, as in nginx. Two things are different:

- `X-Powered-By` and the others above stay inside. `proxy_pass_header X-Powered-By` shows it again.
- If the application says the same as an `add_header`, visitors get the line once, not twice.
