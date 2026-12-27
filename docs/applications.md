# Your application behind jetgate

```jetgate
example.com {
  app 127.0.0.1:3000
}
```

This is enough for nearly every application. It gets the address and the name that the visitor used, WebSocket and uploads work, and its
answers are compressed. The rest of this page is for those that need something else.

## More than one

```jetgate
group shop {
  10.0.0.5:8080 weight 2
  10.0.0.6:8080
  10.0.0.7:8080 backup
}

shop.example.com {
  app shop
}
```

If one of them does not answer, the visitor gets the answer of the next one, and jetgate leaves the first alone for 10 seconds. A request
that changes something, such as a POST, is never sent twice, because it may have arrived. `backup` is for the one that only works when all
others are gone.

## When a visitor leaves

People close pages that take too long. jetgate then ends its connection to your application at once, and most of them can stop their work
early: Node.js has `req.on("close")` for that, Go has the context of the request, and PHP ends the script as soon as it writes something.

Some work has to be finished all the same, such as an import that somebody has begun with a click:

```jetgate
example.com {
  app 127.0.0.1:3000

  /import app-finishes on
}
```

An answer that goes into [the cache](cache.md) is finished without that line, because the next visitor gets it.

Somebody who only says that nothing more will come has not left, and gets the answer as usual. Over HTTP/1.1 the two look the same, so
jetgate sends `100 Continue` after a second. Clients skip that, and whoever has left does not take it.

## Another text in its answers

Some applications write an address into their pages that nobody can reach from outside. Others have no place for the one script that you
need in every page:

```jetgate
example.com {
  app 127.0.0.1:3000
  replace http://localhost:3000 https://example.com in text/html text/css
  replace "</head>" "<script defer src=\"/extra.js\"></script></head>" once
}
```

- Without `in`, only pages change, which have the type `text/html`. `in *` stands for all types.
- Small and capital letters are the same when jetgate looks for the text.
- The new text can have values in it, such as `{client}`, and each visitor gets their own. The cache keeps the page as your application has
  sent it.
- It works in files too, and with compression: jetgate asks the application for the plain text, and compresses what comes out.
- A page in which something may change has no `ETag` and no `Last-Modified`, and nobody can ask for a part of it.

## All lines

| Line | What it does | Without it |
| --- | --- | --- |
| `app 127.0.0.1:3000` | Where the application is: an address, a group, `unix:/run/app.sock`. | |
| `timeout connect 5s` | How long it may take to reach it. | `5s` |
| `timeout answer 5m` | How long it may be silent before the visitor gets [an error](errors.md). | `60s` |
| `retry failure timeout 502 503` | When the next one of a group is asked. `off`: never. | `failure timeout` |
| `app-finishes on` | It finishes its work when the visitor has left. | `off` |
| `app-header X-Real-IP {client}` | A header that it gets, more than [the usual ones](behind.md#what-the-application-learns). | |
| `app-redirect http://localhost:3000/ /` | Another start for the redirects that it sends. | its own address |
| `hide X-Cache-Status` | A header of its answers that [stays inside](headers.md). | |
| `replace old new once` | Another text in its answers. `off` ends those of the site. | |

## Coming from nginx

jetgate reads `proxy_pass`, `upstream`, `proxy_next_upstream`, `proxy_ignore_client_abort`, `sub_filter` and what belongs to them as they
are. In one place it does more: nginx finds nothing in an answer that is compressed, and you have to take `Accept-Encoding` away yourself.
