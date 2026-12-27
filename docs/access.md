# Who may come in

A site is open to everybody until a line says otherwise. What stands in the site holds for all of its paths, and the block of a path can say
something else.

## By address

```jetgate
example.com {
  app 127.0.0.1:3000

  /admin/* allow 10.0.0.0/8 2001:db8::/32
  /admin/health allow all
}
```

`allow` lets these addresses in and nobody else. `deny` is for the other way round: `deny 203.0.113.7` keeps one address out. `private`
stands for the networks of a house or an office. Everybody else gets 403.

If another server stands in front of jetgate, `trust` has to [name it](behind.md). Until then every visitor has the address of that server.

## With a login that you have already

`ask` puts a login in front of any application, also one that knows nothing about users:

```jetgate
app.example.com {
  ask 127.0.0.1:9091/api/authz/forward-auth { pass Remote-User Remote-Groups Remote-Email }
  app 127.0.0.1:3000
}
```

jetgate asks the program behind that address about every request. An answer from 200 to 299 is a yes, and the request goes on to the
application. Any other answer goes to the visitor as it is: the way to the login page, or a page with 401.

`pass` names the headers of the yes that the application gets. With them it knows who has logged in.

### Authelia

The example above is all it takes. The login page itself is a site too:

```jetgate
auth.example.com {
  app 127.0.0.1:9091
}
```

### authentik

It wants one path in each site for itself. `ask off` keeps that path open:

```jetgate
app.example.com {
  ask 127.0.0.1:9000/outpost.goauthentik.io/auth/caddy { pass X-Authentik-Username X-Authentik-Groups X-Authentik-Email }
  app 127.0.0.1:3000

  /outpost.goauthentik.io/* {
    ask off
    app 127.0.0.1:9000
  }
}
```

### oauth2-proxy

For logins with Google, GitHub, Microsoft or any other OpenID Connect service:

```jetgate
app.example.com {
  ask 127.0.0.1:4180/ { pass X-Auth-Request-User X-Auth-Request-Email }
  app 127.0.0.1:3000

  /oauth2/* {
    ask off
    app 127.0.0.1:4180
  }
}
```

Start oauth2-proxy with `--reverse-proxy --set-xauthrequest --upstream static://202`.

### Your own application

`ask` also takes a path of the same site. Then the application that knows your users answers for the others:

```jetgate
example.com {
  app 127.0.0.1:3000

  /files/* {
    ask /may-i { pass X-User }
    files /var/private
  }
}
```

The question is a GET without a body, with the headers and cookies of the visitor. What they want stands in `X-Original-Method` and
`X-Original-URL`, and once more, as other programs like it, in `X-Forwarded-Method` and `X-Forwarded-Uri`. Answer 204 for yes, and 401 or
403 for no.

If you would rather show a page of the site than what the answer says, name it: `errors 401 /login`.

## What you do not have to look after

- **Nobody can pretend to be somebody else.** If a visitor sends a header that stands behind `pass`, it is taken away. That holds for paths
  with `ask off` too.
- **No answer means no.** If the login is down, nobody gets in, and the log says why:

  ```text
  127.0.0.1:9091: nobody listens there. Start the application, or correct its address (GET app.example.com/)
  ```

- **The cache does not leak.** With [`cache`](cache.md), a page that is kept is still only for those who get a yes.
- **Logins stay fresh.** A cookie that comes with the yes reaches the browser, so nobody is logged out in the middle of their work.
- **The firewall comes first.** Nobody is asked about an attack, or about a visitor over a limit.
- WebSocket, HTTP/2, HTTP/3 and uploads work as without it.

## An address or a login

With `need any`, one of them is enough. Here, whoever sits in the office does not log in:

```jetgate
app.example.com {
  need any
  allow 10.0.0.0/8
  ask 127.0.0.1:9091/api/authz/forward-auth
  app 127.0.0.1:3000

  /webhooks/* ask off
}
```

## Reading for all, writing for some

`except` has rules for all methods but the ones it names:

```jetgate
example.com {
  app 127.0.0.1:3000
  except GET { allow 10.0.0.0/8 }
}
```

## Links that run out

A link to an invoice or a film should work for an hour, and not for everybody it is passed on to. Your application signs it, and jetgate
checks that without asking anybody:

```jetgate
example.com {
  files /var/www

  /invoices/* signed {query.s} until {query.until} of "{query.until}{path} my-secret"
}
```

The signature is the SHA-256 of the text behind `of`. Every language can make one. In a shell it looks like this:

```sh
path=/invoices/7.pdf
until=$(($(date +%s) + 3600))
s=$(printf %s "$until$path my-secret" | openssl dgst -sha256 -binary | basenc --base64url | tr -d =)
echo "https://example.com$path?until=$until&s=$s"
```

- Without the right signature the answer is 403, and 410 once the time is over. [`errors`](errors.md) can show a page of yours for both.
- What stands in the text cannot be changed by the visitor. With `{path}` in it, nobody gets another file. With `{client}` in it, the link
  only works from one address.
- Put a long secret of your own in the place of `my-secret`, and leave it at the end.
- base64 in both alphabets and hexadecimal digits are right, with or without `=` at the end.

## Files that are links

A file of a site can be a symbolic link to any other place of the machine. If several people write into that folder, one of them could show
the files of another one that way. These lines keep that from happening:

| Line | What it does |
| --- | --- |
| `links on` | A link is as good as a file. That is so without a line. |
| `links same-owner` | Only if a link and its file belong to the same user. |
| `links off` | No links below the folder of the site. |
| `links off from /var/www` | No links below this folder, but it may be behind one itself. |

Whoever asks for such a file gets 403, and the log says which one it was. `try` goes on with the next one.

## Coming from nginx

jetgate reads `auth_request`, `auth_request_set`, `satisfy`, `allow`, `deny`, `limit_except`, `secure_link` and `disable_symlinks` as they
are, with the answers that nginx gives. Links that you have signed for nginx go on working. One thing is quicker here: a request that goes
from one `location` to another is asked about once.
