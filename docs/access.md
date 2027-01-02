# Access control

By default, anyone can access a site. Use access rules to restrict an entire site or individual paths. You can check the client's IP
address, a username and password, a sign-in with an identity provider, a decision from an external authentication service, the request
method or a signature in the link.

Site rules apply to every path unless you override them in a path block.

## IP address rules

```jetgate
example.com {
  app 127.0.0.1:3000

  /admin/* allow 10.0.0.0/8 2001:db8::/32
  /admin/health allow all
}
```

`allow` admits the listed addresses and refuses all others. `deny` refuses the listed addresses and admits all others, for example
`deny 203.0.113.7`. The word `private` stands for private networks. Refused clients receive status 403. Next to `allow`, `deny none` also
admits the addresses that no line names.

Run `jetgate why` with the [reference number](help.md#a-visitor-is-refused) on the client's error page to find the rule that denied
access. To grant an exception, add an `allow` line above that rule in the same block. If the rule is on a single line, such as
`/admin/* deny all`, put it in a block first.

If a proxy forwards requests to jetgate, [identify it with `trust`](behind.md). Otherwise every client appears to have the proxy's
address.

## Countries

`countries` names files that say where an address is. With them, a site can decide by the country of its clients and pass it on:

```jetgate
countries /var/lib/countries/country.mmdb

example.com {
  header X-Country {client.country}
  files /var/www

  /shop/* {
    if {client.country} is not ID SG { deny all }
  }
}
```

The line stands above the sites. It takes several files, for example one for cities and one for networks, and the first file with an
answer counts. If no file knows an address, the value is empty. The example refuses such clients as well.

If a [cache](cache.md) stores different pages for different countries, include the country in the cache key, for example `cache-key
{host}{uri}{client.country}`.

| Value | Content | Example |
| --- | --- | --- |
| `{client.country}`, `{client.country-name}` | Country | `ID`, `Indonesia` |
| `{client.continent}` | Continent | `AS` |
| `{client.region}`, `{client.region-name}` | Largest part of the country, such as a province | `JK`, `Jakarta` |
| `{client.city}`, `{client.postcode}` | City and postcode | `Jakarta`, `10110` |
| `{client.time-zone}` | Time zone | `Asia/Jakarta` |
| `{client.latitude}`, `{client.longitude}` | Coordinates in degrees | `-6.2146`, `106.8451` |
| `{client.network-number}`, `{client.network-owner}` | Number of the network (AS number) and its operator | `64500`, `Example` |

Two providers offer files in the required format `.mmdb` free of charge:

- [DB-IP Lite](https://db-ip.com/db/lite.php) needs no account. Its licence, CC BY 4.0, requires the visible text "IP Geolocation by
  DB-IP" with a link to db-ip.com.
- [GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) by MaxMind needs a free account.

A new file is in use within one minute, without a reload. If it is damaged, the previous one stays in use and the log states the
reason. `jetgate check` warns when none of the configured database types can supply a value you use. If it does not recognise
a type, it skips this warning. For example, a custom database with `ASN` in its type name can also supply a country.

An address shows where a connection comes from, not who the person is. With a VPN or a mobile network, a client can appear in another
country.

## External authentication

`ask` protects an application with an external authentication service. The application itself needs no user management:

```jetgate
app.example.com {
  ask 127.0.0.1:9091/api/authz/forward-auth { pass Remote-User Remote-Groups Remote-Email }
  app 127.0.0.1:3000
}
```

Before processing each client request, jetgate asks the authentication service at this address for permission. A status code from 200
to 299 grants access and jetgate forwards the request to the application server. For any other status, jetgate returns the service's
response unchanged. The client might receive a redirect to the login page or a page with status 401.

Use `pass` to select the headers that identify the user in a successful authentication response. jetgate forwards these headers to the
application server, and `{ask.remote-user}` contains the value of `Remote-User`. Use `set` to save a response value under a name of your
choice. For example, `set {who} {app.header.remote-user}` saves the username for the [access log](running.md#access-log).

With [`cache`](cache.md), jetgate stores no page for users that the application is told about, because it could be a page for this user
alone. With `cache-key {host}{uri}{ask.remote-user}`, each user has stored pages of their own. With a role in the key instead, all users
with this role share the pages, even if the application knows their names. Without `pass`, all admitted clients share the stored pages.

Behind `ask`, jetgate does not add a `Cache-Control` header to responses. If a CDN or another cache in front of jetgate stores responses without
this header, it can give them to clients that the authentication service would refuse. Have the application send `Cache-Control: private`, or
add `header Cache-Control private` to the block.

For a service on another machine, prefix its address with `https://` so jetgate verifies its certificate. For a service on two
servers, use the name of a [server group](applications.md#server-groups) in place of the address. If one server fails, jetgate
contacts the other.

```jetgate
group login {
  10.0.0.8:9091
  10.0.0.9:9091
}

app.example.com {
  ask login/api/authz/forward-auth { pass Remote-User }
  app 127.0.0.1:3000
}
```

### Authelia

The example above is the complete configuration for the protected site. The login page is a site of its own:

```jetgate
auth.example.com {
  app 127.0.0.1:9091
}
```

### authentik

authentik requires a path of its own in each protected site. `ask off` exempts this path from authentication:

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

oauth2-proxy supports logins with Google, GitHub, Microsoft and other OpenID Connect services:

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

### Authentication by your own application

`ask` also accepts a path of the same site. The application that manages the users then decides on access to other paths:

```jetgate
example.com {
  app 127.0.0.1:3000

  /files/* {
    ask /may-i { pass X-User }
    files /var/private
  }
}
```

The authentication request is a `GET` request without a body, with the headers and cookies of the client. The original method and address
are in `X-Original-Method` and `X-Original-URL`, and also in `X-Forwarded-Method` and `X-Forwarded-Uri` for programs that expect these
names. Respond with 204 to grant access and with 401 or 403 to refuse it.

The service receives the path in resolved form. A request for `/public/../files/a.pdf`, `//files/a.pdf` or `/%66iles/a.pdf` arrives as
`/files/a.pdf`, so rules for paths can compare it as text. The query arrives as the client has sent it.

It is always the address that the client has requested, because the service sends the client back to it after the login. If a `rewrite`,
`try` or `errors` line leads from `/v1/files/a.pdf` to `/files/a.pdf`, the service receives `/v1/files/a.pdf`. A service with rules for
paths therefore needs rules for both addresses, or an `ask` line with an address of its own in the block of `/files/*`.

To show a page of the site instead of the response of the authentication service, use `errors 401 /login`. The service is not asked again
for this page, unless its path has an `ask` line of its own.

### Security properties

- **Forged headers:** headers that are listed after `pass` are removed from client requests. This applies to
  [the whole site](behind.md#what-the-application-learns), also to paths without `ask`, and to other sites with the same application.
- **Address of the client:** the service receives it in `X-Forwarded-For`, and never what the client has sent in this header. A client
  therefore cannot pretend to be in your own network. If a server stands in front of jetgate, [name it with `trust`](behind.md).
- **Unavailable service:** if the authentication service cannot be reached, access is refused, and the log states the reason:

  ```text
  127.0.0.1:9091: nobody listens there. Start the application, or correct its address (GET app.example.com/)
  ```

- **Cache:** with [`cache`](cache.md), a stored page is delivered only to clients that have been granted access.
- **Session renewal:** cookies in a positive response are forwarded to the browser, so that sessions are extended while they are in use.
- **Order of checks:** firewall rules and rate limits are evaluated first. Requests that they refuse are not sent to the authentication
  service.
- **Protocols:** WebSocket, HTTP/2, HTTP/3 and uploads are supported.

## Names and passwords

`login` admits only clients that send a valid name and password (HTTP Basic authentication,
[RFC 7617](https://www.rfc-editor.org/rfc/rfc7617)). The browser asks for them in a dialog of its own, which shows the title:

```jetgate
example.com {
  login /etc/jetgate/users "Staff only"
  app 127.0.0.1:3000
  app-header X-User {user}

  /admin/* login /etc/jetgate/users "Administration" for alice bob
  /health login off
}
```

For a small site, you can list users directly in the configuration. Each `user` line contains a username and a password hash.

```jetgate
example.com {
  files /var/www/example
  /admin/* login "Members only" {
    user alice $2y$10$5/hQQKJsL3Gkz1BfJ8lH6eJqzB1o2dW3k9uT7cXvY0aZrE4sNmPiW
  }
}
```

A login has its names either in a file or in its block. `for` applies to both forms. `htpasswd -nB alice` prints the name and the hash. A
change in the block takes effect with the next reload.

The file has one line `name:hash` for each person. `htpasswd` creates the file and adds names. It belongs to the package `apache2-utils`
on Debian and Ubuntu, and to `httpd-tools` on Fedora and Red Hat:

```sh
htpasswd -B -c /etc/jetgate/users alice
htpasswd -B /etc/jetgate/users bob
```

- **Names:** with `for`, only the names in the list are admitted. Without it, every name in the file is admitted. `{user}` contains the name
  of the admitted client and is available in headers, conditions and logs.
- **Hashes:** bcrypt (`$2y$`, `$2b$`, `$2a$`), SHA-512 and SHA-256 crypt (`$6$`, `$5$`), MD5 crypt (`$apr1$`, `$1$`), `{SSHA}`, `{SHA}` and
  `{PLAIN}`. Use bcrypt for new passwords. A line with another hash admits nobody, and `jetgate -t` states the number of the line and the
  command for a new hash.
  The same applies to a hash whose check would take more than ten seconds: bcrypt with a cost above 17, and `$6$` or `$5$` with more than
  10,000,000 rounds. `jetgate check` warns of bcrypt with a cost below 8. A password may have up to 511 bytes.
- **Changes:** a new, changed or removed password takes effect within a second, without a reload.
- **File:** it must be a regular file with at most 4 MB and 50,000 lines. A named pipe or a device is not read. With more names, ask the
  application for the login with [`ask`](#authentication-by-your-own-application).
- **Responses:** a missing or wrong password is answered with status 401. If the file cannot be read, the status is 403 and the log states
  the reason. An unknown name is rejected after the same time as a wrong password, so the time does not reveal which names exist. If the
  hashes of a file differ in cost, each unknown name takes the time of one of them. This time stays the same after a restart and on every
  server with the same file.
- **Load:** the check of a bcrypt hash with cost 10 takes about 100 milliseconds, and each step more doubles the time. Separate threads do
  this work, on at most half of the cores, and requests of other clients do not wait for it. A correct password is not checked again for
  five minutes. During this time, jetgate stores a keyed hash of it in memory, and never the password. If more than 256 checks are waiting,
  further ones are answered with status 503.
  A request waits for its check for at most 30 seconds.
- **Application:** the application receives the header `Authorization` as the client has sent it.
- **Cache:** a stored page is delivered only to clients that are admitted. The response to a request with a password is stored only if the
  application permits it with `Cache-Control: public` or `s-maxage`. If a line such as `app-header X-User {user}` tells the application who
  the client is, or if the application is PHP, the key of the cache has to contain the name as well: `cache-key {host}{uri}{user}`.
- **Encryption:** the browser sends the password with every request. Use `login` only on sites with a certificate.

## JSON Web Tokens

`token` admits only clients that present a valid JSON Web Token ([RFC 7519](https://www.rfc-editor.org/rfc/rfc7519)). jetgate verifies the
token itself and sends no request to an authentication service. The address of the issuer is sufficient:

```jetgate
api.example.com {
  token https://accounts.example.com {
    audience shop-api
    need role admin editor
  }
  app-header X-User {token.sub}
  app 127.0.0.1:8080
}
```

jetgate reads the OpenID configuration of the issuer, obtains its public keys and renews them. When the issuer changes a key, no reload is
required. The address has to be written exactly as in the claim `iss` of the tokens:

| Issuer | Address |
| --- | --- |
| Keycloak | `https://sso.example.com/realms/shop` |
| Microsoft Entra ID | `https://login.microsoftonline.com/TENANT-ID/v2.0` |
| Google | `https://accounts.google.com` |
| Auth0 | `https://TENANT.auth0.com/`, with the slash at the end |
| GitLab | `https://gitlab.com`, or the address of your own instance |
| GitHub Actions | `https://token.actions.githubusercontent.com` |

`audience` belongs in every such block. An issuer usually serves several applications, and without `audience`, a token that was issued for
one of them is accepted by all. `jetgate check` reports a block without it.

Keys can also come from a file, for example when the server has no connection to the issuer:

```jetgate
api.example.com {
  token keys.json {
    issuer https://accounts.example.com
    audience shop-api
  }
  app 127.0.0.1:8080
}
```

The file contains a JSON Web Key Set. Identity providers publish it at the address that their OpenID configuration lists as `jwks_uri`.
jetgate reads the file at startup and at every reload, and reports a file that it cannot use.

Every setting of the block is optional:

| Setting | Meaning |
| --- | --- |
| `issuer` | The accepted issuers, compared with the claim `iss`. The default is the address behind `token`. `issuer any` omits the comparison. |
| `audience` | The accepted recipients, compared with the claim `aud`. |
| `need` | A claim and its accepted values, one of which is sufficient. If there are several lines, all of them have to be met. `need {member}` requires a value that is neither empty nor `0`, such as the result of a `map`; the response is 403, or 401 with `need {member} status 401`. |
| `need scope orders:write` | The claim `scope` lists permissions with spaces between them. The token has to contain this one. |
| `from` | The location of the token: `cookie` or `header`, and its name, or a value such as `{query.token}`. The default is `Authorization: Bearer`. |
| `leeway` | The permitted difference between the clocks of the issuer and the server. The default is 60 seconds. |
| `without-end` | Accepts tokens without an expiration time. |
| `title` | The name of the protected area, which the client receives in `WWW-Authenticate`. |
| `keys` | The address of the key set, for an issuer that publishes no OpenID configuration. |

In this example, the token is stored in a cookie. `token off` exempts a path from the check:

```jetgate
app.example.com {
  token keys.json { from cookie session }
  app 127.0.0.1:3000

  /health token off
}
```

- **Responses:** a request without a token receives status 401. An invalid token is answered with status 401 and the reason, and a token
  without a required claim with status 403, as specified in [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750). A request with two
  different tokens receives status 400, because the application could read the one that was not verified. For a cookie or a field of the
  query, this includes names that some applications treat as the same, such as `access.token` and `access_token` in PHP.
- **Keys of an issuer:** they are obtained over HTTPS with a verified certificate and renewed after the period that the issuer states, or
  after one hour. A token with an unknown key causes one additional request, at most every 30 seconds. Until the issuer has answered, the
  client receives status 503 with `Retry-After`.
  The period counts as at least 5 minutes and at most 24 hours. A key set may have 256 KiB.
- **Limits:** a token may have 16 KiB, and a longer one is refused. A token that does not name its key (`kid`) is compared with at most 8 keys.
- **Unavailable issuer:** the previous keys remain in use. They are stored in `/var/lib/jetgate/issuers`, so they are also available after a
  restart. As long as no key has been obtained, no client is admitted.
- **Claims:** `{token.sub}` contains the claim `sub`, and `{token.address.country}` contains a claim within an object. The name
  of a claim is written exactly as in the token, as in `{token.https://example.com/roles}`.
  `{token-header.kid}` contains a parameter of the header of the token. The entries of a list are separated by commas. Claims are available
  in headers, conditions and logs, and as the key of a rate limit. A header that is set with `app-header` replaces the header of the same
  name that the client has sent.
- **Algorithms:** RS256, PS256, ES256 and HS256, each also with 384 and 512, and EdDSA. The key determines which algorithms are accepted.
- **Order of checks:** address rules are evaluated first, then the password, the token, and the external authentication service.
- **Cache:** with [`cache`](cache.md), a page is stored only if the key of the cache contains a claim, such as `{token.sub}`.

## One-Line Sign-On

One line restricts a site to people who sign in with an identity provider such as Keycloak, Microsoft Entra ID or Google. jetgate performs
the login with OpenID Connect itself. No additional service is required, and the application needs no login of its own:

```jetgate
app.example.com {
  login with https://accounts.example.com { client my-shop; secret file /etc/jetgate/shop.secret; scope email; for groups staff admin }
  app 127.0.0.1:3000
  app-header X-User {login.email}
}
```

A browser without a session is sent to the provider and returns to the requested page after the login. Other requests without a session,
for example those of a script, receive status 401.

### Setup

1. Register a web application at the provider. The return address (redirect URI) is `https://app.example.com/.jetgate/login`.
2. Save the client secret that you receive in a file of its own:

   ```sh
   umask 077
   cat > /etc/jetgate/shop.secret
   ```

3. Add the line `login with` with the address of the provider and the client ID. The address is the same as for
   [JSON Web Tokens](#json-web-tokens). jetgate obtains everything else from the OpenID configuration of the provider.

| Setting | Meaning | Default |
| --- | --- | --- |
| `client my-shop` | The client ID from the provider. | required |
| `secret file PATH` | The file with the client secret. | none, for a client without a secret |
| `for groups staff admin` | A claim and its accepted values, one of which is sufficient. If there are several lines, all of them have to be met. | all accounts of the provider |
| `scope email profile` | The information that is requested in addition to `openid`. `{login.email}` requires `scope email`. | `openid` |
| `keep 12h` | The duration of a session. | 12 hours |
| `back /.jetgate/login` | The path of the return address. | `/.jetgate/login` |
| `key file PATH` | The key of the sessions, if several servers share them. | a key that jetgate creates once |

**Without `for`, every account of the provider is admitted.** For a public provider such as Google, this means every person with a Google
account. `for hd example.com` restricts the access to the accounts of your own organization at Google.

`login with` can also protect a part of a site. `login off` exempts a path:

```jetgate
example.com {
  app 127.0.0.1:3000

  /admin/* {
    login with https://accounts.example.com { client my-shop; secret file /etc/jetgate/shop.secret }
  }
  /admin/health login off
}
```

### Signing out

Sending the browser to `/.jetgate/logout` ends the session. jetgate then redirects the browser to the identity provider. If the
provider supports [RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html), it ends its own session too.

```html
<form method="post" action="/.jetgate/logout"><button>Sign out</button></form>
```

After sign-out, jetgate also rejects copies of the session cookie until the session would have expired. This remains so after a restart or
a crash, because jetgate writes each sign-out to the file `sessions.ended` beside its certificates. In an
[Act-as-One Cluster](cluster.md), a sign-out applies to all servers within a second. A server that was switched off receives the missed
sign-outs when it is back.

jetgate remembers up to 100,000 sign-outs at a time. If there are more, it first forgets those of the accounts with the most sign-outs.

Some providers keep a separate list of permitted addresses for this purpose. Enter the same return address there. If another website links
to this path, the visitor is asked before the session ends.

### Properties

- **User data:** `{login.email}` and `{login.sub}` contain claims about the user and are available in headers, conditions and logs. A
  header that is set with `app-header` replaces the header of the same name that the client has sent.
- **Session:** it is stored in an encrypted cookie that scripts cannot read and that is sent only over HTTPS. The server stores no
  sessions, so they remain valid after a restart. The application never receives this cookie.
- **Validity:** a session remains valid until its time has expired, even if the account is closed at the provider in the meantime. Choose
  a shorter time with `keep` for sensitive applications.
- **Several lines:** lines of a site with the same provider and the same client share one session. It ends after the shortest `keep`.
- **Security:** the login uses the authorization code flow with PKCE ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)). The signature,
  the recipient and the validity of each token are verified. A login that is not completed within 10 minutes has to be repeated.
- **Names of the cookies:** `__Host-jetgate` followed by a code for the session, and `__Host-jetgate-login-` followed by a code during a login. Both
  are necessary for the login and contain nothing for advertising or statistics. You can name them in your cookie notice.
- **Only over HTTPS:** over `http://` nobody can sign in, because the session would be readable on the way.
- **Clocks:** the clocks of the server and the provider may differ by up to 10 minutes.
- **Return:** after the login the person sees the page that they wanted. If its address is longer than 2,000 characters, it is the start page.
- **Several tabs:** one browser can have five logins open at the same time. A further one ends the oldest.
- **Size of a session:** it has room for 3,500 bytes, including all claims that the configuration uses. If an account has more, for example
  very many groups, the person sees an error page, and the log names the longest claim.
- **Unavailable provider:** people who have signed in are not affected. All others see a page that asks them to try again.
- **Cache:** with [`cache`](cache.md), a page is stored only if the key of the cache contains a claim, such as `{login.email}`.
- **Caches in front of jetgate:** responses to people who have signed in have the header `Cache-Control: private`, unless the application sends a
  `Cache-Control` of its own. This includes files that the application has sent with
  [`X-Accel-Redirect`](configuration.md#named-blocks-and-internal-paths).
- **Several servers:** create a file with `openssl rand -hex 32 > /etc/jetgate/sessions.key`, copy it to all servers and name it with
  `key file`. A session then applies to all of them.

If a login fails, the person sees one of these pages. The log contains the exact reason.

| Text on the page | Status | Reason |
| --- | --- | --- |
| This sign-in is no longer open | 400 | More than 10 minutes have passed, or the page was opened again from the history. Open the site again. |
| You are not signed in | 403 | The provider has not admitted the person, or they have cancelled. |
| The sign-in did not work | 502 | The response of the provider is not valid, for example because of a wrong client secret or a wrong clock. |
| The sign-in did not work. Your account says more about you than this site can keep | 502 | The claims do not fit into a session. Use fewer of them in the configuration. |
| The sign-in service does not answer | 502 | The provider cannot be reached. |
| Too many people are signing in | 502 | The provider is being asked for too many people at the same time. Try again. |

## Combining address rules and authentication

By default, a client has to meet all conditions. With `need any`, one condition is sufficient, including a correct password or a valid
token. In this example, clients in the office network do not have to log in:

```jetgate
app.example.com {
  need any
  allow 10.0.0.0/8
  ask 127.0.0.1:9091/api/authz/forward-auth
  app 127.0.0.1:3000

  /webhooks/* ask off
}
```

`login with` can be one of the conditions as well. Here the office network has direct access, and everybody else signs in with the
provider. `{login.email}` is empty for clients that have not signed in:

```jetgate
app.example.com {
  need any
  allow 10.0.0.0/8
  login with https://accounts.example.com { client my-shop; secret file /etc/jetgate/shop.secret }
  app 127.0.0.1:3000
}
```

## Rate limits

`limit` restricts how many requests a client can send. A request over the limit receives status 429 and does not reach the application
server:

```jetgate
example.com {
  app 127.0.0.1:3000
  limit 20/s per client burst 40

  /search limit 5/s per client burst 20 wait 15
  /downloads/* limit 2 connections per client
  /health limit none
}
```

| Part | Meaning | Default |
| --- | --- | --- |
| `20/s` | Requests per second. Other units are `m` for minutes, `h` for hours and `d` for days, for example `100/h`. | required |
| `per client` | The value by which requests are counted. Instead of the client address, it can be any other value: `per {header.x-api-key}`, `per {token.sub}`, `per {host}`. Requests without this value are not limited. | `per client` |
| `burst 40` | So many further requests are admitted at once before the rate applies. | the number of the rate, for example 20 for `20/s` |
| `wait 15` | The last 15 requests of the burst are delayed until they comply with the rate. | no request is delayed |
| `as NAME` | Lines with the same name use the same count, for example in several sites. | each line has a count of its own |
| `for 401 403` | Only requests whose response has one of these status codes are counted, as described in the next section. | all requests |

- **Connections:** `limit 10 connections per client` restricts how many requests of a client are processed at the same time. Use it for
  downloads and for pages that take long to create.
- **Several limits:** the limits of a path apply in addition to those of the site. `limit none` removes all limits that were set before it.
- **Internal redirects:** the limits of a path also apply if a request reaches it through `try`, `errors`, an index page or
  `X-Accel-Redirect`. No limit counts the same request twice.
- **Status code:** `limit-status 503` replaces the status 429.
- **Passwords:** next to `login`, a limit is applied before the password is checked, so a client over the limit cannot test any further
  passwords. A limit with `per {user}` is applied after the check, because the name is certain only then. With `for`, it counts the name
  that the client tries, as described in [Attempts on one account](#attempts-on-one-account-from-many-addresses).
- **IPv6:** a connection receives a whole network of addresses, and a client could send each request from another one. All addresses of a
  network with 64 bits therefore count as one client. `per {client}` counts each address separately.
- **Invented values:** a client can send another API key with each request, or none. Next to `per {header.x-api-key}`, therefore add a
  second line `per client`. The memory of a limit is restricted to about one million values. When more are in use, those with the fewest
  requests are removed first, so a client cannot clear its own count in this way.
- **Scope:** all workers share the counters, and a reload keeps them. In an [Act-as-One Cluster](cluster.md), all servers share them.

## Brute-force protection

A rate limit with `for` counts only requests whose response has one of the listed status codes. WordPress responds to a wrong password with
200 and to a correct one with 302. This example limits failed logins to five for each client:

```jetgate
example.com {
  app 127.0.0.1:8080
  /wp-login.php { if {method} is POST { limit 5/m per client for 200 } }
  /xmlrpc.php deny all
  /api/login limit 10/m per client for 401 403
}
```

- **Effect:** after five failed attempts, the next request receives status 429 and is not forwarded to the application server. One further
  attempt is permitted every twelve seconds. `burst 3` at the end of the line permits three failed attempts at once. `limit-status` sets a
  status other than 429.
- **`/xmlrpc.php`** accepts the passwords of WordPress too, so the example closes it. If the WordPress app or a plugin needs it, write
  `/xmlrpc.php limit 10/m per client` instead.
- **Successful logins** are not counted, regardless of how many users share an address. `per client` refers to the address: while one user
  of a shared address is over the limit, the others have to wait as well.
- **Parallel attempts:** a request with a method other than `GET`, `HEAD` or `OPTIONS` reserves one attempt until the status code of its
  response is known. When all attempts are reserved, further requests wait until one is released or the limit is reached. One thousand
  simultaneous attempts are therefore limited to five. A client that disconnects before the response does not avoid the count.
- **Passwords in the `Authorization` header:** a `GET` request with `Authorization: Basic` reserves an attempt as well if the limit counts 401
  or 403. All requests with the same password share one reservation, so the browser of a user still loads all files of a page at once.
- **Other `GET` requests** do not wait. If many of them end with a listed status code at the same time, all are counted, and the client stays
  over the limit until the rate has compensated for them. This takes one hour at most, or for a slower limit the time for two attempts:
  with `10/d` about five hours. A limit for a whole site, such as
  `limit 20/m per client for 404`, therefore does not delay any page.
- **Ranges** such as `for 400-499` are supported.
- **Refusals by the firewall** count as well: `limit 5/m per client for 403` also turns away a client whose attacks were refused five times.
- **Scope:** all workers share the counters, and a reload keeps them. In an [Act-as-One Cluster](cluster.md), all servers share them.
- **Restriction:** `wait` cannot be combined with `for`, because the status code is not known before the response.

### Attempts on one account from many addresses

An attacker with many addresses stays below every limit `per client`. A second line counts the failed attempts on each account, whichever
address they come from:

```jetgate
example.com {
  app 127.0.0.1:8080
  /wp-login.php {
    if {method} is POST {
      limit 5/m per client for 200
      limit 30/h per {form.log} for 200
    }
  }
}

intern.example.com {
  app 127.0.0.1:3000
  login /etc/jetgate/users
  limit 30/h per {user} for 401
}
```

- **`{form.log}`** is the field `log` of the form, in which WordPress sends the name. Use the name of the field in your login form, for example
  `{form.email}`. The field can also be in a JSON document: `{form.user.name}` finds `{"user": {"name": "anna"}}`. Names in a list, as in
  `log[]=anna` or `{"log": ["anna"]}`, count too.
- **`per {user}`** next to `login` counts the name that the client tries.
- **Spellings:** in `{form.…}`, capital letters, accents, spaces and invisible characters make no difference, because many applications take
  `Admin` and `ádmin` for the same account. HTML tags and sequences such as `%41` are ignored, as in WordPress. If a form contains the field
  several times, every value counts. A form with more than eight different names is refused.
- **Forms that the firewall cannot read**, for example because they are too long, are refused with `rules on` and `rules owasp`. With
  `rules watch` they reach the application, and all of them count as one account.
- **The owner of the account** is refused as well while the account is over the limit, even with the correct password. An attacker can cause
  this on purpose. Choose a number that a person does not reach, and exclude the addresses that must always be able to log in:
  `if {client} is 198.51.100.0/24 { limit none }`.
- **Names and e-mail addresses** have separate counts if an application accepts both for the same account.
- **Firewall:** it reads the form, so the block needs `rules on`, `rules owasp` or `rules watch`. With `rules off`, `jetgate check` reports the
  line as a mistake.

## Flood protection

A single client can try to occupy a server with very little traffic, for example by starting requests and cancelling them at once. jetgate
limits what one connection can demand. These limits are active for every site without a line in the configuration, also with `rules off`.

| Attack | Limit | Result |
| --- | --- | --- |
| Rapid Reset ([CVE-2023-44487](https://nvd.nist.gov/vuln/detail/CVE-2023-44487)): requests that are started and cancelled immediately | 512 cancelled requests for each connection over HTTP/2, and 200 over HTTP/3. A completed request makes room for another one. | The connection is closed. |
| Many requests at the same time | 128 in progress for each connection over HTTP/2, and 100 over HTTP/3 | Further requests are not accepted until one of them is complete. |
| CONTINUATION flood: headers in an endless series of small pieces over HTTP/2 | [48 KB](errors.md#size-of-the-request-headers) for all pieces together | The connection is closed. |
| Floods of HTTP/2 frames without content, such as PING, SETTINGS, empty DATA and empty CONTINUATION | About 1,000 frames in quick succession. A connection that transfers data may send more. | The connection is closed. |
| Slow headers (Slowloris): a request that never becomes complete | 15 seconds over HTTP/1.1 and HTTP/3, and 60 seconds over HTTP/2 | The request ends. Over HTTP/1.1 and HTTP/2, so does the connection. |
| Slow uploads and slow reading | 100 bytes per second on average, after 60 seconds | [The request or the response ends](applications.md#slow-clients). |
| Many connections that occupy memory | The available memory | [The slowest responses end first, then new connections are closed](running.md#memory-limit). |

`timeout head 5s` and `timeout idle 30s` shorten the times for headers and for connections without a request. The
[directive reference](applications.md#directive-reference) lists all of them.

These limits apply to each connection. To limit a client that opens many of them, add `limit 50 connections per client` or another
[rate limit](#rate-limits). An attack that fills the network connection of the server has to be stopped by the network provider.

### Ambiguous requests

If two programs read the same request differently, an attacker can hide a second request in it
([request smuggling](https://portswigger.net/web-security/request-smuggling)). jetgate refuses such a request with status 400 before the
firewall, the cache or an application receives it, also with `rules off`. Examples over HTTP/1.1:

- `Content-Length` together with `Transfer-Encoding`, or two different lengths
- a `Transfer-Encoding` other than `chunked`
- a space between the name of a header and its colon
- a header that continues on the next line
- more than one `Host`

## Restrictions by request method

`except` contains rules for all methods other than the listed ones. In this example, all clients can read, and only the internal network can
write:

```jetgate
example.com {
  app 127.0.0.1:3000
  except GET { allow 10.0.0.0/8 }
}
```

### Methods named in a header

Some applications carry out another method than the one that a request begins with. A `POST` with the header `X-HTTP-Method-Override: DELETE`
deletes the entry. `X-HTTP-Method`, `X-Method-Override` and `_method=DELETE` in the query have the same effect.

If a site has rules by method, jetgate checks such a request against the rules for both methods, and it passes only if both are allowed. This
applies to `except` and to `deny`, `login`, `token`, `limit` and refusals inside a condition about `{method}` or `{request}`. A request that
names two different methods receives 400. All other lines, such as `app` or `rules`, follow the method that the request begins with.

List every method that visitors need. The editor of WordPress saves with `POST` and names `PUT`, `PATCH` or `DELETE`:

```jetgate
blog.example.com {
  app 127.0.0.1:8080
  except GET, POST, PUT, PATCH, DELETE, OPTIONS { deny all }
}
```

Two cases are left to the application:

- Laravel, Rails and others also read `_method` from the body of a form. The rules are applied before the body arrives, so allowing `POST`
  allows such forms too.
- The service of an `ask` line receives the method that the request begins with, and the header along with it.

An application may also respond to a `GET` that names another method. jetgate marks this response `Cache-Control: private`, so that a cache in
front of it does not give it to other visitors.

### Other spellings of a path

Many applications respond to `/ADMIN/users` or `/admin;x/users` as they do to `/admin/users`. If a site has rules by path, jetgate checks a
request against the rules for each path that an application can read in it. An application receives the request only if all of these rules
allow it. This applies to path blocks with `allow`, `deny`, `login`, `token`, `ask`, `limit`, `internal` or a `respond` from 400 on, and to
conditions about `{path}` that contain such a line.

| What some applications do | A request that then reaches `/admin/users` |
| --- | --- |
| Ignore capital letters | `/Admin/users` |
| Leave out what follows a `;` in a part of the path | `/admin;a=1/users` |
| Leave out spaces, control characters and dots at the end of a part | `/admin%20/users`, `/admin./users` |
| Read `\` as `/` | `/admin%5Cusers` |
| Decode the path a second or third time | `/admin%252Fusers` |
| Accept `/` in a longer form that UTF-8 forbids | `/admin%C0%AFusers` |
| End the path at an encoded `?` or `#` | `/admin/users%3F.css` |
| Read `..` as an ordinary name | `/admin/../open` counts as a path below `/admin/` as well |
| Treat a path with and without a slash at the end alike | `/admin/users/` |
| Run a script and pass on what follows its name | `/xmlrpc.php/x` runs `/xmlrpc.php` |

The application receives the path as it was sent. Four consequences are visible to visitors:

- `/admin/*` applies to `/admin` too if an application responds there.
- A request receives 400 if one part leads upwards for some applications only, as in `/open/..;/admin`, or if the path is still encoded after
  three rounds.
- If only the slash at the end differs, the block for the other form counts if the path leads to it because of the slash. With
  `location ~ ^/status$` for an application above `location / { deny all; }`, `/status` stays open, because `location /` applies to both
  forms and the file prefers the first block. With `location /status/ { deny all; }`, `/status` is closed.
- If two applications in one site differ only by capital letters, as `/Team/*` and `/team/*`, each one keeps its own rules.

A block for exactly one path settles the question for this path. In this example, everybody may open `/team`, and the pages below it
require a login:

```jetgate
www.example.com {
  app 127.0.0.1:3000
  /team/* login /etc/jetgate/staff
  /team allow all
}
```

Files that jetgate itself sends are not affected: it opens only the file with exactly this name. A pattern such as `~ ^/Admin/` applies to
capital and small letters as well when an application responds.

An application can have further addresses for the same page, for example `/index.php?page=admin` or a translated name. jetgate does not know
them. Close them too, or require the login in the application.

## Conditions

`if` applies its lines to the requests that meet a condition. This example is a filter in front of the Docker socket. A program that
collects logs can read the list of containers and their logs, and every other request is refused:

```jetgate
http://10.0.0.1:2375 {
  if {method} is not GET HEAD { respond 403 }

  ~ "^(/v[0-9.]+)?/containers/json$" app unix:/var/run/docker.sock
  ~ "^(/v[0-9.]+)?/containers/[a-f0-9]{12,64}/(json|logs)$" app unix:/var/run/docker.sock
  respond 403
}
```

| Condition | It is met if |
| --- | --- |
| `{method} is GET HEAD` | the value equals one of the listed values |
| `{path} ~ ^/shop/` | the value matches the regular expression; `~*` does not distinguish between upper and lower case |
| `file {file} exists` | this file exists; `folder` and `program` look for a folder and for an executable file, `exists {file}` for any of them |
| `{cookie.session}` | the value is neither empty nor `0`; `{cookie.wp_*}` stands for any cookie whose name begins so |

An expression with look-around or a backreference, such as `^/(?!api/)`, has 5 ms for each value. Ordinary values need a fraction of that. If a
visitor sends one that takes longer, the response is 500 and the log says so: otherwise a `deny` in this block would be skipped. All other
expressions read a value only once and have no such limit.

`not` reverses a condition, for example `{method} is not POST` or `not file {file} exists`. `and` joins conditions that all have to be met.
Paths are compared after their escapes and parts such as `..` have been resolved, so `/containers/json/../create` does not pass this filter.

`else if` and `else` continue a condition, and only the first part that is met applies. Here, some visitors get the next version of a shop,
search engines are slowed down, and everybody else gets pages from the cache:

```jetgate
shop.example.com {
  app 127.0.0.1:3000

  if {cookie.beta} is 1 and {method} is GET HEAD {
    app 127.0.0.1:3001
    header X-Version beta
  } else if {header.user-agent} ~* bot {
    limit 2/s per client
  } else {
    cache 1m
  }
}
```

An `if` block accepts the same directives as a path block. If a condition applies to a particular path, put the `if` inside the path
block. You cannot put a path block inside a condition.

### Several conditions

- Everything around an `if` continues to apply inside it, whether it stands before or after the `if`.
- A condition of a website also applies in its path blocks. A line of the path block has precedence over the same line of the condition.
- All conditions that are met apply together. If two of them contain the same line, the later one has precedence.
- jetgate processes `respond`, `redirect`, `rewrite` and `set` in file order. A response or redirect ends this sequence.
  The access rules, limits and firewall of the current block still apply. For example, if a block requires a login, a visitor
  must sign in even when an `if` in that block selects the response. A site condition that answers before path selection uses the site rules.
- A path block with `allow` or `deny` lines of its own replaces the access rules of the website, also those in its conditions. A refusal
  for the entire website is therefore written as `respond 403`, which comes before every block.
- One block can have up to 256 combinations of conditions, which is enough for eight independent ones. The parts of an `else if` chain
  exclude each other and need fewer.

### Conditions about the visitor

A condition can depend on who the visitor is: on the name of a [login](#names-and-passwords), a claim of a [token](#json-web-tokens), the
account of a [sign-in](#one-line-sign-on) or a value from an [authentication service](#external-authentication). In this example, one account
is closed, and one has no limit and reads the reports:

```jetgate
app.example.com {
  login /etc/jetgate/users
  limit 100/m per {user}
  app 127.0.0.1:3000

  if {user} is bob { respond 403 "This account is closed." }
  if {user} is alice {
    limit none
    app-header X-Role admin
  }

  /reports/* {
    if {user} is not alice { deny all }
  }
}
```

The same applies to `{login.email}` and the other values of a sign-in, to `{token.role}`, to a name that `ask` fills with `set`, and to `map`,
`set` and `rewrite` lines that contain one of these values.

- **Order:** jetgate first asks for the login that the path requires. As soon as the visitor is known, the condition applies to the request
  from its first line on, also after `rewrite`, `try` or an index page.
- **Paths without a login:** no name is known there, even if the request contains a password. `{user}` is empty, so
  `if {user} is not alice { respond 403 }` refuses everybody.
- **Address rules:** `deny` refuses an address before anybody is asked for a password. Next to `deny all`, the line
  `if {user} is alice { allow all }` therefore admits nobody, and `jetgate check` says so. Write `login /etc/jetgate/users for alice` instead.
- **`need any`:** a correct password is sufficient there, so `deny` in a condition does not refuse this account. Use `respond 403`.
- **Limits:** a limit by address counts before the password is checked, also for visitors whose condition contains `limit none`.
- **Files of nginx:** in `if ($remote_user = bob)`, `$remote_user` is the name that the request contains, before the password is checked, as in
  nginx.

### Conditions and internal redirects

A request can continue under another path of the site: through `rewrite`, `try`, `errors`, an index page or the header
`X-Accel-Redirect` of an application. The access rules and limits in conditions then apply for the first path and for every path after it.
After ten such steps the request ends with status 500, because the configuration leads in a circle.

```jetgate
example.com {
  files /var/www

  if {path} ~ ^/staff/ { login /etc/jetgate/staff }
  /v1/* rewrite ^/v1/(.*)$ /{1}
}
```

- `/v1/staff/plan.html` requires the same login as `/staff/plan.html`. The same applies to `respond 403` in a condition.
- An index page requires what its own address requires: with a condition for `/index.html`, `/` asks for the login as well. The same
  applies to a file that `try {path} {path}.html` finds, also if a path block closes it.
- Everything else in a condition, such as `header` or `cache`, applies for the address that the client has requested.
- Close a path that only the server itself may use with [`internal`](configuration.md#named-blocks-and-internal-paths) in its block. A
  `deny all` or `respond 403` would also refuse internal redirects.
- `respond` lines of the site itself keep the file order. One that stands before a `rewrite` of the site sees only the path before it.
- A path block with `login`, `deny`, `limit` or another access rule of its own and a `rewrite` applies its rule first. The rules of the new
  path follow. What the whole site requires depends on the new path only, so `rewrite` can lead to a block with `login off`.

`jetgate explain https://shop.example.com/` names every condition that can change the response to an address. With `--from 203.0.113.7` it
says whether this visitor gets in, and which line decides ([Try it as this visitor](help.md#try-it-as-this-visitor)).

Configuration files of nginx keep the rules of nginx. Only the last matching condition in a `location` applies. In `match like nginx` mode,
a `return`, a redirect or a `rewrite` to another `location` takes effect before the access checks.

## Signed links

A signed link gives access to a file for a limited time, for example to an invoice or a video. The application creates the signature, and
jetgate verifies it without a request to the application:

```jetgate
example.com {
  files /var/www

  /invoices/* signed {query.s} until {query.until} of "{query.until}{path} my-secret"
}
```

The signature is the SHA-256 hash of the text after `of`. In a shell, it is created as follows:

```sh
path=/invoices/7.pdf
until=$(($(date +%s) + 3600))
s=$(printf %s "$until$path my-secret" | openssl dgst -sha256 -binary | basenc --base64url | tr -d =)
echo "https://example.com$path?until=$until&s=$s"
```

- **Status codes:** an invalid signature results in status 403, an expired link in status 410. [`errors`](errors.md) can show a page of your
  own for both.
- **Protected values:** a client cannot change any value that is part of the signed text. The time after `until` has to be one of them, or
  anybody could extend a link. `jetgate check` refuses a line without it. `{path}` restricts the link to one file, and
  `{client}` restricts it to one address.
- **Secret:** replace `my-secret` with a long secret of your own, and leave it at the end of the text.
- **Encoding:** the signature can be written in hexadecimal digits or in either base64 alphabet, with or without `=` at the end.
- **MD5:** with `md5` at the end of the line, the signature is an MD5 hash. Use it for links that an existing application signs in this way,
  and SHA-256 for new ones.

One signature can be valid for a whole folder, for example for a video in many parts. To do this, sign the name of the folder instead of
`{path}`. If the signature is in a cookie, the addresses of the files do not change:

```jetgate
example.com {
  files /var/www

  /videos/* signed {cookie.s} until {cookie.until} of "{cookie.until}/videos/ my-secret"
}
```

## Files that stay closed

Backups, keys and copies of a database are often left in the folder of a site. jetgate does not send them, even with the firewall off:

- **Names that begin with a dot**, such as `.git` and `.env`, except `/.well-known/`.
- **Backups:** `.bak`, `.backup`, `.bkp`, `.old`, `.orig`, `.save`, `.swp`, names that end with `~`, and every copy of `wp-config.php`.
- **Databases:** `.sql`, `.sqlite` and `.dump`.
- **Keys and configurations:** `.key`, `.pem`, `.p12`, `.pfx`, `.ppk`, `.jks`, `.kdbx`, `.conf`, and private keys of SSH such as `id_rsa`.
- **The source of PHP scripts**, if no `php` line runs them, and copies such as `config.php.txt` and `config.php_old`.
- **Copies of all of them** that are compressed, have a number or have a date, such as `server.key.gz`, `config.php.1`, `dump.sql.7z` and
  `dump.sql-20261231.gz`.

An archive with another name, such as `backup.tar.gz`, is sent, because its name does not say what it contains. Keep backups in a folder that
no website uses.

jetgate returns 404 for these files and omits them from [folder listings](#folder-listings). PHP also refuses to run scripts in
folders named `uploads` or `upload`, and in the folder for files of a Drupal site, where many attacks leave scripts.

`file` with a complete name, such as `file /etc/ssl/own-ca.pem`, always sends this file. If the name contains a value from the request,
as in `file /var/www/{query.name}`, the list applies.

### Folders from a value of the request

One block can serve many sites, each from a folder of its own.

```jetgate
shop.example.com, blog.example.com {
  files /var/www/sites/{host}
}
```

A value that is empty, that is `.` or `..`, or that begins with a dot leads to no folder. jetgate returns 404, so no request reaches the
folder that contains all sites. A host name with an empty part, such as `a..example.com`, receives status 400.

Blocks that restrict access with directives such as `login`, `allow` or `signed` can serve backups and keys. So can
[drives](drive.md). In other blocks, the following setting allows everything in this list except names that begin with a dot.

```jetgate
downloads.example.com {
  files /var/www/downloads
  guard-files off
}
```

| Line | Description |
| --- | --- |
| `guard-files on` | Keeps these files closed. This is the default. |
| `guard-files off` | Sends them, and runs scripts in folders for uploads. |

When jetgate reads another server's configuration, this protection applies only to PHP source code.

`jetgate check` names such files, so that you can move them. It also reports other settings that open more than intended: a firewall that is
off or only watches, passwords over `http://`, weak password hashes, uploads without a limit, redirects to an address from the request, and
keys or configuration files that every user of the machine can read or change.

It also names applications that are reached over TLS although nobody verifies their certificate, folders with PHP scripts for which a `php` line
is missing, and a folder for certificates that belongs to another user. In its search for forgotten files it looks at up to 10,000 names, two
folders deep, and shows three of them for each site.

jetgate refuses to start if your configuration uses `trust` for every address, takes an `app` address from the request, uses `files`
for a system folder such as `/etc`, or stores a password file in the site folder. When reading another server's configuration, jetgate
reports these settings in a note.

### Files of the configuration

Visitors never get the files that jetgate reads as its configuration, in any language and with all files that they include. jetgate answers
404 for them, also when a symbolic link leads there, and leaves them out of lists of folders. This holds with `guard-files off` too. A
[drive](drive.md) does not show them, writes nothing over them, and does not move or delete a folder that contains one. It also refuses new
files where an `include` with `*` would read them.

## Symbolic links

A file of a site can be a symbolic link to any other place on the machine. If several users can write to the folder of a site, one of them
could publish the files of another user in this way. The `links` line restricts this:

| Line | Description |
| --- | --- |
| `links on` | Symbolic links are followed. This is the default. |
| `links same-owner` | A link is followed only if the link and its target belong to the same user. |
| `links off` | Links below the folder of the site are not followed. |
| `links off from /var/www` | Links below this folder are not followed. The path to the folder itself can contain links. |

A request for a file that is excluded by this line receives status 403, and the log names the file. `try` continues with its next entry.

## Folder listings

A request for a folder without an index page receives status 404. `list` sends the contents of the folder instead:

```jetgate
example.com {
  files /var/www/example
  /downloads/* {
    list on
  }
}
```

| Line | Description |
| --- | --- |
| `list on` | Shows folders and files with their size and the time of their last change. A program that asks for `application/json` receives JSON. |
| `list json` | Sends JSON to everybody. |
| `list off` | Sends no listing. This is the default. |

The page keeps consecutive spaces in file and folder names, so you can tell `a b.txt` from `a  b.txt`.
If the disk does not deliver the contents of a folder within 30 seconds, the visitor receives status 503. Other visitors do not wait for it.

With `list on`, jetgate uses the weights in `Accept` to choose a format. For example,
`Accept: text/html;q=0.2, application/json;q=0.8` selects JSON. If the client names both with equal weights, it gets HTML.

The JSON is an array with one object for each entry: `name`, `type` (`directory` or `file`), `mtime` and, for a file, `size` in bytes.
The date in `mtime` is the same as `Last-Modified` on a download, even for a file last changed before 1970.

The rules for the files of a folder also apply to its listing. If the files require authentication, so does the listing. It leaves out:

- names that begin with a dot, and [files that stay closed](#files-that-stay-closed)
- symbolic links that the `links` line excludes
- entries whose own block denies the address of the client, or requires authentication or a signature that the folder does not require

A listing has at most 10,000 entries. If the folder contains more, the page says so and the response has the header `x-incomplete: true`.

[Shared Drive](drive.md) also lets people change the files, from the file manager of their computer.

## Migrating from nginx

jetgate reads `auth_request`, `auth_request_set`, `satisfy`, `allow`, `deny`, `limit_except`, `limit_req`, `limit_conn`, `secure_link` and
`disable_symlinks` unchanged and responds with the same status codes as nginx. Links that were signed for nginx remain valid. Two differences
apply:

- A request that passes from one `location` to another is sent to the authentication service only once.
- `limit_except` and conditions about `$request_method` or `$request` also check a method that a `GET`, `HEAD` or `OPTIONS` request
  [names in a header or in the query](#methods-named-in-a-header). For `POST` they go by the first line of the request, as in nginx, because the
  editor of WordPress saves in this way.

In nginx, a list without `deny all` admits every address that it does not name. `jetgate convert` writes `deny none` for this. With
`satisfy any`, a client that no line names still has to log in, as in nginx. Files that version 1.0.0 converted contain `allow all` instead,
which admits everybody without a login. jetgate reads this line as `deny none` in such a file, and `jetgate check` names it.

jetgate does not translate `geoip2`. Name its file with [`countries`](#countries), and write the values listed there in place of its
variables. Files in the older format `.dat`, which `geoip_country` reads, are no longer published.

`limit_req_zone $binary_remote_addr` becomes `per {client}` and counts each IPv6 address separately, as in nginx. Use `per client` to count
all addresses of an IPv6 network as one client.

`autoindex on` becomes `list on`, or `list json` with `autoindex_format json`. The formats `xml` and `jsonp` are not available, and jetgate
sends the page instead. It shows sizes in kB and MB, and times in UTC. The listing names every entry of the folder, also those whose own
`location` requires authentication.

### JSON Web Tokens

The lines of `auth_jwt` are read as well and protect the same paths:

| nginx | jetgate |
| --- | --- |
| `auth_jwt "Members only"` | `token` with `title "Members only"` |
| `auth_jwt "Members only" token=$cookie_session` | `from {cookie.session}` |
| `auth_jwt off` | `token off` |
| `auth_jwt_key_file keys.json` | `token keys.json` |
| `auth_jwt_key_request /jwks` | `keys` with the address that `proxy_pass` names in `location = /jwks` |
| `auth_jwt_leeway 30s` | `leeway 30s`; without the line, `leeway 0s` |
| `auth_jwt_require $member error=403` | `need {member} status 403` |
| `auth_jwt_claim_set $country address country` | `{token.address.country}` |
| `$jwt_claim_sub`, `$jwt_header_kid` | `{token.sub}`, `{token-header.kid}` |

- **Keys:** each `location` uses one file or one address. jetgate obtains the keys of an address over HTTPS itself and renews them, so
  `auth_jwt_key_cache` and a cache for the key set are not needed. An address with `http://` is accepted only on the server itself.
- **Encrypted tokens:** `auth_jwt_type encrypted` and `auth_jwt_type nested` are reported as errors at startup.
- **Cache:** nginx delivers a page from `proxy_cache` to every client with a valid token. jetgate stores such a page only if
  `proxy_cache_key` contains a claim, such as `$jwt_claim_sub`.

### OpenID Connect

`auth_oidc` becomes [One-Line Sign-On](#one-line-sign-on) and protects the same paths:

| nginx | jetgate |
| --- | --- |
| `auth_oidc my_idp` | `login with` and the address of the provider |
| `auth_oidc off` | `login off` |
| `issuer`, `client_id`, `scope` | the address after `login with`, `client`, `scope` |
| `redirect_uri /oidc_callback` | `back /oidc_callback`, also without the line |
| `session_timeout 8h` | `keep 8h`, also without the line |
| `logout_uri /logout` | a redirect from `/logout` to `/.jetgate/logout` |
| `$oidc_claim_sub` | `{login.sub}` |

- **Client secret:** jetgate does not accept `client_secret` with the secret in the configuration. Save the secret in a file of its own, and
  write `secret file /etc/jetgate/my_idp.secret;` in its place in `oidc_provider`.
- **Session:** it ends when the time of `session_timeout` has passed since the login, even if it is in use. `session_store` and
  `cookie_name` are not needed.
- **Return address:** `redirect_uri` with a complete address requires that its host is a name of the same server.
- **Not available:** `$oidc_id_token`, `$oidc_access_token`, `$oidc_userinfo`, `userinfo on`, `pkce off`, `extra_auth_args`,
  `post_logout_uri`, `frontchannel_logout_uri`, `logout_token_hint on`, `ssl_crl`, `ssl_trusted_certificate`, a different `config_url`, and
  `auth_oidc` together with `auth_basic` or `satisfy any`. jetgate reports each of them as an error at startup.
