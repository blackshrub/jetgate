# Changelog

jetgate follows [semantic versioning](https://semver.org/). [Versions and compatibility](docs/compatibility.md) describes what stays the same
within a major version.

## Changes since 1.0.0

These changes come with version 2.0.0. It is a new major version because `rules on` and the labels of four metrics no longer mean what they
meant in version 1.0.0.

### Before you update from version 1.0.0

- **Firewall:** `rules on`, which is also the default, was the OWASP Core Rule Set in version 1.0.0 and is now
  [the engine of jetgate](docs/firewall.md#how-the-engine-decides). To keep the OWASP rules, write `rules owasp` after the update.
  Version 1.0.0 does not know this line and does not start with it. [From version 1 to version 2](docs/compatibility.md#from-version-1-to-version-2)
  shows the steps, also for an update during which the OWASP rules never pause.
- **Rule files of your own:** the values of JSON and XML documents are now checked even if no rule chooses a processor for the body. The
  OWASP rules can refuse requests that they did not read before. [From version 1 to version 2](docs/compatibility.md#from-version-1-to-version-2)
  shows how to try this first.
- **Metrics:** `jetgate_rules_info`, `jetgate_rules_trial_refusals`, `jetgate_rules_asked_timestamp_seconds` and `jetgate_rules_trouble` have
  the additional label `set`, because the engine and the OWASP rules are updated separately. Check queries and alerts that compare or add
  up these metrics.
- **Name in the headers:** responses now contain `Server: jetgate` and `X-Powered-By: jetgate`, without the version. Two
  [lines in the configuration](docs/headers.md#headers-removed-by-default) leave them out.
- **PHP:** `SERVER_SOFTWARE` is now `jetgate`. It contained the version, which a page with `phpinfo()` shows to everybody.

### Security

Version 1.0.0 contains the problems listed here, [version 1.0.1](#101) corrects them. If you use 1.0.0, [update](docs/install.md#updates) to
1.0.1. Each [advisory](https://github.com/blackshrub/jetgate/security/advisories) says who is affected and what helps until the update.

- **Rules of your own that take long:** this concerns rule files with `@inspectFile`, Lua, a regular expression with look-around or a
  backreference, or one that contains a value of the request (`@rx %{ARGS.find}`). A single small request could keep all other visitors of a
  worker waiting for the time of the script, and for seconds or minutes with such an expression. Now these rules
  [run on separate threads](docs/firewall.md#custom-rule-limits), and expressions have 250 ms per request. This applies to all five phases,
  to the trial of a new rule version and to [messages of a WebSocket](docs/firewall.md#websocket-messages). The OWASP rules and the engine
  contain none of them. Messages above 64 KB are checked on these threads too, whatever the rules are.
- **Counters in rules of your own:** this concerns rule files that count by `ip` and also open a collection with a key that the client chooses,
  such as `initcol:session=%{REQUEST_COOKIES.sid}`. Some ten thousand requests with new session numbers filled the memory for collections and
  erased the counters, so a blocked address could try again. Now [each kind of collection makes room from its own entries](docs/firewall.md#custom-rules-and-exceptions).
- **Look-around in the configuration:** an expression such as `^/(?!api/)` in a path or an `if` line could take 30 to 160 ms for one long
  address or cookie, and other visitors waited. Now it has [5 ms for each value](docs/access.md#conditions), and a request that needs more
  is refused.
- **Responses in parts and in other formats:** `rules responses on` checked only whole pages in HTML and plain text. A client could still
  receive an error message of a database by asking for the page in parts with `Range`, or as JSON or XML if the application offers that. It
  also passed without a type, with two types, in UTF-16, compressed twice, and in a part that `includes` brings into a page. Now
  [all of these are checked](docs/firewall.md#responses).
- **Secrets in the records of the firewall:** `rules log` and `SecAuditLog` showed the values of session ids, signatures, private keys and
  names such as `otpCode` or `userPin`, and passwords inside an address or inside JSON in a form field. They now
  [appear as `***`](docs/firewall.md#audit-log).
- **Temporary files:** with `buffer requests` or `buffer answers` above 1 MB, with files of nginx, and for uploads to PHP, each temporary
  file looked only at its own size before it took more of the disk. Some hundred slow visitors at once could fill the last tenth, so
  databases and other programs on the same disk could not write any more. Now all files count together, and
  [the last 10 percent stay free](docs/applications.md#slow-clients). The same holds for the space that a [drive](docs/drive.md) leaves
  free.
- **WebSocket over HTTP/2 and HTTP/3:** a client could open a WebSocket and announce a body with `Content-Length`. The application received
  this line but no body. If it refused the WebSocket and kept the connection, it took the start of the next request for the body. Other
  visitors could receive wrong responses, and a stranger could reach pages behind `deny` and behind a login. In version 1.0.0, the firewall
  refuses such a request, so only blocks without it are affected. Now [a WebSocket with a body is refused](docs/applications.md) everywhere.
- **`Expect` over HTTP/2 and HTTP/3:** the application received this header together with the whole body. If it answered with an error before
  it had read the body and kept the connection, it took the body for the next request. Other visitors could receive wrong responses, and a
  stranger could reach pages behind access rules. In version 1.0.0, the firewall refused every attack of this kind that we tried. `Expect`
  and `Trailer` [now end at jetgate](docs/behind.md#what-the-application-learns) over every version of HTTP.
- **Log of the firewall over HTTP/2 and HTTP/3:** a client could keep its requests out of the file of `rules log` with a `Content-Length` of more
  than 18 digits, most of them zeros. The firewall refused an attack all the same, and the journal named it. Such a request is now refused,
  as over HTTP/1.1, and a rule that finds something [leaves its record](docs/firewall.md#audit-log).
- **Parts of a page with `replace` or `includes`:** a client that asked an application for a part of a page with the header `Range` received
  the text as the application had written it. It contained what `replace` takes away and what a condition in the page hides. jetgate now asks
  the application for [the whole page](docs/applications.md#response-rewriting) and changes it. Files that jetgate serves itself were not affected.
  Responses with some rows of a list, which PostgREST sends with status 206, still arrive, and `replace` now works in them.
- **WebSocket messages behind a long request:** with `rules websocket on`, the firewall read the request that had opened the connection again for
  every message. A client with a long `Cookie` header and many short messages could keep all other visitors waiting for seconds. The request
  is now read once for [messages that arrive together](docs/firewall.md#websocket-messages), and other visitors have their turn in between.
- **Long compressed downloads:** while jetgate compressed a long response of an application and the client took it quickly, the worker did not
  look for new requests. A few such downloads at once could keep all other visitors waiting for seconds. Only servers that use io_uring were
  affected. Now other requests have [their turn during the compression](docs/compression.md).
- **Early Hints without end:** an application that kept sending 103 responses could fill the memory of the server if a browser did not read
  them. jetgate now forwards [about 16 KB of hints](docs/order.md#predictive-loading) for each request.
- **Line breaks in messages:** if a page with `includes` had a part that could not be included, the message showed the address of the page with
  its line breaks. A client could write lines of its own into the log, also ones that look like a message of the firewall. Now
  [each message stays on one line](docs/running.md#messages-as-json).
- **Tokens in cookies and in the query:** with `token keys.json { from cookie session }`, a request with a second token under a name such as
  `session ` with a space, or `access.token` beside `access_token`, reached the application with both, although many applications read
  these names as the same. An application that left the signature to jetgate could believe a forged token. Such a request now
  [receives status 400](docs/access.md#json-web-tokens).
- **Conditions with patterns in pages with includes:** the [patterns of a page](docs/applications.md#includes) compare up to 1 MB. Behind this
  limit, a pattern counted as one that does not fit, so `<!--#if expr="$remote_addr != /^10\./" -->` showed its part to everybody. A client
  could reach the limit with a long cookie if the page compares one in many conditions. The same happened with a wrong pattern. Now no part
  of such a condition is sent, and the log names the reason.
- **Conditions with long variables:** an author of pages with includes could keep a thread of the server busy for 0.7 seconds with one page of 1 MB.
  The [conditions of a page](docs/applications.md#includes) now compare up to 16 MB.
- **Slow limits for failed logins:** `limit 10/d per client for 401` never refused anybody, and neither did any other limit with `for` that allows
  more attempts at once than its rate gives back in an hour, such as `1/h burst 5`. Rates below 3.6 requests an hour were also rounded up:
  `3/d` gave back 86 attempts a day. Every limit now takes effect at the number in its line. See
  [brute-force protection](docs/access.md#brute-force-protection).
- **Limits for failed logins:** `limit ... for 401` did not hold back `GET` requests that were sent at the same time. A client could have
  several hundred passwords checked at once before the limit refused it. Each password now takes one of the permitted attempts first. See
  [Brute-force protection](docs/access.md#brute-force-protection).
- **Certificate authorities:** if the configured authority returned a certificate for a different key, jetgate stored it in place of the
  valid one, and the site had no certificate after a restart. An authority could also keep an order going without end, so that no other
  certificate was renewed. jetgate now checks the certificate before it stores it, accepts proofs only for names that it has ordered,
  and ends an order after 15 minutes. The [current certificate](docs/certificates.md#automatic-renewal) stays in use.
- **Sudden load:** if more than 2,048 results of the kernel reached a worker at once while it returned unused memory, requests and parts of
  responses could arrive as zero bytes. The worker now returns memory only when no result is waiting. It also takes waiting results into
  account before it uses a [connection to an application](docs/applications.md#directive-reference) again. Servers that use epoll were not affected.
- **Client certificates:** a client that resumed an earlier TLS session kept its access after its certificate had expired. The session now
  [ends with the certificate](docs/certificates.md#client-certificates), and a connection that is open at this time is closed after the
  next response.
- **Names in files with passwords:** if the hashes of a file differ in cost, the time of a rejected login could reveal which names exist. After
  a restart or a change of the file, many unknown names took another time than before, while the time of a real name stayed the same. Unknown
  names now [keep their time](docs/access.md#names-and-passwords) as well.
- **gRPC:** fields that a client sent after the body of a call went on to the application. Applications with the library for Go close the
  connection in that case, which ended up to 100 running calls of other clients. jetgate no longer passes these fields on, because
  [gRPC](docs/applications.md#grpc) does not define any for requests.
- **Firewall and pages for errors:** if the firewall refused a form because of its body, and an application provided the page for the status,
  as in `errors 403 /denied`, the request for this page announced a body that never followed. The application then took the start of the
  next request for this body. Other visitors could receive wrong responses, and a stranger could hide a request from the firewall, from
  `deny` and from a login. The same applied to bodies that arrived too slowly or were too large. A request for such a page now has no body.
- **Unix sockets that jetgate opens:** with `listen unix:/home/shop/run/web.sock`, jetgate set the permissions of the new socket through its
  path. A user who owned a folder on that path could lead it to another file at this moment, and every user could then read and change a
  file of root. The socket now has [its permissions](docs/configuration.md#sites-and-their-names) from the start. Sockets in folders that only
  root can change, such as `/run/jetgate`, were not affected.
- **Firewall and internal redirects:** if a request came from a block with `rules off`, `rules watch` or other rules, through `try`, `errors`,
  an authentication service or `X-Accel-Redirect`, the rules of the block that it reached did not check it. They did not check a request
  that `deny`, a login or a limit had refused either, if an application provided the page for this status. An attack that the firewall had
  refused could reach the application of `errors 403 @page`. The rules of every block now [check the request](docs/firewall.md#configuration)
  before an application receives it, and no application receives what the firewall has refused. The page for such a refusal can be a file,
  a text or a redirect. If [an application provides it](docs/errors.md#error-pages-from-an-application), visitors receive the default page.
  A request whose body never ended or was too large is checked as well before an application provides the page for 408 or 413.
- **Firewall and copies:** with [`copy`](docs/copy.md), the second application received a form that the firewall had refused because of its
  body. Requests that the firewall has refused are not copied.
- **Responses without a body:** some applications send a body after the response to a `HEAD` request, although none may follow. If it arrived
  late, the next visitor received it as the response to another request. A connection on which such a body can still arrive is not used again.
- **Idle connections to applications:** if an application sent a second response, or closed the connection, while a worker was busy, the worker
  used this connection for the next request before it noticed. The next visitor could receive the second response, and a `POST` could fail
  with status 502. jetgate now asks the system before it uses a connection again.
- **Firewall and WebSocket:** with [`rules websocket on`](docs/firewall.md#websocket-messages), a stranger could put a message into the body of
  the request that opens the connection, for example with `POST`. The rules checked it as an ordinary body, in which the masking of WebSocket
  hides the text. An application that accepts such a request received the message without a check. These requests now receive 400.
- **FastCGI with `keep`:** all requests on a connection had the same number, so what an application sent late for one request could reach the
  next visitor as the response. Each request now [has a number of its own](docs/php.md#processes-timeouts-and-uploads).
- **Files of nginx with `satisfy any`:** a list without `deny all`, such as `allow 10.0.0.0/8;`, admitted every address, so the password or the
  authentication service next to it was not asked for. One of the conditions now has to be met, as in nginx. This also applies to files that
  version 1.0.0 converted. They contain `allow all` in this place, and `jetgate check` names the line.
- **Folders from a value of the request:** with `files /var/www/sites/{host}`, a request with the host name `.` reached the folder that
  contains all sites, where the access rules of the sites did not apply. Values from cookies, the query and patterns had the same gap, and so
  had `root` in the block of `php`. A value that is empty, that is `.` or `..`, or that begins with a dot now leads to no folder.
- **Addresses from a value of the request:** in lines such as `app {customer}.internal:8080`, a client could send a value with `/` or `?` that
  ended the host name early, and have jetgate contact any address of the internal network. With `app unix:/run/apps/{customer}.sock`, it could
  reach sockets in other folders. Such a request now receives status 502. Lines in which the client chooses the host or the port, such as
  `app 127.0.0.1:{query.port}` or `app {host}:8080` in a block for all names, are mistakes now, also if the value comes from `set`, `map` or a
  pattern. jetgate does not start with them, so run `jetgate check` with the new version before you update. Files of nginx keep working, and
  `jetgate check` lists the lines concerned. [Permitted addresses](docs/applications.md#an-address-that-depends-on-the-request).
- **`X-Forwarded-For`:** applications and authentication services received what a client had written into this header, followed by its real
  address. Many of them take the first address, so a client could pretend to be in the own network. They now receive the address of the client
  alone. If another server stands in front of jetgate, [name it with `trust`](docs/behind.md#what-the-application-learns). The log names the
  line if it is missing.
- **Headers about the visitor:** if only one block told the application who has logged in, for example `/admin/*` with `app-header X-User {user}`
  or with `ask` and `pass X-User`, a client could send this header itself to every other path of the site. An application that trusts it
  everywhere took the client for the person named there. jetgate now [removes such headers](docs/behind.md#what-the-application-learns) from all
  requests to the application. If a proxy in front of jetgate sets the same header, pass it on with a line such as
  `app-header X-User {header.x-user}` in the blocks concerned.
- **Headers of other proxies:** the list of headers that applications receive only from
  [servers that you trust](docs/behind.md#what-the-application-learns) has 20 more names, among them `Client-IP`, `X-Originating-IP`,
  `CF-IPCountry`, `Remote-Groups` and `X-Auth-Request-User`.
- **Internal redirects:** a condition such as `if {path} ~ ^/staff/ { login … }` applied only to the address that the client requested. With
  `/v1/* rewrite ^/v1/(.*)$ /{1}`, `/v1/staff/a` was delivered without the login, and `/` showed an index page that a condition closed. The
  access rules and limits of conditions now apply to every path that a request continues with, through `rewrite`, `try`, `errors`, an index
  page or `X-Accel-Redirect`, and to scripts such as `/admin.php/x`. For a path that only the server itself may use, write
  [`internal`](docs/configuration.md#named-blocks-and-internal-paths) in place of `deny all`. In files of nginx, `if (…) { return 403; }` of
  a server now also applies to internal redirects, as in nginx.
- **`X-Accel-Redirect`:** if an application puts a file name from the request into this header, as in `/files/../secret/a.txt`, jetgate left
  the folder and sent the other file. A path with `..` in this header is now answered with 404, as in nginx. In files of nginx,
  `proxy_ignore_headers X-Accel-Redirect` had no effect, so an application could open `internal` paths in spite of it. It now applies, also
  for `X-Accel-Limit-Rate` and `X-Accel-Buffering`. In files of jetgate, write
  [`cache-ignore X-Accel-Redirect`](docs/configuration.md#named-blocks-and-internal-paths).
- **Files behind One-Line Sign-On:** if an application answered with `X-Accel-Redirect` and no `Cache-Control`, jetgate sent the file without
  `Cache-Control: private`. A CDN or another cache in front of jetgate could store it and give it to visitors who had not signed in. The
  [line](docs/access.md#one-line-sign-on) is now there, as it is for every other response behind this login.
- **`X-Accel-Redirect` to another application:** if the first application said `Cache-Control: private` and the second one said `public`,
  only the word of the second one reached the client. A CDN in front of jetgate could store the response to one user and give it to others.
  A `private`, `no-store` or `no-cache` of the first application [now stays](docs/configuration.md#named-blocks-and-internal-paths), unless
  the second one answers with an error.
- **Sign-out of One-Line Sign-On:** a copy of a session cookie was accepted again after a restart of jetgate, and the other servers of a
  cluster never heard of the sign-out. A [sign-out](docs/access.md#signing-out) now outlives restarts and crashes, and applies to all
  servers of the cluster.
- **Conditions about the visitor:** `if {user} is bob { deny all }` had no effect, because conditions were evaluated before the login, when no
  name was known. An account that such a condition refuses was admitted, and `if {user} is not alice { respond 403 }` refused everybody. The
  same applied to `{login.email}`, to claims of a token that only a path requires, to names that `ask` fills with `set`, and to `map`, `set`
  and `rewrite` lines with such a value. These conditions now [apply as soon as the visitor is known](docs/access.md#conditions-about-the-visitor).
  In files of nginx, `if ($remote_user = …)` uses the name that the request contains, as in nginx.
- **Drives (WebDAV):** three ways led past the access rules of a folder in a [drive](docs/drive.md#security-properties). Each of them needed
  an account for the drive.
  - A condition that judges the path through a `map`, a name from `set`, a pattern or another condition did not apply to the target of a copy
    or move, nor to the content of a folder that was copied, moved or deleted. It now applies to the target, and whole folders stay as they are.
  - Without the slash at the end, as in `PROPFIND /private`, a program saw the names of the files in a folder with a login of its own. The
    rules of the folder now apply with and without the slash.
  - A lock on a folder also locked the drives of other people below it, so they could not save their files. Such a lock is refused.
- **Patterns without a space:** `~^/private/ deny all`, without a space after `~`, was read as the name of a path that no request has. The
  line had no effect, the folder stayed open, and `jetgate check` called the file valid. It is now a pattern, as in nginx. If a line contains
  a path that no request can have, such as `/my%20files/*`, `/a//b` or `/page?id=1`, `jetgate check` says
  [what to write instead](docs/configuration.md#paths).
- **Rules by method:** many applications carry out the method that a header names, such as `X-HTTP-Method-Override: DELETE`. `except GET, POST
  { deny all }` and conditions such as `if {method} is DELETE { deny all }` went by the first line of the request only, so a `POST` with this
  header passed and the application deleted the entry. Both methods [now have to be allowed](docs/access.md#methods-named-in-a-header). If you
  use such rules for WordPress, list `PUT`, `PATCH` and `DELETE`, because its editor saves in this way. In files of nginx, this applies to `GET`,
  `HEAD` and `OPTIONS` requests that name another method.
- **Other spellings of a closed path:** many applications respond to `/ADMIN/x`, `/admin;/x`, `/admin%20/x` or `/xmlrpc.php/` as they do to
  the path without these signs. jetgate compared a rule such as `/admin/* deny all` only with the path as it was written, so these requests
  reached the application. The rules now apply to [other spellings of a path](docs/access.md#other-spellings-of-a-path) too. Before you
  update, check rules like `/admin/*`: they close `/admin` as well if an application responds there. If this path is to stay open, add
  `/admin allow all`. A path that a block of its own leaves open stays open, also if `location / { deny all; }` closes all others.
- **Access rules next to `rewrite`:** a path block with `login`, `deny`, `limit` or another access rule and a `rewrite` to another path did not
  apply its rule. `/admin/* { login ./users; rewrite ^/admin/(.*) /index.php }` admitted everybody. The rule of the block now
  [applies first](docs/access.md#conditions-and-internal-redirects). In files of nginx, `rewrite` comes before the access rules, as in nginx.
- **`try` with another name:** with `try {path} {path}.html`, `/secret` delivered the file `/secret.html` without the login, the refusal or
  the limit that the block for `/secret.html` contains. These rules now apply. Files of Caddy with `try_files` had the same gap.
- **External authentication:** the service received the path as the client had written it, while jetgate selects the file by the resolved
  path. A service that closes `/files/` as text admitted `//files/a.pdf` and `/public/../files/a.pdf`. It now receives the resolved path.
- **PHP:** an access rule or a limit of a path did not apply to its scripts in three cases: if something followed the name of the script, as
  in `/xmlrpc.php/x`; if a path had `internal` and a `php` line; and if a request reached the path through `try`, `errors` or an index page.
- **PHP:** a script in a path with a login of its own, such as `/admin/* login ./users`, responded with 404 and now runs. The same applies to
  other paths that only hold settings, such as `/media/* expires 1h`. [One line](docs/php.md#handled-without-configuration) keeps scripts off.
- **Error pages:** a page for an error did not ask for the login, the token or the authentication service of its own path. With
  `errors 404 /staff/lost`, everybody could see the response of the application behind `/staff/*`. The rules of the path now apply.
- **Firewall and compressed responses:** with [`rules responses on`](docs/firewall.md#responses), a page in Brotli or Zstandard whose
  compressed data was damaged or ended with an error was delivered although the firewall had not seen all of its text. An error message of a database could reach
  the visitor in this way. The firewall now checks everything before the damage, as it did with gzip and deflate.
- **Limits:** the limits of a path did not count requests that reached it through `try`, `errors`, an index page or `X-Accel-Redirect`.
- **`file` with a value of the request:** `file /var/www/{query.name}` sent hidden files, backups and the source of PHP scripts. They now stay
  closed, as in every other folder.
- **Files that stay closed:** copies of keys, configurations, databases and scripts are no longer sent if they are compressed, such as
  `server.key.gz` and `dump.sql.7z`, or if they have a number or a date, such as `server.key.1`, `config.php.1` and `dump.sql-20261231`.
  [The complete list](docs/access.md#files-that-stay-closed) also contains `.dump`, `.backup` and copies such as `config.php_old`.
- **HTTP/3:** a request whose body was shorter than its `content-length`, followed by trailers, was passed on as if it were complete. An
  application that answers before it has read the body then took the start of the next request for the missing bytes. A stranger could hide
  a request from the firewall this way, and other visitors could receive responses that were not meant for them. jetgate now refuses such a
  request, and a connection to an application is not used again after it. HTTP/1.1 and HTTP/2 were not affected.
- **HTTP/2 and HTTP/3:** `timeout send` did not end a response that its client did not accept. A client could request 100 large files over one
  connection, accept nothing, and keep 8 MB of memory occupied for as long as it liked. Such a response now ends
  [after `timeout send`](docs/applications.md#slow-clients), also if the client accepts a byte now and then. For files, one connection holds
  as much in memory as its client has accepted before, and at least 256 KB.
- **Memory of the server:** responses that jetgate compresses while it sends them had no such limit. A client could request 100 of them over one
  connection, accept nothing, and keep 23 MB of memory occupied. The limit of a connection now applies to them as well. Up to 64
  clients that accepted nothing could also prevent a worker from compressing the responses for everybody else. They now lose their place after
  5 seconds. When the [memory of the server](docs/running.md#memory-limit) or of its container runs short, jetgate ends the responses that
  nobody accepts sooner, compresses less, and closes new connections until there is enough again. A container with 512 MB, which 100 such
  connections could stop within two seconds, now continues to serve its visitors. The new line `memory 2G` sets a limit below that of the machine.
- **Many requests over one connection:** with HTTP/2 and HTTP/3, jetgate passed on all requests of a connection at once, and the system kept up
  to 128 KB of each response that the client did not accept. In a container with 512 MB, 300 connections with 100 such requests each could use up
  the memory in this way. Requests now [wait until there is memory for them](docs/running.md#memory-limit). Such a container continues to
  serve its visitors, and so does one with 150 MB left under the requests of 60 connections.
- **Connections that jetgate gives up:** the system kept what the client had not accepted for some minutes, up to several megabytes for each
  connection. It now discards this data at once.
- **HTTP/2 and HTTP/3:** a client can repeat a long header field with one byte, and the firewall read all of it each time. With 48 KB, eight
  connections could make other visitors wait for more than three seconds. Only a few long requests of one connection now wait for a worker at
  a time. Requests with short header fields go first, also those that arrive meanwhile.
- **HTTP/3:** somebody who could read the packets of a visitor was able to end the connection of this visitor. The value for it was in the
  response to a packet that arrived at another address of the same server. IPv4 and IPv6 count as two addresses, so most servers are
  affected. Each address now has a key of its own.
- **HTTP/3 and forged addresses:** somebody who sends packets in the name of another address could have jetgate send up to 70 times as many
  bytes to it. An address that has not answered now receives at most three times what came from it, whatever the reason. A whole connection
  can send 6 KB beyond this, so that a phone that changes its network goes on without a pause.
- **Cache:** a page that the application made for one user could be delivered to another user of the same site. This was possible if jetgate
  told the application who the user is, for example with `ask … { pass Remote-User }`, with `app-header X-User {user}` or with the name in a
  client certificate, and if the application did not mark the page as `private`. jetgate now stores such a page only if the key of the cache
  contains the name, and `jetgate check` names each block to which this applies. Pages that an earlier version has stored there are no longer
  used. Visitors without access were never admitted. Reported by [Arrizki Sydiq](https://github.com/arizkis).
- **Cache keys with several values:** the values of a `cache-key` stood side by side without a border. With
  `cache-key {host}{uri}{user}`, the user `b` received the stored page `/account` of the user `bob` at the address `/accountbo`. With
  `{host}{uri}{cookie.theme}`, a client without an account could replace the page `/login` for everybody. The key now also contains
  [the length of each value](docs/cache.md#which-requests-share-a-response).
- **Cache keys with `{path}`:** a path may contain an encoded line break. In programs built from the source code of 31 December 2026 or later,
  the path `/hidden%0a/hidden` could name the stored page of a block that is closed to this client, with a key such as
  `cache-key {host}{path}`. Version 1.0.0 is not affected. The key of such a path now contains
  [the length of each value](docs/cache.md#which-requests-share-a-response) too.
- **Cache and names that applications read differently:** a cookie such as `user.id`, which PHP reads as `user_id`, was not noticed by
  `cache-private {cookie.user_id}` or by a key with this cookie. The page made for it was stored for clients without the cookie. The same
  applied to a cookie that was sent twice or without a value, and to query parameters such as `l%61ng`. jetgate no longer stores
  [these responses](docs/cache.md#which-requests-share-a-response) for others.
- **Cache and conditions:** with `if {cookie.role} is admin { app-header X-Role admin }` and `cache 10m`, everybody could receive the page that
  the application had made for an administrator. The same applied to values from `map` and `set`, and to `Vary` with the name of a header that
  jetgate sets. What the configuration itself decides is now a part of every key, so these visitors receive
  [separate responses](docs/cache.md#which-requests-share-a-response).
- **Cache and error pages:** with a `cache-key` of its own, or with a named block for the same application, a page behind a login could be
  delivered as the page for status 401, and so could a page that an application had released with `X-Accel-Redirect`. A purge with `PURGE`
  removes all responses of an address.
- **Memory of the cache:** a page that a slow client was still receiving no longer counted once newer pages had taken its place. A hundred
  clients that each requested another page of 30 MB and did not read it made a server with a cache of 256 MB use 2.9 GB. Such a page now
  counts until its last client has received it. While there is no room, clients receive
  [responses that are not stored](docs/cache.md#responses-that-are-not-stored).
- **Copies of uploads:** with [`copy`](docs/copy.md) and `rules off`, each upload of up to 64 MB was held in memory until it was complete,
  and no limit counted it. Ten clients that stopped shortly before the end of a 30 MB upload took 300 MB. Now the first application reads an
  upload as it arrives. With [`buffer requests`](docs/applications.md#slow-clients), large uploads wait on disk until they are complete. All
  copies of a worker together take at most 64 MB. The second application still receives only complete uploads.
- **Responses that stay out of the cache:** `cache-leave-out` had no effect with a header of the response, such as `{answer.x-private}`, with
  `{status}` and with a `map` over them, and neither had `proxy_no_cache` with `$sent_http_x_private` in files of nginx. `jetgate check` said
  nothing about it. A page that such a line should keep out of the cache was stored, and other visitors could receive it. These lines now
  [take effect](docs/cache.md#directive-reference), also when the application confirms a stored page with status 304. In
  that case `{app.header.x-private}` had no effect either.
- **Cache and upgrade:** the cache begins empty once after the upgrade, so that no page remains that version 1.0.0 has stored for others.
- **Cache and logins that jetgate sends:** with `app-header Authorization "Bearer {cookie.token}"`, the page of one user was stored for
  everybody. It is now only stored if the application marks it as `public`, as if the user had sent the login.
- **Cache and ports:** sites with the same name on different ports shared their pages if they used the same application. A visitor of one site
  could receive the page of the other by adding its port to the host name.
- **External authentication:** `{ask.remote-user}` contains what `pass Remote-User` forwards, so each user can have stored pages of their own:
  `cache-key {host}{uri}{ask.remote-user}`.
- **PROXY protocol:** `trust ... from proxy` now also applies to sites with `tcp://` and `tls://`. Before, such a site with
  `listen ... proxy` believed every client that could reach the port. A stranger could therefore pass `allow` and `deny` with an invented
  address, which was also in the log and in what the application received. The address that a client claims to have reached
  (`{front.address}`, `{front.port}` and `app-proxy`) is only believed from these servers as well.
- **PROXY protocol without a `trust` line:** `jetgate check` names each port with `proxy` where everybody may say who the client is.
  `trust none from proxy` believes nobody. A line such as `trust from proxy`, without addresses, believed everybody and is now a mistake.
- **Files of nginx with `proxy_protocol`:** without `set_real_ip_from` and `real_ip_header proxy_protocol`, `allow`, `deny` and the limits
  use the address of the server in front, exactly as in nginx. Before, jetgate used the address that this server named, and a client that
  reached the port directly could invent one. `set_real_ip_from`, `allow` and `deny` are also read in `stream`.
- **Files of nginx with `set_real_ip_from`:** without `real_ip_recursive on`, only the last address in the header counts, as in nginx. Before,
  jetgate also accepted the address before it if the last one was in a trusted network. A client in such a network could therefore choose its
  own address and pass `allow`, `deny` and limits. If you have several servers in front, write `real_ip_recursive on;`. A line `trust` accepts
  only the last address if it [ends with `last`](docs/behind.md#header-in-each-request).
- **Lines that are left out with `# jetgate: skip`:** if such a line decides who gets in, for example `auth_pam`, `AuthLDAPURL` or
  `http-request deny`, `jetgate check` now names it each time and says what can take its place. Before, the path was open without a word.
  `jetgate check` also names an `alias` without a slash at its end, where nginx finds no files and jetgate delivers them.
- **Files of the server:** if `JETGATE_STATE` names a folder of another user, jetgate now [warns](docs/certificates.md#storage) that this user
  can replace its keys, and a named pipe in this folder no longer prevents the start. With `umask 0`, other users could change files and
  folders that jetgate had created. The usual folder `/var/lib/jetgate` of the packages was not affected.
- **Folder of a `cache-store`:** if the folder of one store was inside the folder of another, a worker process that an attacker had taken over
  could make jetgate create a folder in a place that only root can change. The worker processes now create such folders themselves.
- **Programs with the same user as jetgate:** if `user` named a user that other programs also have, such as `www-data` for the PHP scripts of a
  site, one of these programs could stop or pause the whole server, although root had started it. This is
  [no longer possible](docs/running.md#user-and-permissions). The packages create a user of their own, `jetgate`, and were not affected as
  long as the configuration did not name another one.
- **UDP services:** a client with many ports, or datagrams with a forged sender, could use up all UDP ports of the machine. New clients and
  the DNS lookups of other programs then failed. jetgate now uses at most three quarters of the ports, and a flood ends its own sessions
  first. [Many clients](docs/udp.md#many-clients) describes the order.
- **UDP services:** an answer that came too late could reach another client that had received the port in the meantime. A port now remains
  reserved for 30 seconds after a session.
- **UDP services:** a client that `deny` excludes no longer creates a session. The log contains one line a minute for each of them, so
  nobody can fill a disk with refused datagrams. The metrics show the correct number of open sessions.
- **UDP services:** what clients had sent was kept without a common limit until the application answered. 6,000 long datagrams within a second
  took 340 MB of memory. jetgate now keeps at most 16 MB for each worker, and the first datagram of a new client still finds room.
- **TCP services with names:** a TLS greeting in thousands of tiny pieces cost far more processor time than it cost the sender. jetgate now
  reads 64 pieces at most.
- **[Cluster](docs/cluster.md#failures):** if a purge did not reach a server within 62 seconds, for example because the network drops large
  packets, nobody was told, and this server continued to deliver the old page. A server now notices that it lacks a purge, clears its caches
  and logs a warning. The sender names that server in its log. Servers with version 1.0.0 and with later versions work together, but version
  1.0.0 does not notice it.
- **Cluster:** somebody on the network between the servers could send the last message of a server that ends to another one, which then kept
  pages although it lacked a purge. This message now says how many purges there are.
- **Cluster:** messages from an address that is not in the line `cluster` are now discarded before they are decrypted, as the documentation
  already said. Before, a stranger who could reach the port was able to keep the servers from hearing each other. If an address translation
  between your servers changes the address of the sender, exclude them from it.
- **Certificates behind a CDN:** a CDN such as Cloudflare can ask this server over `https://` for the proof that a certificate authority
  wants to see over `http://`. jetgate did not answer there, so the certificate was not renewed. It now
  [answers on both ways](docs/certificates.md#sites-behind-a-cdn).
- **Cluster:** when a server hands on the proof for a certificate, the others name it in their logs. The documentation now says what somebody
  [who controls one server](docs/cluster.md#security) can do to the others.
- **Commands for a running server:** every user of the machine could prevent `jetgate reload`, `jetgate setup` and other commands from finding the
  server, for example the reload after a new certificate. The command then reported several servers or none, or it waited without end.
  Commands now look for [servers of root and of the user who runs them](docs/running.md#fail-safe-configuration) first. The server itself
  was not affected.
- **Compression:** if another website makes a browser request something in the background, and the browser sends the cookies or the password of
  its user with the request, the response is no longer compressed. This stops the usual form of the
  [BREACH attack](https://en.wikipedia.org/wiki/BREACH), which guesses a secret in a page by the length of the responses. Links from other
  websites, and websites that may read the response, still receive it compressed.
- **Compression:** each part of a streamed response now has a random length of its own. Before, only the first part had one, and its shortest
  and longest lengths were as frequent as all others, which made averages easier.
- **Redirects to another host:** an application that redirects to its own internal address could lead visitors off the site. For
  `GET //evil.example`, jetgate turned `http://10.0.0.5:3000//evil.example/` into `//evil.example/`, which is another host to a browser.
  Redirects of the configuration with a part of the request behind a slash, such as `return 302 /$1`, did the same. Now
  [only an address that the configuration itself begins with `//`](docs/applications.md#redirects-and-cookies) leads to another host.
- **Logs, passwords and certificates in the folder of a site:** this concerns servers on which another user can change the folder of a log, of
  a file with passwords or of a certificate, as on a server that several customers share. With a named pipe or a folder in place of the file,
  that user could stop all sites: requests with a password waited without end, `jetgate reload` did not finish, and after a restart no site
  answered. A file with more than a million short lines in place of the passwords took several hundred megabytes of memory. A symbolic link in
  place of a folder above a log could have a server that runs as `root` create the log in a folder of `root`. Now a start goes on without such a
  file and names it, and the other sites answer: for [logs](docs/running.md#if-a-log-cannot-be-opened),
  [passwords](docs/access.md#names-and-passwords) and [certificates](docs/certificates.md#if-a-file-is-missing-or-damaged). A file with
  passwords can have up to 4 MB and 50,000 lines. `jetgate reload` still refuses a certificate or a key that cannot be used.
- **Files with passwords of Apache:** with a configuration of Apache, a missing file in `AuthUserFile` kept all sites from starting. Now nobody
  gets in [where a section of the configuration requires this file](docs/switching.md#apache), and everything else is served.
- **Permissions of the configuration:** `jetgate setup` takes the start page of the package out of `jetgate.conf` when you add a site without a
  domain. Every user of the machine could open the new file for a moment, even if the one before was open to `root` only, and the file lost
  its owner and its group. Now it keeps both, and no other user can open it in the meantime.
- **Lists in files of HAProxy:** jetgate took a list such as `acl closed path_beg "${CLOSED[*]}"` for a single path. With `/admin /private`
  in the variable, `http-request deny if closed` refused nobody, visitors could open both paths, and `jetgate check` did not report it. Now
  [each path of the list counts](docs/switching.md#haproxy), as in HAProxy.
- **Folders in `Include` of Apache:** with `Include conf.d/*`, jetgate read the files in this folder and left out those in its subfolders. If a
  file there closed a path, for example with `Require all denied`, visitors could open it, and `jetgate check` did not report the file. Now
  [all subfolders are read](docs/switching.md#apache), as in Apache, also with `Include conf.d`.
- **Switches in capital letters in files of nginx:** nginx reads `ON` like `on`, jetgate did not. With `proxy_ssl_verify ON` it accepted any
  certificate of the application, so somebody on the way there could read and change the traffic. With `modsecurity ON` the firewall only
  watched and did not refuse attacks. Now [`ON` and `OFF` count as in nginx](docs/switching.md#directives-of-nginx).
- **`<Directory>` in files of Apache:** jetgate left out a section with `*`, `?` or `[...]` below the folder of the site, such as
  `<Directory "/var/www/*/private">`, and one whose path contains `//`, `/./` or `/../`. Visitors could open what the section closes, and
  `jetgate check` only showed a note. These sections now [count as in Apache](docs/switching.md#apache), also for `AllowOverride`. A section
  for a single file did not count either, and now it does, also if the file is created later. A path that does not begin with a slash now stops
  the start, and the message says what to write.

### Building from source

- [`jetgate -V`](docs/install.md#build-from-source) now names the commit of a release build so you can compare it with
  the commit in a security advisory. In a Git checkout it adds `with changes` for edits to tracked files.
  A tracked file name outside UTF-8 no longer hides the [commit](docs/install.md#build-from-source).
  Moving a file back into place clears `with changes` again even when the file keeps its original date.
  A source archive keeps its original commit.
- Editing a tracked file such as the README and restoring it now updates the label on each rebuild.
  A parent directory named `release` no longer makes test builds track the commit.
- The [package repository script](docs/install.md#check-a-package) now stops before copying any packages if one would
  replace a published file with different contents. It used to report the conflict after overwriting the local copy.
- The [profile training client](docs/install.md#build-from-source) builds with `--locked` again. Its lockfile now includes
  the local HTTP/3 and handshake dependencies, so Cargo can also prepare the source archive.
- The [lockfile in `fuzz`](docs/install.md#build-from-source) now includes the shared `lookaround` and `plain` crates.
  Cargo can read all five workspaces with `--locked` again. The [source directory guide](CONTRIBUTING.md#where-things-are)
  covers the server workspace. The alerts library now enforces the documented ban on `unsafe` code.
- The [comparison client](docs/numbers.md#test-method) counts a repeated page once and keeps the full times in
  `times.tsv`. Two different times could previously look like a tie in that file. A query can follow the host directly,
  and the part after `#` stays with the client. Profile training checks which visits arrived even when the count is right.
- [Profile training](docs/numbers.md#test-method) now stops if a visitor fails or a comparison reports different answers, errors or
  missing visits. It also stops if the site or any forwarding mode left no counts. A failure in one worker could
  previously leave the build running with incomplete counts.
- The [third-party notices](docs/install.md#check-a-package) in packages, containers and binary archives now include
  `unicode-normalization` and `tinyvec`.
- The [source archive](docs/install.md#build-from-source) now includes the exact dependencies of the client used to train the release build.
  Packaging from the extracted archive preserves the commit time without Git.
- [Fuzz targets](docs/security-testing.md#fuzzing) for cargo-fuzz are in `fuzz/`: HTTP/2, HTTP/3 and QUIC connections, HPACK, QPACK,
  gRPC-Web, FastCGI responses, cluster messages, the first message of a TLS handshake, compressed bodies, WebDAV, signed tokens and the
  archive of a rule update. Six more read HTTP/1.1, WebSocket frames, the PROXY protocol, certificates and keys, pages with includes, and
  configuration files of jetgate, nginx, Apache and HAProxy.

### Configuration reference

- The [gRPC guide](docs/applications.md#grpc) now explains why an idle connection to the application closes after 5 seconds with
  `app-proxy` and after 60 seconds without it.
- [Lines that jetgate reads from other servers](docs/directives.md) lists every directive of nginx, Apache, HAProxy and Caddy that jetgate reads,
  and those that it accepts without effect. A test compares the page with the program.
- The [configuration tables](docs/directives.md) now check each line separately. Previously a missing import could make an unsupported
  Caddy directive appear to work, and a single notice for several lines could hide which ones jetgate ignores.
- An [Apache site](docs/switching.md#apache) can turn Early Hints back on when the main file turns them off.
  An [HAProxy backend](docs/switching.md#haproxy) keeps its retry count even without a separate `retry-on` line.
  jetgate no longer describes either setting as unused.
- When you [run jetgate under the name nginx](docs/running.md#migrating-from-nginx), `jetgate check` recognises
  `daemon off` and explains which `error_log` receives messages in the background. It points out a missing destination
  or an unknown log level, a repeated `daemon`, a mistake in its value or braces where either line needs a semicolon.
- In a [`stream` block](docs/tcp.md#migrating-from-nginx), the suggested correction for a conditional `access_log`
  keeps the quoted file name, the other options and the rest of the line.
- [The language of rule files](docs/rules.md) lists everything that a rule file of your own can contain: variables, operators, transformations,
  actions, directives with their defaults, and the functions for Lua scripts.
- The other pages now also describe what works without a line in the configuration: how [files are delivered](docs/configuration.md#how-files-are-delivered),
  the pace of [health checks](docs/applications.md#self-healing-load-balancing), the [start of a TLS connection](docs/certificates.md#fast-and-safe-start-of-a-connection),
  the [error pages and limits of a sign-in](docs/access.md#properties), and the limits of drives, scripts and TCP and UDP services.

### Measurements

- A [memory check for slow clients](docs/numbers.md#test-method) could report zero just after a successful request.
  The integration tests now read the server's resident anonymous pages directly. The benchmark results are unchanged.
- [`bench/accuracy`](bench/accuracy/README.md) measures how many attacks a firewall blocks and how many ordinary requests it refuses. It
  sends the public data of the WAF Comparison Project with that project's own tool to jetgate, ModSecurity, Coraza and open-appsec. The
  folder holds the program and the settings of each firewall, and no results yet. Two more tests send
  [110,267 attacks that worked](bench/accuracy/attackers/README.md) against a real database, shell, browser or parser, and
  [6,801 forms, JSON and XML bodies of unusual shape](bench/accuracy/shapes/README.md) that five common frameworks read.
  [The requests that show 2,634 known holes](bench/accuracy/holes/README.md) of the last ten years can also be sent while ordinary traffic
  runs, as RFC 9411 describes it.
  [`padding.py` and `gotestwaf.py`](bench/accuracy/README.md#more-tests) hide attacks behind up to 8 MB of ordinary text and
  run GoTestWAF by Wallarm.
- The [field benchmark](docs/numbers.md#test-method) records separate results for the OWASP rules and the jetgate engine on the
  same cores. The [version comparison](docs/numbers.md#comparing-two-versions) can select the rules for each program and rejects
  samples taken on different CPUs in the same pass.
- The [cache benchmark](docs/numbers.md#test-method) now gives HAProxy room for a 64 KiB body and its headers in one buffer.
  The [repeat with all eight servers](bench/results/cache-1.0.0/README.md) includes every sample and the original HAProxy rates.

- On two sockets, the [benchmark runner](docs/numbers.md#test-method) now keeps the client and application together on
  the socket opposite the server when they fit. Previously, a single connection could reach either socket and change the result.

- [Response comparisons](docs/numbers.md#test-method) now recognise the same cache lifetime across a change of the second.
  Previously, two identical responses a second apart could appear to disagree about `Expires`.

- [The comparison client](docs/numbers.md#test-method) records the page it timed on the first visit, even when a larger
  page came first on the list. It distinguishes ties from missing times and checks the options and page list before writing results.
- [`bench/visitors.py`](docs/numbers.md#test-method) reports extra files before writing a new set of pages. A smaller count
  in the same directory could leave old pages in the compression test.
- [Field runs](docs/numbers.md#test-method) now record a competitor with five disturbed attempts as having no result at that load.
  An incomplete run, a failed job or a missing clean result for jetgate still stops publication.
  When a competitor gives no answer after a disturbed attempt, the summary now records only the final outcome.
- On phones, the [benchmark charts](docs/numbers.md) now show core counts on a separate line.
  Long workload names could cover the first two column headings. The One-Pass Engine diagram now has a description
  that also fits its side-by-side layout on phones.
- The README links to the [charts for phones](docs/numbers.md#charts-for-phones) beside the wide charts.
- The [field report](docs/numbers.md#rebuild-the-tables-and-charts) now shows the number of passes for each workload when they differ.
  For [10,240 connections on two cores with the firewall on](bench/results/field/2-cores.md#2-cores--varied-requests--firewall-on),
  the report now shows both disturbed passes of Apache beside the one without a usable answer. When servers use different
  numbers of connections, one missed pass is counted just once.
- The [benchmark tables](docs/numbers.md#rebuild-the-tables-and-charts) now label memory in MiB and convert it to GiB
  in the example for Traefik. Earlier tables labelled the same MiB values as MB. Peak memory includes open files held
  in memory. The main comparison now checks for enough responses to compare memory, as the charts do. The samples have not changed.
- [Benchmark exports](docs/numbers.md#rebuild-the-tables-and-charts) keep the original pass numbers when a server misses a pass.
  The publisher checks every load and percentile before replacing tables and distinguishes disturbed runs from missing responses.
  It also stops if a pass omits a server that should have taken part in a load.
- [Throughput by workload](docs/numbers.md#throughput-by-workload) now labels the lowest ratio even when another server leads.
  The connection tables identify the fastest competitor and show both rates in requests per second.
- The [benchmark tables](docs/numbers.md#throughput-by-core-count) and charts now use the core count from the current samples.
  The [connection tests](docs/numbers.md#from-1-to-10240-connections) show how many connections the client requested and how many it used.
- The [upgrade test and chart](docs/numbers.md#zero-loss-upgrades-under-load) now label reloads separately from takeovers.
  A takeover also changes the configuration. The old label counted only the reloads as changes.
- The [upgrade test](docs/numbers.md#zero-loss-upgrades-under-load) now keeps late answers out of the last tenth of
  a second. It stops the test processes after an error and reports a failed client instead of waiting for missing counts.
- The [diagram of a partial move](docs/switching.md#change-over) and the diagram of a request in the README now stand still
  when you turn on reduced motion.
- The [upgrade chart](docs/numbers.md#zero-loss-upgrades-under-load) now shows the recorded duration and can show a run
  with no answers. Its description and the first picture in the README now use the recorded number of requests lost.
- The wide [comparison charts](docs/numbers.md#rebuild-the-tables-and-charts) can now show a single group of workloads or
  zero comparisons for a metric. A narrow chart already handled both cases.
- [Rebuilding the tables and charts](docs/numbers.md#rebuild-the-tables-and-charts) from `bench/results/field` now preserves the
  original samples. Previously, the command deleted its input and stopped.
- All [benchmark results](docs/numbers.md) now come from three passes of the released version 1.0.0. They include the reverse proxy with 1 to
  10,240 connections and the firewall off, and the page lists the two comparisons in which another server leads.
- [Comparing two versions](docs/numbers.md#comparing-two-versions) now runs only jetgate as the server under test, checks
  p99.9 latency and rejects incomplete or mismatched runs. The workloads verify network and mount isolation before setup.

### Moving from another web server

- When you name an [OpenResty or nginx installation folder](docs/switching.md#check-the-existing-configuration),
  jetgate now finds `conf/nginx.conf` even when there are no configuration files at the top level.
- An [nginx folder](docs/switching.md#directives-of-nginx) can start with a file that describes an exporter,
  a certificate issuer or a health check. Its sites now load in either file order.
- [Moving sites](docs/switching.md#change-over) from two installations of the same program now keeps both sets of shared settings.
  A second nginx installation could lose its groups of applications or replace those of the first one.
  You can use a folder for one move and its main file for the next. A file outside the active configuration
  can no longer keep out a setting such as `dns`.
- A jetgate site called `mgmt` or `otel_exporter` can start with an exact path, a quoted path or a pattern.
  An [nginx condition](docs/switching.md#directives-of-nginx)
  still reads as nginx when its brace is on a line of its own. When an [Apache main file](docs/switching.md#apache)
  includes a jetgate site with a missing brace, `jetgate check` now points to the unfinished block.
- A file with just an [nginx group or table](docs/switching.md#directives-of-nginx) is recognised across line breaks.
  In a folder, an empty file or one with only comments no longer hides the language of the next file.
  A jetgate site named `upstream`, `location` or `geo` is no longer taken for an nginx block.
  A semicolon on a jetgate line such as `header X-Shop yes;` no longer makes the file look like nginx.
  The check says what to do when a group has no server or the file defines no site.
  It can also point out a [missing space after a semicolon](docs/configuration.md#how-a-line-is-written).
- A `#` in a quoted file name no longer hides an [nginx block](docs/switching.md#directives-of-nginx) on the same line.
- During a [partial move from nginx](docs/switching.md#change-over), `jetgate switch` now rewrites a whole `listen` or `include`
  directive even if it continues on the line after a comment.
  A jetgate log format such as `{method};http{status}` is no longer mistaken for an nginx block.
- [`jetgate convert`](docs/switching.md) writes texts such as the `"{}"` in `return 200 "{}"`, and entries of a `map` such as `"#a" 1`. It
  stopped there with "cannot write this configuration".
- An Apache configuration or a [`.htaccess` file](docs/switching.md#apache) with many lines is read faster. A `.htaccess` of 64 KB with a mistake
  in every line kept `jetgate check` busy for up to 9 seconds.
- [Switches in nginx files](docs/switching.md#directives-of-nginx) keep their meaning with capital letters.
  For example, `proxy_buffering OFF` now sends the answer on as it arrives, just like `proxy_buffering off`.
  `add_header_inherit` also accepts `ON`, `OFF` and `MERGE`.
- With `gzip on` and `brotli off` together, jetgate still offers [all three compression methods](docs/compression.md#migrating-from-nginx).
  The check now points this out and shows how to choose just the methods you turned on.
- A `location` with `brotli on` or `zstd on` can turn [compression](docs/compression.md#migrating-from-nginx) back on under
  a block that turned it off. The check also points out unknown settings and says when jetgate still uses precompressed files.
- A `server` of nginx that listens on port 80 alone can have a [pattern as its name](docs/switching.md), such as
  `server_name ~^(.+)\.example\.com$`. jetgate refused such a file with "is not the name of a site".
- Each [HAProxy backend](docs/applications.md#migrating-from-haproxy) keeps its own WebSocket idle timeout.
  A `timeout tunnel` on the default backend could shorten the wait on another backend from 15 minutes to five.
- When an [HAProxy file](docs/switching.md#haproxy) contains an empty or invalid `retry-on` line, jetgate shows which condition to
  change, even when a later line replaces it.
- [Caddy](docs/switching.md#caddy) paths such as `.//books` stay relative to the file that names them. A repeated slash could make
  jetgate look in `/books` instead.
- [`jetgate try`](docs/switching.md#try-it-first) shows before the move how jetgate would answer. It starts beside the current server, on
  ports that only this machine reaches, and compares status, headers and content for each site. It changes nothing.
  A missing or empty configuration now gives exit status 1, and `--json` shows which file could not be compared.
  The comparison skips headers that the current server sends only sometimes. It also treats a tab and a space before
  `charset` in `Content-Type` alike.
  If the current server sends the same two `Link` headers on both visits, a missing or changed second link now shows up too.
- [`jetgate switch`](docs/switching.md#change-over) lists the sites it finds on this machine. Choose which ones to move.
  The rest continue to run on nginx, Angie or Caddy behind jetgate. jetgate compares responses before and after the move
  and rolls back if the comparison fails. To return to the previous servers, run `jetgate switch back`.
  Ctrl+C takes the move back before the command ends, and a lost SSH connection does not interrupt it. The list for the way back is in
  `/var/lib/jetgate-switch`, which belongs to root even if the server runs as another user.
- [`jetgate switch`](docs/switching.md#change-over) now gives `*.shop.example.com` and `any.shop.example.com`
  separate site files. Previously, the second file could stop the move.
- [`jetgate switch back`](docs/switching.md#change-over) keeps the previous copies of site files if copying fails partway through.
  If a site file was removed and then created again by another move, the command saves and removes it only once.
- `jetgate switch` uses the certificates that Caddy obtained and renews them. Sites with local names or `tls internal` no longer stop the move.
  A site of a Caddyfile that jetgate cannot serve stays with Caddy, and the others move without it.
- If another program obtained one certificate for each name of a site, each name keeps its own until jetgate has one for all of them. Visitors
  with HTTP/3 get the right one too.
- Matchers of a [Caddyfile](docs/switching.md#caddy) compare as Caddy does when a request repeats a header, repeats a query field or encodes
  its letters. `query NAME=*` also matches a field without a value, and `header NAME *` an empty header. For `hide` in `file_server` and
  `client_auth` in `tls`, `jetgate check` now shows the lines that do the same.
- Visitors [never get the files of the configuration](docs/access.md#files-of-the-configuration), such as a Caddyfile in the folder of its site. Drives do not
  change them and take no new file where an `include` with `*` would read it. After `jetgate convert`, the files of before stay closed as well.
- Text files from the folders of a Caddyfile are sent with `charset=utf-8`, as Caddy does. Without it, a page that does not name its
  encoding could show wrong characters.
- Each site now has its own configuration file. Previously, `jetgate setup FILE` wrote one file for all sites.
- In files of nginx, the last `map`, `geo` or `split_clients` of a variable counts, as in nginx. Programs that write a file for each site often
  repeat such a block in every file, and jetgate refused that.
- [`expires at 03:00`](docs/headers.md) lets browsers use their copy until the next 03:00 in the server's time zone,
  including days when the clocks change. `expires @3h` in a file of nginx becomes this line.

### Firewall

- **An engine of its own:** `rules on`, which is also the default, now checks requests with [the engine of jetgate](docs/firewall.md#how-the-engine-decides).
  A statistical model finds the values that are in doubt. Readers for shell, SQL, HTML, PHP, templates and further languages then examine whether
  such a value would run. In all other values, they look for code that no sentence or filter contains, so an attack between ordinary words is
  found as well. The model is free to use with jetgate and has [a license of its own](licenses/firewall-model.txt). Speed and accuracy
  will be published with the method and every single result once they are measured.
- **Updates of the engine:** servers [install new versions of its rules and its model](docs/firewall.md#self-updating-protection) by themselves,
  after a trial next to the version in use. Each version has two signatures, Ed25519 and ML-DSA-87, and both have to be valid. `jetgate rules`
  shows and controls the updates of the engine and of the OWASP rules, and the metrics `jetgate_rules_*` have a new label `set`.
- **Updates on a busy server:** other programs on the same machine could make new rules look slower than they are, and jetgate put them off
  until the next query. It now measures such rules for longer before it decides. The limit is the same.
- **`rules owasp`** keeps the OWASP Core Rule Set in use, alone and with its automatic updates, as `rules on` did in version 1.0.0. If you have
  written exceptions, check them before you update: the engine has [numbers of its own](docs/firewall.md#custom-rules-and-exceptions). A site
  with lines that only the OWASP rules know, such as an exception or a paranoia level, keeps these rules, and `jetgate check` says so and
  lists every exception without effect.
- **Log:** a refusal by the engine names the kind of attack, the field and the part of the value that is the attack.
- **Answers of applications:** `rules responses on` works with the engine too. It holds back error messages of databases, source code and other
  [texts that are not for visitors](docs/firewall.md#what-is-checked).
- **Exceptions at their own addresses:** what the engine accepts for the interfaces of language models, databases, Terraform and OpenTofu applies
  only at the [addresses of these interfaces](docs/firewall.md#what-is-checked), and not behind the name of a program, as in
  `/search.php/v1/completions`.
- **Look-alike letters:** the engine also examines words that [only look English](docs/firewall.md#how-the-engine-decides), such as `ѕelect` with a
  Cyrillic `ѕ`, and words with invisible characters inside.
- **XML documents:** the engine examines [each element by itself](docs/firewall.md#what-is-checked). A refusal names the element, and an exception can
  apply to it alone.
- **Values in Base64:** the engine [decodes them](docs/firewall.md#how-the-engine-decides), also the parts of a login token and single words that hide
  code inside a longer value, and examines the text inside. A file that a program sends as Base64 within JSON or XML passes.
- **Forms in any body:** the engine also looks for a form in a body that starts like UTF-16 text and in one of the type `multipart/mixed`, because
  some applications read every body as a form.
- **Drawings and documents:** the engine accepts an SVG drawing [with styles and animations](docs/firewall.md#what-is-checked), as programs for
  drawing save it, and refuses an XML document with a script for a browser in it.
- **XML 1.1:** the engine reads [documents that say version 1.1](docs/firewall.md#what-is-checked), as Jenkins writes them.
- **Comments about programs:** a comment with harmless code between backquotes, such as `npm install`, `git push origin main` or `<b>`,
  [passes the engine](docs/firewall.md#what-is-checked) without a profile.
- **Names of uploaded files:** the engine refuses a file whose [name leads out of its folder](docs/firewall.md#what-is-checked), such as
  `../../a.txt`, a program behind a name such as `a.asp;.jpg`, and a command as a name, such as `$(id).jpg`.
- **Content of uploaded files:** the engine refuses [a drawing with a script, hidden PHP code and a ZIP archive](docs/firewall.md#what-is-checked)
  whose first file leads out of its folder. It also refuses a picture with PHP code, an XML document that loads a file of the server, a style
  sheet that calls Java, and an SQL dump that reads files or starts programs.
- **Steps in an address:** the engine refuses [addresses such as `/a/../b`, `/a/..;/b` and `/images../b`](docs/firewall.md#what-is-checked),
  which ordinary links do not contain.
- **Addresses in a value:** the engine refuses [addresses that hide where they lead](docs/firewall.md#what-is-checked), such as
  `https://www.shop.example@example.net/`, and behind the `?` of a request to a public site those of a private network, such as `http://192.168.1.1/login`.
- **Disguised text:** the engine reads [text in UTF-16, signs in UTF-7 and letters written as `\u{3c}`](docs/firewall.md#how-the-engine-decides). It also
  examines the value in the address of a `Referer`.
- **Scripts in other spellings:** the engine also finds scripts [with blanks around every sign](docs/firewall.md#how-the-engine-decides), with line
  ends that only browsers know, and with new names for `window` or `alert`, such as `a=window,b='alert',a[b](1)`. The
  [1,920 scripts of its test](crates/firewall/tests/page.txt) all ran in Chromium, Firefox or WebKit.
- **More languages:** the engine finds code for more kinds of templates, such as Velocity, FreeMarker, Razor and Blade, and commands for Redis and
  Neo4j. It also knows more [files of a system](docs/firewall.md#how-the-engine-decides), such as `/.git/HEAD` and the sessions of PHP.
- **User names of logins:** the engine reads [the name in `Authorization: Basic`](docs/firewall.md#what-is-checked) like a field of a form.
- **Known holes:** the engine finds more attacks on holes of the last ten years, for example orders for the driver of a database
  (`jdbc:h2:mem:a;INIT=…`), programs in Groovy, [text written as `\u0065\u0076\u0061\u006c`](docs/firewall.md#how-the-engine-decides) and the state of a page of
  ASP.NET with an object that starts a program.
- **Pages for administrators:** the engine refuses [`/actuator/env`, `/actuator/heapdump`, `/debug/pprof/heap`](docs/firewall.md#what-is-checked)
  and similar pages, which show the settings or the memory of an application.
- **Reports of errors:** both sets of rules accept [the reports that programs send to Sentry and GlitchTip](docs/firewall.md#what-is-checked), and those
  that browsers send about a content security policy. Before, a report that quoted code, SQL or an address received status 403.
- **Fewer requests with an error:** the engine accepts [a `Content-Type` that is sent twice](docs/firewall.md#what-is-checked) for JSON, plain text and
  plain forms, an empty one, and bytes that are called gzip but that no program can unpack. Before, these requests received status 400.
- **Limit of work:** the engine spends a [limited number of steps](docs/firewall.md#how-the-engine-decides) on each value and each request.
- **Large and binary bodies:** the limit of 8 MB no longer applies to a raw upload that is no text, with `rules owasp` either. Calls of Google Web
  Toolkit are checked text by text.
- In files of nginx with `modsecurity on` for some sites only, the firewall also refused requests to all other sites, which nginx did not
  check. There it now starts in [detection mode](docs/switching.md#switch-the-firewall-on), as it does if no site has this line. To refuse
  requests to every site, write `modsecurity on;` in the `http` block. `modsecurity off` now switches the firewall off, even if no block
  around it switches it on.
- The [firewall](docs/firewall.md#what-is-checked) now accepts common application traffic without extra rules. Previously, you had to
  allow methods such as `PUT`, `PATCH` and `DELETE`, most content types, compressed request bodies and many header fields explicitly.
- Of a compressed request body, jetgate checks both the text and the compressed bytes, because many applications read a body without
  unpacking it. A compressed form receives status 415, and a body that jetgate cannot unpack completely status 400. Compressed messages of
  Connect RPC are checked as well.
- The firewall recognises legitimate requests to language models at the addresses of OpenAI, Azure, Gemini, Vertex AI and Bedrock, calls of MCP
  tools, and queries of Loki and OData that contain code or commands.
- [Profiles for interfaces](docs/firewall.md#interfaces-and-kinds-of-text) that many applications share: `profile llm`, `profile markdown`,
  `profile npm`, `profile prometheus` and `profile tempo`. Without the line, the firewall checks these requests in full.
- jetgate checks JSON, XML and form data even when a request specifies the wrong content type. If such a JSON document contains a mistake,
  the rest of it is checked as one value. So is any other text in a body. Objects of Java and .NET are refused.
- Dumps, databases, logs, settings and keys that were left in a website receive status 403 under their
  [usual names](docs/firewall.md#what-is-checked). A `PUT` that would store a program for the server is refused.
- The inspection limits rose from 1 MB and 10,000 values to 8 MB and 100,000 values. Separate threads handle large documents
  so other clients can continue to make requests.
- People can now mention system files in prose and paste HTML from editors and email. The firewall continues to reject scripts and
  commands.
- The [test suite](crates/jetgate/tests/traffic) now includes 292 requests from browsers, applications and devices, along with 158 attack cases.
- Application profiles such as [`profile immich`](docs/firewall.md#application-profiles) let users submit code, queries and templates
  that might otherwise trigger the firewall. We tested each of the 35 profiles with its application, including n8n, Grafana, Gitea,
  Forgejo, Vaultwarden, Jellyfin, Home Assistant and Ghost. The firewall still checks login requests.

### Certificates through the DNS

- [`certificates letsencrypt you@example.com dns cloudflare FILE`](docs/certificates.md) verifies domain ownership through a DNS record.
  This works for wildcard certificates and servers where port 80 is closed. `hetzner`, `digitalocean` and
  [`route53`](docs/certificates.md#amazon-route-53) work the same way. `rfc2136` changes the record on [your own DNS server](docs/certificates.md#your-own-dns-server),
  such as BIND, and `dns run` calls a program of yours.
- A start and a reload warn when the file with the token or key is missing or open to every user.

### HTTPS inside your network

- **`https://nas.lan`:** jetgate makes and renews the certificates for names such as `shop.localhost` and `nas.lan` and for private addresses, if
  they [begin with `https://`](docs/certificates.md#names-inside-your-network).
- **`jetgate trust`:** the system, Firefox and Chrome accept these certificates without a warning after this command. `jetgate trust show` prints
  the file for [phones and other computers](docs/certificates.md#phones-and-other-computers), and `jetgate trust remove` undoes it.
  The certificate has to come from a server of root, unless you name the process of another one.
- **Files of Caddy:** `localhost` and other local names use HTTPS as in Caddy, and `tls internal` and `local_certs` are read. Version 1.0.0
  served `localhost` over HTTP and refused the others.
- `jetgate check` names a local name with `https://` that shares a block with public names and therefore has no certificate.
- A site whose name is written with `https://`, but whose `listen` line has no `tls`, answers without encryption. `jetgate check` now names this
  line and shows it with [`tls`](docs/configuration.md#sites-and-their-names) at its end.

### Sites from labels of containers

- [`jetgate.site=shop.example.com`](docs/running.md#sites-from-labels) as a label gives a container its site, with a certificate. Sites come
  and go with their containers, without a reload. `docker` in the configuration switches this on, and in the container image it is enough
  to mount the socket of Docker. Replicas of one service now share requests even when the aliases
  after the first name are in a different order.
- A misspelled [label](docs/running.md#sites-from-labels) such as `jetgate.siet` now gets a warning even when it is the only label.
- **`app shop:3000`** also finds a [container by its name](docs/running.md#containers-as-applications), without a label and without a published
  port, and follows it to its new address. A command started with `docker compose run` no longer receives requests for the
  service.
- When Docker renames a container, jetgate looks up the old name again. After a change of address, new requests no longer use a
  connection to the old address.

### Nginx Proxy Manager

- [Ports on a container](docs/switching.md#nginx-proxy-manager) published for SCTP no longer appear as TCP ports.
- When a [container](docs/switching.md#nginx-proxy-manager) publishes the same port for UDP and TCP, moving its configuration
  keeps the TCP listener even if the UDP line comes first.
- The message about the [page of Nginx Proxy Manager](docs/switching.md#nginx-proxy-manager) now names only its TCP port.
- [`jetgate try` and `jetgate switch`](docs/switching.md#nginx-proxy-manager) read the sites of Nginx Proxy Manager from its container, compare
  them, and move them with their certificates and passwords. `jetgate switch back` starts the container again. A plain nginx in a container
  moves in the same way.

### All sites at a glance

- [`jetgate top` and `jetgate setup`](docs/running.md#all-sites-at-a-glance) now line up names with wide letters and accents.

- [`jetgate top`](docs/running.md#all-sites-at-a-glance) shows current problems, errors and response times for the busiest sites,
  and the most recent rejected requests. TCP and UDP services appear with their open connections, new connections per second and traffic.
  The error message reports how many connections failed to reach an application, even when no new connections opened.
  When a site or service starts over, the display keeps its new count even if it passes the old count within ten seconds.
  Pressing `q` or Ctrl+C just after an arrow key now closes the display.

### When somebody is refused

- [`jetgate why`](docs/help.md#a-visitor-is-refused) could show a refusal twice after a restart if a shorter name like `1.log` was in the same folder.
- The page of a refused visitor shows a reference number. [`jetgate why`](docs/help.md#a-visitor-is-refused) names the reason, the line of
  the configuration, and what to write if that was a mistake.
- [`jetgate allow`](docs/help.md#the-firewall-was-wrong) lets a request through that the firewall refused by mistake: this rule, this field,
  this address, and nothing else. Exceptions work beside the files of nginx, Apache, HAProxy and Caddy as well.
- `jetgate allow` now writes signs such as `;`, a space or a quotation mark into `allowed.rules` [with their number](docs/help.md#the-firewall-was-wrong).
  They became a `*`, so an exception for the address `/;` held on the whole site.
- While the firewall only watches, `jetgate why` lists what it would have refused, so the exceptions can be there before it refuses anything.
- [`jetgate explain`](docs/help.md#try-it-as-this-visitor) tries the request of one visitor and shows which line decides.
- A [file of refusals](docs/help.md#a-visitor-is-refused) now covers at most one day even when the clock is set back.
  Older entries can expire on time again.

### Changes of the configuration

- A change in the [configuration history](docs/running.md#returning-to-an-earlier-configuration) now keeps its last second at the
  90-day limit.
- [Syntax highlighting](docs/configuration.md#how-a-line-is-written) in Vim and Visual Studio Code now marks the options `after`, `at`,
  `down` and `ok`.
- [File patterns](docs/configuration.md#files-and-folders) in `include` now match one character per `?`, including `é`.
  A range such as `[a-c]` no longer includes the dash.
- In a [quoted argument](docs/configuration.md#how-a-line-is-written), `jetgate check` marks and corrects the value at its original
  position, including after escaped quotes, backslashes and line breaks.
- An explicit [TCP idle timeout](docs/tcp.md#directives) also applies while a client that has finished sending waits for the reply.
  Previously, a silent application had at most 30 seconds to answer, even with `idle 1m`.
- [`jetgate explain`](docs/help.md#try-it-as-this-visitor) now recognizes a query or fragment right after a site name.
  A link in the query also works when you omit `https://` before the site name.
- `jetgate explain` preserves milliseconds in the [idle timeout](docs/tcp.md#directives). It used to show `500ms` as `0s`.
- **Attempts on one account from many addresses:** a limit can count by a field of the login form or of a JSON document, for example
  `limit 30/h per {form.email} for 401`. All spellings that applications take for the same account
  [count as one](docs/access.md#attempts-on-one-account-from-many-addresses). Next to `login`, `limit 30/h per {user} for 401` now counts the
  name that a client tries. Before, such a line did not count failed attempts.
- A jetgate file named `httpd.conf` or `apache2.conf` with an `include` and a site on one line could be read as
  [Apache configuration](docs/switching.md#apache). jetgate now recognises that site. If the main file contains only
  `include`, jetgate can recognise sites in the included files too.
- [Apache imports](docs/switching.md#apache) recognise a main file with just `Listen` and `Include`, read included folders
  recursively and report an unmatched pattern unless the line is `IncludeOptional`.
- An Apache configuration with `RemoteIPHeader` and a rule by address has to
  [name the servers in front](docs/switching.md#apache) with `RemoteIPInternalProxy`. Without this line, the rule would look at the address of
  the server in front instead of the visitor.
- [`trust ... from X-Forwarded-For public`](docs/behind.md#header-in-each-request) ignores private addresses that a CDN or another server on
  the internet names as the client. `except` lists your own servers that may still name them. An Apache configuration with
  `RemoteIPTrustedProxy` now means the same in jetgate as in Apache, and also works next to `Require local`.
- `Options -FollowSymLinks`, `Options None` and `SymLinksIfOwnerMatch` in [files of Apache](docs/switching.md#apache) now become the line
  `links`. Before, jetgate followed all links there, and a note said that it does not look at who owns one.
- If an earlier Apache site has a name with `*` that matches the name of a later site, the
  [earlier site answers](docs/switching.md#apache), as in Apache. Before, jetgate chose the exact name.
- On an Apache site with `RewriteCond %{THE_REQUEST}`, an address with `%2F` now gets status 404, as in Apache, unless `AllowEncodedSlashes`
  allows it. An empty `<RequireAll>`, `<RequireAny>` or `<RequireNone>` stops the start, because Apache does not accept it either, and so does
  a `<RequireAll>` that only has lines with `Require not`.
- `<Proxy>` in an [Apache configuration](docs/switching.md#apache) with `Order allow,deny` and no `Allow` line now refuses every request, as in
  Apache. Before, jetgate ignored this in the `<Proxy>` of a balancer.
- [Configuration checks](docs/running.md#fail-safe-configuration) keep a file named `check` when `-t` or `-T` follows the command.
  Before, the check could report success for a different file. The same fix keeps the topic in `jetgate help help --help`.
- `jetgate check` no longer reports that [the country of a client](docs/access.md#countries) is always empty just because
  a custom database type contains `ASN`.
- [Shell completion](docs/running.md#manual-page-and-shell-completion) offers `-h`, command names after `-h` and `--help`, and
  the options of `check` after `-t` and `-T`.
- [Shell completion](docs/running.md#manual-page-and-shell-completion) offers files for `try` and `switch`, and suggests `back` after
  `switch` without repeating the command.
- [Syntax highlighting](docs/configuration.md#how-a-line-is-written) recognises directives after quoted paths. Vim and Neovim also
  keep the rest of a site inside its block after `else`.
- **Rules that a folder leaves out:** with `*.key deny all` and `/downloads/* expires 30d`, `/downloads/a.key` can be read, because a block for
  the start of a path comes first. `jetgate check` now names such rules, also if they close only under a condition, and
  [where to repeat the line](docs/configuration.md#paths).
- The [configuration guide](docs/configuration.md) explains how to name a file such as `access` where a keyword is also valid.

- [`jetgate changes`](docs/running.md#returning-to-an-earlier-configuration) lists saved configurations and backups. After a rejected
  reload, `jetgate back` gives separate commands to inspect the rejected edits and restore the previous running configuration.

### Reliability and HTTP

- A request that [waits for its application](docs/running.md#memory-limit) takes less memory than in version 1.0.1. What only some sites need, such as
  the state of a sign-in, is now stored only for the requests that use it.
- An empty line before a request is now skipped. Some old clients send one after the body of an upload, and their next request used to get
  status 400.
- A [worker](docs/running.md#user-and-permissions) can now collect the result of a program that it started even if the main thread
  hears of its exit first. A missing result could turn an approved request into a 403.
- The kernel now [refuses calls that a web server never needs](docs/running.md#user-and-permissions), for example to create namespaces, mount
  a disk or load a kernel module. This also applies to programs that the server starts. Nothing has to be switched on if root starts jetgate.
- If root starts jetgate, it now runs as [two processes](docs/running.md#user-and-permissions). The first one is known to systemd, receives
  signals and commands, and reads nothing that a client sends. The second one serves the clients. Scripts that measure the memory of the
  server by its process ID have to add the child process.

- [Includes](docs/applications.md#includes) now fetch at most eight parts at once for the whole page. A replacement block or an
  application response that included more parts could take the total above eight.
- The [alerts library](docs/metrics.md#recommended-alerts) used to shorten a command after 300 characters. A command such as
  `tail` with a long file name now appears in full if it fits in the message. Email carries even a long list of commands without
  exceeding the line limit of SMTP.
- [Response headers](docs/headers.md) can now replace or remove `Vary` on built-in error pages and folder listings.
  Setting `Content-Type` on a listing or the metrics page used to send two values.
- [Hiding a header from the application](docs/headers.md) used to remove it from local files and direct answers too.
  Files now follow `header` lines for `Accept-Ranges`. Adding the same type or range twice sends one copy.
- Adding the same [response header](docs/headers.md) twice now sends it once, even when its value comes from a variable.
  For example, `header +Link {header.link}` keeps a matching link from the application without repeating it.
- A [header value](docs/headers.md) such as `{answer.content-type}` now sees a fixed type set by another `header` line.
- When a [request names the application](docs/applications.md#an-address-that-depends-on-the-request), jetgate now checks its DNS again even if it keeps using the same
  connection. New requests could stay on the former address after the application moved.
- After the clock moves back, a new [alert](docs/metrics.md#recommended-alerts) can now leave when the ten-minute limit allows. It used
  to wait until the clock reached the time the alert was created.
- Workers now release idle static files after about a minute even with [access logging](docs/running.md#access-log) off.
  Previously, files could stay open until the worker handled other requests or stopped.
- After a [reload](docs/running.md#fail-safe-configuration), a worker with no further requests still closes idle files and
  [connections to applications](docs/applications.md#directive-reference) and frees unused compressors on the usual schedule.
- Sending a [copy of an upload](docs/copy.md) no longer makes the first application wait for the whole body with
  `buffer requests off`. The second application still gets the complete upload.
- A [response speed](docs/applications.md#limiting-the-speed-of-a-response) such as `speed 5B` now allows five bytes per second.
  Rounding up every tenth of a second used to let ten bytes through.
- [Redirects to an application's root](docs/applications.md#redirects-and-cookies) now use the public path even when the application
  omits the trailing slash. The query and fragment stay intact.
- [Service notifications](docs/running.md#operation-with-systemd) now reach a socket whose name contains bytes outside UTF-8.
  Previously, a supervisor could wait for a ready server until it timed out.
- `jetgate reload`, `jetgate restart` and the other commands no longer wait without end when the program that started jetgate has
  `NOTIFY_SOCKET` open and does not read from it. Each message now [waits at most two seconds](docs/running.md#operation-with-systemd).
- The [command help and manual](docs/running.md#fail-safe-configuration) now explain when `workers` and `user` take effect
  and which process finishes requests during a restart.
- The [alerts library](docs/metrics.md#recommended-alerts) counts the commands at the end of a message towards the Telegram limit.
- A [background server](docs/running.md#migrating-from-nginx) now follows `error_log` when you add or remove the line and reload.
- A busy worker using `epoll` keeps its list of ready connections after a [reload](docs/running.md#fail-safe-configuration).
  Freeing the old configuration could erase the list while the worker was still using it.
- When the last worker becomes idle, jetgate again [releases unused memory](docs/running.md#memory-limit) even
  after repeated reloads or a last read just as cleanup ends. Previously it could keep counting work that had finished.
- An [index page](docs/configuration.md#index-pages) such as `index /welcome.html` now works when the folder and the page share
  a configuration block. Previously, `/` could return 404 even when `/welcome.html` returned 200.
- **Messages:** if the headers of an application contradict each other, or are longer than 64 KB, the log says so. It used to advise
  another protocol for the address.
- A [group](docs/applications.md#server-groups) takes several addresses on one line, with a comma between them.
- With `cache-parts`, the first download now respects the [speed limit](docs/applications.md#limiting-the-speed-of-a-response)
  that the application sets with `X-Accel-Limit-Rate`.
- jetgate recognizes a file of nginx, Angie or OpenResty even when its first line holds several instructions, such as
  `user www; events {} http {`. Previously, `jetgate check` read it as a file in its own format and reported mistakes.
- **Downloads:** if an application [leads to a path with `X-Accel-Redirect`](docs/configuration.md#named-blocks-and-internal-paths) and
  another application answers this path, the cookies of the first one and its `Cache-Control`, `Expires` and `Content-Disposition` now reach the
  visitor. They were lost.
- If an application leads to a file with `X-Accel-Redirect`, the [`header` lines](docs/configuration.md#named-blocks-and-internal-paths) of
  the path now apply to what the application said about the file. Two `Content-Type` headers could reach the visitor. If the file was
  missing, browsers could save the error page as a download.
- [Folder listings](docs/access.md#folder-listings) and [built-in errors](docs/errors.md#default-responses) now respect the weights in
  `Accept`. A client that prefers JSON to HTML receives JSON even when it lists HTML first.
- [Built-in error pages](docs/errors.md#default-responses) now use the wildcard in `Accept-Language`. A browser that sends
  `en;q=0, *` receives the German page.
- [Compression](docs/compression.md#content-types) now respects `Cache-Control: no-transform` and content digests set by a
  `header` line on files and application responses. A `map` can use the status or file type. An application header also counts on cache hits.
  A `304` response uses the same policy and `ETag` as the full response.
- [Included files](docs/applications.md#includes) now read their own file name and query even when the page inserts them directly.
  An included application response can read variables the page set before including it.
  A page that waits for a part now sees the variables its replacement block sets. jetgate reports an error if the same command asks
  for both `set` and `stub`.
- [`jetgate_cluster_purges_lost_total`](docs/cluster.md#failures) no longer counts other kinds of messages when the queue fills up.
- A [cluster server](docs/cluster.md#failures) now remembers a purge that arrives before the first count from its sender.
  A change in the order of the messages could cause the server to clear all its caches.

- **Long addresses and cookies:** the headers of a request [can have 48 KB in total](docs/errors.md#size-of-the-request-headers) instead of 32 KB.
- **HTTP/3 with a QUIC implementation of our own:** the server needs 67% less processor time for a new connection, 25% less for a response of
  1 MB, 19% less for an upload of 1 MB and 11% to 15% less for a response of 1 KB. A quiet connection takes 7.4 KB of memory, before it was
  24.7 KB. On a line that loses 1% of the packets, downloads are 35% faster. Your configuration stays as it is.
  [The measurement](docs/numbers.md#http3-in-version-20) shows how to repeat this.
- **Many HTTP/3 clients at once:** jetgate now collects their packets while it is busy with others. With the usual settings of Linux, the
  kernel threw many of them away, and each cost its client a second or longer. A worker that has more to do than it can handle reads the
  packets in short turns and gives a third of its time to new visitors. All 2,000 clients of a full worker got responses in our test.
- **HTTP/3 on many cores:** new clients are spread evenly over all workers. Before, some workers of a server with 96 cores received almost half
  as many again as others.
- **io_uring on Ubuntu 24.04:** kernels from 6.8.0-136 on refuse a correct request for receive buffers
  ([a mistake in Ubuntu's kernel](https://bugs.launchpad.net/bugs/2162843)). jetgate therefore used epoll there and wrote "using epoll instead
  of io_uring" at every start. It now gets its buffers on these kernels too.
- **HTTP/3 with io_uring:** a worker sends its packets straight to the socket. Before, a report about each one woke it too early, so it handled
  fewer requests in one round.
- A client that connects to an HTTPS port and sends something other than TLS is refused at once, even if its bytes arrive in pieces. Before,
  jetgate could wait for more until the time for the handshake was over.
- A request in chunks whose last lines contain one without a name and a colon now receives 400. Before, jetgate ignored such a line. If an
  application sends one, the response counts as broken.
- **Lines with `off` and `none`:** `rules off 920350` switched off the whole firewall without a word about the number. `hide none`, `header none`
  and `app-header none` ignored further words as well. `jetgate check` now reports such a line and says how to
  [leave out a single rule](docs/firewall.md#custom-rules-and-exceptions). If your configuration contains one, correct it before the update.
- **Updates of the OWASP rules:** a release is refused if its rules start a program, open other files or change settings of the server. If
  GitHub names an older version as the newest, the log says so. Rules that only took too long in the
  [test](docs/firewall.md#self-updating-protection) are tried again the next day.
- **Compression:** for what [responses have in common](docs/compression.md#personalized-pages), jetgate believes `X-Forwarded-For` only from a
  proxy in a private network. Before, one client could pretend to be many and make the pages of the others larger.
- **UDP services:** a [server](docs/udp.md) that does not answer in time now stops receiving questions at once. Before, some could still go
  there after the log had reported it.
  A reply that arrives after `timeout idle` now stays out of the session even if the worker has yet to close it.
- Each worker now allocates space for the headers and references to [compressed versions of a cached page](docs/cache.md#default-functions)
  only when it needs them.
- [Cache idle time](docs/cache.md#time-to-live) now counts hits on every worker. A frequently requested page could leave the cache
  too early, and a worker could keep serving a page past a short idle timeout.
- Looking for space in the cache could restart the [idle timer](docs/cache.md#time-to-live) on a page still being sent.
  The timer now keeps counting from the last request.
- The cache compares short lists in [`Accept-Encoding`](docs/cache.md#which-requests-share-a-response) without a separate
  allocation for the list. It still accounts for every entry in longer lists.
- [`cache-leave-out`](docs/cache.md#directive-reference) now reads visible response headers before storing an answer.
  For example, `cache-leave-out {answer.x-once}` keeps a response with `X-Once: 1` out of the cache.
  The condition also applies when the application confirms a page with `304 Not Modified`.
- The [disk cache](docs/cache.md#cache-on-disk) now observes limits below 1 MiB and makes room before writing a larger file after a reload.
- Restarting jetgate keeps [cached pages on disk](docs/cache.md#cache-on-disk) that fit within the size limit.
  Previously, a restart could empty a 1 MiB cache even if it held just one small page.
- After a purge, [`jetgate_cache_disk_pages`](docs/cache.md#cache-on-disk) now excludes pages removed to make room
  for the purge record. The startup message now counts the pages left after a purge during startup.
- [`HEAD` on a cached page](docs/cache.md#default-functions) reports the encoding of the stored version that `GET` would
  send. It could name a different encoding when the client accepted several.
- A `304 Not Modified` response to a date or a wildcard now carries the [ETag of the compressed file or cached page](docs/compression.md#default-functions)
  when the browser asks for compression. It used to carry the tag of the original response.
- The [compression exception for event streams](docs/compression.md#content-types) now matches the full media type.
  It no longer excludes other text types whose names start with `text/event-stream`.
- [Copies of requests](docs/copy.md) have their own response times in `jetgate_application_copy_answer_seconds`. They no longer
  affect `jetgate_application_answer_seconds`, even if both requests go to the same application.
- Responses with a media type such as `text/event-stream-log` now appear in the [request duration histogram](docs/metrics.md#reference)
  and follow the usual [buffering settings](docs/applications.md#slow-clients). jetgate previously treated them as event streams.
- jetgate now honors `Cache-Control: no-transform` in a request when it chooses whether to
  [compress an application response](docs/compression.md#selection-of-the-method), including a response from the cache.
- [`metrics short`](docs/metrics.md#short-form) now counts each busy HTTP/2 or HTTP/3 connection once. Several requests on one
  connection could make another, idle connection appear busy.
- [`pick least-busy` and `pick fastest`](docs/applications.md#load-balancing-methods) count the requests in progress across all
  workers. Two workers could send requests to the same server while another was idle.
  When all servers are idle, `pick least-busy` now gives each its share. `pick random` uses the weights in both draws.
  Workers start at different places, and removing a server with a large weight no longer leaves one server with all the work.
- The [health check tests](docs/applications.md#self-healing-load-balancing) give gRPC and HTTPS servers time to respond on busy machines.
  The gRPC test also verifies that the expected server returns to service.
- Conditional requests use entity tags before dates. A client that already has the file can receive a 304 even if its copy is newer than
  the file on the server. Range requests with a different validator return the entire file.
- [`charset utf-8`](docs/headers.md#character-encoding) no longer adds a second encoding to the `Content-Type` of a file when its type
  already specifies one with a capital letter, as in `Charset=koi8-r`.
- The [cache](docs/cache.md#time-to-live) accounts for time already spent in other caches and respects the revalidation required by
  `s-maxage`. A successful revalidation starts a new age calculation.
- The [cache](docs/cache.md#time-to-live) now counts fractions of a second when a response arrives.
  An entry could stay fresh for almost a second after its expiration time.
- `respond` omits content for 204, 205 and 304. The configuration check rejects an interim status as a final response.
- A reload keeps the number of consecutive [health checks](docs/applications.md#self-healing-load-balancing) that have passed or
  failed for the same server when its check is unchanged.
- Enabling health checks during a failure no longer keeps a recovered application out of service.
- When a place opens after the [queue timeout](docs/applications.md#connection-limits-and-request-queue), a request that has
  already waited too long no longer takes it.
- Requests in the [queue](docs/applications.md#connection-limits-and-request-queue) keep their place when a reload changes
  connection limits or disables the queue. Each free slot goes to the first request that can use it.
- A reload that adds the first [`sticky`](docs/applications.md#sticky-sessions) group now saves the key for the cookies. Before, a server
  that does not run its workers as root could not write it, and clients could get another application server after the next start.
- If the limit of open files is too small for the number of workers, the message at the start says which line of the
  [service](docs/running.md#operation-with-systemd) to change.
- If a folder in an [`include` with a pattern](docs/configuration.md#files-and-folders) cannot be listed because its disk fails, the
  check reports it. Before, its files were missing without a message. A folder that jetgate may not open, or a broken one of another
  user, is named and skipped.
- An exact [Caddy](docs/switching.md#caddy) `handle_path` ending in a slash serves the folder without redirecting to a double slash.
  An exact folder handler tries the files in `try_files` before the index.
- Imports from [HAProxy](docs/switching.md#haproxy) expand `[*]` into separate arguments and recognise a section immediately
  followed by a comment.
- Conditions of [HAProxy](docs/switching.md#haproxy) with `url_param` and `cook` look at every value of that name in a request, and
  `url_param(debug) -m found` also holds for `?debug=`, and `hdr(NAME) -m found` for an empty header.
- [`{header-lines.NAME}`](docs/configuration.md#values) gives every line of a header by itself. `is` and patterns can tell a
  repeated header from one line with a comma, and an empty header from a missing one.
- A path that reads differently once it is cleaned, such as `/app/./admin`, gets the status 400 when a condition of HAProxy above
  `replace-path` or `set-path` has another answer for the cleaned path.
- The address of the statistics page of HAProxy answers 404 and no longer reaches the application. For `tcp-request content reject`
  in a backend, `jetgate check` offers the same condition as a line for the frontend.
- Imports from Caddy preserve upload and buffer limits in bytes. Configuration history shows when a link points to a different file with
  identical contents.
- Certificate renewal checks calendar dates and time zone offsets. Request duration totals in metrics and `jetgate top` stay accurate on
  busy servers that run for weeks.
- **HTTP/1.1:** some clients close their sending direction right after the request. On systems without io_uring, a slow client of this kind could
  lose the end of a response. It now receives the whole response.
- **Uploads that are refused:** over HTTP/3, Chrome did not show the response to an upload that jetgate or the application refused early, for
  example with status 413, and the page loaded without end. Over HTTP/1.1 and a slow line, Firefox reported a network error instead. jetgate now
  [accepts and discards the rest of the upload](docs/help.md#an-upload-is-refused) for up to 30 seconds, and both browsers show the response.
- The first [priority](docs/order.md#paint-first-delivery) on an HTTP/2 or HTTP/3 connection now also orders responses already waiting.
- When an HTTP/2 client accepts data again after a pause, the response with the highest priority goes first. Before, a picture could go before
  a style sheet.
- A [WebSocket connection](docs/applications.md#directive-reference) now stays open while a visitor sends a message in pieces.
  With `rules websocket on`, a message that took longer than `timeout websocket` could be cut short even as data arrived.
- [FastCGI, uwsgi and SCGI](docs/php.md#values-for-scripts) send a parameter set with `param` only once, even when
  `app-header` sets the corresponding header.
- [Early Hints](docs/order.md#predictive-loading) give style sheets and fonts their place even if a page lists 20 images first.
- A request over HTTP/2 or HTTP/3 for a protocol other than WebSocket receives status 501. Before, the application received a `GET` request that
  named this protocol in `upgrade`.
- During a graceful shutdown, jetgate finishes complete HTTP/1.1 requests it has already read on the same connection.
- An interim response from an application lets an upload continue. If the application sends its final response in parts, the
  remaining headers use the configured response timeout.
- If two attempts to fill the [cache](docs/cache.md#default-functions) fail, requests for the same page no longer wait for a third.
- The [large file guide](docs/cache.md#large-files) and `jetgate words cache-parts` now explain why a first request for the middle of a file
  also fetches its first part.
- A cache purge counts each stored variant once, even when it is present both in memory and on disk.
- The [cache](docs/cache.md) recognises a tab as well as a space before a weight in `Accept-Language` and `Accept-Encoding`.
- [Character set overrides](docs/headers.md) correct the label of a file even when its contents already use UTF-8.
- A [WebDAV upload](docs/drive.md#compatibility) with a fraction of a second before 1970 could set the date one second late.
  For example, `X-OC-Mtime: -0.5` now sets it to the last second of 1969.
- [WebDAV](docs/drive.md#compatibility) reports the character set of a download. File dates before 1970 now survive uploads,
  [folder listings](docs/access.md#folder-listings) and conditional requests. The `dav` crate takes a signed number of seconds in
  `Entry.changed`.
- **Folders in a [drive](docs/drive.md#security-properties):** if `/private/*` has a block of its own and the folder did not exist yet, anybody with
  an account for the drive could create it empty with `COPY` or `MOVE`. Nothing could be put into it or read from it. Now this is refused.
- WebDAV reports all active shared locks. A shallow copy of a folder preserves its properties without copying its children.
- **Files that change twice within milliseconds:** if both versions had the same length, jetgate could go on sending the first one until the
  file changed again. It now reads a file again until the last change is two seconds old. Two versions in a
  [drive](docs/drive.md#security-properties) also no longer share an entity tag, so a program cannot overwrite a version it has not seen.
- **Locks in a [drive](docs/drive.md#security-properties) after a stop and a start:** a locked file could be overwritten until the server had read
  its cache from the disk. In a cluster, all locks were gone after a stop of more than a minute. Locks now apply from the first request on, and so does what
  [rules](docs/firewall.md#counting-across-requests) have stored about a visitor.
- [WebDAV](docs/drive.md#compatibility) now accepts requests that explicitly declare the standard namespace for the `xml` prefix.
- **WebDAV:** a file with 128 or more properties lost all of them, although the program that stored them received status 200. Now only their size
  counts, [60,000 bytes per file](docs/drive.md#limits). Properties that version 1.0.0 no longer showed appear again if no program has changed
  the properties of the file since.
- Imports from nginx and Apache keep temporary redirects temporary when the destination site also serves HTTPS.
- **Stopping on Alpine:** `rc-service jetgate stop`, and with it a restart or the removal of the package, could report a failure while a
  visitor was still downloading. OpenRC waited only as long as jetgate gives its visitors to finish. Now it waits up to a minute.
- [Folder listings](docs/access.md#folder-listings) show consecutive spaces in names. Two files could look like one.
- [Access logs](docs/running.md#access-log) keep `escape=json` from nginx even for an array or string.
  An empty header with an underscore in its name stays empty when nginx accepts it.
  All time fields in an entry now give the same moment. Two copies of `{time.unix}` could differ by a millisecond.

### On the command line

- [Setup](docs/install.md) shows one choice for an application that listens on the same port on all IPv4 and IPv6 addresses.
  Two Docker proxies for the same destination could take two places in the list.

- [`jetgate switch` and `jetgate try`](docs/switching.md#change-over) take a repeated file path once. Naming a file twice
  could make `switch` say that two servers had the same site.
- [`jetgate check -q`](docs/running.md#fail-safe-configuration) now stays quiet on success, just like `jetgate -tq`. Bash, Zsh and Fish
  also offer `-q` after `jetgate check`.
- [Quiet and JSON checks](docs/running.md#fail-safe-configuration) no longer print an extra warning when the current folder
  contains a file or folder named `check`.
- [`jetgate switch`](docs/switching.md#change-over) keeps regular expressions for site names in their original order,
  including patterns from Apache `ServerAlias`. File names could otherwise decide which site answered.
  A long host name also fits in a folder that allows 255 bytes per file name.
- [`jetgate setup` and `jetgate switch`](docs/install.md) check that the configuration loads every new site file.
  If it leaves one out, the command undoes its changes and shows how to include the file.
- [`jetgate setup` and `jetgate switch`](docs/install.md) now reach an application on `127.0.0.2` or one listening on all IPv6
  addresses without trying `127.0.0.1` instead.
- In a short terminal, the [site list](docs/switching.md#change-over) stays in place when you press Space.
  The keys that fit stay in view. Use the arrows to see full names, the server each site belongs to and why a site cannot move.
- [`jetgate setup`](docs/install.md) shows the port first on narrow screens, accepts HTTP/2 over TLS and gRPC addresses,
  and keeps the final slash in an application path. The menu shows the address when a port is shared or when
  typing the port alone would reach another address. Long addresses keep the full port number. Typing `10` now
  selects the tenth choice.
- The [setup test](docs/install.md#check-a-package) checks the message after a final 'No'. Its terminal now sends UTF-8
  text as typed, leaves the last line as it was and stops a command that exceeds the two-minute limit.
- [Package builds and checks](docs/install.md#check-a-package) reject unknown targets and images before starting work.
  Upgrade checks use fresh packages when the programs are available and report missing packages.
  The container image lists both licenses. The manual and package description name the default firewall.
- Commands such as [`jetgate changes`](docs/running.md#returning-to-an-earlier-configuration) now find the running server with or
  without a final slash on the configuration folder. A stop and a new start with a different spelling of the final slash
  also keep the same history and [paused applications](docs/applications.md#draining-a-server).
- [A manual page, and commands and options with the Tab key](docs/running.md#manual-page-and-shell-completion) in bash, zsh and fish.
- [Colors for the configuration](editors/README.md) in VS Code, Vim and Neovim.
- `jetgate status` no longer reports 0 visitors for the previous process in the first moment after a restart.
- If the server [runs without root](docs/running.md#user-and-permissions), `jetgate back` now says which folder it may not write in and what
  to do. A server that cannot keep its cache for the next start reports that too. Before, only the cached pages were missing.

### Documentation

- [Standards and audits](docs/compliance.md) shows which requirements of PCI DSS, ISO 27001, HIPAA, GDPR and the standards of each country
  jetgate meets, with the setting for each, and which are missing.
- A [threat model](docs/architecture.md) shows who communicates with jetgate, which attacks the design expects, and what remains.
- [Governance](GOVERNANCE.md) says who decides, who has access, how others can get it, and how secrets are kept.
- The [security policy](SECURITY.md) names deadlines for the first answer, for a fix and for the findings of our own checks. Version 1 receives
  security fixes for twelve months after version 2.0.0.
- The [first site guide](docs/install.md#first-site-by-hand) and the packaged configuration now give the OpenRC command to reload
  jetgate on Alpine. The [troubleshooting guide](docs/help.md) and the form for reporting a problem now show where the package
  writes its messages on Alpine.
- The manual and the [environment variables](docs/running.md#environment-variables) now explain that `NO_COLOR` needs a value.
  For example, `NO_COLOR=1 jetgate setup` turns off colours.
- The [start page](docs/install.md#first-site-by-hand) now fits the example configuration and reload command on narrow screens
  without horizontal scrolling.
- The manual page shows [how to quote a header](docs/help.md#try-it-as-this-visitor) so `jetgate explain` reads its name and value
  together.
- The [sticky sessions guide](docs/applications.md#sticky-sessions) shows how to keep a client on one replica.
- [Response rewriting](docs/applications.md#response-rewriting) shows how to match both cases of accented letters with `replace`.
- [A server without any root permissions](docs/running.md#user-and-permissions): the page now has all lines for systemd and the commands for the
  files that the server has written as root. Without them, the cache of the last stop was lost.
- The [sticky sessions example](docs/applications.md#sticky-sessions) now names the server to pause. The
  [includes example](docs/applications.md#includes) requests the cart from the application and shows a message if it is unavailable.

## 1.0.1

Released on 2 January 2027. It contains the corrections listed under [Security](#security) above and some of the new functions. The
[changelog of version 1.0.1](https://github.com/blackshrub/jetgate/blob/v1.0.1/CHANGELOG.md#101) lists them all.

## 1.0.0

The first stable version: web server, load balancer, cache, firewall and certificate manager in one program. From now on, an update never
requires a change to your configuration, as [Versions and compatibility](docs/compatibility.md) describes.

### Installation

`curl -fsSL https://jetgate.io/install.sh | sudo sh` leads from an empty server to a finished HTTPS site. It installs a package for Debian,
Ubuntu, Red Hat, Rocky, Alma, Fedora, openSUSE, Alpine or Arch Linux, on x86_64 and aarch64, and opens the guided setup.

`jetgate setup` asks for the domain and what the site serves, finds the applications on the machine by itself, and shows the file before it
writes it. It also takes over the sites of nginx, Apache, HAProxy and Caddy. `jetgate setup shop.example.com 3000` works without questions.

The container image is `ghcr.io/blackshrub/jetgate:1`. [Installation](docs/install.md) has all ways.

### Included

- **[Always-On Firewall](docs/firewall.md):** the OWASP Core Rule Set inspects every request from the first start and stays up to date by
  itself.
- **[Certificates](docs/certificates.md):** issued and renewed automatically, with a key exchange that is safe from quantum computers.
- **[Zero-Loss Upgrades](docs/running.md#zero-loss-upgrades):** a new version takes over open ports and running requests.
- **[Cache](docs/cache.md):** in memory and on disk. Large files are kept in parts, and a new version starts with a filled cache.
- **[Load balancing](docs/applications.md):** health checks, sticky sessions and a queue, for HTTP, gRPC, WebSocket, PHP, uWSGI and SCGI,
  and also for [TCP](docs/tcp.md) and [UDP](docs/udp.md).
- **[Access control](docs/access.md):** sign-on with OpenID Connect, JSON Web Tokens, limits, networks and countries.
- **[Act-as-One Cluster](docs/cluster.md):** 2 to 64 servers share limits, sessions, purges and the proofs for certificates.
- **[Switching](docs/switching.md):** jetgate starts from the configuration files of nginx, Angie, OpenResty, Apache, HAProxy and Caddy, and
  `jetgate check` names every difference with its line. This includes `zone_sync` and `auth_oidc` of nginx, PHP and `.htaccess` of Apache,
  `mode tcp` and `userlist` of HAProxy, and `forward_auth` of Caddy.

### Security

Both entries concern versions built from source before 1.0.0. They were reported by Zer0Down.

- **[GHSA-wpjx-m8v2-w6qc](https://github.com/blackshrub/jetgate/security/advisories/GHSA-wpjx-m8v2-w6qc):** the file of `pid-file` and the
  log files no longer follow a symbolic link that another user has created. Before, a user with write access to that folder could have a
  server that runs as `root` overwrite another file.
- **[GHSA-c5vw-v9xp-9mh9](https://github.com/blackshrub/jetgate/security/advisories/GHSA-c5vw-v9xp-9mh9):** messages about mistakes no longer
  show the passwords, hashes, tokens and keys of the line. They show `****` instead, in `jetgate check`, with `--json`, in `jetgate reload`
  and in the journal.

An examination before this version led to further changes:

- **Permissions:** a server that `root` starts keeps eight of the 41 permissions of `root`, and its unit for systemd keeps it away from
  devices, kernel settings and system folders. [User and permissions](docs/running.md#user-and-permissions) describes this.
- **Headers:** an application receives headers such as `X-Real-IP`, `X-Original-URL` or `Remote-User` only from
  [servers that you trust](docs/behind.md#what-the-application-learns). A request with other characters than a name and a port in `Host` is
  answered with 400.
- **Blocks for a part of a name:** a block such as `/img*` with `files` or `webdav` no longer leads to the folder above its own. This also
  applies to `location /img` in the configuration of nginx.
- **Passwords:** a rate limit is applied before a password is checked, and guesses from one network no longer delay the logins of others.
  `cache-purge if` no longer answers without the login of its block.
- **Signing out** ends a session on the server too, so a copy of the cookie is no longer accepted.
- **Cache:** a response to headers that only one visitor has sent, such as `Remote-User` from a trusted proxy, is not stored for others.
- **Signed links:** a line whose signature does not cover the time after `until` is refused.
- **Firewall:** forms that applications read in different ways, forms and JSON documents for gRPC applications, and requests that a `rewrite`
  leads from a block without rules to one with rules are inspected.
- **Files that stay closed:** backups, keys, copies of databases and the source of PHP scripts are not sent, and scripts in upload folders do
  not run. [One line](docs/access.md#files-that-stay-closed) permits it.
- **Risky settings:** `jetgate check` and `jetgate setup` report them, for example a firewall that is off, passwords over `http://` or a key
  that every user can read. `trust` for every address, `app` with an address from the request, `files` for a system folder and a password file
  in the folder of the site are mistakes.
- **Limits:** a connection that never takes its answers, a body that hardly moves and a client that ignores the end of its connection are
  ended. One address can hold an eighth of the places for HTTP/3. Bodies that wait for the firewall have a common limit in memory.
- **Addresses from the request:** with `app {host}:8080` and similar lines, a name whose DNS answered slowly stopped all other requests of the
  same worker for up to 10 seconds. Now only the requests for [this name](docs/applications.md#an-address-that-depends-on-the-request) wait.
- **Configurations of nginx:** a `location /docs` with `root` also sends `/docs.html` and other files whose names begin like it.
- **WebDAV:** of two uploads for the same version of a file, only one succeeds. A replaced file keeps its permissions, and a
  folder that is replaced stays in place until the new one is complete.

### License

The code is available under [LGPL-3.0-only](LICENSE), also for commercial use.

### Changes for those who built an earlier version from source

- A site whose first name is `ask`, `token` or `php` needs a comma before its next name.
- `set` with a value that only the answer has is a mistake now, and so is a condition that depends on such a value through `map`.
- The name of a value in `set` or `map` has no dot. Names with a dot belong to jetgate.
- A file is written with its path, for example `log ./syslog`. A single word such as `syslog` is a mistake.
- `limit … per`, `pick by` and `cache-key` need a value that differs between requests. A fixed text belongs in quotes.
- `{client} is …` accepts addresses and networks only.
- A site with Windows sign-in needs `http3 off`.
- An application no longer receives `Upgrade: h2c`. `app h2c://…` reaches it over HTTP/2.
- A folder with `{user}`, `{login.…}` or `{token.…}` in its path is not found for a visitor without a name, or with a name that contains a
  slash.
- Visitors of a cluster with `sticky` receive a new cookie once.
- Two different lines `login`, `token` or `ask` in one block are a mistake now. Before, only the last one counted.
- In a block with `login`, `token`, `ask`, `allow`, `deny` or `limit`, these lines are checked before a `respond` or `redirect` inside `if`.
  With `match like nginx` the order stays as it was.
