# When something is wrong

Start with the symptom your visitors see. Each jetgate message explains the cause and, where possible, suggests a fix.
Read the latest messages with the command for your system.

- On Alpine, run `tail -n 50 /var/log/jetgate/messages.log`.
- With systemd, run `journalctl -u jetgate -n 50`.
- In a container, run `docker logs --tail 50 jetgate`. Use the name of your container in place of `jetgate`.

These three commands show what the server is doing.

```sh
jetgate apps                    # which applications answer
jetgate certificates            # which certificates are valid, and until when
jetgate explain https://shop.example.com/cart   # which site and which block answer an address
```

To run a command inside the container, use `docker exec`. For example, `docker exec jetgate jetgate apps` lists the applications.

## The status tells where to look

| Visitors see | Cause | What to do |
| --- | --- | --- |
| 400 | The request violates HTTP. | Usually nothing: such requests come from scanners. |
| 403 | The firewall, an address rule or a closed folder refused the request. | [A visitor is refused](#a-visitor-is-refused) |
| 404 | No file has this name, or the application does not know the address. | `jetgate explain` shows the folder. An answer of the application is passed on unchanged. |
| 413 | The upload exceeds the limit. | [`upload 50MB`](#an-upload-is-refused) |
| 421 | No site has this name. | Add the name to the first line of the site. |
| 429 | A client has sent more requests than its limit allows. | [Rate limits](access.md#rate-limits) |
| 502 | The application cannot be reached, or its answer is not valid. | [The application does not answer](#the-application-does-not-answer) |
| 503 | All servers of a group are busy, and no place in the queue is free. | [Connection limits and request queue](applications.md#connection-limits-and-request-queue) |
| 504 | The application has not answered in time. | [The application does not answer](#the-application-does-not-answer) |

## No page opens at all

1. **Is the server running?** Run `rc-service jetgate status` on Alpine or `systemctl status jetgate` with systemd.
   Use `jetgate status` to list the ports it listens on.
2. **Does it respond locally?** Run `curl -I http://localhost` on the server. If it responds, check the network and provider firewalls.
   Open ports 80 and 443 for TCP and port 443 for UDP.
3. **Does the domain point to this server?** `getent hosts shop.example.com` should return the server's address.
4. **Does it refuse to start?** `jetgate check` names the file, the line and the correction. If another program uses the port,
   `ss -ltnp 'sport = :443'` shows which one.
   If the program uses only the UDP port, jetgate starts and serves this address without HTTP/3, so visitors receive HTTP/2. The log then names
   the command that finds the program: `ss -lunp 'sport = :443'`.
5. **May jetgate read the files?** If its user cannot enter a folder on the way to the files of a site, the log says at the start
   `Nobody can get the files in FOLDER` and names the closed folder and the remedy. Files of a site belong in a place such as `/srv`, not in
   `/root` or a home folder.

A mistake in the configuration does not cause this while the server runs: it [changes nothing](running.md#fail-safe-configuration).

If the server has stopped, its log gives the reason in the line that begins with `ending, because`, for example that process 1234 has sent
`SIGTERM`, or that somebody has used `jetgate stop`.

If the log says `Some workers have not confirmed`, a part of the server has not answered within 10 seconds after a change. `jetgate status`
shows whether it has recovered.

## The application does not answer

The message names the application, the reason and a request that failed:

```text
127.0.0.1:3000: nobody listens there. Start the application, or correct its address (GET shop.example.com/)
```

`jetgate apps` shows the state of all applications at this moment:

```text
  Application     Group  State     Requests
  127.0.0.1:3000         left out         0  for 10 seconds more: nobody listens there. Start the application, or correct its address
```

- **The application is stopped or listening elsewhere.** Start it or correct the `app` line. jetgate detects when the application is available again.
- **The application runs in a container:** `127.0.0.1` inside of a container is the container itself. Use the name of the service, as in
  [Operation in a container](running.md#operation-in-a-container).
- **It answers too slowly:** `timeout answer 5m` gives a long report more time. For all other pages, the log of the application shows
  what takes so long.
- **It fails again and again:** a second server and a line `check` keep the site available, see
  [Self-Healing Load Balancing](applications.md#self-healing-load-balancing).

## A visitor is refused

When jetgate blocks a request, the default error page shows a reference number. Use it with `jetgate why` to identify what blocked
the request, find the relevant configuration line and see how to correct a false alarm.

```text
$ jetgate why "1212"
Refusal 1 212, 2026-12-29 06:58:58 UTC

Visitor      203.0.113.7
Request      GET http://example.org/admin/reports
Answer       403
Request ID   4a1ce512d5bee60a10588161bc2e7406
Refused by   /etc/jetgate/jetgate.conf:8
             deny all
Reason       This address may not come in here.

If that was a mistake, write this in a line of its own above that line, within the same braces:
             allow 203.0.113.7
```

- `jetgate why` without a number lists the last 20 refusals, the newest first. A site with an error page of its own shows no number, but its
  refusals are in this list.
- The log names have 20 digits followed by `.log`. Other files such as `1.log` do not count towards the list.
- Refusals are stored in files that each cover up to one day. If the clock is set back, jetgate starts a new file whenever the
  times would span a day or more. A file expires 30 days after its last refusal. The oldest files go sooner
  if the total reaches 64 MB. Expired files are removed on startup, on writes and hourly while idle.
  A refusal contains the address of the visitor and the page without the query. A refusal by
  the firewall also contains up to 100 characters of what a rule has found, without passwords, tokens and cookies.
- `--json` returns the same facts for scripts.

If the event counter is damaged, jetgate uses the remaining logs to resume numbering. If all logs have expired, jetgate continues
serving requests without issuing reference numbers. The warning names the folder. Restore its last valid `numbers` file and run
`jetgate restart`. Deleting the file can cause an old reference number to be issued again.

A refusal by the firewall is also one line in the journal, with the number of the rule in `id`, and what it found in `data`:

```text
firewall: client 203.0.113.9 refused at shop.example.com GET /search: ... [id "202024"] [msg "A command for a database."] [data "ARGS:id: 1' or 1=1-- "] ...
```

### The firewall was wrong

A comment about databases can look like an attack on one. `jetgate allow` with the reference number lets that request through:

```text
$ sudo jetgate allow 4 821 093

   jetgate allow   Refusal 4 821 093, 2026-12-30 14:02:11 UTC

  Visitor   203.0.113.9
  Request   POST https://shop.example.com/comment/17

  Refused   This looks like a command for a database.
    in      the field "text"
    found   1' or '1'='1 is what the book explains
    rule    202024 A command for a database.

  ? Where should this be let through from now on?
  › At /comment/*, where * is any number or name   the field "text"
    Only at /comment/17                            the field "text"
    On all pages of shop.example.com               the field "text"
    Nowhere                                        nothing changes
```

The choice holds at once, for this rule and this field only. The same field stays protected against every other kind of attack.
The last line shows how to undo the change on the same server. If no previous configuration was saved, remove the new lines
from the file named in the message and run the suggested reload command.

- When the request looks like a real attack, for example a path to the passwords of the server, the page says so and suggests `Nowhere`.
- `--try` only shows the lines. `--yes` takes the first suggestion without a question, and `--json` is for scripts.
- `jetgate allow` without a number lists all exceptions.

The exceptions stand in `allowed.rules` beside the configuration, also beside one of nginx, Apache, HAProxy or Caddy. You can write them by
hand. Each line has the site and the address, the number of the rule, and the part of the request. `*` stands for any text, and a line
without a part switches the rule off for that address:

```text
shop.example.com/comment/*  202024  ARGS:text
shop.example.com/files/*    202009
*/search                    202024  ARGS:q
```

- `ARGS:NAME` is a field of a form, of the address or of JSON, `REQUEST_COOKIES:NAME` a cookie, and `REQUEST_HEADERS:NAME` a header.
- A space, a quotation mark or another character with a meaning in this file is written as in an address: `%20` is a space, `%2A` a real `*`
  and `%25` a percent sign.
- If a line contains an error, `jetgate check` identifies it. The running server keeps its current configuration.
- For conditions of any kind, [write a rule file](firewall.md#custom-rules-and-exceptions).

- `rules log /var/log/jetgate/firewall.log` records [the complete request](firewall.md#audit-log), if the line in the journal is not enough.
- `rules watch` permits everything and only logs. It is meant for the first days of a site whose forms contain program code, and not as a
  permanent solution. `jetgate why` lists what would have been refused as `watched`, so the exceptions can be there before the firewall
  refuses anything.
- If no such line exists, `allow`, `deny`, `login`, a limit or a condition refused the request. `jetgate why` names it, and
  `jetgate explain` shows the block that answers.

## Try it as this visitor

Use `jetgate explain` to test a visitor's request against the configuration files, even before you run `jetgate reload`.
The command tells you whether the request would pass and identifies the line that determines the result.
You can paste a URL such as `'https://example.org?color=blue'`. The path is `/`. A link in the query, for example
`'example.org/cart/1?ref=https://shop.example.org/'`, belongs to the query. A fragment after `#` stays in the browser.

```sh
jetgate explain example.org/admin --from 203.0.113.7
```

```text
example.org/admin on port 443

  site      example.org  (/etc/jetgate/jetgate.conf:1)
  block     /admin*  (/etc/jetgate/jetgate.conf:7)
  result    403, refused
  because   /etc/jetgate/jetgate.conf:9   deny all
            This address may not come in here.
```

- `--from` names the address of the visitor, `--method` a method other than GET, and `--header "NAME: VALUE"` a header of the request.
  `--header` may stand several times. A path at the end tries another configuration, for example `new/jetgate.conf`.
- No server has to run, no application is asked, and nothing is counted or logged.
- What only the running server knows stays open: how much of a limit is used, what the application answers, and what a server behind `ask`
  or the provider of a sign-in decides.
- The request is tried without a body and without a certificate of the visitor. Rules for these two do not decide here.
- Exit code 0 means the command determined the response, even if it was a refusal. Exit code 1 indicates an invalid configuration or request.

## An upload is refused

The limit for the body of a request protects the applications. Raise it only for the address that receives the files:

```jetgate
shop.example.com {
  app 127.0.0.1:3000
  /import/* {
    upload 500MB
  }
}
```

Check the application's upload limits as well. For PHP, check `upload_max_filesize` and `post_max_size`.

Some browsers show the response only once they have sent the whole file. jetgate therefore accepts and discards the rest of a refused upload for
up to 30 seconds. If the upload takes longer, the visitor may see an error of the browser instead of the status 413. To avoid this, let the page
check the size of the file before it sends it.

## The browser warns about the certificate

`jetgate certificates` shows each name with the reason if its certificate is missing:

```text
  Name              Days  Good until  Renewed
  shop.example.com     -  not there   by jetgate

shop.example.com: The address of acme-v02.api.letsencrypt.org was not found. Does DNS work on this server?
```

- **The domain must point to this server.** Port 80 or 443 must be reachable from the internet. jetgate then retries automatically.
- **Behind a CDN,** the certificate authority may reach the CDN instead of this server. A [certificate of your own](certificates.md#existing-certificates)
  is the alternative.
- **Until the certificate exists,** the site answers over `http://`, so that no visitor sees a warning.

## An old page appears

`jetgate purge https://shop.example.com/cart` removes one page from the cache, and `jetgate purge 'https://shop.example.com/*'` removes all
pages of a site. If the old page remains in one browser only, it is stored there: reload it with Ctrl+F5. The header `Age` of a response
states for how many seconds jetgate has kept it, and [Cache status](cache.md#cache-status) shows the reason for each response.

## The server is slow

1. `jetgate apps` shows how many requests each application works on. A high number means that the application is the cause.
2. A log with `{seconds}` and `{app.seconds}` shows for each request how long it took, and how much of that the application needed. The
   example below writes only requests that needed the application for more than two seconds.
3. `jetgate_application_answer_seconds` in the [metrics](metrics.md) shows since when it has been slow.
4. One client that sends very many requests is limited by one line: [`limit`](access.md#rate-limits).

```jetgate
log-format slow "{time.iso} {method} {path} {seconds} {app.seconds}"

shop.example.com {
  app 127.0.0.1:3000
  log /var/log/jetgate/slow.log slow if {app.seconds} ~ "^([2-9]|[1-9][0-9])"
}
```

## A new version causes trouble

If a new version fails in the first ten seconds, the previous version [takes over automatically](running.md#zero-loss-upgrades).
To switch back later, reinstall the previous package. It replaces the running version without interrupting requests.

If a new version of the firewall rules blocks legitimate requests, run `jetgate rules back` to restore the previous one.

## Report a problem

Ask questions in the [discussions](https://github.com/blackshrub/jetgate/discussions), including when you are unsure whether you have
found a bug.

The [issue tracker](https://github.com/blackshrub/jetgate/issues/new/choose) has separate forms for bugs, legitimate requests blocked by
the firewall and differences in how jetgate interprets another server's configuration. Include the output of `jetgate -V`, the smallest
configuration that reproduces the problem and the error message. Remove private names, addresses and passwords.
[Report vulnerabilities confidentially](../SECURITY.md).
