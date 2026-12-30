# When something is wrong

This page leads from what visitors see to the cause. Every message of jetgate names the reason, and where it can, the correction. Four
commands answer most questions:

```sh
journalctl -u jetgate -n 50     # the latest messages
jetgate apps                    # which applications answer
jetgate certificates            # which certificates are valid, and until when
jetgate explain https://shop.example.com/cart   # which site and which block answer an address
```

In a container, the messages are in `docker logs jetgate`, and `docker exec jetgate jetgate apps` runs a command.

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

1. **Is the server running?** `systemctl status jetgate` shows it, and `jetgate status` lists the ports it listens on.
2. **Does it answer on the machine itself?** `curl -I http://localhost` tests this. If it does, a firewall of the network or of the provider
   is in front of it: the ports 80 and 443 must be open for TCP, and 443 also for UDP.
3. **Does the name lead here?** `getent hosts shop.example.com` must show the address of this server.
4. **Does it refuse to start?** `jetgate check` names the file, the line and the correction. If another program uses the port,
   `ss -ltnp 'sport = :443'` shows which one.

A mistake in the configuration does not cause this while the server runs: it [changes nothing](running.md#fail-safe-configuration).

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

- **The application is stopped or listens elsewhere:** start it, or correct the line `app`. jetgate finds out by itself when it is back.
- **The application runs in a container:** `127.0.0.1` inside of a container is the container itself. Use the name of the service, as in
  [Operation in a container](running.md#operation-in-a-container).
- **It answers too slowly:** `timeout answer 5m` gives a long report more time. For all other pages, the log of the application shows
  what takes so long.
- **It fails again and again:** a second server and a line `check` keep the site available, see
  [Self-Healing Load Balancing](applications.md#self-healing-load-balancing).

## A visitor is refused

A refusal by the firewall is one line in the journal, with the number of the rule in `id`, and what it found in `data`:

```text
firewall: client 203.0.113.9 refused at shop.example.com GET /search: ... [id "942100"] [msg "SQL Injection Attack Detected via libinjection"] [data "Matched Data: s&1c found within ARGS:id: 1' OR 1=1--"] ...
```

If the request was legitimate, exclude the one field from the one rule, and leave everything else in force. Write this into a file such as
`/etc/jetgate/own.conf`:

```modsecurity
SecRuleUpdateTargetById 942100 "!ARGS:id"
```

The site then names the file:

```jetgate
shop.example.com {
  app 127.0.0.1:3000
  rules on own.conf
}
```

- `rules log /var/log/jetgate/firewall.log` records [the complete request](firewall.md#audit-log), if the line in the journal is not enough.
- `rules watch` permits everything and only logs. It is meant for the first days of a site whose forms contain program code, and not as a
  permanent solution.
- If no such line exists, `allow`, `deny`, `login` or a condition refused the request. `jetgate explain` names the block that answers.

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

The application has a limit of its own. PHP, for example, needs `upload_max_filesize` and `post_max_size`.

## The browser warns about the certificate

`jetgate certificates` shows each name with the reason if its certificate is missing:

```text
  Name              Days  Good until  Renewed
  shop.example.com     -  not there   by jetgate

shop.example.com: The address of acme-v02.api.letsencrypt.org was not found. Does DNS work on this server?
```

- **The name must lead to this server,** and port 80 or 443 must be reachable from the internet. jetgate then tries again by itself.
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

If a new version fails in its first ten seconds, the previous one [takes over by itself](running.md#zero-loss-upgrades). To return to it
later, install its package again. The package replaces the running version without interrupting a request.

If a new version of the OWASP rules refuses legitimate requests, `jetgate rules back` returns to the previous one.

## Report a problem

Questions are welcome in the [discussions](https://github.com/blackshrub/jetgate/discussions), also if it is not clear whether there is a
fault.

The [issue tracker](https://github.com/blackshrub/jetgate/issues/new/choose) has a form for each kind of problem: a fault, a harmless request
that the firewall refuses, and a configuration of another server that is read differently. It asks for the output of `jetgate -V`, the shortest
configuration that shows the problem, and the message. Remove names, addresses and passwords that are nobody's business. A vulnerability is
[reported confidentially](../SECURITY.md) instead.
