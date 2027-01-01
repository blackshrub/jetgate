# Shadow Traffic

Use Shadow Traffic to test a new version of your application with real requests before you switch over. jetgate sends a copy of each
request to the second application without affecting what visitors see.

```jetgate
example.com {
  app 127.0.0.1:3000
  copy 127.0.0.1:4000
}
```

Clients receive the first application's response without waiting for the second. jetgate discards the second response. If the second
application is slow, returns an error or is unavailable, only its log and the jetgate log show the problem.

Each log entry identifies the copy, for example `(a copy of GET example.com/cart)`. Copies have [separate
metrics](metrics.md#reference) and never trigger alerts about failed client requests. Compare `jetgate_application_copy_answer_seconds`
with `jetgate_application_answer_seconds` to see how long the second and first applications take to send their response headers.

## Use cases

- **New versions:** the new version receives the same requests as the current one. Compare the logs and the response times, and switch when
  the results are satisfactory.
- **Migration:** collect data on the new system while the current one still serves requests.
- **Webhooks:** a service can send events to one webhook URL and `copy` delivers them to both applications.

By default, a copy includes the original method, path, query, headers and body. The second application performs the same actions as
the first. Give it a separate database and keep it disconnected from real mail servers and payment services.

With [`buffer requests off`](applications.md#slow-clients), the first application can read the upload as it arrives.
jetgate sends the second application the complete body. If the upload stops halfway, the second application receives no partial copy.

## Scope of the copies

- **Without the body:** `copy 127.0.0.1:4000 without body` does not send large uploads twice.
- **For certain paths:** a `copy` line in a path block adds to the site's copy rules. Use `copy off` to stop copying requests for that path.
- **To a path of the site:** `copy /second` sends the copy to the block of this path, which can change the request:

```jetgate
example.com {
  app 127.0.0.1:3000
  copy /second

  /second {
    internal
    app-header X-Copy yes
    timeout answer 2s
    app 127.0.0.1:4000{uri}
  }
}
```

## Requests that are not copied

- Requests that the firewall, a limit or [a login](access.md) has rejected.
- Requests that jetgate handles without an application or a file. These include `redirect`, `respond` and jetgate's own error pages.
- Requests that exceed the second application's capacity. If a worker has more than 1000 copies or 64 MB in progress, jetgate skips new
  copies until capacity is available and logs the skipped copies. It never copies a body larger than 64 MB.

## Directive reference

| Line | Description |
| --- | --- |
| `copy 127.0.0.1:4000` | Sends a copy of every request to this application. |
| `copy 127.0.0.1:4000 without body` | Sends the copies without the body of the request. |
| `copy /second` | Sends the copies to a path of the same site. |
| `copy off` | Ends the copies that the site defines. |

## Migrating from nginx

jetgate reads `mirror` and `mirror_request_body` unchanged. In nginx, an unresponsive second application can block the next request on
the same client connection. jetgate lets the next request
proceed.
