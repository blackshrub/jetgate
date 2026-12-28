# Shadow Traffic

Shadow Traffic sends a copy of every request to a second application. A new version proves itself with the requests of real clients before
it goes into service, and no visitor notices:

```jetgate
example.com {
  app 127.0.0.1:3000
  copy 127.0.0.1:4000
}
```

Clients receive only the responses of the first application. No client waits for the second application, and its responses are discarded. If
it is slow, faulty or unavailable, only its own log and the log of jetgate show this.

Every message about a copy says so, for example `(a copy of GET example.com/cart)`, and copies have
[metrics of their own](metrics.md#reference). An alert about failed requests therefore never concerns a copy.

## Use cases

- **New versions:** the new version receives the same requests as the current one. Compare the logs and the response times, and switch when
  the results are satisfactory.
- **Migration:** a second system collects the data while the first one is still in service, before you change from one to the other.
- **Webhooks:** the service that calls your webhook knows only one address. With `copy`, two applications receive its events.

A copy has the same method, path, query, headers and body as the request. The second application therefore performs the same actions as the
first one. Give it a database of its own, and do not connect it to a real mail server or payment service.

## Scope of the copies

- **Without the body:** `copy 127.0.0.1:4000 without body` does not send large uploads twice.
- **For certain paths:** a `copy` line in the block of a path applies in addition to those of the site. `copy off` ends them.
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
- Requests that jetgate answers without an application or a file: `redirect`, `respond` and its error pages.
- Requests beyond the capacity of the second application. If more than 1000 copies or 64 MB are in progress in one worker, jetgate omits new
  copies until there is capacity again, and records this in the log. A body larger than 64 MB is not copied.

## Directive reference

| Line | Description |
| --- | --- |
| `copy 127.0.0.1:4000` | Sends a copy of every request to this application. |
| `copy 127.0.0.1:4000 without body` | Sends the copies without the body of the request. |
| `copy /second` | Sends the copies to a path of the same site. |
| `copy off` | Ends the copies that the site defines. |

## Migrating from nginx

jetgate reads `mirror` and `mirror_request_body` unchanged. In nginx, a second application that does not respond can block the next request
on the connection of a client. In jetgate, this does not occur.
