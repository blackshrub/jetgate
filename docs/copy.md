# The same requests for a second application

One line sends a copy of every request to a second application:

```jetgate
example.com {
  app 127.0.0.1:3000
  copy 127.0.0.1:4000
}
```

Your visitors notice nothing. They get the answers of the first application, as always. Nobody waits for the second one, and nobody sees
what it says. If it is slow, wrong or gone, only its own log and that of jetgate know.

What people use it for:

- **A new version meets real visitors before it counts.** Everything that they ask for today arrives there too. Compare the logs and the
  times, and switch when you are sure.
- **A second system fills up while the first one still works**, before you move from one to the other.
- **Events for two.** The service that calls your webhook knows only one address, and two of your programs want to hear it.

A copy has the same method, path, query, headers and body. Whatever the application would do, the second one does as well: give it a
database of its own, and no real mail server or payment.

## Less, or more

- **without body**, as in `copy 127.0.0.1:4000 without body`: large uploads are not sent twice.
- **Only some paths.** The line can stand in the block of a path. Lines add up with those of the site, and `copy off` ends them.
- **To a path of the site**, as in `copy /second`. The block of that path can change what is sent:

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

## What does not get a copy

- Requests that the firewall, a limit or [a login](access.md) has turned away.
- What jetgate answers without an application or a file: `redirect`, `respond`, and its pages for errors.
- Whatever is too much for the second application. If more than 1000 copies or 64 MB are on their way at once in one worker, jetgate leaves
  out new ones until there is room, and the log says so. A body larger than 64 MB is not copied.

## Coming from nginx

jetgate reads `mirror` and `mirror_request_body` as they are. In nginx, a second application that hangs can keep a connection of a visitor
from its next request. Here it cannot.
