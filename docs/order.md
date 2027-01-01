# Predictive Loading and Paint-First Delivery

On slow connections, a browser can spend much of its time waiting for the files it needs to display a page.
[Predictive Loading](#predictive-loading) lets the browser start fetching files before the page arrives.
[Paint-First Delivery](#paint-first-delivery) sends the files needed to display the page first.
Both features are on by default over HTTP/2 and HTTP/3.

## Predictive Loading

A browser normally waits for the page to find out which files to request. An application may take half a second to generate the page.
Even a prebuilt page takes time to transfer. In our tests, Chrome took about another 50 ms to start processing the content.
jetgate sends status 103 (Early Hints, [RFC 8297](https://www.rfc-editor.org/rfc/rfc8297)) to tell the browser which files it can request
immediately.

You do not need to list the files. jetgate reads the response's `Link` headers and the head of the page, even when the application
compresses the page with gzip.

- **Order:** all style sheets are announced first, because a browser displays nothing without them, followed by the fonts and images that
  the page itself preloads.
- **Limits:** jetgate announces only files of the same host, 20 at most, and no scripts.
  When a page names more than 20 files, style sheets take precedence over fonts, and fonts over images. Within each group, the first links win.
  It reads the first 512 KB of a page, skips addresses of more than 500 bytes, and remembers up to 4,096 pages.

For HTML files and pages in the [response cache](cache.md), jetgate can send hints even on the first request.
While an application generates a page, jetgate uses earlier responses to decide which files to announce.

- For a page requested before, jetgate announces the files named in both of its last two responses. It also includes
  files the last response named if the site had already confirmed them across pages when jetgate read that response.
- For a new page, jetgate announces the files the last two pages on the same host had in common.
- After a site update, each page may still announce its old filenames until jetgate sees the new response for that page.

jetgate sends the hints to browsers that open a page over HTTP/2 or HTTP/3. It sends none where
[`replace`](applications.md#response-rewriting) or [`includes`](applications.md#includes) changes the page. If the application sends a 103
response of its own, jetgate forwards its `Link` headers to the browser as well, up to about 16 KB for each request.

## Paint-First Delivery

A browser often requests several files at once and tells jetgate which ones it needs first. For example, a style sheet takes priority over
a script at the end of the page, and both take priority over an image further down. jetgate sends the responses in that order.

If a font of 90 KB is sent before a style sheet of 8 KB, the page remains blank until both have arrived. If the style sheet is sent first,
the text appears after the first 8 KB.

| Priority signal | Effect |
| --- | --- |
| `priority: u=0` to `u=7` | Responses with a smaller number are sent first. A request without a number is treated as `u=3`. |
| No further parameter | Responses with the same number are sent one after the other, because half a script is of no use. |
| `i` after the number | Responses with the same number are sent in turns, so several images appear together. |
| `PRIORITY_UPDATE` frame | An image that scrolls into view moves forward, even while its response is being sent. |

A client that states no priorities at all, such as `curl` with several downloads, receives all of its responses in turns.
When the first priority arrives, it also puts the requests already waiting in order. For example, if a browser asks for two scripts
and then an image with `u=5, i`, the scripts go first, one after the other.

The rules are defined in [RFC 9218](https://www.rfc-editor.org/rfc/rfc9218). Chrome shows the requested priority in the Priority column of
its network panel.

## Personal content

A page may name a file that is intended for one person. jetgate does not announce such a file to anybody else:

- New file names are learned only from responses to clients without cookies, a login or a certificate, and only where access is open to
  everyone.
- Two responses must name a file before jetgate announces it to other clients.
- A file whose name contains a word from the address of its page, as in `/invite/k3f9/theme.css`, is announced for this page only.

## Verification

Open a page twice in a browser without cookies, and then request it in the same way as a browser:

```sh
curl -v --http2 -H 'Sec-Fetch-Dest: document' https://example.com/
```

The output contains `HTTP/2 103` with a `link` header before the response. In Chrome, the initiator of these files is `early-hints`.

## Directive reference

Early Hints can be disabled for a site or for a part of it:

```jetgate
example.com {
  app 127.0.0.1:3000

  /embed early-hints off
}
```

| Line | Description | Default |
| --- | --- | --- |
| `early-hints off` | Sends no Early Hints. | `early-hints on` |
