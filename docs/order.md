# Predictive Loading and Paint-First Delivery

Two functions make a page visible sooner, especially on slow connections. With [Predictive Loading](#predictive-loading) the browser fetches
the files of a page before the page has arrived. With [Paint-First Delivery](#paint-first-delivery) the files that the page needs to appear
arrive before everything else. Both are active by default over HTTP/2 and HTTP/3.

## Predictive Loading

A browser learns from the page which files it needs, and therefore requests them late. An application may take half a second to create the
page. A page that is ready must still be transferred, and in our tests Chrome took about 50 ms more before it evaluated the content. jetgate
announces the files in advance with status 103 (Early Hints, [RFC 8297](https://www.rfc-editor.org/rfc/rfc8297)), and the browser requests
them immediately.

No list of files is necessary. jetgate reads the head of the page, also if the application has compressed it with gzip, and the `Link`
headers of the response.

- **Order:** all style sheets are announced first, because a browser displays nothing without them, followed by the fonts and images that
  the page itself preloads.
- **Limits:** jetgate announces only files of the same host, 20 at most, and no scripts.

HTML files and pages from the [response cache](cache.md) are available immediately, so even the first client receives the hints. While an
application is still creating a page, jetgate relies on earlier responses:

- If the page has been requested before, jetgate announces the files that it needed the last time.
- If nobody has requested the page yet, jetgate announces the files that the last two pages of the same host had in common.
- After a new version of the site, the old file names are announced once more at most.

jetgate sends the hints to browsers that open a page over HTTP/2 or HTTP/3. It sends none where
[`replace`](applications.md#response-rewriting) or [`includes`](applications.md#includes) changes the page. If the application sends a 103
response of its own, jetgate forwards its `Link` headers to the browser as well.

## Paint-First Delivery

A browser finds all files that a page names at almost the same moment and requests them together. It also states how soon it needs each of
them: the style sheet before the script at the end of the page, and both before an image further down. jetgate sends the responses in this
order.

If a font of 90 KB is sent before a style sheet of 8 KB, the page remains blank until both have arrived. If the style sheet is sent first,
the text appears after the first 8 KB.

| Priority signal | Effect |
| --- | --- |
| `priority: u=0` to `u=7` | Responses with a smaller number are sent first. A request without a number is treated as `u=3`. |
| No further parameter | Responses with the same number are sent one after the other, because half a script is of no use. |
| `i` after the number | Responses with the same number are sent in turns, so several images appear together. |
| `PRIORITY_UPDATE` frame | An image that scrolls into view moves forward, even while its response is being sent. |

A client that states no priorities at all, such as `curl` with several downloads, receives all of its responses in turns.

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
