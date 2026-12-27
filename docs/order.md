# What a page needs first

A browser finds everything that a page names at almost the same moment and asks for all of it at once. It also says how soon it wants
each: the style sheet before the script at the end, and both before a picture further down. Over HTTP/2 and HTTP/3, jetgate sends the
answers in that order, and the browser can [fetch what a page needs](#before-the-page) before it has the page. There is nothing to
configure for either.

This matters on slow lines. A font of 90 KB in front of a style sheet of 8 KB keeps the page white until both have arrived. With the
style sheet in front, the text is there after the first 8 KB.

| What the browser says | What happens |
| --- | --- |
| `priority: u=0` to `u=7` | The smaller number leaves first. A request without one counts as `u=3`. |
| nothing more | Answers with the same number leave one after the other, because half a script is of no use. |
| `i` behind the number | Answers with the same number take turns, so several pictures appear together. |
| a PRIORITY_UPDATE frame | A picture that comes into view moves forward, even while its answer is on the way. |

A client that says none of this, such as `curl` with several downloads, gets all of its answers in turns.

The rules come from [RFC 9218](https://www.rfc-editor.org/rfc/rfc9218). Chrome shows what it asked for in the column Priority of the
network panel.

## Before the page

A browser learns from the page which files it needs, so it asks for them late. An application may take half a second for its page. A page
that is ready still has to arrive, and in our tests Chrome took about 50 ms more before it looked into it. jetgate names the files first
(103 Early Hints, [RFC 8297](https://www.rfc-editor.org/rfc/rfc8297)), and the browser asks for them at once.

You write no list. jetgate reads the head of the page, also if your application has compressed it with gzip, and the `Link` lines in
front of it. It names all style sheets first, because without them a browser shows nothing, and then the fonts and pictures that the page
itself preloads. Only files of the same host, 20 at most, and no scripts.

A page out of the [cache](cache.md) or an HTML file is here already, so the first visitor hears what it needs. While your application
still works, jetgate goes by what it has learned:

- what the page needed the last time;
- for a page that nobody has opened yet: what the last two pages of its host had in common;
- what is gone. After a new version of your site, the old names are told once more at most.

A page may name something that is meant for one person. That stays with this person:

- New names are learned only from answers to visitors without cookies, a login or a certificate, and only where everybody may come in.
- Two answers have to name a file before anybody else hears of it.
- A file with a word of the page's own address in its name, as in `/invite/k3f9/theme.css`, is told for this page alone.

The hints go to browsers that open a page over HTTP/2 or HTTP/3. There are none where [`replace`](applications.md) changes the text of
the answers. If your application sends a 103 of its own, its `Link` lines go on to the browser too.

To see them, open a page twice in a browser without cookies, and ask for it as a browser would:

```sh
curl -v --http2 -H 'Sec-Fetch-Dest: document' https://example.com/
```

`HTTP/2 103` with a `link` line stands in front of the answer. In Chrome, these files have `early-hints` as their initiator. This turns
them off, for a site or for a part of it:

```jetgate
example.com {
  app 127.0.0.1:3000

  /embed early-hints off
}
```
