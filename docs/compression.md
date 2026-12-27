# Compression in jetgate

Pages, scripts, styles, JSON: every text leaves in the best form that the visitor can read. Zstandard, Brotli and gzip are on from the
first start, over HTTP/1.1, HTTP/2 and HTTP/3. There is no module to build and no line to write.

## What it does without being asked

- **A text is made smaller once, for everybody.** Files, and pages from [the cache](cache.md), keep their small forms. If a hundred visitors
  want a form that is not there yet, one of them makes it and the others get it too. After that it costs no compression at all.
- **It gets better while your site runs.** The first visitor gets the form that is made fastest. When a second one comes, jetgate makes a
  smaller one, and after about 16 visitors the smallest there is, with Brotli 11. That one saves another fifth: on 101 texts of real
  websites it was 19 to 22% smaller than the first. All of it happens in threads that let everything else go first, so no visitor waits.
- **A page that comes back the same keeps its forms.** When a page in the cache is too old, most applications send the same text once more.
  jetgate notices, and goes on with what it has made of it.
- **A page for one visitor is not compressed from scratch.** Most of it is the same for everybody. jetgate finds out what that is,
  and from then on compresses [only what is new](#only-what-is-new).
- **Your application need not know about it.** An answer that comes at once is compressed at once and has a `Content-Length`. A stream
  stays a stream: what your application has written goes out when it pauses, and never waits for more.
- **Saving still works.** A compressed answer needs a name of its own, so a server has to change the `ETag`. nginx
  [makes it a weak one](https://nginx.org/en/CHANGES), and an application must refuse to save when a weak name comes back in `If-Match`
  ([RFC 9110](https://www.rfc-editor.org/rfc/rfc9110#name-if-match)): the visitor sees "412 Precondition Failed". jetgate
  gives your application exactly the name that it gave.
- **The length says nothing.** Whoever sees how long encrypted answers are can guess a secret inside them, if they are compressed. This
  attack is called BREACH, and the first advice against it was
  [to switch compression off](https://www.djangoproject.com/weblog/2013/aug/06/breach-and-django/). jetgate makes every compressed
  answer that is meant for one visitor longer by a random number of bytes, up to 107. An attacker then needs
  [thousands of times as many](https://en.wikipedia.org/wiki/BREACH) requests. It does not make the attack impossible: an
  application that writes its secrets differently each time is still the best protection.

## Only what is new

A shop, a forum, an account: each visitor gets a page of their own, so no cache can keep it. But the head, the menu, the scripts and most of
the markup are the same in all of them, and other servers compress all of it again for each visitor.

jetgate compares what the first 24 visitors get, finds the parts that are the same, and compresses each of them once, as well as it can be
done. In every page after that it copies these parts as they are, and only compresses the rest: the name, the cart, the token in the form.
What comes out is ordinary gzip, which every browser reads.

- **It works by itself**, for pages, for JSON and for other texts apart, in each part of the configuration that has an application. The 24
  visitors have to come within a minute. When your site changes, jetgate notices that more is new than before, and learns again.
- **It keeps nothing that belongs to a visitor.** Only a part that at least five visitors got letter by letter is used, and visitors from one
  network count as one. It must also contain `<` or `"`, which applications never leave as they are in what visitors write.
- **The answers it learns from stay in memory**, for one minute at most, and never reach a disk. This is also true for answers with
  `Cache-Control: no-store`, because [PHP sends that with every page](https://www.php.net/manual/en/function.session-cache-limiter.php)
  as soon as there is a session. If nothing may look at your answers even for this minute, write `compress-learn off`.

## Which form a visitor gets

A browser says in `Accept-Encoding` what it can read. If it wants one form more than the others, it gets that one. Today's browsers read
all of them and want none more: they get the smallest form that is ready. If none is, they get the one that is made
fastest: gzip once jetgate [knows the site](#only-what-is-new), and before that Zstandard, then Brotli, then gzip.

## What gets smaller

Texts from 1,000 bytes on: everything whose type starts with `text/`, JSON, XML, JavaScript, SVG, WebAssembly, icons, fonts that are not
compressed yet, and all types that end in `+json`, `+xml`, `+text` or `+yaml`.

These stay as they are:

- what is compressed already: pictures, videos, archives, answers that your application has compressed itself, and answers with a
  `Content-Encoding` from a `header` line;
- a part of a file, so that a download can go on where it stopped;
- an answer with `Cache-Control: no-transform` or with a digest of its bytes, such as `Content-Digest`;
- a stream of events (`text/event-stream`);
- everything that would get longer.

## Files that lie there already

If `style.css.br`, `style.css.zst` or `style.css.gz` lies next to `style.css`, jetgate sends it, and has no work at all. A copy that is older
than its file is left alone, so nobody gets the style of last month because a build step was forgotten.

## All lines

They stand above the sites, in a site, or in a part of it.

| Line | What it does | Without it |
| --- | --- | --- |
| `compress off` | Sends texts as they are. | `compress on` |
| `compress brotli gzip` | Only these. | `zstd brotli gzip` |
| `compress zstd 6 brotli 6 gzip 9` | How hard to try for somebody who waits. zstd: 1 to 19, Brotli: 0 to 11, gzip: 1 to 6 for our own engine, 7 to 9 for zlib-rs. | `zstd 3 brotli 5 gzip 5` |
| `compress over 4KB` | From which size on. | `over 1000` |
| `compress types application/x-own` | These types too. | |
| `compress-learn off` | Compresses every answer from scratch, and never compares them. | `compress-learn on` |
| `ready-made off` | Takes no notice of `.br`, `.zst` and `.gz` files. | `ready-made on` |

## Coming from nginx

jetgate reads `gzip`, `gzip_types`, and the lines of the modules for Brotli and Zstandard, as they are. Four things are different:

- nginx compresses only what a line asks for. jetgate compresses unless the file says `gzip off`, and always in all three forms.
- `gzip_types` can only add types. Those that jetgate knows need no line.
- `gzip_comp_level`, `gzip_min_length`, `gzip_vary`, `gzip_proxied`, `gzip_buffers` and `gzip_disable` have no effect. `Vary` is always there
  when an answer has more than one form.
- `gzip_static` is always on.
