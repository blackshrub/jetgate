# Attacks in bodies of unusual shape

The same text can be written into a request in many ways. A boundary can stand in quotes, a JSON letter can be a number, an XML text can be cut into
CDATA sections. An application reads all of that. A firewall that reads the body differently lets the attack pass, or refuses an ordinary visitor.
These records test both.

The idea comes from the paper WAFFLED and its [public collection](https://github.com/sa-akhavani/waffled) (MIT). The requests here are our own.

## What is in the records

`records/shapes.jsonl.zst` has 6,801 different requests, one JSON document in each line: 4,507 with an attack and 2,294 with an ordinary text.

| Body | Shapes | Requests that work |
| --- | ---: | ---: |
| multipart | 80 | 2,475 |
| JSON | 68 | 1,762 |
| XML | 75 | 2,564 |

- `shape`: what is unusual, in words. One shape, or two at once. The 150 pairs for each format are chosen with a fixed seed.
- `payload`, `kind`, `value`: eight attacks that are known everywhere, and four ordinary texts (a sentence, a name, a price, a comment).
- `readers`: the applications that have read the whole text.
- `request`: the request itself. Each character is one byte (latin-1).

60 of the ordinary requests come from real clients: Chromium 143, curl 8.5.0, python requests 2.32.5, axios 1.23.0 and OkHttp 4.12.0. Their shape says
"as curl writes it".

## Test the firewalls

You need Docker with Compose, Python 3.12 or later and `zstd`. From the main folder of the repository:

```sh
bench/accuracy/attackers/replay.py --folder shapes --records bench/accuracy/shapes/records/shapes.jsonl.zst
```

This tests jetgate with its own engine, and with the OWASP rules. The name of another firewall of [`../compose.yaml`](../compose.yaml), or `all`, can
stand at the end. The result shows the share of the attacks that were held, and how many of the ordinary requests did not reach the application.

## Which requests count

We sent 8,172 requests to five small applications in `readers/`: Flask, Express, PHP with Apache, Go and Spring Boot, all with the settings they come
with. Each one answers with the texts that it found in the body. A request is kept if at least one of them answers with 200 and has the whole text in
one place. 18 shapes were understood by nobody when they stood alone, see `records/unread.json`.

## Make the records again

```sh
cd bench/accuracy/shapes
docker compose --profile clients build
docker compose run --rm clients     # writes records/clients.jsonl
docker compose up -d
./prove.py                          # half a minute, writes records/shapes.jsonl and prints the counts
docker compose --profile clients down
zstd -19 records/shapes.jsonl
```

The versions of the images and of the packages that we name are pinned. The boundaries of the clients are different each time.

## What it does not say

- The applications only read the text. No database, shell or browser ran it.
- Many shapes work in only one or two of the five. For a firewall in front of another application they are harmless, so look at `readers` too.
- The number of shapes is our choice. A share of 90% held says nothing about shapes that are not in the list.
- Another version of a framework, or other settings, can read other shapes.
