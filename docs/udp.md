# UDP services

DNS, WireGuard, game servers and voice calls send single datagrams over UDP. With `udp://` in the head of a site, jetgate passes them to
your servers and brings the answers back.

```jetgate
# Two DNS servers behind one address.
udp://:53 {
  app 10.0.0.5:53, 10.0.0.6:53
  answers 1
  timeout idle 5s
}
```

- The servers take turns, and a client stays with its server as long as it has a session. A [group](applications.md) adds weights, spare
  servers and other ways to share.
- A client is an address with its port. Its session begins with the first datagram.
- If nobody listens at a server, the next one gets the same datagram, and the client notices nothing.
- The client gets each answer from the address that it has asked, also on a machine with several addresses.

## When a session ends

A session ends when nothing has moved for 60 seconds. `timeout idle` sets another time: a few seconds for DNS, some minutes for WireGuard or
a game.

`answers 1` is for services that give one answer to each question, such as DNS. The session ends with the answer, so many clients need
little memory.

It also finds a server that has gone silent. If a question got no answer in the time of `timeout idle`, and nobody else has heard from this
server since, the next clients go to the others. Whoever sends nonsense cannot have a server left out that answers everybody else.

`check` in a group opens a TCP connection to the same port. DNS servers have one. Leave the line out for a server that only has UDP.

## The lines of such a site

| In such a site | What it does | Without it |
| --- | --- | --- |
| `allow 10.0.0.0/8` | Only these addresses get an answer. `deny` keeps single ones out. | everybody |
| `answers 1` | A session ends after so many answers to each datagram. | only `timeout idle` ends it |
| `timeout idle 5s` | A session ends when nothing has moved for so long. | 60 seconds |
| `app-from 10.0.0.9` | Datagrams leave for the servers from this address of the machine. | the system chooses |
| `log /var/log/jetgate/dns.log` | Writes a line for each session. | no log |

- `udp://10.0.0.1:53` opens the port at one address of the machine only. Datagrams carry no name, so a name in the head is a mistake.
- `tcp://:53, udp://:53` in one head sends both to the same servers. That is what a DNS server needs, because long answers go over TCP.
- HTTP/3 uses UDP too. A port with websites that have it cannot be used by `udp://`.
- The sender of a datagram can be forged. If a service answers a short question with a long answer, let only your own networks ask with
  `allow`, or have the service limit its answers.

## The log and the numbers

The lines look [like those of TCP services](tcp.md#the-log): the client, the server, the bytes both ways, the time, and why the session has
ended. A session that ends after its last answer says `end=application`, and one that has become silent says `end=idle`.
[The numbers for Prometheus](metrics.md) count them with the TCP services.

## Reload and upgrade

A reload leaves sessions as they are. With a new version of jetgate, the port stays open: what is on its way is not lost, and an answer that
is still to come reaches its client. The next datagram of a client begins a new session, so its server sees another port of jetgate. DNS and
WireGuard do not mind. A game may ask its players to connect again.

A worker keeps up to 16,384 sessions. If more come, those that have been silent for the longest time make room.

## Migrating from nginx

| nginx | jetgate |
| --- | --- |
| `listen 53 udp;` in a `stream` server | `udp://0.0.0.0:53`, or `udp://:53` with IPv6 |
| `proxy_responses 1;` | `answers 1` |
| `proxy_timeout 5s;` | `timeout idle 5s` |
| `reuseport` | not needed, every worker has its own socket |

jetgate reads the `stream` block as it is and names the line if something is not possible. That is so for `proxy_requests`, and for
`proxy_protocol on` in a server with `udp`.
