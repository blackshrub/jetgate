# UDP services

Use `udp://` at the start of a site definition to forward UDP datagrams to your servers and return replies to the client.
DNS, WireGuard, game servers and voice calls all use UDP.

```jetgate
# Two DNS servers behind one address.
udp://:53 {
  app 10.0.0.5:53, 10.0.0.6:53
  answers 1
  timeout idle 5s
}
```

- By default, servers take turns accepting new sessions. Each client stays with the same server for the duration of the session.
  A [group](applications.md) lets you assign weights, add backup servers and choose other load balancing methods.
- jetgate identifies a client by its address and port. The first datagram starts a session.
- If no service is listening on the selected server, jetgate forwards the same datagram to the next server without interrupting the client.
  For this purpose, it keeps the datagrams of a client for up to one second and up to 64 KB until the server has answered.
- Replies come from the address the client contacted, even on a machine with several addresses.
- On a machine without IPv6, `udp://:53` serves IPv4 alone and reports no error.

## When a session ends

A session ends after 60 seconds of inactivity. Use `timeout idle` to choose a different interval, such as a few seconds for DNS
or several minutes for WireGuard or a game.

For services such as DNS that send one reply per request, set `answers 1`. The session ends as soon as the reply arrives.
This keeps memory use low even with many clients.

If a request goes unanswered for the duration of `timeout idle` and the server has sent no replies to other clients in that time,
jetgate sends new clients to the remaining servers. A client sending invalid requests cannot take a server out of rotation while it
continues to answer other clients.

The `check` directive in a group opens a TCP connection to the same port. DNS servers accept TCP connections there. Omit this line for UDP-only servers.

## The lines of such a site

| In such a site | What it does | Without it |
| --- | --- | --- |
| `allow 10.0.0.0/8` | Only these addresses get an answer. `deny` keeps single ones out. | everybody |
| `answers 1` | A session ends after so many answers to each datagram. | only `timeout idle` ends it |
| `timeout idle 5s` | A session ends when nothing has moved for so long. A later reply does not reach the client. | 60 seconds |
| `app-from 10.0.0.9` | Datagrams leave for the servers from this address of the machine. | the system chooses |
| `log /var/log/jetgate/dns.log` | Writes a line for each session, and one a minute for each client that is refused. | no log |

- `udp://10.0.0.1:53` opens the port on a single local address. Datagrams carry no hostname, so specifying one here is an error.
- `tcp://:53, udp://:53` forwards both protocols to the same servers. DNS needs both because long responses use TCP.
- HTTP/3 also uses UDP, so `udp://` cannot share a port with a website that uses this protocol.
- A sender can forge the source address of a datagram. If a service sends large replies to small requests, use `allow` to restrict
  access to your own networks or limit replies in the service itself.

## The log and the numbers

As in the [TCP log](tcp.md#the-log), each entry identifies the client and server, bytes in both directions, time and reason the session
ended. A session that ends after the last reply has `end=application`. An idle session has `end=idle`.
[The numbers for Prometheus](metrics.md) count UDP sessions together with TCP connections.

## Reload and upgrade

A reload preserves existing sessions. During an upgrade, the port stays open so datagrams in transit and pending replies still reach
their destinations. Each client's next datagram starts a new session, and the server sees a different source port on jetgate.
DNS and WireGuard handle this change automatically. A game may ask players to reconnect.

## Many clients

Each session needs a UDP port of this machine for the way to its server. jetgate uses at most three quarters of the ports, so that other
programs can still look up names. With the ports that Linux provides by default, this means about 21,000 sessions, and up to 16,384 for each
worker. `sysctl net.ipv4.ip_local_port_range` shows the range. A larger one allows more sessions.

If all places are taken, the log says so, and a new session takes the place of another one:

- A network that fills more than an eighth of the places gives up its own sessions. One client with thousands of ports therefore does not end
  the sessions of others.
- Clients who have sent something after an answer keep their sessions longer than all others. Whoever forges the sender of a datagram never
  sees an answer, so a flood of forged datagrams does not reach that point.
- Among equals, the session that has been silent for the longest time ends first.

When a session has ended and its server could still answer, jetgate reserves its port for another 30 seconds. A late answer therefore does
not reach another client. With `answers 1`, the port is free as soon as the answer has arrived.

## Migrating from nginx

| nginx | jetgate |
| --- | --- |
| `listen 53 udp;` in a `stream` server | `udp://0.0.0.0:53`, or `udp://:53` with IPv6 |
| `proxy_responses 1;` | `answers 1` |
| `proxy_timeout 5s;` | `timeout idle 5s` |
| `reuseport` | not needed, every worker has its own socket |

jetgate reads the `stream` block directly. It reports the line number of any unsupported setting, including `proxy_requests` and
`proxy_protocol on` in a server with `udp`.
