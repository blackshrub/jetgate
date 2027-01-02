# TCP and TLS forwarding

Use `tcp://` or `tls://` at the start of a site definition to forward connections to a database, mail server, TURN server or any other
TCP application. The service can share port 443 with your websites under its own hostname.
For UDP traffic, see [UDP services](udp.md).

| Head of the site | Effect |
| --- | --- |
| `tcp://turn.example.com:443` | Connections that request this name in TLS are forwarded unchanged. The application holds the certificate. |
| `tls://live.example.com:1936` | jetgate terminates TLS with its certificate, and the application receives the decrypted content. |
| `tcp://:3306` | All connections to this port are forwarded unchanged. |

## A name beside the websites

```jetgate
www.example.com {
  certificate /etc/ssl/example.pem /etc/ssl/example.key
  files /var/www/example
}

# Calls, also from networks that only let HTTPS out.
tcp://turn.example.com:443 {
  app 127.0.0.1:5349
}
```

Both sites use port 443. The client sends the hostname in its first TLS message, before encryption begins. jetgate reads the hostname
and forwards the entire connection, including that first message. It cannot read the encrypted content and needs no certificate for this name.

jetgate matches connections in the following order.

1. An exact match for a website or a `tcp://` site. Using the same name for both on one port is an error.
2. The longest matching wildcard. `tcp://*.example.com:443` covers all names under example.com, including `a.b.example.com`.
   It excludes example.com itself.
3. `tcp://:443` handles all remaining connections, including other names, connections without a name and connections without TLS.
   It cannot share a port with websites.
4. Without such a site, the websites on that port respond. If there are none, the connection is closed.

`jetgate explain https://turn.example.com` states where a name leads.

On a port with names, jetgate waits up to 5 seconds for the first message. In the protocols of MySQL and of mail, the server speaks first.
Such services need a port without names, where jetgate does not wait.

## TLS termination

```jetgate
# Visitors come with RTMPS, and the application gets RTMP.
tls://live.example.com:1936 {
  certificate /etc/ssl/live.pem /etc/ssl/live.key
  app 127.0.0.1:1935
}
```

- **Certificate:** without a `certificate` line, jetgate obtains a certificate and renews it, as for websites. The proof of ownership uses
  port 80, or port 443 if the site is there. A website opens port 80. If there is none, add the line `http://live.example.com respond 404`
  beside the site. Connections are accepted as soon as the certificate has been issued.
- **Your own certificate:** `certificate CHAIN KEY` names the files. A new certificate in the same files is in use within a minute.
- **Time limit:** a client has 10 seconds to complete the TLS handshake. Then the connection ends.
- **Several names on one port:** this is possible, also together with HTTPS websites. Each name has its own certificate and its own
  application.
- **Other names:** a client that requests another name, or none, is rejected before a certificate is shown. Some programs that send video
  state no name. `tls://:1936` accepts every client on this port.
- **To the application:** this connection is not encrypted. Keep both on one machine or in a private network.

## A port without names

```jetgate
# Two copies of the database, for programs that only read.
tcp://:3306 {
  app 10.0.0.5:3306, 10.0.0.6:3306
  allow 10.0.0.0/8
}
```

The servers receive connections in turn. If a server does not accept a connection, the next one receives it, without an effect on the
client. A group adds [weights, spare servers, other balancing methods](applications.md) and health checks:

```jetgate
group db {
  10.0.0.5:3306 weight 3
  10.0.0.6:3306
  10.0.0.7:3306 backup
  check every 5s
  pick least-busy
}

tcp://:3306 {
  app db
  allow 10.0.0.0/8
}
```

`check every 5s` opens a connection to each server and closes it again. A server that fails this check receives no connections until it
responds again. A path behind `check` would send an HTTP request, so it is a mistake here.

## Directives

| Directive | Effect | Default |
| --- | --- | --- |
| `allow 10.0.0.0/8` | Admits only these addresses. `deny` excludes single ones. | all addresses |
| `app-proxy v2` | Transmits the address of the client to the application. | the application sees jetgate |
| `app-from 10.0.0.9` | Connections to the application use this address of the machine. | chosen by the system |
| `listen 10.0.0.1:3306` | Accepts only connections to this address of the machine. | all addresses |
| `listen 10.0.0.1:3306 proxy` | A server in front names the client with the [PROXY protocol](behind.md#proxy-protocol). | the client connects directly |
| `trust 10.0.0.0/8 from proxy` | Names the servers in front whose information is accepted. | everyone who reaches the port |
| `timeout connect 5s` | Time for a server to accept a connection before the next one receives it. | 5 seconds |
| `idle 1h` | Closes a connection without traffic after this time. For a fraction of a second, use milliseconds, as in `idle 500ms`. `jetgate explain` shows the full interval. | 1 hour, then 30 seconds once one side has finished writing |
| `log /var/log/jetgate/db.log` | Writes one line for each connection. | no log |

`allow`, `deny`, `trust ... from proxy` and `timeout connect` above the sites also apply here. A `log` above the sites applies to websites only, so these sites need
a `log` line of their own.

A client can finish sending a request and keep the connection open for the reply. If the application takes 40 seconds to answer,
write `idle 1m`. The minute applies in both directions, even after one side has finished writing. Without an `idle` line,
the time allowed without traffic drops to 30 seconds when either side finishes writing.

## Client address for the application

The application sees every connection as coming from jetgate. With `app-proxy v2`, jetgate sends the address of the client before the first
byte, in the PROXY protocol. `v1` is the older form in plain text.

The application has to expect this protocol. Without it, an application treats these bytes as a broken message. With it, an application
rejects connections that do not contain them. Change both sides at the same time:

| Application | Setting |
| --- | --- |
| MariaDB | `proxy-protocol-networks=10.0.0.0/8` |
| Postfix | `smtpd_upstream_proxy_protocol = haproxy` |
| Dovecot | `haproxy = yes` in the `inet_listener` |

If another server stands in front of jetgate, `listen 3306 proxy` [reads the same protocol from it](behind.md), and the application receives
the address of the original client.

## The log

jetgate writes a line when a connection has ended:

```text
192.0.2.7 - - [27/Dec/2026:14:33:18 +0000] "turn.example.com" 127.0.0.1:5349 in=3887 out=30038 time=8.553 end=visitor
```

Each entry records the client, closing time, requested hostname, server, bytes transferred in each direction, duration in seconds
and reason the connection closed. With `tls://`, jetgate counts bytes after decryption.

If a server does not accept a connection, the error log says `turn.example.com: 127.0.0.1:5349 has not taken a connection` and the reason. There
is at most one such line a minute for all TCP and UDP sites together, so do not use it to count failures.

If one side breaks a connection off, jetgate breaks off the other side as well and does not close it normally. A transfer that was cut
therefore never looks complete.

A computer that disappears without a word, for example after a power failure, is noticed within two minutes. Connections that are only quiet
stay open.

| `end=` | Meaning |
| --- | --- |
| `visitor`, `application` | This side closed the connection. |
| `visitor-lost`, `application-lost` | This side broke off, or its network failed. |
| `idle` | There was no traffic for the time that `idle` permits. |
| `unreachable` | No server accepted the connection. |
| `denied` | `allow` and `deny` do not admit this address. |
| `handshake` | The TLS handshake of the client failed, with `tls://`. |

The [metrics for Prometheus](metrics.md) count the same reasons.

## Limits of the firewall

The firewall inspects HTTP and cannot read the contents of these connections. Firewall rules, limits, logins and caching do not apply.
If you configure any of them here, jetgate reports an error and explains why. `allow` and `deny` check only the client address.
The application must provide any additional protection.

To apply the firewall rules to a website, give it its own site block outside `tcp://`.

```jetgate
shop.example.com {
  app 10.0.0.5:8080
}
```

## Reload and upgrade

Open connections continue during a reload or an upgrade of jetgate, even if their site has been removed. They keep their application. A
change applies to connections that are opened afterwards. After an upgrade, the previous process ends with its last connection.

## Migrating from HAProxy

| HAProxy | jetgate |
| --- | --- |
| `mode tcp` with `bind :3306` | `tcp://:3306` in the head of the site |
| `use_backend turn if { req.ssl_sni -i turn.example.com }` | `tcp://turn.example.com:443` |
| `use_backend apps if { req.ssl_sni -m end .example.com }` | `tcp://*.example.com:443` |
| `default_backend rest` | `tcp://:443` |
| `tcp-request inspect-delay 5s` | not needed |
| `bind :1936 ssl crt /etc/ssl/live.pem` | `tls://:1936`, and in it `certificate /etc/ssl/live.pem` |
| `server a 10.0.0.5:3306 check inter 5s fall 3 rise 2` | `10.0.0.5:3306` in a group with `check every 5s fails 3 passes 2` |
| `send-proxy-v2`, `send-proxy` | `app-proxy v2`, `app-proxy v1` |
| `source 10.0.0.9` | `app-from 10.0.0.9` |
| `timeout client 1h` and `timeout server 1h` | `idle 1h`, the shorter of the two. `timeout tunnel` comes before both. |
| `option mysql-check`, `option tcp-check` and others like them | `check every 5s`, which opens a connection and closes it again |
| `tcp-request connection reject if !{ src 10.0.0.0/8 }` | `allow 10.0.0.0/8` |
| `option tcplog` | `log /var/log/jetgate/tcp.log` |

[Applications](applications.md#migrating-from-haproxy) describes `balance` and the commands for the servers of a group.

## Migrating from nginx

In a `stream` block, jetgate writes a [log entry](#the-log) for every connection. If your `access_log` has an `if=` condition,
`jetgate check` points out the condition. Removing it means the log will also include connections that nginx left out.
The suggested line keeps a fixed file name, including any quotes around it. If the name contains a variable,
choose a single file for all connections. For example, use `/var/log/nginx/stream.log`. jetgate uses its own log format.

You can keep a block like this when you move from nginx or Angie.

```nginx
stream {
  map $ssl_preread_server_name $to {
    hostnames;
    turn.example.com    127.0.0.1:5349;
    *.apps.example.com  10.0.0.7:443;
  }
  server {
    listen 443;
    listen [::]:443;
    ssl_preread on;
    proxy_pass $to;
  }
}
```

In nginx, `stream` and `http` cannot use the same port. In jetgate they can: names in `stream` are forwarded, and all other connections
reach the websites. The websites need no other port behind `stream`.

`listen 443;` alone stands for IPv4 only, as in nginx. If the websites on that port also use IPv6, a note names the missing line.

`jetgate -t` names the line and the alternative for the following cases:

- A pattern (`~^mail`) or a star at the end (`mail.*`) as a name. Write every name, or `*.example.com`.
- A `map` that depends on another value than the name, such as `$remote_addr`.
- A second server on the port of one that uses a `map`. Add its names to the map.
