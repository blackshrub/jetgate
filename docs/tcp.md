# Connections that do not speak HTTP

A database, a mail server or a TURN server does not speak HTTP. With `tcp://` or `tls://` in the head of a site, its connections go on to
your application, whatever is spoken in them, and a name can share port 443 with your websites. DNS and others that use UDP have
[a page of their own](udp.md).

| In the head of the site | What happens |
| --- | --- |
| `tcp://turn.example.com:443` | Whoever asks for this name in TLS is sent on as they came. Your application has the certificate. |
| `tls://live.example.com:1936` | jetgate opens TLS with its certificate, and your application gets what is inside. |
| `tcp://:3306` | Everybody who comes to this port is sent on as they came. |

## A name beside your websites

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

Both are on port 443. A visitor says the name in the first message of TLS, before the encryption begins. jetgate reads it there and sends
every byte on, that message included. It cannot read what follows, and it needs no certificate for this name.

This is how a connection finds its place:

1. The exact name comes first, whether a website has it or a site with `tcp://`. Both on one port is a mistake.
2. Then the longest name with a star. `tcp://*.example.com:443` is for all names below example.com, also `a.b.example.com`, and not for
   example.com itself.
3. Then `tcp://:443`, which takes everybody else: other names, no name, and what is not TLS. It cannot share a port with websites.
4. Without it, the websites on that port answer. If there are none, the connection is closed.

`jetgate explain https://turn.example.com` says where a name goes.

On a port with names, jetgate waits up to 5 seconds for the first message. MySQL and mail servers speak before the visitor does, so give
them a port without names, where nobody waits.

## TLS that ends at jetgate

```jetgate
# Visitors come with RTMPS, and the application gets RTMP.
tls://live.example.com:1936 {
  certificate /etc/ssl/live.pem /etc/ssl/live.key
  app 127.0.0.1:1935
}
```

- If you name no certificate, jetgate gets one and renews it, as it does for websites. The proof that the name is yours goes over port 80,
  or over 443 if the site is there. A website opens port 80. If you have none, write the line `http://live.example.com respond 404` beside
  the site. Nobody gets in until the certificate is there.
- With `certificate CHAIN KEY` you use one of your own. Put a new one into the same files, and it is in use within a minute.
- Several names can share a port, also with websites that have HTTPS there. Each name gets its own certificate and its own application.
- Whoever asks for another name, or for none, is turned away before a certificate is shown. Some programs that send video give no name. For
  them, write `tls://:1936`, which takes everybody who comes to this port.
- From jetgate to your application, nothing is encrypted. Keep both on one machine, or in a network of your own.

## A port for everybody

```jetgate
# Two copies of the database, for programs that only read.
tcp://:3306 {
  app 10.0.0.5:3306, 10.0.0.6:3306
  allow 10.0.0.0/8
}
```

The servers take turns. If one does not take a connection, the next one gets it, and the visitor notices nothing. With a group you have
[weights, spare servers and other ways to share](applications.md), and checks:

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

`check every 5s` opens a connection to each server and closes it again. A server where that fails gets no visitors until it is back. A path
behind `check` asks in HTTP, so it is a mistake here.

## The lines of such a site

| In such a site | What it does | Without it |
| --- | --- | --- |
| `allow 10.0.0.0/8` | Only these addresses get in. `deny` keeps single ones out. | everybody |
| `app-proxy v2` | Tells the application who the visitor is. | it sees jetgate |
| `app-from 10.0.0.9` | Connections to the application come from this address of the machine. | the system chooses |
| `listen 10.0.0.1:3306` | Takes only those who come to this address of the machine. | every address |
| `timeout connect 5s` | So long may a server take before the next one gets the connection. | 5 seconds |
| `idle 1h` | Ends a connection on which nothing has moved for so long. | 1 hour |
| `log /var/log/jetgate/db.log` | Writes a line for each connection. | no log |

`allow`, `deny` and `timeout connect` above the sites hold here too. A `log` above the sites is for websites, so give these sites one of
their own.

## Telling the application who comes

For your application, every connection comes from jetgate. With `app-proxy v2`, jetgate writes the address of the visitor before the first
byte, in the PROXY protocol. `v1` is the older form of it, in plain text.

The application has to expect it. One that does not takes these bytes for a broken message, and one that does turns away whoever comes
without them. So change both sides together:

| Application | Its line |
| --- | --- |
| MariaDB | `proxy-protocol-networks=10.0.0.0/8` |
| Postfix | `smtpd_upstream_proxy_protocol = haproxy` |
| Dovecot | `haproxy = yes` in the `inet_listener` |

If another server stands in front of jetgate, `listen 3306 proxy` [reads the same from there](behind.md), and your application hears who the
visitor behind it is.

## The log

A line comes when a connection has ended:

```text
192.0.2.7 - - [27/Dec/2026:14:33:18 +0000] "turn.example.com" 127.0.0.1:5349 in=3887 out=30038 time=8.553 end=visitor
```

That is the visitor, the time when it ended, the name they asked for, the server that took the connection, the bytes from the visitor and to them, the
seconds it was open, and why it ended. With `tls://`, the bytes are those of the text inside.

| `end=` | What happened |
| --- | --- |
| `visitor`, `application` | This side was done. |
| `visitor-lost`, `application-lost` | This side broke off, or its network was gone. |
| `idle` | Nothing has moved for as long as `idle` allows. |
| `unreachable` | No server has taken the connection. |
| `denied` | `allow` and `deny` do not let this address in. |
| `handshake` | The visitor did not get through the handshake of TLS, with `tls://`. |

[The numbers for Prometheus](metrics.md) count the same ends.

## What the firewall does not see

The firewall reads HTTP, and here it reads nothing. The OWASP rules, limits, logins and the cache do not work in these connections, and a
line for one of them is a mistake that says so. `allow` and `deny` look at the address and at nothing else. Everything beyond that is up to
your application.

So do not send a website on with `tcp://` if the rules are to guard it. Make it a site of its own, and jetgate reads every request:

```jetgate
shop.example.com {
  app 10.0.0.5:8080
}
```

## Reload and restart

Open connections stay when you reload or restart jetgate, even if you have removed their site. They keep the application they have. Your
changes count for connections that come afterwards. After a restart, the old process ends with its last connection.

## Coming from HAProxy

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

`balance` and the commands for the servers of a group are [with the applications](applications.md#migrating-from-haproxy).

## Coming from nginx

The `stream` block of nginx and Angie is read as it is:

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

In nginx, `stream` and `http` cannot have the same port. Here they can: the names in `stream` are sent on, and everybody else gets the
websites. So there is no need to move the websites to another port and send them there from `stream`.

`listen 443;` alone is IPv4 only, as in nginx. If the websites on that port have IPv6 too, a note says which line is missing.

`jetgate -t` names the line and says what to write instead for what jetgate cannot do yet:

- a pattern (`~^mail`) or a star at the end (`mail.*`) as a name. Write every name, or `*.example.com`;
- a `map` that chooses by something else than the name, such as `$remote_addr`;
- a second server on the port of one that chooses by a `map`. Write its names into the map;
- `allow` and `deny` in a server with `listen ... proxy_protocol`. nginx compares them with the server in front, and jetgate with the
  visitor.
