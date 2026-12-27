# Another server in front of jetgate

A load balancer, a CDN or HAProxy hands the connections of your visitors on as its own. Unless it says who they are, every visitor has the
address of that server in your logs, your limits and your rules. There are two ways to say it, and jetgate reads both.

## The PROXY protocol: said once for each connection

```jetgate
example.com {
  listen 10.0.0.5:8443 tls proxy
  trust 10.0.0.0/8 from proxy
  certificate /etc/ssl/example.pem /etc/ssl/example.key
  app 127.0.0.1:3000
}
```

The server in front writes who comes before the first byte of the connection, so it does not have to look into it: TLS, HTTP/2 and
WebSocket go through as they are. jetgate reads both versions of the protocol, and compares the checksum if there is one.

- **`proxy` is strict.** A connection that begins with anything else is closed, and the log says once a minute who came without it. The
  other way round it is a mistake too: a door without the word `proxy` takes what the server in front writes for a broken request.
- **`trust` names who is believed.** Without this line everybody who reaches that door is believed, so let nobody else reach it: listen on
  an address of your own network, or name the servers in front.
- The health checks of the server in front come without a visitor. They have the address of that server.

How the others send it:

| In front | Its line |
| --- | --- |
| HAProxy | `server web 10.0.0.5:8443 send-proxy-v2` |
| nginx, Angie | `proxy_protocol on;` in a `stream` server |
| AWS Network Load Balancer | the attribute "Proxy protocol v2" of the target group |

## A header: said with each request

```jetgate
example.com {
  listen 10.0.0.5:8080
  trust 10.0.0.0/8 from X-Forwarded-For
  app 127.0.0.1:3000
}
```

jetgate reads the header from its right end and stops at the first address that is not one of yours. What a visitor has written into it
before is never believed. A CDN that sends only one address works the same way: `trust 192.0.2.0/24 from X-Real-IP`, with its addresses in
the line.

Both can be used together, when a CDN stands in front of your load balancer. Then `trust` names the CDN, and the door has the word `proxy`.

## What the application learns

`X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` go to every application without a line. The address in them is the visitor's.
A file of nginx tells the application what its `proxy_set_header` lines say, as before.
An application that does not speak HTTP hears it with [`app-proxy`](tcp.md#telling-the-application-who-comes), in the PROXY protocol.
These values can be used in every line, also in logs:

| Value | What it is |
| --- | --- |
| `{client}`, `{client.port}` | The visitor, as far as `trust` allows it to be believed. |
| `{peer}` | The address that the connection comes from: the server in front. |
| `{front.address}`, `{front.port}` | What the visitor reached: the address of the server in front if it uses the PROXY protocol. |
| `{server.address}`, `{port}` | Where the connection came in here. |

Files of nginx work as they are: `listen ... proxy_protocol`, `set_real_ip_from`, `real_ip_header` and the variables `$proxy_protocol_addr`,
`$proxy_protocol_port`, `$proxy_protocol_server_addr` and `$proxy_protocol_server_port`.
