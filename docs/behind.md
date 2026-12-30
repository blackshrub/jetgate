# Client addresses behind a load balancer or CDN

jetgate identifies each client by its own address when a load balancer, a CDN or HAProxy forwards the connections. Without this information,
all clients appear in logs, limits and rules with the address of that server. The server in front can transmit the address in two ways: with
the PROXY protocol or in a header.

## PROXY protocol

The address is transmitted once for each connection:

```jetgate
example.com {
  listen 10.0.0.5:8443 tls proxy
  trust 10.0.0.0/8 from proxy
  certificate /etc/ssl/example.pem /etc/ssl/example.key
  app 127.0.0.1:3000
}
```

The server in front sends the address before the first byte of the connection and does not have to inspect the content. TLS, HTTP/2 and
WebSocket pass through unchanged. jetgate reads both versions of the protocol, and verifies the checksum if there is one.

- **Strict check:** a port with the word `proxy` closes every connection that begins with other data, and the log names the source once a
  minute. A port without this word treats the data of the server in front as an invalid request.
- **Trusted servers:** `trust ... from proxy` names the servers whose information is accepted. Without this line, jetgate accepts it from
  everyone who can reach the port. In this case, prevent other access: listen on an address of your internal network, or name the servers in
  front.
- **Health checks:** the health checks of the server in front are not sent for a client. They appear with the address of that server.

Configuration of the server in front:

| Server in front | Configuration |
| --- | --- |
| HAProxy | `server web 10.0.0.5:8443 send-proxy-v2` |
| AWS Network Load Balancer | the attribute "Proxy protocol v2" of the target group |

## Header in each request

The address is transmitted with every request:

```jetgate
example.com {
  listen 10.0.0.5:8080
  trust 10.0.0.0/8 from X-Forwarded-For
  app 127.0.0.1:3000
}
```

jetgate evaluates the header from right to left and stops at the first address that is not one of the trusted servers. Entries that a client
has added itself are never accepted. A CDN that sends only one address works in the same way: `trust 192.0.2.0/24 from X-Real-IP`, with the
addresses of the CDN.

The same servers also transmit the protocol of the client. If one of them ends TLS and sends `X-Forwarded-Proto: https`, the request counts
as https for the application, the cache, the sign-in and the redirect to https. jetgate ignores this header if it comes from anyone else.
The line `trust ... from proxy` alone does not accept it, because a server that forwards connections unchanged does not verify it. A site
that requires client certificates answers such a request with 403, because the certificate remains at the server in front. Use the PROXY
protocol for this site.

Both methods can be combined when a CDN is located in front of your load balancer. The first `trust` line names the load balancer, the second
one the CDN:

```jetgate
example.com {
  listen 10.0.0.5:8443 tls proxy
  trust 10.0.0.0/8 from proxy
  trust 192.0.2.0/24 from X-Forwarded-For
  app 127.0.0.1:3000
}
```

## What the application learns

Every application receives `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` without configuration. The address and
the protocol in them are those of the client.

Applications believe other headers of this kind too, for example `X-Real-IP`, `Forwarded`, `X-Original-URL`, `X-Forwarded-Port`,
`X-Forwarded-User` or `Remote-User`. jetgate removes them when a client sends them, and forwards them only from the servers in
`trust ... from` with a header. An `app-header` line sets one of them itself: `app-header X-Real-IP {client}`. A configuration of nginx
forwards them as nginx does, unless the response is stored for all clients.

An application that expects the PROXY protocol receives it with
[`app-proxy`](applications.md#source-address-and-proxy-protocol), also [without HTTP](tcp.md#client-address-for-the-application).

The following values can be used in every line, including those for logs:

| Value | Meaning |
| --- | --- |
| `{client}`, `{client.port}` | The address and the port of the client, as determined by `trust`. |
| `{scheme}` | `https` or `http`: the protocol of the client, as transmitted by a server that `trust` names, otherwise that of the connection. |
| `{peer}` | The address that the connection comes from: the server in front. |
| `{front.address}`, `{front.port}` | The address and the port that the client has reached: those of the server in front if it uses the PROXY protocol. |
| `{front.client}`, `{front.client.port}` | The address and the port of the client that the PROXY protocol names, even if `trust` does not name the server that sent it. Empty without the PROXY protocol. |
| `{server.address}`, `{port}` | The address and the port of jetgate that received the connection. |

## Directive reference

| Line | Description |
| --- | --- |
| `listen 10.0.0.5:8443 tls proxy` | Accepts only connections that begin with the PROXY protocol. |
| `trust 10.0.0.0/8 from proxy` | The servers whose information in the PROXY protocol is accepted. |
| `trust 10.0.0.0/8 from X-Forwarded-For` | The servers whose entries in this header and in `X-Forwarded-Proto` are accepted. |

## Migrating from nginx

jetgate reads `listen ... proxy_protocol`, `set_real_ip_from`, `real_ip_header` and the variables `$proxy_protocol_addr`,
`$proxy_protocol_port`, `$proxy_protocol_server_addr` and `$proxy_protocol_server_port` unchanged. The application receives the headers that
the `proxy_set_header` directives define, as before. `$scheme` remains the protocol of the connection. The protocol that the server in front
transmits is available in `$http_x_forwarded_proto`.

If nginx or Angie remains in front of jetgate, `proxy_protocol on;` in a `stream` server transmits the addresses of the clients.
