# Client addresses behind a load balancer or CDN

When a load balancer, a CDN or HAProxy forwards connections to jetgate, every client can appear to have the same IP address. To use
each client's own address in logs, limits and rules, configure the proxy to send it over the PROXY protocol or in a request header.

## PROXY protocol

The proxy sends the client's address once per connection.

```jetgate
example.com {
  listen 10.0.0.5:8443 tls proxy
  trust 10.0.0.0/8 from proxy
  certificate /etc/ssl/example.pem /etc/ssl/example.key
  app 127.0.0.1:3000
}
```

The proxy sends the address before relaying any client data. It can pass TLS, HTTP/2 and WebSocket traffic through unchanged without
inspecting the contents. jetgate reads both versions of the protocol and verifies the checksum if present.

- **Strict check:** on a port configured with `proxy`, jetgate closes any connection that starts with other data. It logs the source once a minute. On a
  port without this setting, jetgate treats the PROXY protocol data as an invalid request.
- **Trusted servers:** `trust ... from proxy` lists the servers that can supply client addresses. Without this line, jetgate accepts addresses from anyone
  who can reach the port. Restrict access by listening on an internal network address or by listing the trusted proxies.
- **Health checks:** the proxy sends these on its own behalf, so they appear under its own address.

Configure the proxy to send the PROXY protocol.

| Server in front | Configuration |
| --- | --- |
| HAProxy | `server web 10.0.0.5:8443 send-proxy-v2` |
| AWS Network Load Balancer | the attribute "Proxy protocol v2" of the target group |

## Header in each request

The proxy includes the client's address in every request.

```jetgate
example.com {
  listen 10.0.0.5:8080
  trust 10.0.0.0/8 from X-Forwarded-For
  app 127.0.0.1:3000
}
```

jetgate reads addresses from right to left and stops at the first one outside the list of trusted servers. It ignores entries added by
the client. For a CDN that sends a single address, use `trust 192.0.2.0/24 from X-Real-IP` with the CDN's address range.

These trusted proxies also report the protocol the client used. If a proxy terminates TLS and sends `X-Forwarded-Proto: https`,
jetgate treats the request as HTTPS for the application, cache, sign-in and HTTPS redirect. jetgate ignores this header from other
sources. The line `trust ... from proxy` alone does not authorize it because a proxy that passes connections through unchanged cannot
verify the header. A site that requires client certificates returns 403 when the proxy terminates TLS, since the certificate stays
with the proxy. For that site, pass TLS through and use the PROXY protocol.

If a CDN sits in front of your load balancer, you can combine the two methods. The first `trust` line identifies the load balancer and
the second identifies the CDN.

```jetgate
example.com {
  listen 10.0.0.5:8443 tls proxy
  trust 10.0.0.0/8 from proxy
  trust 192.0.2.0/24 from X-Forwarded-For
  app 127.0.0.1:3000
}
```

## What the application learns

By default, jetgate sends `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` to the application. They report the client's
address and protocol and the requested host.

Applications may also trust headers such as `X-Real-IP`, `Forwarded`, `X-Original-URL`, `X-Forwarded-Port`, `X-Forwarded-User` or
`Remote-User`. jetgate strips these headers from client requests. It forwards them only from proxies listed in a `trust ... from` line
that specifies a header. To set a header yourself, use an `app-header` line such as `app-header X-Real-IP {client}`. When reading an
nginx configuration, jetgate follows nginx's forwarding rules unless the response is cached for all clients.

Use [`app-proxy`](applications.md#source-address-and-proxy-protocol) if your application expects the PROXY protocol. This also works
[without HTTP](tcp.md#client-address-for-the-application).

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
