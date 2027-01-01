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
- **Trusted servers:** `trust ... from proxy` lists the servers that can supply client addresses, for websites and for sites with `tcp://` and `tls://`.
  Any other client keeps the address of its connection, whatever it sends. Without this line, jetgate accepts addresses from anyone who can reach the
  port, and `jetgate check` points this out. `trust none from proxy` accepts them from nobody.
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

Each of these servers has to add the address of its client to the end of the header, or replace the header. List only your own servers, and not
a network that also contains clients. If a client's address is trusted, jetgate accepts the entry
before it, which this client may have invented. If you cannot avoid such a network, add `last`, and only the last address in the header
counts. This requires that a single server sits between the clients and jetgate.

**Public addresses only:** a CDN serves clients on the internet, and none of them has a private address. With `public`, jetgate ignores a
private address that such a server names.

```jetgate
example.com {
  listen 10.0.0.5:8080
  trust 192.0.2.0/24 from X-Forwarded-For public
  app 127.0.0.1:3000
}
```

jetgate stops reading at the private address, and the client is then the server that named it. Keep this in mind for rules such as
`allow 10.0.0.0/8` if that server has a private address itself. Private addresses are `10.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`,
`172.16.0.0/12`, `192.168.0.0/16` and all IPv6 addresses outside `2000::/3`.

If a load balancer of your own also passes on clients from your network, name it after `except`. It is then trusted as well, and may name
private addresses:

```jetgate
example.com {
  listen 10.0.0.5:8080
  trust 192.0.2.0/24 from X-Forwarded-For public except 10.0.0.8
  app 127.0.0.1:3000
}
```

If a server belongs to a network before `from` and to one after `except`, the smaller of the two networks decides.
The exception does not apply to a load balancer whose address only the CDN has named, because that address may be invented.

Trusted servers also report the protocol the client used. If a proxy terminates TLS and sends `X-Forwarded-Proto: https`,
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

`X-Forwarded-For` contains this one address and nothing that a client has written into the header itself. Many applications take the
first address in a list as the client's and would otherwise believe an invented one. To forward the whole list, write
`app-header X-Forwarded-For {forwarded-for}`. The last address in it is then the client's.

If a server in a private network sends this header and no `trust` line names it, the log contains the line to add.

```text
10.0.0.5 has sent X-Forwarded-For, as a server in front of this one does. Applications get 10.0.0.5 as the address of the visitor. If it is
your own server, write into the site: trust 10.0.0.5 from X-Forwarded-For
```

Applications may also trust other headers that a proxy sets. jetgate strips these headers from client requests:

`CF-Connecting-IP`, `CF-IPCountry`, `Client-IP`, `CloudFront-Viewer-Address`, `CloudFront-Viewer-Country`, `Fastly-Client-IP`, `Forwarded`,
`Forwarded-For`, `Front-End-Https`, `Proxy-Client-IP`, `Remote-Email`, `Remote-Groups`, `Remote-Name`, `Remote-User`, `True-Client-IP`,
`WL-Proxy-Client-IP`, `X-Auth-Request-Email`, `X-Auth-Request-Groups`, `X-Auth-Request-User`, `X-Client-IP`, `X-Cluster-Client-IP`,
`X-Forwarded`, `X-Forwarded-Client-Cert`, `X-Forwarded-Email`, `X-Forwarded-Groups`, `X-Forwarded-Method`, `X-Forwarded-Path`,
`X-Forwarded-Port`, `X-Forwarded-Preferred-Username`, `X-Forwarded-Prefix`, `X-Forwarded-Protocol`, `X-Forwarded-Scheme`,
`X-Forwarded-Server`, `X-Forwarded-SSL`, `X-Forwarded-URI`, `X-Forwarded-User`, `X-Host`, `X-HTTP-Host-Override`, `X-Original-Host`,
`X-Original-URI`, `X-Original-URL`, `X-Originating-IP`, `X-Real-IP`, `X-Remote-Addr`, `X-Remote-IP`, `X-Remote-User`, `X-Rewrite-URL`,
`X-URL-Scheme`, `X-WEBAUTH-User`.

jetgate forwards them only from proxies listed in a `trust ... from` line that specifies a header. Such a proxy has to remove them from the
requests of its own clients. Many CDNs forward a header such as `X-Forwarded-User` as the client has sent it. If yours does and the
application uses this header, add `app-header -X-Forwarded-User`. To set a header yourself, use an `app-header` line such as
`app-header X-Real-IP {client}`. When reading an nginx configuration, jetgate follows nginx's forwarding rules unless the response is cached
for all clients.

**Headers that your configuration fills** are protected as well. If an `app-header` line in any block passes on who the client is or where the
client comes from, such as `app-header X-User {user}`, or if `ask` has the line `pass X-User`, then no client can send this header. This applies
to all blocks of the site and to other sites that lead to the same application, also for requests from a proxy. Values of this kind are
`{user}`, `{login...}`, `{token...}`, `{tls.client...}`, `{signed}`, `{client}`, `{peer}` and [the location of an address](access.md#countries).
Headers that every client sends for itself, such as `Authorization` and `Cookie`, are excluded.

A header with a fixed text, such as `app-header X-Role admin`, is set only in its own block, because clients may send the same header to other
blocks for a good reason. If the application trusts it, remove it for the rest of the site:

```jetgate
example.com {
  app 127.0.0.1:3000
  app-header -X-Role

  /admin/* {
    login /etc/jetgate/users "Administration"
    app-header X-Role admin
  }
}
```

The request headers `Expect` and `Trailer` end at jetgate. It sends `100 Continue` to the client itself, so the application never has to wait
for a body or refuse one in advance.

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
| `trust none from proxy` | No server is accepted. The address that was sent remains available as `{front.client}`. |
| `trust 10.0.0.0/8 from X-Forwarded-For` | The servers whose entries in this header and in `X-Forwarded-Proto` are accepted. |
| `trust 10.0.0.0/8 from X-Forwarded-For last` | The same, but only the last address in the header is that of the client, even if it is one of these servers. |
| `trust 192.0.2.0/24 from X-Forwarded-For public` | The same as without `public`, but private addresses in the header do not count. |
| `trust 192.0.2.0/24 from X-Forwarded-For public except 10.0.0.8` | The server after `except` is trusted too, and may name private addresses. |

## Migrating from nginx

jetgate reads `listen ... proxy_protocol`, `set_real_ip_from`, `real_ip_header`, `real_ip_recursive` and the variables
`$proxy_protocol_addr`, `$proxy_protocol_port`, `$proxy_protocol_server_addr` and `$proxy_protocol_server_port` unchanged. Without
`real_ip_recursive on`, only the last address in the header counts, as in nginx. As in nginx, `$remote_addr` is the server
in front until `set_real_ip_from` and `real_ip_header proxy_protocol` name it, also for `allow`, `deny` and limits. The application receives the headers that
the `proxy_set_header` directives define, as before. `$scheme` remains the protocol of the connection. The protocol that the server in front
transmits is available in `$http_x_forwarded_proto`.

If nginx or Angie remains in front of jetgate, `proxy_protocol on;` in a `stream` server transmits the addresses of the clients.
