# Known limits

This page lists what version 1 does not do, so that you can decide before the installation. `jetgate check` compares an existing configuration
with these limits. It names the line, the reason and, where there is one, the alternative.

Some rarely used directives of other web servers have no counterpart in jetgate. They are not listed here one by one. `jetgate check` reports
each of them as a mistake with its line, so none is skipped without notice.

## Systems

jetgate runs on Linux, on x86-64 and ARM64 processors. There is no version for Windows, macOS or FreeBSD. On these systems it runs in a
Linux container or in a virtual machine.

## Functions inside the server

| Not available | Reason | Alternative |
| --- | --- | --- |
| General-purpose programs in Lua, JavaScript or Perl, and modules that are loaded at the start | A fault in one of them would stop every site. | An application behind jetgate. With [`ask`](access.md#external-authentication) it can also decide about each request. |
| Conversion of images, XSLT for XML documents | Image files from strangers are a frequent way to attack the program that opens them. This belongs in a process of its own. | A service for this purpose behind jetgate, with the [cache](cache.md) in front of it |

## Protocols

| Not available | Reason | Alternative |
| --- | --- | --- |
| Mail proxy with a login of its own | Mail servers check the login themselves. | [TCP forwarding](tcp.md) of the mail ports |
| HTTP/3 to applications | Its advantage is a line that loses data. Between servers in one network that is rare. | HTTP/1.1 or [HTTP/2](applications.md#applications-over-http2) |

For [TCP services](tcp.md), jetgate does not encrypt the connection to the application, limit the number of connections of one client, or
limit their speed.

## TLS

- Client certificates are not checked with OCSP. [Revocation lists](certificates.md#client-certificates) contain the same information, without a
  question to the authority for each connection.

## Cache

- A response may use an eighth of the memory of its store. Larger ones are stored [in parts](cache.md#large-files), if the application server can
  deliver parts of a file. Without `cache-parts` they are delivered, but not stored.

## Firewall

- The rules check requests. They check [responses](firewall.md#responses) and [WebSocket messages](firewall.md#websocket-messages) only where
  a line enables this.
- The content of gRPC messages, and of TCP and UDP services, is not checked. Only the service itself knows what their fields mean.
- [Custom rule limits](firewall.md#limitations) describes the supported subset of Lua and the differences from ModSecurity.

## Assurance

jetgate has not been audited by an independent party yet. [The firewall documentation](firewall.md#conformance-tests) describes how the
firewall is tested, and [the security policy](../SECURITY.md) how to report a vulnerability.
