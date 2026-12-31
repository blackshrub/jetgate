# Known limits

Before installing jetgate, check whether version 1 supports the features your sites need. Run `jetgate check` on an existing configuration
to find anything outside the limits below. For each problem, the command reports the line, explains why it fails and suggests an
alternative when one exists.

Some rarely used directives from other web servers have no equivalent in jetgate. For each unsupported directive,
`jetgate check` reports an error and identifies the line, even if this page does not list the directive.

## Systems

jetgate runs on Linux on x86-64 and ARM64 processors. On Windows, macOS and FreeBSD, use a Linux container or a virtual machine.
There are no native builds for those systems.

## Functions inside the server

| Not available | Reason | Alternative |
| --- | --- | --- |
| General-purpose programs in Lua, JavaScript or Perl, and modules that are loaded at the start | A fault in one of them would stop every site. | An application behind jetgate. With [`ask`](access.md#external-authentication) it can also decide about each request. |
| Conversion of images, XSLT for XML documents | Image files from strangers are a frequent way to attack the program that opens them. This belongs in a process of its own. | A service for this purpose behind jetgate, with the [cache](cache.md) in front of it |

## Protocols

Visitors reach your sites over HTTP/1.1, HTTP/2 and HTTP/3. All three are active without a line in the configuration. The limits below are
about mail, and about the connection between jetgate and your applications behind it.

| Not available | Reason | Alternative |
| --- | --- | --- |
| Mail proxy with a login of its own | Mail servers check the login themselves. | [TCP forwarding](tcp.md) of the mail ports |
| HTTP/3 on the way from jetgate to an application. Visitors still use HTTP/3. | HTTP/3 helps on lines that lose data. Between servers in one network that is rare. | HTTP/1.1 or [HTTP/2](applications.md#applications-over-http2) to the application |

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
