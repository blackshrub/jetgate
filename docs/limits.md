# Known limits

This page lists what version 1 does not do, so that you can decide before the installation. `jetgate check` compares an existing configuration
with these limits. It names the line, the reason and, where there is one, the alternative.

## Systems

jetgate runs on Linux, on x86-64 and ARM64 processors. There is no version for Windows, macOS or FreeBSD. On these systems it runs in a
Linux container or in a virtual machine.

## Functions inside the server

| Not available | Alternative |
| --- | --- |
| Programs in Lua, JavaScript or Perl, and modules that are loaded at the start | An application behind jetgate. With [`ask`](access.md#external-authentication) it can also decide about each request. |
| Server-side includes | The application. [`replace`](applications.md#response-rewriting) changes texts in a response. |
| Conversion of images, XSLT for XML documents | A service for this purpose behind jetgate, with the [cache](cache.md) in front of it |
| Writing files over WebDAV | An application that accepts the uploads |
| Countries of client addresses | Lists of [address ranges](access.md#ip-address-rules) |
| Conversion between text encodings | UTF-8 in the application |

## Protocols

| Not available | Alternative |
| --- | --- |
| UDP forwarding, for example for DNS | None. [TCP and TLS services](tcp.md) can be forwarded. |
| Mail proxy with a login of its own | [TCP forwarding](tcp.md) of the mail ports |
| HTTP/2 and HTTP/3 to applications | HTTP/1.1 over persistent connections. [gRPC](applications.md#grpc) uses HTTP/2. |
| gRPC-Web | A proxy for gRPC-Web beside the application |
| SCGI and the uwsgi protocol | HTTP: uWSGI is started with `--http-socket` |
| Pages directly from memcached | The [cache](cache.md) of jetgate |
| NTLM authentication | None, because connections to an application are shared by all clients |

## Connections to applications

- Large responses are not fetched in parts for the cache.

## TLS

- [Revocation lists](certificates.md#client-certificates) are evaluated for the certificates of visitors, and not yet for those of applications. OCSP
  is not evaluated for client certificates.

## Cache

- Responses are stored in memory. They remain after [upgrades and restarts](cache.md#upgrades-and-restarts), but not after a crash.

## Firewall

- The rules check requests. They check [responses](firewall.md#responses) only where a line enables this.
- The content of WebSocket connections, gRPC messages and TCP services is not checked.
- [Limitations](firewall.md#limitations) lists the differences from ModSecurity.

## Assurance

jetgate has not been audited by an independent party yet. [The firewall documentation](firewall.md#conformance-tests) describes how the
firewall is tested, and [the security policy](../SECURITY.md) how to report a vulnerability.
