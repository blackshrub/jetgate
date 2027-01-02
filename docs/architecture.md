# Architecture and threat model

This page shows who communicates with jetgate, what each of them is able to do, and which attacks the design expects. It is written for people
who assess jetgate for a company, and for contributors who change a critical part.

## Who communicates with jetgate

| Who | What they can do | Trust |
| --- | --- | --- |
| Client | Opens connections over TCP and UDP, and sends requests, uploads and WebSocket messages | None. Every byte may be an attack. |
| Application server | Gets the requests that pass, and sends the responses | Trusted for the content of its site. Its responses are still checked for their format and size. |
| Administrator | Writes the configuration, and uses the commands of `jetgate` | Full. Whoever can write the configuration controls the server. |
| Certificate authority | Issues certificates after a check of the domain | Trusted for the certificates that it issues |
| Source of the firewall rules | Offers new rules once a day | Trusted only with [valid signatures](firewall.md#self-updating-protection) |
| Other servers of a [cluster](cluster.md) | Share limits, blocked addresses and purges of the cache | Trusted if they have the key of the cluster |
| Identity provider | Confirms who has signed in | Trusted for the [sites that use it](access.md#one-line-sign-on) |
| Container runtime | Names the containers and their labels | Full. [Access to its socket](running.md#sites-from-labels) means control of the machine. |
| Metrics and log tools | Read figures and log files | Only who the configuration permits. Without a line for it, [local clients](metrics.md) can read the metrics. |

## The way of a request

1. **Connection.** jetgate limits the connections, the time for a request header and the size of its fields before it reads more.
2. **TLS.** TLS 1.2 and 1.3 protect the connection. Private keys stay on the server.
3. **Parsing.** A request that two servers could read differently is refused. This prevents one request from hiding in another.
4. **Access.** Address rules, limits, passwords, tokens, client certificates and single sign-on decide whether the client may continue.
5. **Firewall.** The engine reads the address, the headers and the body. It refuses an attack before the application receives it.
6. **Cache or application.** A stored page answers the request, or the application does. The
   [key of the cache](cache.md#which-requests-share-a-response) decides who shares a response.
7. **Response and logs.** The firewall can check the response. Its log masks passwords and tokens.

The boundaries of trust lie between steps 1 and 3, where data from strangers becomes a request, between steps 6 and 7, where data of the
application comes in, and at the configuration, the certificates and the rule updates, which come from outside the connection.

## The parts and their rights

The [folders in the source code](../CONTRIBUTING.md#where-things-are) correspond to the parts of the server. They run in one process.
If root starts the server, a second, small process starts this one, and passes signals and commands on to it.
The threads that serve clients have no permissions of root. A few threads that open ports and log files and renew certificates keep eight of
the 41 permissions, and none of them communicates with clients. [User and permissions](running.md#user-and-permissions) has the details, and
shows how to run the whole server without root.

jetgate is written in Rust, and only two of its parts may use `unsafe` code. Five libraries are written in C: for encryption, Zstandard,
memory management, Lua in rules of your own, and regular expressions with look-around.

## Serious problems and the defense against them

| Problem | Likely | Defense | What remains |
| --- | --- | --- | --- |
| A flood of connections or slow requests blocks other visitors | Very | [Limits](access.md#flood-protection) for time, size, memory and connections, active without configuration | A flood that fills the network line has to be stopped by the provider. |
| An attack on the application passes the firewall | Very | [The engine](firewall.md), tested with public collections of attacks, and rules of your own | No firewall finds everything. The application has to be kept secure as well. |
| A request refuses or delays service through a mistake in a parser | Possible | [Fuzz tests](security-testing.md#fuzzing), limits for processing time, and a service manager that starts the server again | New mistakes are possible. |
| One request hides in another (request smuggling) | Possible | Ambiguous lengths, line ends and headers are refused | An application that reads valid requests in an unusual way |
| A visitor gets the page of somebody else from the cache | Possible | The key contains what the configuration decides about a request. Private responses are not stored. | An application that marks a personal page as public |
| An attacker guesses passwords | Very | [Protection against brute force](access.md#brute-force-protection), also across many addresses | Weak passwords in the application |
| Somebody takes over the process through a mistake in memory | Rare | Rust, few permissions, and [checks for errors in memory](security-testing.md#source-code) | The threads share their memory, so the private keys would be readable. |
| A manipulated package, library or rule update | Rare | Signed packages, releases and rules, libraries only from crates.io with fixed checksums, and a list of all parts in each [release](https://github.com/blackshrub/jetgate/releases) | The build has no independent proof of its origin yet. |
| A mistake in the configuration opens something | Likely | The check before each change goes live, messages with the line and the solution, and [the way back](running.md#returning-to-an-earlier-configuration) | A valid line that permits more than intended |
| A server of the cluster is taken over | Rare | Encrypted messages. None of them reads files or private keys of another server. | It can block clients everywhere, empty the caches and [obtain certificates](cluster.md) for names of the other servers. |

## Outside the protection

- Somebody with root permissions on the machine, or with write access to the configuration.
- Mistakes of the application that valid requests can trigger.
- The network between jetgate and an application, if you do not use TLS there.
- Attacks with physical access to the machine.

## How this page stays correct

It is checked before each new major and minor version, and with each change that adds a new way into the server, such as a protocol or an
interface. [Security and reliability tests](security-testing.md) lists the tests and their results. An independent audit has not taken place yet.
Please report a gap as the [security policy](../SECURITY.md) describes.
