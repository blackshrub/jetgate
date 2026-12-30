# Security policy

## Reporting a vulnerability

Please report vulnerabilities confidentially through
[GitHub Security Advisories](https://github.com/blackshrub/jetgate/security/advisories/new) or by e-mail to
[security@jetgate.io](mailto:security@jetgate.io), and not in a public issue. A report should
contain the affected version or commit, the configuration, and the steps or the request that show the problem.

The report is visible only to you and to the maintainers. You are informed when it has been confirmed, and when a fix is available. If you
wish, you are named in the advisory.

## Supported versions

| Version | Security fixes |
| --- | --- |
| The latest 1.x | Yes |
| The 1.x before it | For six months after its successor appeared |
| 0.0.x | No |

The goal for a confirmed vulnerability that can be used from outside is a fix within seven days. Every fix is published for all users at the
same time: jetgate has no edition that receives it earlier. [Versions and compatibility](docs/compatibility.md) describes what an update
changes.

## Scope

- The program itself: parsing of requests, the firewall, TLS, the cache, access control, and the translation of the configurations of other
  servers.
- Requests that bypass the firewall, if the OWASP Core Rule Set would block them in ModSecurity. General gaps in the rules are maintained
  by the [OWASP Core Rule Set](https://coreruleset.org/) project.

jetgate has not been audited by an independent party yet. The [firewall documentation](docs/firewall.md) describes how the firewall is
tested and what it does not cover.
