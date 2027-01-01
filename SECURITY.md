# Security policy

## Reporting a vulnerability

Please send vulnerability reports privately through [GitHub Security Advisories](https://github.com/blackshrub/jetgate/security/advisories/new)
or email [security@jetgate.io](mailto:security@jetgate.io). Keep the details out of public issues.

Include the affected version or commit, the relevant configuration and the steps or request that reproduce the problem.

Only you and the maintainers can see the report. We will let you know when we confirm the problem and when a fix is available.
Tell us if you would like credit in the advisory.

## Supported versions

| Version | Security fixes |
| --- | --- |
| Latest 2.x release | Yes |
| Previous 2.x release | For six months after the next release |
| 1.0.0 | In version 2.0.0 |
| 0.0.x | No |

For a confirmed vulnerability that someone can exploit remotely, we aim to release a fix within seven days.
Everyone gets the fix at the same time. See [Versions and compatibility](docs/compatibility.md) for what can change in an update.

## Scope

- The program itself: parsing of requests, the firewall, TLS, the cache, access control, and the translation of the configurations of other
  servers.
- Attacks that bypass the engine of the firewall. With `rules owasp`, requests that the OWASP Core Rule Set would block in ModSecurity. General
  gaps in these rules are maintained by the [OWASP Core Rule Set](https://coreruleset.org/) project.

jetgate has not yet had an independent audit. The [firewall documentation](docs/firewall.md) describes how the firewall is
tested and what it does not cover.
