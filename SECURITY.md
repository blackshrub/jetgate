# Security policy

## Reporting a vulnerability

Please send vulnerability reports privately through [GitHub Security Advisories](https://github.com/blackshrub/jetgate/security/advisories/new)
or email [security@jetgate.io](mailto:security@jetgate.io). Keep the details out of public issues.

Include the affected version or commit, the relevant configuration and the steps or request that reproduce the problem.

Only you and the maintainers can see the report. Tell us if you would like credit in the advisory.

| Step | Time |
| --- | --- |
| First answer to your report | Within three days |
| We confirm the problem, or explain why it is none | Within ten days |
| Fix for a vulnerability that someone can exploit remotely | We aim for seven days after the confirmation |
| Fix for any other vulnerability | We aim for 90 days after the confirmation |
| Publication | Together with the fix, as an [advisory](https://github.com/blackshrub/jetgate/security/advisories) with a CVE number |

We agree with you on the date of the publication. If you plan to publish without a fix, please give us 90 days from your report.

## Supported versions

| Version | Security fixes |
| --- | --- |
| Latest 2.x release | Yes |
| Previous 2.x release | For six months after the next release |
| Latest 1.x release | For twelve months after version 2.0.0 |
| Previous 1.x release | For six months after the next release |
| 0.0.x | No |

Everyone gets a fix at the same time. See [Versions and compatibility](docs/compatibility.md) for what can change in an update.

## Findings of our own checks

These limits apply to findings in the code of jetgate and in the libraries that it uses. An
[overview of the checks](docs/security-testing.md#source-code) shows the tools.

| Finding | Deadline |
| --- | --- |
| Critical or high (CVSS 7.0 or more) | Seven days |
| Medium (CVSS 4.0 to 6.9) | 30 days |
| Low | With the next minor version |
| A library with a license that is not on the list in [`deny.toml`](deny.toml), or known to be malicious | It does not reach `main`. |

- No release appears while a finding above "Low" is open in the version to be released.
- A finding that does not affect jetgate is recorded with the reason: for libraries in `deny.toml`, for places in the code in
  [`checks/read.txt`](checks/read.txt), and for CodeQL beside the finding on GitHub.
- The maintainer decides about the severity. [Governance](GOVERNANCE.md) names the person.

## Keys of the packages

The package lists and the file `SHA256SUMS` of each release are signed. Compare a key that you have downloaded with this table.

| Key | Used for | Fingerprint |
| --- | --- | --- |
| [`jetgate.asc`](https://jetgate.io/packages/jetgate.asc), also as `jetgate.gpg` | apt, dnf, zypper, pacman, `SHA256SUMS` | `577E 9004 746E 496A A747  9748 65A4 017E A3FF FDFB` |
| [`jetgate.rsa.pub`](https://jetgate.io/packages/jetgate.rsa.pub) | apk | SHA-256 `efa7b322d212f8f9f27b88715f4235fd214582620da68d7f1213275ce50ff33c` |

`gpg --show-keys --with-fingerprint jetgate.asc` and `sha256sum jetgate.rsa.pub` show the values of your copy.
[Program without a package](docs/install.md#program-without-a-package) shows how to check a download from GitHub.

## Scope

- The program itself: parsing of requests, the firewall, TLS, the cache, access control, and the translation of the configurations of other
  servers.
- Attacks that bypass the engine of the firewall. With `rules owasp`, requests that the OWASP Core Rule Set would block in ModSecurity. General
  gaps in these rules are maintained by the [OWASP Core Rule Set](https://coreruleset.org/) project.

jetgate has not yet had an independent audit. The [firewall documentation](docs/firewall.md) describes how the firewall is
tested and what it does not cover.
