# Governance

This page says who decides about jetgate, who has access to what, and how somebody else can get more rights.

## Roles

| Role | Tasks | Who |
| --- | --- | --- |
| Maintainer | Decides about the direction, merges changes, publishes releases and advisories, answers security reports | [blackshrub](https://github.com/blackshrub) |
| Reviewer | Reads changes that somebody else wrote, and approves or refuses them | Open. [Write to us](#more-rights) if you would like to do this. |
| Contributor | Proposes changes through pull requests | Everybody who follows the [contribution terms](CONTRIBUTING.md#contribution-terms) |

jetgate has one maintainer today. A change by the maintainer is therefore not approved by a second person before it is merged. Every change
passes the complete test suite first.

## Access

| What | Who has access | Protection |
| --- | --- | --- |
| Repository, releases and container images | Maintainer | Two-factor authentication. Nobody can rewrite the history of `main`, and a published version cannot be moved or deleted. Commits have to be signed. |
| Security reports | Maintainer | Private advisories on GitHub, and the mailbox security@jetgate.io |
| Keys that sign packages, releases and firewall rules | Maintainer | See [Secrets](#secrets) |
| Domain and site jetgate.io | Maintainer | Accounts that nobody else uses |

## More rights

Contributors start without any access of their own. Before somebody gets more rights, the maintainer

1. has read several of their contributions, which were merged over at least three months,
2. knows who they are, by a second way than GitHub,
3. checks that their account uses two-factor authentication, and
4. gives the lowest role that the task needs, and writes the name into the table above.

Rights that somebody has not used for six months are taken back. They end at once when a person leaves or an account is no longer safe.

If you would like to become a reviewer, introduce yourself by email to [security@jetgate.io](mailto:security@jetgate.io).

## Secrets

- **No secret belongs in the repository**, including examples and logs. Keys in the tests protect nothing and are used nowhere else.
- **Keys for signing** and the access to GitHub and the package registry are kept outside the repository. Only the maintainer can read them.
- **Replacement:** a secret is replaced at once if somebody else may have seen it, and when a person with access leaves.
- **After a leak:** the secret is revoked, whatever was signed or published with it is checked, and an
  [advisory](https://github.com/blackshrub/jetgate/security/advisories) says what users have to do. New fingerprints appear in the
  [security policy](SECURITY.md#keys-of-the-packages).

## Tests and contributions from outside

GitHub Actions is switched off in this repository, so a pull request starts no program. The maintainer reads a change from outside completely
before building or running it. The result of the tests is then written to the commit as the status `jetgate tests`. `main` accepts no commit
without this status.

## Decisions

Ideas are discussed in public [issues](https://github.com/blackshrub/jetgate/issues). The maintainer decides and gives the reason there.
Changes to this page follow the same way as changes of the code.
