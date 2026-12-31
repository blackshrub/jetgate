# Versions and compatibility

jetgate follows [semantic versioning](https://semver.org/). Within version 1, an update never requires a change to your configuration.

## What stays the same within version 1

| Part | Promise |
| --- | --- |
| Configuration | Every directive, option and value that a version accepts keeps its meaning in all later versions 1.x. |
| Names of your own | A name that you give with `set` or `map` stays yours. New values of jetgate always contain a dot, and your names cannot. |
| Configurations of nginx, Apache, HAProxy and Caddy | A file that a version reads without a problem is read by later versions, with the same result for visitors. |
| Commands | Names, arguments and exit codes stay. The output of `--json` only gains fields. Output for people may change its wording. |
| Metrics | Names, labels and units stay. New metrics may be added. |
| Access logs | The default format keeps its fields and their order. |
| Stored files | Certificates, keys and account files under `/var/lib/jetgate` are read by every later version. |
| Clusters | Servers with different versions 1.x share their limits and purges, so that a cluster can be updated one server after the other. |

Bug fixes can change behavior. If jetgate differs from this documentation or from the server whose configuration it reads, a later
version corrects the discrepancy. The [list of changes](../CHANGELOG.md) records each fix.

If your configuration uses a directive, parameter or value that another server added after your version of jetgate came out, jetgate
reports the line as an error. Weekly checks compare jetgate with the source code of those servers. A later release adds support for
the new syntax. Until then, use `# jetgate: skip` to leave the line to the other server. If the line decides who gets in, such as
`auth_pam`, everybody gets in without it, and `jetgate check` names it each time.

When a new directive replaces an older one, the older directive remains valid throughout version 1. `jetgate check` suggests the
replacement.

## What may change in a minor version

- **Defaults for encryption.** Protocol versions, key exchanges and ciphers follow the state of the art. A configuration that names them
  explicitly is not affected.
- **What the firewall refuses.** New versions of the engine and of the OWASP Core Rule Set know more attacks, so a request that was let through
  before can be blocked. They are [installed automatically](firewall.md#self-updating-protection) after a trial. `rules update off` keeps the
  present versions.
- **The default of the firewall.** Since version 1.1, `rules on` is the [engine of jetgate](firewall.md#how-the-engine-decides). In version 1.0, it
  was the OWASP Core Rule Set, which `rules owasp` keeps in use. A site whose rule files contain only exceptions for OWASP rules keeps them
  without a change.
- **Resource use and speed.** The amount of memory, the number of threads and the order of internal steps are not part of the promise.
- **Building from source.** A minor version may require a newer compiler. The packages are not affected.

## Which versions receive fixes

| Version | Fixes |
| --- | --- |
| The latest 1.x | Bug fixes and security fixes |
| The 1.x before it | Security fixes for six months after its successor appeared |
| 0.0.x | None. These were builds before the first stable version. |

A security fix is published for all users at the same time, together with an advisory. jetgate has no edition that receives it earlier.
[The security policy](../SECURITY.md) describes how to report a vulnerability.

## Updates and the way back

[Zero-Loss Upgrades](running.md#zero-loss-upgrades) let you update jetgate without closing any connections. To roll back, reinstall
the previous package and run `jetgate restart`. Each release in version 1 can read files saved by earlier and later releases in the
same series.
