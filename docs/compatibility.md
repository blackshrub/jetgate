# Versions and compatibility

jetgate follows [semantic versioning](https://semver.org/). Within version 1, an update never requires a change to your configuration.

## What stays the same within version 1

| Part | Promise |
| --- | --- |
| Configuration | Every directive, option and value that a version accepts keeps its meaning in all later versions 1.x. |
| Configurations of nginx and Apache | A file that a version reads without a problem is read by later versions, with the same result for visitors. |
| Commands | Names, arguments and exit codes stay. The output of `--json` only gains fields. Output for people may change its wording. |
| Metrics | Names, labels and units stay. New metrics may be added. |
| Access logs | The default format keeps its fields and their order. |
| Stored files | Certificates, keys and account files under `/var/lib/jetgate` are read by every later version. |

A directive that has a better successor remains valid for the whole of version 1. `jetgate check` then names the successor in a note.

## What may change in a minor version

- **Defaults for encryption.** Protocol versions, key exchanges and ciphers follow the state of the art. A configuration that names them
  explicitly is not affected.
- **Firewall rules.** New versions of the OWASP Core Rule Set recognise new attacks, so a request that was let through before can be
  blocked. They are [installed automatically](firewall.md#self-updating-protection) after a trial of at least one day.
  `rules update off` keeps the present version.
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

An update replaces the program without closing a connection, see [Zero-Loss Upgrades](running.md#zero-loss-upgrades). To return to the
version before, install its package again and run `jetgate restart`: the stored files of version 1 can be read in both directions.
