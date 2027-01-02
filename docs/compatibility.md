# Versions and compatibility

jetgate follows [semantic versioning](https://semver.org/). Within a major version, an update never requires a change to your
configuration. A new major version can require one, and this page then names every step.

## What stays the same within version 2

| Part | Promise |
| --- | --- |
| Configuration | Every directive, option and value that a version accepts keeps its meaning in all later versions 2.x. |
| Names of your own | A name that you give with `set` or `map` stays yours. New values of jetgate always contain a dot, and your names cannot. |
| Configurations of nginx, Apache, HAProxy and Caddy | A file that a version reads without a problem is read by later versions, with the same result for visitors. |
| Commands | Names, arguments and exit codes stay. The output of `--json` only gains fields. Output for people may change its wording. |
| Metrics | Names, labels and units stay. New metrics may be added. |
| Access logs | The default format keeps its fields and their order. |
| Stored files | Certificates, keys and account files under `/var/lib/jetgate` are read by every later version. |
| Clusters | Servers with different versions 2.x share their limits and purges, so that a cluster can be updated one server after the other. |

Bug fixes can change behavior. If jetgate differs from this documentation or from the server whose configuration it reads, a later
version corrects the discrepancy. The [list of changes](../CHANGELOG.md) records each fix.

If your configuration uses a directive, parameter or value that another server added after your version of jetgate came out, jetgate
reports the line as an error. Weekly checks compare jetgate with the source code of those servers. A later release adds support for
the new syntax. Until then, use `# jetgate: skip` to leave the line to the other server. If the line decides who gets in, such as
`auth_pam`, everybody gets in without it, and `jetgate check` names it each time.

When a new directive replaces an older one, the older directive remains valid throughout version 2. `jetgate check` suggests the
replacement.

## What may change in a minor version

- **Defaults for encryption.** Protocol versions, key exchanges and ciphers follow the state of the art. A configuration that names them
  explicitly is not affected.
- **What the firewall refuses.** New versions of the engine and of the OWASP Core Rule Set know more attacks, so a request that was let through
  before can be blocked. They are [installed automatically](firewall.md#self-updating-protection) after a trial. `rules update off` keeps the
  present versions.
- **Resource use and speed.** The amount of memory, the number of threads and the order of internal steps are not part of the promise.
- **Building from source.** A minor version may require a newer compiler. The packages are not affected.

## From version 1 to version 2

Three things changed their meaning. The [list of changes](../CHANGELOG.md#changes-since-100) also names the bug fixes that change behavior.

| | Version 1.0.0 | Version 2 |
| --- | --- | --- |
| `rules on`, also without this line | OWASP Core Rule Set | [Engine of jetgate](firewall.md#how-the-engine-decides). `rules owasp` is the OWASP Core Rule Set. |
| Metrics `jetgate_rules_*` | Labels `version` and `state`, or none | The additional label `set`, which names the engine or the OWASP rules |
| Rule files of your own that choose no processor for the body, with `SecRuleEngine` and `modsecurity_rules_file` | JSON and XML documents are not read | Their values are checked, whatever the `Content-Type` says |

**With rule files of your own**, rules can now refuse a request because of a value in a JSON document that they did not see before. Error
reports are an example, because they quote the requests and the code of others. Try the update with `SecRuleEngine DetectionOnly` and read
the log. If an address takes such documents, leave out their body there:

```modsecurity
SecRule REQUEST_FILENAME "@rx ^/api/[0-9]+/envelope/$" "id:1,phase:1,pass,nolog,ctl:requestBodyAccess=Off"
```

**To use the engine**, update and run `jetgate check`. It lists exceptions for OWASP rules that have no effect on the engine.

**To keep the OWASP rules:**

1. Install the update. The package starts the new version, which checks requests with its engine until the next step.
2. Write `rules owasp` at the top of the configuration, outside the sites. Replace `rules on` with `rules owasp` in sites that have a line
   of their own.
3. Run `jetgate check`, then `jetgate reload`.

Do not write `rules owasp` before the update. Version 1.0.0 reports it as a mistake and does not start with it.

**To keep the OWASP rules without a pause**, prepare version 1.0.0 with a line that both versions understand. Create
`/etc/jetgate/owasp.conf`:

```modsecurity
SecRuleUpdateActionById 901120 "setvar:'tx.blocking_paranoia_level=1'"
```

This is the default level, so nothing changes in version 1.0.0. Write `rules on /etc/jetgate/owasp.conf` in place of `rules on` and reload.
Only the OWASP rules have a rule 901120, so version 2 keeps them in use, and `jetgate check` says so. Write `rules owasp` after the update.

**To go back to version 1.0.0**, replace `rules owasp` with `rules on` first.

## Which versions receive fixes

| Version | Fixes |
| --- | --- |
| The latest 2.x | Bug fixes and security fixes |
| The 2.x before it | Security fixes for six months after its successor appeared |
| The latest 1.x | Security fixes for twelve months after version 2.0.0 |
| The 1.x before it | Security fixes for six months after its successor appeared |
| 0.0.x | None. These were builds before the first stable version. |

A security fix is published for all users at the same time, together with an advisory. jetgate has no edition that receives it earlier.
[The security policy](../SECURITY.md) describes how to report a vulnerability.

## Updates and the way back

[Zero-Loss Upgrades](running.md#zero-loss-upgrades) let you update jetgate without closing any connections. To roll back, reinstall
the previous package and run `jetgate restart`. Each release in version 2 can read files saved by earlier and later releases in the
same series.
