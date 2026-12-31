# Profile `wordpress`

This profile uses version 1.2.0 of the [WordPress rule exclusions plugin](https://github.com/coreruleset/wordpress-rule-exclusions-plugin/releases/tag/v1.2.0) from the OWASP CRS project.
The included plugin files are unchanged and licensed under the Apache License 2.0 (`LICENSE`).

The file headers still show version 1.1.0. In jetgate, `profiles.rs` omits rule 9507120 so the firewall still checks public comments.
