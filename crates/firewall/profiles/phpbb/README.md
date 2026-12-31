# Profile `phpbb`

This profile uses version 1.0.0 of the [phpBB rule exclusions plugin](https://github.com/coreruleset/phpbb-rule-exclusions-plugin/releases/tag/v1.0.0) from the OWASP CRS project.
The included plugin files are unchanged and licensed under the Apache License 2.0 (`LICENSE`).

In jetgate, `profiles.rs` omits rule 9512140 so the firewall still checks post content on forums that allow guests to post.
