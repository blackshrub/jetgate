# Profile `nextcloud`

This profile uses version 1.8.1 of the [Nextcloud rule exclusions plugin](https://github.com/coreruleset/nextcloud-rule-exclusions-plugin/releases/tag/v1.8.1) from the OWASP CRS project.
The included plugin files are unchanged and licensed under the Apache License 2.0 (`LICENSE`).

In jetgate, `profiles.rs` omits four rules. Rules 9508313 and 9508314 cover text edited through a public link,
9508402 covers security key logins and 9508750 covers chat messages, including messages from guests.
