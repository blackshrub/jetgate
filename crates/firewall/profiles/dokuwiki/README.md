# Profile `dokuwiki`

This profile uses version 1.0.0 of the [DokuWiki rule exclusions plugin](https://github.com/coreruleset/dokuwiki-rule-exclusions-plugin/releases/tag/v1.0.0) from the OWASP CRS project.
The included plugin files are unchanged and licensed under the Apache License 2.0 (`LICENSE`).

jetgate adds `defaults.conf` to correct a problem in this release that the next version fixed.
`profiles.rs` omits rule 9509100, which exempts page text based on a cookie name alone.
