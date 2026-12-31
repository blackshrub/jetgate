# Profile `phpmyadmin`

This profile uses version 1.1.0 of the [phpMyAdmin rule exclusions plugin](https://github.com/coreruleset/phpmyadmin-rule-exclusions-plugin/releases/tag/v1.1.0) from the OWASP CRS project.
The included plugin files are unchanged and licensed under the Apache License 2.0 (`LICENSE`).

jetgate leaves out `phpmyadmin-rule-exclusions-after.conf`. Rules 9513100, 9513250 and 9513660 already exempt the relevant cookies
and rows. Including the file would apply those exemptions to every page on the site.
