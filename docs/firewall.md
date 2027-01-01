# Always-On Firewall

By default, jetgate checks every request on every site against the [OWASP Core Rule Set](https://coreruleset.org).
In tests on 32 cores with the same rules enabled, jetgate delivered
[40 times the throughput](numbers.md#with-a-web-application-firewall) of the second fastest server.
The web application firewall reads SecRule, the language of the rule set.

## Configuration

Use `rules` to change firewall settings for all sites, one site or a specific path.

```jetgate
rules on exceptions.conf   # the OWASP rules, followed by the file
rules watch                # detection mode: logs requests that would be refused, and permits them
rules own.conf             # only the rules of the file
rules off
```

To leave out single rules, write [`SecRuleRemoveById`](#custom-rules-and-exceptions) into the file. `rules off 920350` is reported as a mistake, because `off` ends
the whole firewall.

If you use a rules file on its own, as in the third line, start the file with `SecRuleEngine On`. Without that setting, none of the
rules in the file run. `jetgate check` reports the missing setting.

If a request continues in another block, the rules of that block check it as well before an application receives it. This applies to `try`,
to pages for errors, to the header `X-Accel-Redirect` of an application, to [copies](copy.md) and to parts of a page, and it applies after
an [authentication service](access.md#external-authentication). A block with `rules off` therefore opens no way around the rules of
another block. What the firewall has refused is passed to no application, also not for
[the page about the error](errors.md#error-pages-from-an-application).

## What is checked

The address, the header fields and the body of every request. In a body, the rules look into the values of a form, the fields of an upload,
and the values of a JSON or XML document.

- **Methods:** every registered method passes, for example `PUT`, `PATCH`, `DELETE`, `QUERY` and those of WebDAV and calendars. `TRACE`,
  `TRACK`, `CONNECT` and `DEBUG` are refused. A rule file can leave less for a site that only shows pages:
  `SecRule REQUEST_METHOD "!@within GET HEAD POST" "id:1,phase:1,deny,status:403"`.
- **Types of content:** a body of any type passes. If it could be read as JSON, XML or a form, the rules read it that way, whatever its
  `Content-Type` says. If a JSON document that no `Content-Type` announces contains a mistake, the rest of it, beginning with the name or
  value that has the mistake, is one value with the name `json`. Any other text, such as CSV or YAML, is one value with the name
  `request_body`. A body with bytes that no text has, such as a picture or a binary message, is a file: it passes, and the rules do not search
  it. A `PUT` or `PATCH` to the name of a file, such as `/files/build.sh`, also stores a file.
- **Programs for the server:** a `PUT` that would store a program where the server runs it, such as `/shell.jsp`, receives status 403. So does
  an object of Java or .NET in a body, which runs when an application opens it.
- **Files left behind:** addresses under which people look for dumps, databases, logs, settings and keys receive status 403, for example
  `/backup/shop.sql`, `/storage/logs/app.log`, `/nginx.conf` and `/ssl/server.key`. Downloads such as `/install.sh`, and the files of a
  repository such as `/raw/main/db/schema.sql`, pass.
- **Unreadable bodies:** a body that is not what its `Content-Type` says, such as a broken JSON document, receives status 400.
- **Ambiguous forms:** applications read some forms with uploads in different ways, for example one with two names for the same field. Such a
  form receives status 400. Browsers and common libraries do not send any.
- **gRPC calls:** the address and the header fields are inspected. The [messages](applications.md#grpc) are binary and are not. A form or a
  JSON document for a gRPC application is inspected as for any other application.
- **GraphQL:** a query in the field `query` is recognized by its form. The rules that mistake its brackets and dollar signs for commands or
  code are not applied to it. All other rules check it, and every rule checks its variables.
- **User submissions:** people can mention a system file in a sentence. The firewall accepts HTML from editors and email when its
  tags and attributes cannot run code. It rejects scripts. If your users write about commands and programs, use
  [`profile markdown`](#interfaces-and-kinds-of-text).
- **Language models:** people ask them about code, commands and SQL. The texts of a call to `/v1/chat/completions`, `/v1/completions`,
  `/v1/embeddings` and the interfaces of Azure, Gemini, Vertex AI and Bedrock are therefore not taken for attacks. Neither are the arguments of
  a tool that is called over MCP at `/mcp` or `/messages`. Everything else in such a call is checked. Other addresses, such as `/api/chat`,
  belong to many applications, and a site says with [`profile llm`](#interfaces-and-kinds-of-text) that a model answers there.
- **Queries of databases:** the interfaces of Loki and VictoriaLogs, `/api/v1/query_range` of Prometheus, OData, Strapi and PostgREST have signs
  in their addresses that look like an attack. The rules know where these signs belong and check the rest. An operator of MongoDB in the field
  of a password or a token, as in `filter[password][$ne]`, is refused.
- **Long bodies:** up to 8 MB and 100,000 values are checked, without uploaded files. A longer form, JSON or XML document, and a
  longer body of any other type that the rules can read, receives status 413, because its rest would reach the application without a check.
- **Files within a document:** of a picture or another file that is written as Base64 within JSON, the rules read the beginning. It does not
  count towards the 8 MB.
- **Compressed bodies:** a body in gzip, deflate, Brotli or Zstandard is unpacked for the check, up to 32 MB. The application receives it
  exactly as it was sent. Many applications ignore `Content-Encoding` and read the compressed bytes themselves, so jetgate checks these bytes as
  well. A compressed form (`application/x-www-form-urlencoded` or `multipart/…`) receives status 415. Send forms uncompressed, as browsers do.
  A body that is damaged or that jetgate cannot unpack completely receives status 400, because an application could find more in it. Compressed
  messages of Connect RPC are unpacked one by one. Of a method that jetgate does not know, such as Snappy, only the bytes as sent are checked.
- **Files for a drive:** the content of files that [WebDAV](drive.md) stores is not inspected.

A rule file raises both limits. This example is for an application that receives JSON documents of up to 20 MB:

```modsecurity
SecRequestBodyNoFilesLimit 20971520
SecArgumentsLimit 250000
```

Add `rules on /etc/jetgate/large.conf`, preferably only on the path that needs it. Checking a long document takes a fraction of a second.
jetgate checks bodies larger than 64 KB on separate threads so other clients do not have to wait.

Long documents often repeat values, for example in each row of a table. The built-in rules read each repeated value once.
If a file contains custom rules for `ARGS`, all rules read every value and file in full.

### Responses

The firewall can check the pages that a site sends as well. A page that shows an error message of a database, the source code of an
application or a listing of a folder is then replaced by status 403, so an attacker learns nothing from it. One line enables this for all
sites, for one site or for a path:

```jetgate
rules responses on
```

HTML, XHTML, XML, JSON and plain texts from an application are checked, up to 512 KB of each, and so is a response without a type. A longer
page is delivered after its first 512 KB have been checked. The client receives a page only after the check, so the line is best placed at
paths that do not send their pages piece by piece. A rule file can set other limits with `SecResponseBodyLimit` and `SecResponseBodyMimeType`.

- **Parts of a page:** a client that asks for some bytes of a page with `Range` receives the whole page with status 200, because the rules
  cannot judge a part. jetgate asks the application for it, which can mean a second request. Images, videos and other types that the rules do
  not read still arrive in parts.
- **Pages made of parts:** with `includes`, each part that an application sends is checked as well. The page shows its error text in place of
  a part that is refused.
- **Encodings:** UTF-16, UTF-32 and EBCDIC are read like UTF-8. UTF-7 is not read.
- **Not checked:** files that jetgate serves itself, and other types such as JavaScript, CSV and event streams.

A page that the application has already compressed with gzip, deflate, Brotli or Zstandard is unpacked for the check, also if it was
compressed more than once. The client receives it exactly as the application sent it. If the compressed data is damaged or incomplete,
everything before that point is checked, because browsers display it.

### WebSocket messages

A chat, a live table or a game keeps one connection open, and everything that a client enters arrives there as messages. One line has the
rules check every message before the application receives it:

```jetgate
rules websocket on
```

- **Formats:** plain text and JSON, also inside the messages of Socket.IO, SignalR, SockJS and STOMP. A compressed message, or one that
  arrives in several parts, is checked as a whole.
- **Refusal:** the application does not receive the message, and the connection ends. Both sides learn the reason: the close code is 1008
  with the text `message refused`. The log names the rule, and its line ends with `(WebSocket message)`.
- **Binary messages:** they end the connection with the code 1003, because the rules read only texts. If the application needs them, write
  `rules websocket on binary`. The rules then check every binary message that is a text, and all others pass without a check.
- **Opening a connection:** the request has to be `GET` without a body, as the standard demands. Any other one receives 400, because an
  application could read messages in its body that the rules have not checked as such.
- **Size:** a message may have 1 MB. A longer one ends the connection with the code 1009. `SecRequestBodyNoFilesLimit` in a rule file changes
  this limit together with the one for bodies.
- **Custom rules:** a message is the body of the request that opened the connection. The values of a JSON document are in `ARGS` under their
  names, for example `ARGS:json.text`, and a plain text is `ARGS:message`.
- **Detection mode:** with `rules watch`, every message passes, and the log shows which ones would have been refused.
- **Long messages and rules that take long:** a message above 64 KB is checked on a separate thread, and so is every message if one of the
  [custom rules can take long](#custom-rule-limits). Other visitors do not wait for it. The message waits for its check, and the next ones
  of this connection wait behind it. If there is no free thread within 30 seconds, the connection ends with the code 1013.
- **Cost:** the check of a chat message takes about 0.01 ms of one processor core. If many arrive together, the firewall
  reads the request that opened the connection once for all of them, and after a millisecond other visitors have their turn.

Messages from the application to the client are not checked. The only extension of WebSocket that the rules can read is its compression,
`permessage-deflate`. If the application and the client agree on another one, the client receives status 502.

## Rule set and paranoia level

- **Version:** the complete Core Rule Set 4.32.0, with the rules of all four paranoia levels, is a part of the program. [Newer versions](#self-updating-protection) are installed automatically.
- **Paranoia level:** the rule set runs at its default level, 1. The levels range from 1 to 4, and each level adds stricter rules. All of them
  are included, and a line switches them on.
- **Anomaly threshold:** the default of 5 applies. A request whose anomaly score reaches this value receives status 403.

To raise the paranoia level, create a rule file such as `/etc/jetgate/own.conf`. This example sets level 2:

```modsecurity
SecRuleUpdateActionById 901120 "setvar:'tx.blocking_paranoia_level=2'"
```

Add the file to a site or a path with `rules on /etc/jetgate/own.conf`. Rule 901120 of the Core Rule Set sets the default level, and this
line changes its value. A `SecAction` in the same file is not sufficient: the file is read after the Core Rule Set, so its actions run after
the rules that evaluate the request headers.

A higher level also refuses more legitimate requests. Test the application at the new level before you use it in production.

## Self-Updating Protection

jetgate checks for new releases of the OWASP Core Rule Set once a day. It tests new rules before they can affect a request.
Automatic updates require no manual intervention, server upgrade or restart.

| Step | What happens |
| --- | --- |
| Query | Once a day, the server asks `github.com` for the latest release. The query contains no information about the server or its clients. |
| Signature | The release is accepted only with a valid signature of the OWASP project. A new major version is never installed automatically, because it can require other settings. |
| Test | The new rules must refuse 58 known attacks, accept 71 harmless requests, and use at most 1.5 times as much CPU time as the current rules. |
| Trial | For at least one day and at most one week, a request is refused only if both the new and the current rules refuse it. The log marks every difference with "on trial". |
| Activation | The new rules decide alone. Connections, cache and limits are retained. |

These commands show and control the updates:

```sh
jetgate rules         # shows the version in use, the one on trial and the last query
jetgate rules now     # looks for a new version immediately
jetgate rules back    # returns to the previous version and never installs the current one again
jetgate rules off     # ends the daily query, "jetgate rules on" resumes it
```

`jetgate rules back` waits for the workers to confirm the change. If a required file is missing, the command reports
the error and the server keeps its active rules. Restore the file, run `jetgate reload` and check the version with
`jetgate rules`.

The configuration can also end the query. The line belongs above the sites:

```jetgate
rules update off

example.com {
  app 127.0.0.1:3000
}
```

A server that cannot reach `github.com` keeps its rules and reports this in the log once a week. The [metric](metrics.md)
`jetgate_rules_trouble` is 1 in this case. New versions are stored in `/var/lib/jetgate/rules`.

## Custom rules and exceptions

Rule files are written in SecRule, the language of the Core Rule Set. This example excludes one form field from a rule and removes another rule completely:

```modsecurity
SecRuleUpdateTargetById 942100 "!ARGS:comment"
SecRuleRemoveById 920350
```

An error in a rule file prevents the start of the server, and the message names the line.

After a refusal by mistake, [`jetgate allow`](help.md#the-firewall-was-wrong) with the reference number of the visitor writes the exception
for you, and no rule file is necessary.

### Application profiles

People who work with an application send what looks like an attack: a workflow with JavaScript, a dashboard with SQL, an issue with a line of
shell. A profile tells the firewall where the users of an application do that. Write the line into the site, or into the block of a path:

```jetgate
profile immich
```

The firewall still checks everything else on this site, and other sites keep all their rules. Your own rules and the exceptions of
`jetgate allow` apply in addition. Several applications need one line each. The lines of a path replace those of its site, and
`profile off` removes them there.

| Line | Application | What the rules refuse without it |
| --- | --- | --- |
| `profile adminer` | Adminer | SQL, and values that look like it |
| `profile bookstack` | BookStack | Pages and comments with code, HTML for the head of the site |
| `profile directus` | Directus | Entries, flows and panels with code or SQL |
| `profile docmost` | Docmost | Pages and comments with code |
| `profile forgejo` | Forgejo | The same as for Gitea |
| `profile freshrss` | FreshRSS | Searches that are saved, XPath and CSS in the settings of a feed |
| `profile ghost` | Ghost | Posts with HTML or code, code for the head of the site |
| `profile gitea` | Gitea | `git clone` and `git push`, files and issues with code, packages |
| `profile grafana` | Grafana | Dashboards and queries in SQL, PromQL and LogQL |
| `profile home-assistant` | Home Assistant | Automations with templates and commands |
| `profile immich` | Immich | Descriptions with code, the text and the style of the login page |
| `profile jellyfin` | Jellyfin | Pictures of films and users, the text and the style of the login page |
| `profile karakeep` | Karakeep | Notes, highlights and prompts with code |
| `profile keycloak` | Keycloak | HTML of the login page and of mails, rules for passwords |
| `profile mattermost` | Mattermost | Messages and incoming webhooks with code, SQL or commands |
| `profile mealie` | Mealie | Recipes and comments with code, filters |
| `profile memos` | Memos | Notes with code |
| `profile metabase` | Metabase | Questions in SQL, texts of dashboards |
| `profile n8n` | n8n | Workflows with code, commands, SQL, HTML or expressions |
| `profile nocodb` | NocoDB | Rows with code or SQL, formulas |
| `profile node-red` | Node-RED | Flows with code, commands or templates |
| `profile open-webui` | Open WebUI | Chats that are saved, notes, prompts, tools and functions with code |
| `profile paperless-ngx` | Paperless-ngx | Notes and contents of documents, searches, workflows |
| `profile pgadmin` | pgAdmin | SQL, and objects of a database |
| `profile s3` | RustFS and other stores that speak S3 | Files with names such as `.env` or `dump.bak`, JSON and XML files with code, removing several files at once |
| `profile umami` | Umami | Descriptions of reports with code, titles of pages that name commands |
| `profile vaultwarden` | Vaultwarden | Now and then an encrypted entry that looks like a command by chance |
| `profile vikunja` | Vikunja | Tasks and comments with code, filters |
| `profile wikijs` | Wiki.js | Pages with code, scripts and styles of a page |

We tested each profile with its application and all firewall rules active. The profiles keep checks in place for login and registration
pages and for webhooks such as those in n8n and Home Assistant.

- **Adminer, FreshRSS and Wiki.js** use the same URL before and after login. Their profiles cover only fields used after login.
- **Node-RED** has no login until you set `adminAuth`. Set it before you use this profile.
- **Directus** can open a collection to visitors, for example for a contact form. The profile also applies to data they submit.
- **S3** verifies the signature on each request. The profile treats each `PUT` body as a file and skips inspection of its contents. It also
  skips the list of names in a request that removes several files at once.
- **Mattermost** gives each incoming webhook an address that nobody can guess. The profile lets alerts and build logs with commands and SQL
  through there.
- **BookStack, FreshRSS, Memos, NocoDB and Umami** have fields that visitors without a login fill in: a search, a shared form or the title
  of a page. With the profile, these may name commands and files, such as `ls -la /etc`. The firewall still rejects SQL injection and
  scripts in them.

#### Interfaces and kinds of text

Some addresses belong to many applications: `/api/chat` can be a language model, or a chat between customers and a shop. The firewall
therefore checks these requests in full until a line says what answers there. The tests of jetgate send
[requests of each kind](../crates/jetgate/tests/traffic/profiles.http) through all firewall rules.

| Line | For | What the rules refuse without it |
| --- | --- | --- |
| `profile llm` | Language models at `/v1/responses`, `/v1/messages`, `/v1/rerank`, `/api/chat`, `/api/generate`, `/completion` and similar addresses: Ollama, llama.cpp, vLLM, LiteLLM | Questions with code, commands or SQL |
| `profile markdown` | Applications whose users write about commands, for example an issue tracker | Commands, also in blocks of code and in tables, and names of system files in the fields `body`, `comment`, `content`, `description`, `markdown`, `message`, `note`, `readme`, `summary` and `text` |
| `profile npm` | A registry for npm packages, such as Verdaccio | `npm publish`, because a package has scripts and a description |
| `profile prometheus` | Prometheus, Mimir, Thanos and VictoriaMetrics | PromQL at `/api/v1/query` |
| `profile tempo` | Tempo | TraceQL at `/api/search` |

Write the line into the block of the path where the interface is, so that the other pages of the site keep every check:

```jetgate
example.com {
    files /var/www
    /api/chat {
        profile llm
        app 127.0.0.1:11434
    }
}
```

With `profile markdown`, a command in one of these fields passes at every address of the block. The firewall still refuses SQL injection,
scripts and code in PHP, JavaScript or Java there.

#### Profiles of the OWASP project

For six other applications, the profile includes the exceptions published by the OWASP project.

| Line | Application | Version of the exceptions |
| --- | --- | --- |
| `profile dokuwiki` | DokuWiki | [1.0.0](https://github.com/coreruleset/dokuwiki-rule-exclusions-plugin/releases/tag/v1.0.0) |
| `profile drupal` | Drupal | [1.0.0](https://github.com/coreruleset/drupal-rule-exclusions-plugin/releases/tag/v1.0.0) |
| `profile nextcloud` | Nextcloud | [1.8.1](https://github.com/coreruleset/nextcloud-rule-exclusions-plugin/releases/tag/v1.8.1) |
| `profile phpbb` | phpBB | [1.0.0](https://github.com/coreruleset/phpbb-rule-exclusions-plugin/releases/tag/v1.0.0) |
| `profile phpmyadmin` | phpMyAdmin | [1.1.0](https://github.com/coreruleset/phpmyadmin-rule-exclusions-plugin/releases/tag/v1.1.0) |
| `profile wordpress` | WordPress | [1.2.0](https://github.com/coreruleset/wordpress-rule-exclusions-plugin/releases/tag/v1.2.0) |

jetgate differs from these files in one point. It also checks the texts that strangers can send: public comments in WordPress, chat messages
and texts behind a public link in Nextcloud, the contact form of a user in Drupal, posts in phpBB and pages in DokuWiki. If the rules
refuse such a text of your users, allow this one case with `jetgate allow`.

The profile for phpMyAdmin allows SQL. If other pages run on the same site, write its line into the block of the path:

```jetgate
example.com {
    app 127.0.0.1:8000
    /phpmyadmin/* {
        profile phpmyadmin
        app 127.0.0.1:8080
    }
}
```

### Counting across requests

Rules can recognize a client in its later requests. With this example, an address that has sent more than five logins is refused until it
has sent none for ten minutes:

```modsecurity
SecAction "id:1001,phase:1,nolog,pass,initcol:ip=%{REMOTE_ADDR}"
SecRule REQUEST_METHOD "@streq POST" "id:1002,phase:1,nolog,pass,chain"
  SecRule REQUEST_FILENAME "@streq /login" "setvar:ip.logins=+1,expirevar:ip.logins=600"
SecRule IP:LOGINS "@gt 5" "id:1003,phase:1,deny,status:429,msg:'Too many logins'"
```

When a key is a public IPv6 address, its network (the first 64 bits) counts as one visitor.

| Action or directive | Effect |
| --- | --- |
| `initcol:ip=KEY` | Opens what is stored under a key. The other collections are `global`, `session`, `user` and `resource`. |
| `setsid:KEY`, `setuid:KEY`, `setrsc:KEY` | Opens the collection `SESSION`, `USER` or `RESOURCE`. |
| `expirevar:ip.logins=600` | Removes a variable after 600 seconds. |
| `deprecatevar:ip.logins=1/60` | Subtracts 1 from a number every 60 seconds. |
| `SecCollectionTimeout 3600` | Removes a collection that has not changed for this number of seconds. The default is one hour. |
| `SecWebAppId shop` | Separates the collections of this rule file from those of other sites. |

All sites share up to 64 MB for their collections. When this memory is used up, room is made where the most is stored: one kind of collection
of one site, such as its `session`, loses the entries that expire first. All others keep theirs, so a client that sends many session
numbers does not erase what `ip` knows about addresses. `SecWebAppId` distinguishes the sites: all sites without it count as one. Collections
remain after a change of the configuration, an upgrade and a restart. The servers of a [cluster](cluster.md) count separately.

Build the key of a collection that protects something only from values that the client cannot choose, such as `%{REMOTE_ADDR}`. With
`%{REQUEST_HEADERS.User-Agent}` in the key, each new name starts a new count.

Without rules, [`limit`](access.md#rate-limits) restricts the number of requests or of failed logins.

## Log

Each finding is one line on standard error, and under systemd the journal keeps it:

```text
firewall: client 203.0.113.9 refused at example.com GET /index.html: [file "built-in/rules/REQUEST-949-BLOCKING-EVALUATION.conf"] [line "225"] [id "949110"] [msg "Inbound Anomaly Score Exceeded (Total Score: 25)"] [ver "OWASP_CRS/4.32.0"] [tag "anomaly-evaluation"] [tag "OWASP_CRS"]
```

- `refused` means the firewall blocked the request. `noticed` means a rule flagged the request but the firewall let it through,
  for example with `rules watch`. Programs that block addresses, such as CrowdSec, must read only entries marked `refused`.
- The host, method and path follow. The log omits the query string.
- With [`messages json`](running.md#messages-as-json), the same information appears in separate fields named `client`, `site`, `request` and `firewall`.
- jetgate truncates the host and path to 200 bytes each. It escapes spaces, quotation marks, backslashes and bytes outside printable
  ASCII as `\xNN` so a request cannot add a line to the log.

### Audit log

The journal identifies the rule and path. To see exactly what a client sent, for example to distinguish a false alarm from an attack,
configure a separate audit log for the firewall.

```jetgate
rules log /var/log/jetgate/firewall.log
```

Each request that a rule reports becomes one line of JSON with the request, its headers, the status and the headers of the response, and every
rule that matched, in the format of ModSecurity 3. Programs that read its audit log can read this one too. `rules log off` excludes a path.

Secrets are not written, neither to this file nor to the journal:

- Values of cookies, of `Authorization` and of every parameter, form field and header whose name points to a password, a token, a session, a
  signature, a key or a card number appear as `***`. The names remain. Words for a password in Dutch, French, German, Indonesian, Portuguese
  and Spanish count too. A parameter that is called only `code` stays readable: hide it with `sanitiseArg:code` if it is a secret at your site.
- The password in an address such as `https://user:password@example.org/` appears as `***`, and so does a field that contains JSON with a
  password in it.
- A rule file can hide further values with `sanitiseArg`, `sanitiseRequestHeader` and `sanitiseResponseHeader`.
- The body of a request is not recorded. A rule file that adds it with `SecAuditLogParts` receives a form without its secrets. Any other body
  that contains the name of a secret is left out.
- Only the owner of the file and its group can read it. After a rotation, `jetgate reopen` continues in a new file with the same permissions.

Rule files can set `SecAuditLog`, `SecAuditEngine`, `SecAuditLogParts`, `SecAuditLogFormat` and `SecAuditLogRelevantStatus`.
In the native format, `SecAuditLogPrefix` adds a label to section markers, headers, bodies and messages.
The label can contain up to 128 bytes without control characters. JSON records do not use the label.
With `SecAuditLogType Concurrent`, each record is written to a file of its own below
`SecAuditLogStorageDir`. The user that runs the workers must be allowed to write to this folder, and `jetgate check` reports if this is not
the case. A `rules log` line takes precedence over `SecAuditLog`.

## Performance

The firewall reduces the cost of each request as follows:

- **Evaluation at startup:** rules that always have the same result run once, at the start. Most settings of the Core Rule Set are such
  rules. Of 679 rules, 395 are completed before the first request.
- **Preselection:** one pass over a value finds the rules that could match it. The others are skipped. A regular expression runs only if the
  value contains a text that every match requires.
- **Result cache:** browsers send the same headers repeatedly. The firewall stores a keyed 128-bit hash of a value together with the rules
  that it matched. It does not store the value.
- **Combined steps:** some rules copy a part of a value into a variable and look it up in a list. If no other rule can read the variable,
  both steps are performed as one, and the result is stored with the value.
- **Compilation on demand:** a regular expression is compiled when a value first requires it, with a maximum of 4 MB for each core.
  Expressions that ordinary requests require are compiled before the server accepts connections.

These optimizations do not change any result. In the tests, each request is evaluated with and without them, and both logs have to be
identical.

## Conformance tests

- **Core Rule Set 4.32.0:** its 5,478 regression tests send 5,484 requests. They run at paranoia level 4, so with the rules of all levels.
  5,471 have the expected result. jetgate refuses twelve of the others before any rule runs, because they are not valid HTTP. In the last
  one a rule finds two `Content-Type` headers, which Apache joins into one. All thirteen are listed in
  [`crates/firewall/tests/crs.rs`](../crates/firewall/tests/crs.rs).
- **Modified requests:** about 43,000 modified copies of these requests produce the same log with and without the optimizations.
- **Random rule sets:** random rules and requests search for an optimization that changes a result. `cargo test` runs 6,000 rule sets.
  `SETS` and `SEED` select others.
- **Operators and transformations.** The [language tests](../crates/firewall/tests/language.rs) run 4,037 operator cases, check
  rejection of six invalid parameters and run 520 transformations. Three transformation results have documented exceptions.
  Two upstream tests simulate a fault inside a different detector and are excluded.
- **ModSecurity 3.0.19.** The [regression tests](../crates/firewall/tests/modsecurity.rs) cover all 1,736 cases, including the 365
  that previously required missing functions. See the [test report](security-testing.md#firewall) for parser checks, adjustments to
  invalid inputs and the 29 expected differences in HTTP status or audit records.
- **SQL and script injection:** the detectors use the method and the tables of [libinjection](https://github.com/libinjection/libinjection),
  which ModSecurity also uses, in an implementation of our own. The results for 167,656 sample texts from version 4.0.3 fall within
  the [error limits for each category](../crates/firewall/tests/injection.rs).
- **Processing time.** The built-in rules use the linear expression engine. Run
  `cargo run --release -p firewall --example hostile crates/firewall/crs/jetgate.conf` to compare inspection times at 32 and 128 KiB.

## Limitations

- **Size of a request:** 128 MB is the maximum with rules, also if `upload` permits more. `SecRequestBodyLimit` raises it.
- **Other protocols:** after an upgrade to a protocol other than WebSocket, nothing is inspected any more.
- **Rewritten addresses:** the rules see the address that the visitor sent. If a `rewrite` line turns a part of the path into a parameter, the
  rules have read it as a path.

### Custom rule limits

These options apply to a rule file that you supply. Review its contents, scripts and local data files before loading it.

| Function | Behaviour |
| --- | --- |
| Regular expressions | Ordinary expressions use the linear engine. Fixed expressions that need look-around, backreferences or UTF matching use PCRE2 with limits. `SecPcreMatchLimit` and `SecPcreMatchLimitRecursion` can lower its ceilings of 100,000 steps and 512 levels per match. Check `MSC_PCRE_ERROR` and `MSC_PCRE_LIMITS_EXCEEDED` in your rules. Expressions built from request values use only the linear engine. All searches of both kinds together have 250 ms of processor time per request. A request that needs more receives the status 403, because nobody knows whether the remaining rules would match. The same applies to a value of more than 16 KB for an expression with `\G`, `(*SKIP)`, `(*COMMIT)` or `(*FAIL)`. |
| Rules that take long | A phase runs on a separate thread if one of its rules starts a script or a program, needs PCRE2, or contains an expression built from request values. Other visitors do not wait for it. During the [trial of a new rule version](#self-updating-protection), the second check with the previous version runs there too. So do the checks of [WebSocket messages](#websocket-messages). |
| Variables and identifiers | `RULE` exposes rule metadata. `setenv` and `ENV` share values within one request. Rules have no access to the service environment. `@verifyCC`, `@verifyCPF`, `@verifySSN` and `@verifySVNR` check candidate numbers and support captures. |
| XML | `SecParseXmlIntoArgs` accepts `On`, `Off` or `OnlyArgs`. Paths support child and descendant elements, namespaces, text tests and equality tests for attributes and local names. `@validateDTD` and `@validateSchema` read local definitions and support a subset of element sequences, attributes and scalar types. An unsupported definition produces a warning and validation fails. External entities stay disabled. |
| Uploads | `SecUploadFileLimit` limits the files collected. Use `SecTmpSaveUploadedFiles On` and `FILES_TMPNAMES` for temporary files, or `SecUploadKeepFiles On` to retain them. Choose a private `SecUploadDir` outside the document root. Files default to mode 0600. Arrange deletion of retained files. |
| File inspection | `@inspectFile` takes a local Lua script or a trusted executable. The executable receives the value as a single argument with an empty environment. Use `FILES_TMPNAMES` to pass the upload path. The first output byte must be `1` for approval. Errors, silence and exhausted budgets count as matches, so use a deny rule to refuse the request. Up to eight calls share a 250 ms wait budget per request. |
| Lua | `SecRuleScript`, `exec` and Lua inspection use fresh interpreters with 4 MiB of Lua memory and an instruction limit of 50,000 per call. Each request permits 32 calls. Scripts can read variables, set collection values and read the supplied upload. String searches are literal. System commands, arbitrary files, network access and script debug output are disabled. |
| Local data | `SecGeoLookupDb` and `@geoLookup` use GeoIP City or MMDB data. Legacy region names outside the US and Canada remain codes. `@fuzzyHash` compares a value with a local list of signatures. |
| Remote references | For `SecRemoteRules` and HTTPS lists, place a reviewed copy of `https://example.org/lists/one` at `remote/example.org/lists/one` beside the rule file. No key is sent and no download takes place. A missing rule file stops loading unless `SecRemoteRulesFailAction Warn` is set. |

Settings without effect are reported by `jetgate check` and at the start. The same applies to a rule file without `SecRuleEngine On`, whose
rules would not run. The audit log is written to files only, not to another server (`SecAuditLogType HTTPS`) or to a program.

## Migrating from ModSecurity

Where versions 2 and 3 of ModSecurity differ, the firewall follows version 2, for which the Core Rule Set is written, or the stricter of the
two. One difference affects custom rules: `^` and `$` match the start and the end of the whole value. ModSecurity 3 also matches them at
every line.

## Running the tests

See [Security and reliability tests](security-testing.md) for results with two versions of the rules and tests on a running server.

`cargo test` runs all tests that have no external requirements. The official test suites run as well if their folders are specified:

```sh
git clone --depth 1 -b v4.32.0 https://github.com/coreruleset/coreruleset
git clone --depth 1 https://github.com/owasp-modsecurity/secrules-language-tests
git clone --depth 1 -b v3.0.19 https://github.com/owasp-modsecurity/ModSecurity
git clone --depth 1 -b v4.0.3 https://github.com/libinjection/libinjection
export CRS_DIR=$PWD/coreruleset SECLANG_TESTS=$PWD/secrules-language-tests
export MODSECURITY_DIR=$PWD/ModSecurity LIBINJECTION=$PWD/libinjection
cargo test --profile quick
```
