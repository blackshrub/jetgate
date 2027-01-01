# Always-On Firewall

By default, jetgate checks every request on every site with a firewall engine of its own. Its rules, its statistical model and the
readers behind it are part of the program and cost nothing.

One line puts the complete [OWASP Core Rule Set](https://coreruleset.org) in its place. In tests on 32 cores with the same rules enabled, jetgate delivered
[40 times the throughput](numbers.md#with-a-web-application-firewall) of the second fastest server. The engine of jetgate is newer than these
tests, which used version 1.0.0. Its speed and its accuracy will be published with the method and every single result once they are measured
in the same way. The [program that measures the accuracy](../bench/accuracy/README.md) is public, so you can run it yourself.

Custom rules are written in SecRule, the language of the Core Rule Set, and work with both.

## Configuration

Use `rules` to change firewall settings for all sites, one site or a specific path.

```jetgate
rules on                   # the engine of jetgate, also without this line
rules on exceptions.conf   # the same, followed by the rules of the file
rules owasp                # the OWASP Core Rule Set in place of the engine, also with a file behind it
rules watch                # detection mode: logs requests that would be refused, and permits them
rules watch owasp          # detection mode with the OWASP rules
rules own.conf             # only the rules of the file
rules off
```

A request is checked by the engine or by the OWASP rules, never by both. `rules on owasp` is therefore an error.

To leave out single rules, write [`SecRuleRemoveById`](#custom-rules-and-exceptions) into the file. `rules off 920350` is reported as a mistake, because `off` ends
the whole firewall.

If you use a rules file on its own, as in the line with `own.conf`, start the file with `SecRuleEngine On`. Without that setting, none of the
rules in the file run. `jetgate check` reports the missing setting.

If a request continues in another block, the rules of that block check it as well before an application receives it. This applies to `try`,
to pages for errors, to the header `X-Accel-Redirect` of an application, to [copies](copy.md) and to parts of a page, and it applies after
an [authentication service](access.md#external-authentication). A block with `rules off` therefore opens no way around the rules of
another block. What the firewall has refused is passed to no application, also not for
[the page about the error](errors.md#error-pages-from-an-application).

## How the engine decides

Most requests contain nothing that resembles an attack, so the engine spends its time on the few values that do.

1. **Model:** a statistical model reads each value once and says how much it resembles an attack.
2. **Readers:** for a value that is in doubt, readers for shell, SQL, HTML, PHP, templates, addresses and further languages examine whether it would
   run as code or reach something that is not public. `drop table` in a sentence is harmless, `1; drop table users` is not.
   In all other values, they look only for code that no sentence, list or filter contains. This way, they also find an attack that somebody has
   hidden between ordinary words, such as `1/* good */union/* morning */select/* to you */password from users`.
3. **Decision:** the request receives status 403 if a reader finds something that would run. If no reader does, the value passes, unless the
   model is certain.

The readers also examine what is packed inside a value: JSON, forms, GraphQL and several layers of URL encoding. A value of 16 or more
characters that is entirely Base64 is decoded, a shorter one if it ends with `=` or holds code, and so are the parts of a login token (JWT) between
its dots. The readers then examine the text inside, also if it is in UTF-16, as PowerShell takes its programs. If the decoded bytes are not text, the value is examined as it was sent. A single word in Base64 inside a longer value, as in
`<svg onload=YWxlcnQoMSk+`, is decoded only if code comes out of it. Four or more letters in a row that are written as numbers, such as
`\u0065\u0076\u0061\u006c`, are also examined as the letters that a program in Java or JavaScript reads there. The same holds for `\u{3c}` and for signs
in UTF-7, such as `+ADw-script+AD4-`. If most brackets and quotes stand between blanks, as in `window [ 'al' + 'ert' ] ( 1 )`, the model also reads the
text without these blanks.

Some Cyrillic and Greek letters look like English ones. If a text consists of English letters and such look-alikes, as `ѕelect` does with its Cyrillic
`ѕ`, the readers examine it the way it looks. Invisible characters inside a word do not hide it either. Ordinary texts in Russian, Greek or any
other language are read as they are.

Programs send files as Base64 within JSON and XML, such as a script for a repository, a Secret of Kubernetes or something attached to a mail.
The engine lets these files pass: it does not examine a decoded text of several lines there. In a text of one line, it looks only for what
changes a database query from within and for a path that leads out of its folder. So it still protects the record IDs of GraphQL, which are
often Base64. A text of fewer than 48 bytes with a script for a page in it is not a file either, and the engine refuses it. In addresses, cookies, headers and forms, it examines every decoded text like any other value.

The source code of the readers and the rules is available under the license of jetgate. The model is a file with
[a license of its own](../licenses/firewall-model.txt): it is free on any number of servers, also in a business and with a jetgate that you
have changed, and you may test it and publish the results. It may not be used in other firewalls or to train them. The texts that the
model was trained with are not public.

| Rule | What was found | Tag |
| --- | --- | --- |
| 202020, 202021 | A path that leads out of its folder, a file of the system | `attack-lfi` |
| 202022, 202023 | A command for Unix, for Windows | `attack-rce` |
| 202024, 202025 | SQL, a condition for MongoDB and similar databases | `attack-sqli` |
| 202026 | A script in a page | `attack-xss` |
| 202027 | PHP | `attack-injection-php` |
| 202028 | Code for a template | `attack-ssti` |
| 202029 | An address inside your network | `attack-ssrf`, `attack-rfi` |
| 202030 | A class or a serialized object, for example of Java | `attack-injection-java`, `attack-injection-generic` |
| 202031 | LDAP, XPath | `attack-injection-generic` |
| 202032 | A line for the head of a request or a response | `attack-protocol`, `attack-generic` |
| 202033 | The model is certain, and no reader has a name for it | `attack-generic` |

[Exceptions](#custom-rules-and-exceptions) use these numbers or tags. Further rules check methods, forms, file names and the other points
of the next section.

The model does not learn on your server, and no data of your visitors leave it. Every installation has the same model, and it
[renews itself](#self-updating-protection).

**Limit of work:** the engine spends a limited number of steps on each value and on each request, so that a request made for this purpose
cannot keep a processor busy. A value that reaches the limit counts as an attack. If all values of a request together reach it, the request
receives status 403, and the log says that too much of it resembles an attack. If an address has to accept such requests, write
`rules off` into the block of its path.

## What is checked

The points in this section apply to the engine and to `rules owasp`, unless one of them is named.

The address, the header fields and the body of every request. In a body, the rules look into the values of a form, the fields of an upload,
and the values of a JSON or XML document.

- **Methods:** every registered method passes, for example `PUT`, `PATCH`, `DELETE`, `QUERY` and those of WebDAV and calendars. `TRACE`,
  `TRACK`, `CONNECT` and `DEBUG` are refused. A rule file can leave less for a site that only shows pages:
  `SecRule REQUEST_METHOD "!@within GET HEAD POST" "id:1,phase:1,deny,status:403"`.
- **Types of content:** a body of any type passes. If it could be read as JSON, XML or a form, the rules read it that way, whatever its
  `Content-Type` says. This includes XML in UTF-16. The engine refuses XML in UTF-32 or in EBCDIC, the letters of mainframes, also under the type
  of a simple form. If a JSON document that no `Content-Type` announces contains a mistake, the rest of it, beginning with the name or
  value that has the mistake, is one value with the name `json`. Any other text, such as CSV or YAML, is one value with the name
  `request_body`. A `PUT` or `PATCH` to the name of a file, such as `/files/build.sh`, stores a file and passes.
- **Binary bodies:** a body with many bytes that no text has, such as a picture or a binary message, is a file. The rules do not search it,
  with one exception: some applications read any body as a form, so parts such as `&name=value` are checked if somebody could have written
  the value. A few such bytes in a text do not make it a file.
- **Programs for the server:** a `PUT` that would store a program where the server runs it, such as `/shell.jsp`, receives status 403. So does
  an object of Java or .NET in a body, which runs when an application opens it. The engine also refuses an upload if the name of the file is that
  of a program, such as `shell.php`, is `web.config`, or leads out of its folder, such as `../../a.txt`. A tag, a command or a template in the name
  of an uploaded file, such as `$(id).jpg`, is refused.
- **Uploaded files:** the engine reads the first 16 KB of each one. It refuses a drawing (SVG) with a script, a picture with PHP code, PHP code
  behind a name such as `shell.php.jpg`, a ZIP archive whose first file leads out of its folder, and a DjVu picture with a command. It also
  refuses an XML document that loads `/etc/passwd` or an address through an entity, a style sheet (XSLT) that calls Java, and an SQL dump that
  reads files or starts programs. All other files pass, also HTML pages. Do not store uploads in a folder where the server runs programs.
- **Steps in an address:** the engine refuses `/a/../b`, `/a/..;/b`, `/a/..%2Fb`, `/a/%2e%2e/b` and `/images../b`. Ordinary links do not contain
  them. It also refuses the folders `WEB-INF` and `META-INF` of an application in Java, for example `/shop/WEB-INF/web.xml`. Deeper in an address,
  for example `/shop/app/src/branch/main/META-INF/MANIFEST.MF` in Gitea, these folders pass. If a program of yours sends such addresses on purpose,
  write `SecRuleRemoveById 202045` into a [rule file](#custom-rules-and-exceptions).
- **Addresses in a value:** the engine refuses an address that leads to a service of your server or your network, such as `http://127.0.0.1:6379/`,
  `http://redis:6379` and `http://169.254.169.254/latest/meta-data/`. It also refuses one that hides where it leads, such as
  `https://www.shop.example@example.net/`, which opens `example.net`. `http://localhost/` alone passes, because programs on the computer of a
  visitor use it for a login. An address of a private network, such as `http://192.168.1.1/login`, is refused in a cookie and behind the `?` of a
  request. It passes in a form and in JSON, where you tell a site about other servers of your network, and on sites with a private name or number,
  such as `nas.local` or `10.0.0.5`. If visitors of a public site may send such addresses behind the `?`, write `SecRuleRemoveById 202073` into a
  [rule file](#custom-rules-and-exceptions).
- **Logins:** the engine reads the user name of `Authorization: Basic` like a field of a form.
- **Pages for administrators:** with the engine, `/actuator/env`, `/actuator/heapdump` and `/debug/pprof/heap` receive status 403, and so do the
  pages beside them that show the settings or the memory of an application. `/actuator/health` and `/actuator/prometheus` pass. If you open the
  others from outside, protect them with a [login](access.md) and write `SecRuleRemoveById 202014` into a
  [rule file](#custom-rules-and-exceptions).
- **Files left behind:** addresses under which people look for dumps, databases, logs, settings and keys receive status 403, for example
  `/backup/shop.sql`, `/storage/logs/app.log`, `/nginx.conf` and `/ssl/server.key`. Downloads such as `/install.sh`, and the files of a
  repository such as `/raw/main/db/schema.sql`, pass.
- **Unreadable bodies:** the engine reads a body that is not what its `Content-Type` says, such as a broken JSON document, as a text and
  checks this text. With `rules owasp`, such a body receives status 400.
- **A type that is sent twice:** some pages set `Content-Type` twice, and browsers join both, as in `application/json, application/json`. The engine
  accepts that for JSON, plain text and plain forms, and reads the body in every one of these ways. A list with any other type receives status
  400. An empty `Content-Type` counts as none.
- **Nested JSON:** a document with more than 512 levels of objects and arrays receives status 400, because reading it can exhaust an application.
  `SecRequestBodyJsonDepthLimit 1000` in a [rule file](#custom-rules-and-exceptions) raises the limit.
- **Ambiguous forms:** applications read some forms with uploads in different ways, for example one with two names for the same field. Such a
  form receives status 400. Browsers and common libraries do not send any.
- **gRPC calls:** the address and the header fields are inspected. The [messages](applications.md#grpc) are binary and are not. A form or a
  JSON document for a gRPC application is inspected as for any other application.
- **GraphQL:** a query in the field `query` is recognized by its form. The rules that mistake its brackets and dollar signs for commands or
  code are not applied to it. All other rules check it, and every rule checks its variables.
- **User submissions:** people can mention a system file in a sentence. The firewall accepts HTML from editors and email when its
  tags and attributes cannot run code, and a drawing (SVG) with styles and animations. It rejects scripts, also in an XML document or a page that
  is the whole body of a request. With the engine, an embedded video passes, and a form that sends a password to another server does not.
- **Numbers and names:** with the engine, `2 or 3 people`, `Portland, OR 97201` and `Sam Curl & Tom Cat` pass, although they contain words of SQL and
  the names of programs. `1 or 1` is refused.
- **Comments about programs:** with the engine, a comment may mention everyday commands between backquotes, such as `` `npm install` `` or
  `` `git push origin main` ``. A command that installs a named package or reads a file is refused there. If your users write about all kinds of
  commands, use [`profile markdown`](#interfaces-and-kinds-of-text).
- **XML:** the engine reads documents of version 1.0 and 1.1, the OWASP rules only those of version 1.0. It examines the text of each element by itself,
  under a name such as `xml.order.note`, which the log shows and an [exception](#custom-rules-and-exceptions) can use. In SOAP, a job of Jenkins or any other
  document that no browser shows as a page, an element may be called `script`.
- **Language models:** people ask them about code, commands and SQL. The texts of a call to `/v1/chat/completions`, `/v1/completions`,
  `/v1/embeddings` and the interfaces of Azure, Gemini, Vertex AI and Bedrock are therefore not taken for attacks. Neither are the arguments of
  a tool that is called over MCP at `/mcp` or `/messages`. Everything else in such a call is checked. Other addresses, such as `/api/chat`,
  belong to many applications, and a site says with [`profile llm`](#interfaces-and-kinds-of-text) that a model answers there.
- **Reports of errors:** they quote code, SQL and addresses. The content of a report is not taken for an attack at the addresses of Sentry and
  GlitchTip, `/api/6/envelope/` and `/api/6/store/`, nor in the reports that browsers send about a content security policy
  (`application/csp-report` and `application/reports+json`). If your pages send their reports to an address of your own (`tunnel` in the settings
  of Sentry), write `rules off` into the block of this address.
- **State of Terraform and OpenTofu:** it contains the programs that a new machine runs first. The attributes in it are accepted at an address that
  names Terraform, OpenTofu or a state, such as `/terraform/state/shop`.
- **Queries of databases:** the interfaces of Loki and VictoriaLogs, `/api/v1/query_range` of Prometheus, OData, Strapi and PostgREST have signs
  in their addresses that look like an attack. The rules know where these signs belong and check the rest. An operator of MongoDB in the field
  of a password or a token, as in `filter[password][$ne]`, is refused.
- **Address behind a program:** in `/search.php/v1/completions`, the program `search.php` receives the request. So the previous three points do not
  apply behind a name such as `.php`, `.cgi` or `.jsp`.
- **Long bodies:** up to 8 MB and 100,000 values are checked, without uploaded files. A longer form, JSON or XML document, and a
  longer body of any other type that the rules can read, receives status 413, because its rest would reach the application without a check.
- **Files within a document:** of a picture or another file that is written as Base64 within JSON, the rules read the beginning. It does not
  count towards the 8 MB.
- **Compressed bodies:** a body in gzip, deflate, Brotli or Zstandard is unpacked for the check, up to 32 MB. The application receives it
  exactly as it was sent. Many applications ignore `Content-Encoding` and read the compressed bytes themselves, so jetgate checks these bytes as
  well. A compressed form (`application/x-www-form-urlencoded` or `multipart/…`) receives status 415. Send forms uncompressed, as browsers do.
  A body that is damaged or that jetgate cannot unpack completely receives status 400, because an application could find more in it. Bytes that
  are only called gzip and that no program can unpack, such as encrypted ones, are checked as they are and pass. Compressed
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
- **Short of memory:** if the messages that wait for the rules need too much memory, the connection ends with the code 1013 and the text
  `try again later`.
- **Custom rules:** a message is the body of the request that opened the connection. The values of a JSON document are in `ARGS` under their
  names, for example `ARGS:json.text`, and a plain text is `ARGS:message`.
- **Counters:** a rule for messages can read the counters of a [collection](#counting-across-requests), such as `IP:LOGINS`. A `setvar` on
  such a counter applies to that message alone and is not stored. Only the request that opens the connection is counted.
- **Detection mode:** with `rules watch`, every message passes, and the log shows which ones would have been refused.
- **Long messages and rules that take long:** a message above 64 KB is checked on a separate thread, and so is every message if one of the
  [custom rules can take long](#custom-rule-limits). Other visitors do not wait for it. The message waits for its check, and the next ones
  of this connection wait behind it. If there is no free thread within 30 seconds, the connection ends with the code 1013.
- **Cost:** the check of a chat message takes about 0.01 ms of one processor core. If many arrive together, the firewall
  reads the request that opened the connection once for all of them, and after a millisecond other visitors have their turn.

Messages from the application to the client are not checked. The only extension of WebSocket that the rules can read is its compression,
`permessage-deflate`. If the application and the client agree on another one, the client receives status 502.

## Rule set and paranoia level

This section applies to `rules owasp`. The engine of jetgate has no paranoia levels.

- **Version:** the complete Core Rule Set 4.32.0, with the rules of all four paranoia levels, is a part of the program. [Newer versions](#self-updating-protection) are installed automatically.
- **Paranoia level:** the rule set runs at its default level, 1. The levels range from 1 to 4, and each level adds stricter rules. All of them
  are included, and a line switches them on.
- **Anomaly threshold:** the default of 5 applies. A request whose anomaly score reaches this value receives status 403.

To raise the paranoia level, create a rule file such as `/etc/jetgate/own.conf`. This example sets level 2:

```modsecurity
SecRuleUpdateActionById 901120 "setvar:'tx.blocking_paranoia_level=2'"
```

Add the file to a site or a path with `rules owasp /etc/jetgate/own.conf`. Rule 901120 of the Core Rule Set sets the default level, and this
line changes its value. A `SecAction` in the same file is not sufficient: the file is read after the Core Rule Set, so its actions run after
the rules that evaluate the request headers.

A higher level also refuses more legitimate requests. Test the application at the new level before you use it in production.

## Self-Updating Protection

jetgate renews its firewall by itself: the rules and the model of its engine, and the OWASP Core Rule Set. It asks only for what a site uses,
and it tests new rules before they can affect a request. No manual intervention, server upgrade or restart is necessary.

| Step | Engine of jetgate | OWASP Core Rule Set |
| --- | --- | --- |
| Query | Every 15 minutes at `jetgate.io`, for the first time at most 15 minutes after the start | Once a day at `github.com`, for the first time 1 to 24 hours after the start |
| Signature | Two signatures of the jetgate project, Ed25519 and ML-DSA-87. Both have to be valid, so a [quantum computer](certificates.md#quantum-safe-encryption) cannot forge them either. | A valid signature of the OWASP project |
| Distribution | Each server chooses one of ten groups at random when it starts. The groups receive a new version one after the other. | All servers can receive a new version on the same day |
| Limits | The release comes from the jetgate project itself and brings its own settings. | Fetched rules can only check requests. jetgate refuses a release whose rules start a program, open a file outside of the release or change a setting such as `SecRuleEngine`. |
| Test | The new rules must refuse 58 known attacks, accept 71 harmless requests, and use at most 1.5 times as much CPU time as the current rules. A version that fails is not tried again. One that was only too slow is tested again at the next query. The log gives the reason. | The same |
| Trial | For at least one day and at most one week, a request is refused only if both the new and the current rules refuse it. The log marks every difference with "on trial". | The same |
| Activation | The new rules decide alone. Connections, cache and limits are retained. The log says how many requests they alone would have refused. | The same |

If attackers already use a hole that a new version of the engine closes, the version is marked as urgent. Its trial ends as soon as 10 minutes
pass without a difference, and after an hour at the latest. If an earlier version is still on trial, the urgent one takes its place at once.
Other new versions wait until the trial is over.

A version that needs other settings or a newer program is never installed automatically. For the engine, it is part of a new version of
jetgate.

The queries contain nothing about your sites or their clients. The query to `jetgate.io` names the group, and like any other request, both
show the address of the server. No request that the firewall has checked is sent anywhere.

These commands show and control the updates:

```sh
jetgate rules         # shows the versions in use, those on trial and the last query
jetgate rules now     # looks for a new version immediately
jetgate rules back    # returns to the previous version, or ends a trial. The version that it leaves is not fetched again
jetgate rules off     # ends the queries, "jetgate rules on" resumes them
```

If your sites use both the engine and the OWASP rules, a command applies to both.

- `jetgate rules now` also works during the wait after the start. It reports the result within a minute, or `jetgate rules` shows it later.
- `jetgate rules off` remains in force after a restart.
- `jetgate rules --json` prints the state for scripts and monitoring: the version in use, its source, a trial with its end and its
  differences, refused versions, and the last query.
- An update of jetgate brings its own rules. If they are as new as a version that you left with `jetgate rules back`, or newer, they are used.
- If jetgate cannot read the stored state of the rules, it uses the rules that it was installed with, and the log names the file to remove.

`jetgate rules back` waits for the workers to confirm the change. If a required file is missing, the command reports
the error and the server keeps its active rules. Restore the file, run `jetgate reload` and check the version with
`jetgate rules`.

The configuration can also end the queries. The line belongs above the sites:

```jetgate
rules update off

example.com {
  app 127.0.0.1:3000
}
```

A server that cannot reach `jetgate.io` or `github.com` keeps its rules and reports this in the log once a week. The [metric](metrics.md)
`jetgate_rules_trouble` is 1 in this case. New versions are stored in `/var/lib/jetgate/engine` and `/var/lib/jetgate/rules`.

## Custom rules and exceptions

Rule files are written in SecRule, the language of the Core Rule Set. [The language of rule files](rules.md) lists everything that a file can
contain: variables, operators, transformations, actions and directives. This example lets the form field `comment` contain SQL, lets the field
`body` contain anything that a tag names, and removes one rule completely:

```modsecurity
SecRuleUpdateTargetById 202024 "!ARGS:comment"
SecRuleUpdateTargetByTag "attack-xss" "!ARGS:body"
SecRuleRemoveById 202011
```

An error in a rule file prevents the start of the server, and the message names the line.

The engine and the OWASP rules have different numbers. An exception for the OWASP rule 942100 has no effect on the engine, and the reverse
applies as well. `jetgate check` lists such exceptions. Exceptions by tag, such as `attack-sqli`, work with both.

In version 1.0, `rules on` was the OWASP Core Rule Set, and [`rules owasp` keeps it](compatibility.md#from-version-1-to-version-2). If a rule file of a site has lines that only the OWASP rules know, these rules stay in
use after an update, and `jetgate check` says so. Examples are a paranoia level, a threshold, another setting such as
`tx.max_num_args`, and an exception by a tag or a message that the engine does not have. To use the engine, take these lines out.

After a refusal by mistake, [`jetgate allow`](help.md#the-firewall-was-wrong) with the reference number of the visitor writes the exception
for you, and no rule file is necessary.

### Application profiles

People who work with an application send what looks like an attack: a workflow with JavaScript, a dashboard with SQL, an issue with a line of
shell. A profile tells the firewall where the users of an application do that. Write the line into the site, or into the block of a path:

```jetgate
profile immich
```

The firewall still checks everything else on this site, and other sites keep all their rules. Profiles work with the engine and with
`rules owasp`. Your own rules and the exceptions of `jetgate allow` apply in addition. Several applications need one line each. The lines of a path replace those of its site, and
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

A collection has room for 64 variables, with names of up to 256 bytes and values of up to 4 KB. A longer value is cut off. Without room for
another variable, the change counts for the current request only.

Build the key of a collection that protects something only from values that the client cannot choose, such as `%{REMOTE_ADDR}`. With
`%{REQUEST_HEADERS.User-Agent}` in the key, each new name starts a new count.

Without rules, [`limit`](access.md#rate-limits) restricts the number of requests or of failed logins.

## Log

Each finding is one line on standard error, and under systemd the journal keeps it:

```text
firewall: client 203.0.113.9 refused at example.com GET /index.html: [file "built-in/engine.conf"] [line "194"] [id "202024"] [msg "A command for a database."] [data "ARGS:id: 1' or 1=1-- "] [severity "CRITICAL"] [tag "attack-sqli"]
```

The field `data` shows where the attack was and which part of the value is the attack, here in the parameter `id`.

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
  that contains the name of a secret or is longer than 1 MiB is left out.
- Only the owner of the file and its group can read it. After a rotation, `jetgate reopen` continues in a new file with the same permissions.

Rule files can set `SecAuditLog`, `SecAuditEngine`, `SecAuditLogParts`, `SecAuditLogFormat` and `SecAuditLogRelevantStatus`.
In the native format, `SecAuditLogPrefix` adds a label to section markers, headers, bodies and messages.
The label can contain up to 128 bytes without control characters. JSON records do not use the label.
With `SecAuditLogType Concurrent`, each record is written to a file of its own below
`SecAuditLogStorageDir`. The user that runs the workers must be allowed to write to this folder, and `jetgate check` reports if this is not
the case. A `rules log` line takes precedence over `SecAuditLog`. The files are sorted by local time, for example
`20261228/20261228-1350/20261228-135001-ID`.

If a record cannot be written, the error log says so with the reason, at most once a minute.

## Performance

The firewall reduces the cost of each request as follows:

- **One reading:** the model of the engine reads a value once for all kinds of attacks. Only a value in doubt reaches the readers, and each
  reader starts only if the value contains a character that its language needs.
- **Evaluation at startup:** rules that always have the same result run once, at the start. Most settings of the Core Rule Set are such
  rules. Of its 679 rules, 395 are completed before the first request.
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
- **Processing time.** The built-in rules use the linear expression engine, and the readers of the engine have a limit of work. Run
  `cargo run --release -p firewall --example hostile crates/firewall/crs/engine.conf` to compare inspection times at 32 and 128 KiB for more
  than 200 texts that are made to take long. It shows the 45 slowest. With `jetgate.conf` in its place, the OWASP rules are measured.
- **Engine.** Its readers have [tests of their own](../crates/firewall/src/judge) with attacks and with harmless texts for each language, and
  [whole requests](../crates/firewall/tests/engine.rs). `cargo run --profile quick -p firewall --example readers
  crates/firewall/crs/engine.model` searches with random texts for one that takes too long or stops the program.

## Limitations

- **Unknown attacks:** no firewall finds every attack. Keep your applications up to date, and use the firewall as an additional layer.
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
| Lua | `SecRuleScript`, `exec` and Lua inspection use fresh interpreters with 4 MiB of Lua memory and an instruction limit of 50,000 per call. Each request permits 32 calls. Scripts can read variables, set collection values and read the supplied upload. String searches are literal. System commands, arbitrary files, network access and script debug output are disabled. A script can change up to 256 variables and transform texts of up to 1 MiB. If a script fails or reaches a limit, the request receives status 500, and the log names the rule. With `rules watch` it passes. |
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
