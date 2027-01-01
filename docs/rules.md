# The language of rule files

This page lists everything that a rule file of your own can contain. The language is SecRule, in which ModSecurity and the Core Rule Set are
written. For the rules that jetgate brings along, for exceptions and for profiles, see [Firewall](firewall.md).

```jetgate
example.com {
    rules own.conf             # only the rules of this file
}
shop.example.com {
    rules on own.conf          # the rules of jetgate, then those of this file
}
```

Anything that is not on this page stops the check of the configuration: the message names the file, the line and the word. So a rule is never
skipped without a word. `jetgate check` shows such errors, and it also lists the lines that are accepted but have no effect.

Letter case does not matter in the names of directives, variables, operators, transformations and actions.

## A first rule file

```modsecurity
SecRuleEngine On

# Nobody outside the office opens the reports.
SecRule REQUEST_FILENAME "@beginsWith /reports/" "id:1001,phase:1,deny,status:403,msg:'Reports',chain"
  SecRule REMOTE_ADDR "!@ipMatch 192.0.2.0/24"

# The field `quantity` is a number.
SecRule ARGS:quantity "!@rx ^[0-9]{1,4}$" "id:1002,phase:2,deny,status:400,msg:'Quantity is not a number',logdata:'%{MATCHED_VAR}'"
```

A file used with `rules own.conf` needs the line `SecRuleEngine On`. Without it, its rules do not run.

- A rule has the form `SecRule VARIABLES "OPERATOR" "ACTIONS"`. A `\` at the end of a line continues it on the next one, and `#` begins a
  comment.
- `!` before the operator reverses it. An operator without `@` is a regular expression.
- Every `SecRule` needs an `id` of its own. Without `phase`, a rule runs in phase 2.
- `Include FILE` reads another file. `*` in its name stands for several files. Files can include each other up to 16 levels deep.

| Phase | Runs when | Can see |
| --- | --- | --- |
| 1 | the head of the request is here | address, headers, cookies, parameters of the query string |
| 2, `request` | the body of the request is here | also form fields, JSON, XML and uploaded files |
| 3 | the application has sent the head of its response | also the status and the headers of the response |
| 4, `response` | the body of the response is here | also the body of the response |
| 5, `logging` | the response has been sent | everything. This phase refuses nothing. |

Phase 4 needs `SecResponseBodyAccess On` in a file of your own. See [Responses](firewall.md#responses).

## Variables

`ARGS:name` is one parameter, `ARGS:/^user_/` is every parameter whose name matches the expression, `&ARGS` is their number, and `!ARGS:name`
leaves one out. Several variables are joined with `|`, for example `ARGS|REQUEST_COOKIES|!ARGS:comment`.

| Group | Variables |
| --- | --- |
| Parameters | `ARGS`, `ARGS_NAMES`, `ARGS_GET`, `ARGS_GET_NAMES`, `ARGS_POST`, `ARGS_POST_NAMES`, `ARGS_COMBINED_SIZE`, `QUERY_STRING`, `PATH_INFO` |
| Request | `REQUEST_METHOD`, `REQUEST_PROTOCOL`, `REQUEST_LINE`, `REQUEST_URI`, `REQUEST_URI_RAW`, `REQUEST_FILENAME`, `REQUEST_BASENAME`, `FULL_REQUEST`, `FULL_REQUEST_LENGTH` |
| Headers and cookies | `REQUEST_HEADERS`, `REQUEST_HEADERS_NAMES`, `REQUEST_COOKIES`, `REQUEST_COOKIES_NAMES` |
| Body of the request | `REQUEST_BODY`, `REQUEST_BODY_LENGTH`, `REQBODY_PROCESSOR`, `REQBODY_ERROR`, `REQBODY_ERROR_MSG`, `REQBODY_PROCESSOR_ERROR`, `REQBODY_PROCESSOR_ERROR_MSG`, `INBOUND_DATA_ERROR`, `URLENCODED_ERROR` |
| XML | `XML`, `XML:/*` for all texts, `XML://@*` for all attributes, and paths such as `XML:/order/item` |
| Uploaded files | `FILES`, `FILES_NAMES`, `FILES_SIZES`, `FILES_COMBINED_SIZE`, `FILES_TMPNAMES`, `FILES_TMP_CONTENT` |
| Structure of a form with files | `MULTIPART_NAME`, `MULTIPART_FILENAME`, `MULTIPART_FILENAME_CHARSET`, `MULTIPART_FILENAME_LANGUAGE`, `MULTIPART_PART_HEADERS` |
| Errors in a form with files | `MULTIPART_STRICT_ERROR`, `MULTIPART_UNMATCHED_BOUNDARY`, `MULTIPART_BOUNDARY_QUOTED`, `MULTIPART_BOUNDARY_WHITESPACE`, `MULTIPART_DATA_BEFORE`, `MULTIPART_DATA_AFTER`, `MULTIPART_DUPLICATE_PART_HEADER`, `MULTIPART_HEADER_FOLDING`, `MULTIPART_INVALID_HEADER_FOLDING`, `MULTIPART_INVALID_PART`, `MULTIPART_INVALID_QUOTING`, `MULTIPART_MISSING_SEMICOLON`, `MULTIPART_LF_LINE`, `MULTIPART_CRLF_LF_LINES`, `MULTIPART_FILE_LIMIT_EXCEEDED` |
| Visitor and server | `REMOTE_ADDR`, `REMOTE_HOST`, `REMOTE_PORT`, `REMOTE_USER`, `AUTH_TYPE`, `SERVER_NAME`, `SERVER_ADDR`, `SERVER_PORT`, `UNIQUE_ID`, `WEBAPPID`, `MODSEC_BUILD` |
| Location | `GEO`, filled by `@geoLookup`: `GEO:COUNTRY_CODE`, `COUNTRY_CODE3`, `COUNTRY_NAME`, `COUNTRY_CONTINENT`, `REGION`, `CITY`, `POSTAL_CODE`, `LATITUDE`, `LONGITUDE` |
| Response | `RESPONSE_STATUS`, `RESPONSE_PROTOCOL`, `RESPONSE_HEADERS`, `RESPONSE_HEADERS_NAMES`, `RESPONSE_CONTENT_TYPE`, `RESPONSE_CONTENT_LENGTH`, `RESPONSE_BODY`, `OUTBOUND_DATA_ERROR` |
| What has matched | `MATCHED_VAR`, `MATCHED_VAR_NAME`, `MATCHED_VARS`, `MATCHED_VARS_NAMES`, `HIGHEST_SEVERITY`, `RULE` with `id`, `ver`, `rev`, `severity`, `msg` or `logdata` |
| Values of your own | `TX` and `ENV` for one request; `IP`, `GLOBAL`, `SESSION`, `USER` and `RESOURCE` [across requests](firewall.md#counting-across-requests), with the keys `SESSIONID` and `USERID` |
| Time | `TIME`, `TIME_EPOCH`, `TIME_YEAR`, `TIME_MON`, `TIME_DAY`, `TIME_WDAY`, `TIME_HOUR`, `TIME_MIN`, `TIME_SEC`, and `DURATION`, the time since the start of the request |
| Errors of an expression | `MSC_PCRE_ERROR`, `MSC_PCRE_LIMITS_EXCEEDED` |

In the texts of actions and in the parameters of most operators, `%{NAME}` stands for a value, for example `%{REMOTE_ADDR}` or `%{TX.score}`.

## Operators

| Group | Operators |
| --- | --- |
| Regular expressions | `@rx`; `@rxGlobal` keeps the groups of every match |
| Texts | `@streq` (equal), `@contains`, `@containsWord`, `@strmatch` (the same as `@contains`), `@beginsWith`, `@endsWith`, `@within` (the value is a part of the parameter) |
| Lists of texts | `@pm` with the texts on the line, `@pmFromFile` or `@pmf` with one text on each line of a file |
| Numbers | `@eq`, `@ge`, `@gt`, `@le`, `@lt` |
| Addresses | `@ipMatch` with addresses and networks, `@ipMatchFromFile` or `@ipMatchF` with a file, `@geoLookup` with the database of `SecGeoLookupDb` |
| Attacks | `@detectSQLi`, `@detectXSS`, and two of jetgate: `@detectTraversal` for paths that lead out of their folder, `@detectAttack` for the kinds of the engine |
| Form of a value | `@validateByteRange`, `@validateUrlEncoding`, `@validateUtf8Encoding` |
| Numbers of people and cards | `@verifyCC` (card), `@verifyCPF` (Brazil), `@verifySSN` (USA), `@verifySVNR` (Austria). The digits at the end have to be right. |
| XML | `@validateDTD`, `@validateSchema` with a local file |
| Files | `@inspectFile` with a Lua script or a program, `@fuzzyHash FILE SCORE` for files that resemble a known one |
| Always, never | `@unconditionalMatch`, `@noMatch` |

`@detectAttack` takes the file of a model and one of these words: `file`, `command`, `windows`, `sql`, `condition`, `page`, `php`, `template`,
`address`, `object`, `question`, `header`, `unknown`.

Files are looked up beside the rule file. `^` and `$` match the start and the end of the whole value. The limits for expressions, scripts and
programs are in [Custom rule limits](firewall.md#custom-rule-limits).

## Transformations

A transformation changes a value before the operator sees it. They run in the order in which they are written: `t:none,t:urlDecodeUni,t:lowercase`.
`t:none` removes those of `SecDefaultAction`.

| Group | Transformations |
| --- | --- |
| Encodings of addresses and pages | `urlDecode`, `urlDecodeUni`, `urlEncode`, `htmlEntityDecode`, `jsDecode`, `cssDecode`, `escapeSeqDecode`, `utf8toUnicode` |
| Base64 and hexadecimal | `base64Decode`, `base64DecodeExt` (skips invalid characters), `base64Encode`, `hexDecode`, `hexEncode`, `sqlHexDecode` |
| Paths and commands | `normalizePath`, `normalizePathWin`, `cmdLine`, `phpArgsNames` (names of parameters as PHP reads them) |
| Comments | `removeComments`, `removeCommentsChar`, `replaceComments` |
| Spaces and zero bytes | `compressWhitespace`, `removeWhitespace`, `trim`, `trimLeft`, `trimRight`, `removeNulls`, `replaceNulls` |
| Letters | `lowercase`, `uppercase` |
| Sums and lengths | `md5`, `sha1`, `length` |
| Parity | `parityEven7bit`, `parityOdd7bit`, `parityZero7bit` |

`normalisePath`, `normalisePathWin` and `cmd_line` are accepted as other spellings. With the action `multiMatch`, the operator looks at the
value after every transformation and not only after the last one.

## Actions

| Action | Effect |
| --- | --- |
| `id:1001` | The number of the rule. Exceptions and the log refer to it. |
| `phase:2` | When the rule runs. |
| `deny`, `status:404` | Refuses the request with this status. Without `status`, it is 403. |
| `drop` | Closes the connection without a response. |
| `redirect:/page` | Sends the visitor to another address, with the status 302 or the one that `status` names. |
| `pass` | Continues with the next rule. Useful for rules that only log or count. |
| `block` | Does what `SecDefaultAction` says for this phase. |
| `allow`, `allow:phase`, `allow:request` | Skips the remaining rules of all phases but the fifth, of this phase, or of the request. |
| `chain` | The next `SecRule` has to match as well. |
| `skip:2`, `skipAfter:NAME` | Skips so many rules, or continues behind `SecMarker NAME`. |
| `msg:'…'`, `logdata:'…'`, `tag:'…'`, `severity:CRITICAL`, `ver:'…'`, `rev:'…'` | What the log says about a match. Severities are `EMERGENCY`, `ALERT`, `CRITICAL`, `ERROR`, `WARNING`, `NOTICE`, `INFO` and `DEBUG`, or 0 to 7. |
| `log`, `nolog`, `auditlog`, `noauditlog` | Whether a match appears in the log and in the audit log. |
| `capture` | Keeps the groups of an expression as `TX:0` to `TX:9`. |
| `setvar:tx.score=+5` | Sets a value, adds to it with `+`, subtracts with `-`, or removes it with `setvar:!tx.score`. |
| `setenv:NAME=value` | A value for `ENV`, which scripts and later rules of the same request can read. |
| `initcol`, `setsid`, `setuid`, `setrsc`, `expirevar`, `deprecatevar` | [Counting across requests](firewall.md#counting-across-requests). |
| `exec:script.lua` | Runs a Lua script when the rule matches. |
| `ctl:…` | Changes a setting for this request, see below. |
| `xmlns:a='urn:example'` | Names a namespace for the paths of `XML`. |
| `sanitiseArg:name`, `sanitiseRequestHeader:name`, `sanitiseResponseHeader:name` | Hides this value in every record, also if the rule does not match. |

`maturity` and `accuracy` are read and have no effect. The same applies to `sanitiseMatched` and `sanitiseMatchedBytes`, and `jetgate check`
says so. All actions beginning with `sanitise` can be written with `z`.

`ctl` knows these settings:

| Setting | Effect |
| --- | --- |
| `ctl:ruleEngine=Off` | Turns the rules off for this request. `DetectionOnly` only logs. |
| `ctl:ruleRemoveById=942100-942190`, `ruleRemoveByTag`, `ruleRemoveByMsg` | Leaves out rules. |
| `ctl:ruleRemoveTargetById=942100;ARGS:comment`, `ruleRemoveTargetByTag`, `ruleRemoveTargetByMsg` | Hides a variable from these rules. With `MATCHED_VAR` in place of the variable, only the value that has just matched is hidden. |
| `ctl:requestBodyProcessor=JSON` | Reads the body as `URLENCODED`, `MULTIPART`, `JSON` or `XML`. |
| `ctl:requestBodyAccess=Off`, `ctl:responseBodyAccess=On` | Whether the body is read. |
| `ctl:forceRequestBodyVariable=On` | Fills `REQUEST_BODY` for every type of body. |
| `ctl:parseXmlIntoArgs=On` | As `SecParseXmlIntoArgs`. |
| `ctl:auditEngine=On`, `ctl:auditLogParts=+E` | As `SecAuditEngine` and `SecAuditLogParts`. |

## Directives

The defaults are those of a rule file of your own.

| Directive | Default | Effect |
| --- | --- | --- |
| `SecRuleEngine` | `Off` | `On` refuses, `DetectionOnly` only logs |
| `SecRule`, `SecAction` | | A rule, and a rule without a condition |
| `SecRuleScript FILE "ACTIONS"` | | A rule written in Lua |
| `SecMarker` | | A place for `skipAfter` |
| `SecDefaultAction` | | Actions for all later rules of a phase. Each phase can have one. |
| `SecRuleRemoveById`, `SecRuleRemoveByTag`, `SecRuleRemoveByMsg` | | Removes rules. Numbers can be ranges, tags and messages are regular expressions. |
| `SecRuleUpdateTargetById`, `SecRuleUpdateTargetByTag`, `SecRuleUpdateTargetByMsg` | | Adds variables to a rule or takes them out with `!`. A third value names the variables that are replaced. |
| `SecRuleUpdateActionById` | | Adds actions to a rule |
| `SecRequestBodyAccess` | `On` | Whether the body of a request is read |
| `SecRequestBodyLimit` | 134217728 | Largest body in bytes |
| `SecRequestBodyNoFilesLimit` | 1048576 | The same without uploaded files. In a file of your own, it also limits a WebSocket message. |
| `SecRequestBodyLimitAction` | `Reject` | `ProcessPartial` checks the beginning and lets the request pass |
| `SecRequestBodyJsonDepthLimit` | 512 | Levels of nesting in JSON |
| `SecArgumentsLimit` | 1000 | Number of parameters |
| `SecArgumentSeparator` | `&` | The character between two parameters |
| `SecParseXmlIntoArgs` | `Off` | Texts of an XML document count as parameters. `OnlyArgs` removes them from `XML`. |
| `SecReadBodyLoosely` | `Off` | Of jetgate: a body that is not what its type says is checked as one text and is no error |
| `SecResponseBodyAccess` | `Off` | Whether the body of a response is read |
| `SecResponseBodyLimit` | 524288 | How much of it is read, in bytes |
| `SecResponseBodyLimitAction` | `Reject` | `ProcessPartial` checks the beginning and sends the response |
| `SecResponseBodyMimeType`, `SecResponseBodyMimeTypesClear` | `text/plain text/html`, and with the line `rules responses on` also XML and JSON | The types that are read. `+json` stands for all types that end like that, and `null` for a response without a type. |
| `SecTmpSaveUploadedFiles` | `Off` | Saves uploaded files for the time of the check, for `FILES_TMPNAMES` |
| `SecUploadKeepFiles`, `SecUploadDir`, `SecUploadFileMode` | `Off`, the temporary folder, `0600` | Keeps uploaded files |
| `SecUploadFileLimit` | no limit | Number of uploaded files that are collected |
| `SecCollectionTimeout` | 3600 | Seconds until an unused collection is removed |
| `SecWebAppId` | | Separates the collections of this file from others |
| `SecGeoLookupDb` | | Database for `@geoLookup` |
| `SecUnicodeMapFile FILE PAGE` | | Code page for `urlDecodeUni` |
| `SecPcreMatchLimit`, `SecPcreMatchLimitRecursion` | 10000, 256 | Steps and levels of an expression with look-around or a backreference |
| `SecRemoteRules`, `SecRemoteRulesFailAction` | `Abort` | Rules from a local copy of an address, see [Custom rule limits](firewall.md#custom-rule-limits) |
| `SecAuditEngine` | `Off` | `On` or `RelevantOnly` writes the [audit log](firewall.md#audit-log) |
| `SecAuditLog`, `SecAuditLog2` | | The file, and a second one |
| `SecAuditLogType` | `Serial` | `Concurrent` or `Parallel` writes a file for each record into `SecAuditLogStorageDir` |
| `SecAuditLogFormat` | `Native` | `JSON` |
| `SecAuditLogParts` | `ABCFHZ` | The sections of a record. `+E` adds one, `-C` removes one. |
| `SecAuditLogRelevantStatus` | | Expression for the statuses that are recorded also without a match |
| `SecAuditLogPrefix` | | A label in the native format |
| `SecAuditLogFileMode`, `SecAuditLogDirMode` | `0640`, `0750` | Permissions of the files and folders |
| `SecComponentSignature` | | Name and version of a rule set for the audit log |
| `SecCookieFormat` | `0` | Only 0 is accepted |

These lines are accepted so that existing files can be used, and the server decides instead: `SecStatusEngine`, `SecTmpDir`, `SecDataDir`,
`SecRequestBodyInMemoryLimit`, `SecServerSignature`, `SecSensorId`, `SecDebugLog`, `SecDebugLogLevel`. `SecXmlExternalEntity On` is accepted as
well, but external entities stay disabled. `jetgate check` names each of these lines.

## Scripts in Lua

`SecRuleScript`, `exec` and `@inspectFile` run Lua 5.4. The script has a function `main`. If it returns a text that is not empty
or a number, the rule matches. With `nil`, `true` or `false` it does not.

```lua
function main()
    local name = m.getvar("ARGS.name", {"urlDecodeUni", "lowercase"})
    if name and #name > 40 then
        m.setvar("tx.long_name", "1")
        return "The name is too long"
    end
    return nil
end
```

| Function | Effect |
| --- | --- |
| `m.getvar(NAME, TRANSFORMATIONS)` | The first value of a variable. Up to 16 transformations are possible. |
| `m.getvars(NAME, TRANSFORMATIONS)` | All values, each with `name` and `value` |
| `m.setvar(NAME, VALUE)` | Sets a value in `tx`, `ip`, `global`, `resource`, `session` or `user` |
| `m.log(LEVEL, TEXT)` | Accepted, writes nothing |

With `@inspectFile`, `main` receives the value as its argument, and `io.open` can read the uploaded file that `FILES_TMPNAMES` names.
A script can have up to 64 KiB. Its other limits are in [Custom rule limits](firewall.md#custom-rule-limits).
