//! The audit log: who gets a record, what is in it, and that no request can break its form.
use firewall::{
    audit::{About, index, write},
    engine::{Firewall, Inspection, Purpose, Request, Verdict},
    program::load_text,
};
use serde_json::Value;
use std::path::Path;

type Headers<'a> = &'a [(&'a [u8], &'a [u8])];

fn load(rules: &str) -> Result<Firewall, String> {
    let program = load_text(&format!("SecRuleEngine On\n{rules}"), Path::new("x.conf"));
    program.map(Firewall::new).map_err(|e| e[0].to_string())
}

/// The record of a request, or nothing if the audit log does not get one.
fn record(f: &Firewall, t: &mut Inspection, target: &[u8], headers: Headers, body: &[u8], status: u16) -> Option<Vec<u8>> {
    let mut w = f.worker();
    let (method, protocol) = (&b"POST"[..], &b"HTTP/1.1"[..]);
    let (client, server) = ("[::ffff:192.0.2.7]:50000".parse().unwrap(), "127.0.0.1:443".parse().unwrap());
    let r = Request { method, target, protocol, headers, client, server, watch: false, purpose: Purpose::Page, is_counted: false };
    let verdicts = [f.request_head(&mut w, t, &r), f.request_body(&mut w, t, body)];
    let denied = verdicts.iter().find_map(|v| if let Verdict::Deny(s) = v { Some(*s) } else { None });
    let status = denied.unwrap_or(status);
    // The answer has the same lines, without those that only requests have.
    let is_of_requests = |name: &[u8]| [&b"Cookie"[..], b"Authorization", b"Referer"].contains(&name);
    let answer_headers: Vec<_> = headers.iter().copied().filter(|(name, _)| !is_of_requests(name)).collect();
    f.response_head(&mut w, t, protocol, status, &answer_headers);
    f.response_body(&mut w, t, Some(body));
    f.finish(&mut w, t);
    let (id, time) = ("a1B2", 1_798_465_800);
    let about = About { id, time, client, server, method, target, protocol, headers, status, answer_headers: &answer_headers };
    let mut out = Vec::new();
    t.is_for_audit(&f.program, status).then(|| write(&f.program, t, &about, &mut out)).map(|()| out)
}

fn text(f: &Firewall, t: &mut Inspection, target: &str, status: u16) -> Option<String> {
    record(f, t, target.as_bytes(), &[(b"Host", b"example.com:8080")], b"q=1", status).map(|r| String::from_utf8(r).unwrap())
}

const RULE: &str = "SecRule ARGS:q \"@streq bad\" \"id:1,phase:1,pass,msg:'Found'\"\n";

#[test]
fn a_record_is_for_findings_and_for_some_answers() {
    for (settings, finding, error, nothing) in [
        ("", false, false, false),
        ("SecAuditEngine Off\nSecAuditLogRelevantStatus ^5", false, false, false),
        ("SecAuditEngine On", true, true, true),
        ("SecAuditEngine RelevantOnly", true, false, false),
        ("SecAuditEngine RelevantOnly\nSecAuditLogRelevantStatus ^5", true, true, false),
        ("SecAuditEngine On\nSecAuditLogType HTTPS", false, false, false),
        ("SecAuditEngine On\nSecRuleEngine Off", false, false, false),
    ] {
        let (f, mut t) = (load(&format!("{settings}\n{RULE}")).unwrap(), Inspection::default());
        let mut has = |target, status| text(&f, &mut t, target, status).is_some();
        assert_eq!((has("/?q=bad", 200), has("/", 503), has("/", 200)), (finding, error, nothing), "{settings}");
    }
}

#[test]
fn a_pattern_for_the_status_may_look_ahead() {
    for (pattern, yes, no) in [
        ("^4(?!04)..$", [400, 405, 403], [404, 500, 304]),
        ("^(?:5|4(?!04))", [500, 504, 403], [404, 200, 304]),
        ("^(?:4(?!0[14]|29)|5(?!03))", [403, 400, 502], [401, 429, 503]),
    ] {
        let f = load(&format!("SecAuditEngine RelevantOnly\nSecAuditLogRelevantStatus \"{pattern}\"")).unwrap();
        let mut has = |status: u16| text(&f, &mut Inspection::default(), "/", status).is_some();
        assert_eq!((yes.map(&mut has), no.map(&mut has)), ([true; 3], [false; 3]), "{pattern}");
    }
}

#[test]
fn a_rule_changes_the_log_for_one_request() {
    let rules = "SecRule ARGS:on \"@streq 1\" \"id:2,phase:1,pass,nolog,ctl:auditEngine=On,ctl:auditLogParts=+E,ctl:auditLogParts=-BF\"";
    let reads = "SecResponseBodyAccess On\nSecResponseBodyMimeType text/plain";
    let (f, mut t) = (load(&format!("SecAuditLogParts ABFHZ\n{reads}\n{RULE}{rules}")).unwrap(), Inspection::default());
    let mut parts = |target: &str| -> Option<String> {
        let record = record(&f, &mut t, target.as_bytes(), &[(b"Content-Type", b"text/plain")], b"q=1", 200)?;
        let record = String::from_utf8(record).unwrap();
        Some(record.lines().filter_map(|l| l.strip_prefix("---a1B2---")).map(|l| l.trim_end_matches('-')).collect())
    };
    assert_eq!(parts("/?q=bad"), None);
    assert_eq!(parts("/?q=bad&on=1").as_deref(), Some("AEHZ"));
    assert_eq!(parts("/?q=bad"), None);
}

/// A request with a secret in every place. All of them begin with "hunter".
#[test]
fn no_log_holds_a_secret() {
    const RULES: &str = r#"SecAuditEngine On
        SecAuditLogParts ABCFHZ
        SecRequestBodyAccess On
        SecRule ARGS "@rx h(unt)er" "id:1,phase:2,pass,capture,msg:'Found %{TX.1}',logdata:'%{TX.0} in %{MATCHED_VAR_NAME}: %{MATCHED_VAR}'"
        SecRule REQUEST_URI|REQUEST_BODY|QUERY_STRING|REQUEST_LINE "@contains hunter" "id:2,phase:2,pass,logdata:'%{MATCHED_VAR}'"
        SecRule REQUEST_HEADERS|REQUEST_COOKIES "@contains hunter" "id:3,phase:2,pass,logdata:'%{MATCHED_VAR}'"
        SecRule ARGS:password "@unconditionalMatch" "id:4,phase:2,pass,nolog,setvar:'tx.copy=%{ARGS.password}'"
        SecRule ARGS:q "@streq ok" "id:5,phase:2,pass,msg:'%{TX.copy} %{ARGS.pin} %{REQUEST_HEADERS.authorization}',logdata:'q=%{MATCHED_VAR}'"
        SecRule RESPONSE_HEADERS "@contains hunter" "id:6,phase:3,pass,logdata:'%{MATCHED_VAR}'"
    "#;
    let headers: Headers = &[
        (b"Host", b"example.com"),
        (b"Content-Type", b"application/x-www-form-urlencoded"),
        (b"Cookie", b"sid=hunter1; theme=hunter2"),
        (b"Authorization", b"Basic hunter3"),
        (b"X-Api-Key", b"hunter4"),
        (b"Referer", b"https://example.com/reset?token=hunter5&step=2"),
        (b"Set-Cookie", b"sid=hunter6; Path=/"),
    ];
    let (target, body) = (b"/login?next=/a&password=hunter7", b"q=ok&user%5Bpwd%5D=hunter8&pin=hunter9");
    for format in ["Native", "JSON"] {
        let mut program = load_text(&format!("SecRuleEngine On\nSecAuditLogFormat {format}\n{RULES}"), Path::new("x.conf")).unwrap();
        program.settings.secrets.add_usual();
        let (f, mut t) = (Firewall::new(program), Inspection::default());
        let mut all = record(&f, &mut t, target, headers, body, 200).unwrap();
        t.events().iter().for_each(|e| t.write_event(&f.program, e, &mut all));
        let all = String::from_utf8(all).unwrap();
        let mut ids: Vec<_> = t.events().iter().map(|e| f.program.rules[e.rule].id).collect();
        ids.dedup();
        assert_eq!(ids, [1, 2, 3, 5, 6], "{all}");
        assert!(!all.replace("@contains hunter", "").replace("parameter `hunter'", "").contains("hunter"), "{all}");
        let kept =
            ["/login?next=/a&password=***", "q=ok&user%5Bpwd%5D=***&pin=***", "sid=***; theme=***", "token=***&step=2", "sid=***; Path=/"];
        for kept in kept.into_iter().chain(["[msg \"Found ***\"]", "[data \"q=ok\"]", "[msg \"*** *** ***\"]"]) {
            assert!(all.contains(kept), "{kept}: {all}");
        }
    }
}

#[test]
fn a_record_with_a_file_of_its_own_has_a_line_in_the_log() {
    let mut program = load_text("SecRuleEngine On\nSecAuditEngine On\nSecAuditLogType Concurrent", Path::new("x.conf")).unwrap();
    program.settings.secrets.add_usual();
    let (f, mut t) = (Firewall::new(program), Inspection::default());
    let headers: Headers = &[(b"Host", b"example.com"), (b"User-Agent", b"a \"b\"\nc")];
    record(&f, &mut t, b"/", headers, b"", 200).unwrap();
    let (client, server) = ("192.0.2.7:50000".parse().unwrap(), "127.0.0.1:443".parse().unwrap());
    let (id, time, target, protocol) = ("a1B2", 1_798_465_800, &b"/a?token=x\""[..], &b"HTTP/2.0"[..]);
    let about = About { id, time, client, server, method: b"GET", target, protocol, headers, status: 403, answer_headers: &[] };
    let line = String::from_utf8(index(&t, &about, &f.program, "/20261228/x", b"abc")).unwrap();
    let want = "example.com 192.0.2.7 - [28/Dec/2026:13:50:00 +0000] \"GET /a?token=*** HTTP/2.0\" 403 0 - \
        \"a \\x22b\\x22\\x0ac\" a1B2 - /20261228/x 0 3 md5:900150983cd24fb0d6963f7d28e17f72\n";
    assert_eq!(line, want);
}

#[test]
fn the_record_has_what_the_error_log_leaves_out() {
    let rule = |id: u32, actions: &str| format!("SecRule ARGS:q \"@streq bad\" \"id:{id},phase:1,pass,{actions}\"\n");
    let rules = [rule(5, "nolog,auditlog"), rule(6, "log"), rule(7, "log,noauditlog"), rule(8, "nolog"), rule(9, "nolog,auditlog")];
    for (settings, want) in [("SecAuditEngine On", "5 6 9"), ("SecAuditEngine RelevantOnly", "5 6 9")] {
        let (f, mut t) = (load(&format!("{settings}\n{}", rules.concat())).unwrap(), Inspection::default());
        let record = text(&f, &mut t, "/?q=bad", 200).unwrap();
        let ids: Vec<&str> = record.split("[id \"").skip(1).map(|r| r.split('"').next().unwrap()).collect();
        assert_eq!(ids.join(" "), want);
        assert_eq!(t.events().iter().map(|e| f.program.rules[e.rule].id).collect::<Vec<_>>(), [6, 7]);
    }
}

#[test]
fn both_forms_say_the_same() {
    let rule =
        "SecRule ARGS:q \"@streq bad\" \"id:1,phase:1,deny,status:406,msg:'Found',logdata:'%{MATCHED_VAR}',severity:2,tag:'a',tag:'b'\"";
    let rules = format!("SecAuditEngine On\nSecComponentSignature \"OWASP_CRS/4\"\n{rule}\n");
    let finding = "Matched \"Operator `StrEq' with parameter `bad' against variable `ARGS:q' (Value: `bad' )";
    let native = text(&load(&rules).unwrap(), &mut Inspection::default(), "/a?q=bad", 200).unwrap();
    let start = "---a1B2---A--\n[28/Dec/2026:13:50:00 +0000] a1B2 192.0.2.7 50000 127.0.0.1 443\n\
        ---a1B2---B--\nPOST /a?q=bad HTTP/1.1\nHost: example.com:8080\n\n---a1B2---C--\nq=1\n\n\
        ---a1B2---F--\nHTTP/1.1 406\nHost: example.com:8080\n\n---a1B2---H--\n";
    assert!(native.starts_with(start), "{native}");
    assert!(native[start.len()..].starts_with(&format!("ModSecurity: Access denied with code 406 (phase 1). {finding} [file \"")));
    let end = " [severity \"2\"] [ver \"\"] [maturity \"0\"] [accuracy \"0\"] [tag \"a\"] [tag \"b\"] [hostname \"example.com\"] \
        [uri \"/a\"] [unique_id \"a1B2\"] [ref \"\"]\n\n---a1B2---Z--\n\n";
    assert!(native.ends_with(end), "{native}");

    let json = text(&load(&format!("SecAuditLogFormat JSON\n{rules}")).unwrap(), &mut Inspection::default(), "/a?q=bad", 200).unwrap();
    let all: Value = serde_json::from_str(&json).unwrap();
    let t = &all["transaction"];
    assert_eq!((&t["time_stamp"], &t["is_interrupted"]), (&"Mon Dec 28 13:50:00 2026".into(), &true.into()));
    assert_eq!((&t["request"]["uri"], &t["request"]["headers"]["Host"]), (&"/a?q=bad".into(), &"example.com:8080".into()));
    assert_eq!((&t["response"]["http_code"], &t["producer"]["components"][0]), (&406.into(), &"OWASP_CRS/4".into()));
    let m = &t["messages"][0];
    assert_eq!((&m["message"], &m["details"]["match"], &m["details"]["data"]), (&"Found".into(), &finding.into(), &"bad".into()));
    assert_eq!((&m["details"]["ruleId"], &m["details"]["tags"][1]), (&"1".into(), &"b".into()));
}

#[test]
fn only_native_records_have_a_prefix() {
    let rules = "SecAuditEngine On\nSecAuditLogPrefix \"[site] \"";
    let native = text(&load(rules).unwrap(), &mut Inspection::default(), "/", 200).unwrap();
    assert!(native.lines().filter(|s| !s.is_empty()).all(|s| s.starts_with("[site] ")));
    let json = text(&load(&format!("{rules}\nSecAuditLogFormat JSON")).unwrap(), &mut Inspection::default(), "/", 200).unwrap();
    assert!(serde_json::from_str::<Value>(&json).is_ok());
    assert!(load(&format!("SecAuditLogPrefix {}", "x".repeat(129))).is_err());
    assert!(load("SecAuditLogPrefix \"a\tb\"").is_err());
}

#[test]
fn no_request_breaks_the_line() {
    const ODD: [&[u8]; 20] = [
        b"a",
        b"\"",
        b"\\",
        b"\n",
        b"\r\n",
        b"\t",
        b"\0",
        b"\x1f",
        b"\x7f",
        b"\xff",
        b"\xc2\xad",
        b"\xe2\x80",
        b"\xe2\x80\xa8",
        b"\xf0\x9f\x98\x80",
        b"%22",
        b"%0a",
        b"=",
        b"&",
        b"},{",
        b"\\u0000",
    ];
    let rules = "SecAuditEngine On\nSecAuditLogFormat JSON\nSecAuditLogParts ABCEFHZ\n\
        SecRule ARGS|ARGS_NAMES|REQUEST_HEADERS|REQUEST_URI \"!@endsWith %{REQUEST_URI}\" \
        \"id:1,phase:2,pass,msg:'%{MATCHED_VAR}',logdata:'%{MATCHED_VAR_NAME}'\"";
    let (f, mut t, mut seed) = (load(rules).unwrap(), Inspection::default(), 0x2545_f491_4f6c_dd1d_u64);
    let mut found = 0;
    for _ in 0..20_000 {
        let mut some = || -> Vec<u8> {
            let mut next = || {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                (seed >> 32) as usize
            };
            (0..next() % 12).flat_map(|_| ODD[next() % ODD.len()]).copied().collect()
        };
        let (target, name, value, body) = ([&b"/?"[..], &some()].concat(), some(), some(), some());
        let kind: (&[u8], &[u8]) = (b"Content-Type", b"application/x-www-form-urlencoded");
        let line = record(&f, &mut t, &target, &[kind, (&name, &value)], &body, 200).unwrap();
        assert_eq!(memchr::memchr(b'\n', &line), Some(line.len() - 1), "{}", line.escape_ascii());
        let all: Value = serde_json::from_slice(&line).unwrap_or_else(|e| panic!("{e}: {}", line.escape_ascii()));
        let request = &all["transaction"]["request"];
        if let Ok(target) = str::from_utf8(&target) {
            assert_eq!(request["uri"], target);
        }
        assert_eq!(request["headers"].as_object().unwrap().len(), 2);
        found += all["transaction"]["messages"].as_array().unwrap().len();
    }
    assert!(found > 10_000, "the rule matched only {found} times");
}

#[test]
fn mistakes_say_what_to_write() {
    for (line, want) in [
        ("SecAuditEngine Maybe", "\"Maybe\" is not On, Off or RelevantOnly"),
        ("SecAuditLogParts ABX", "\"ABX\" is not a list of parts, such as ABCFHZ, +E or -C"),
        ("SecAuditLogParts ABC", "\"ABC\" leaves out A or Z, which every record needs, as in ABCFHZ"),
        ("SecAuditLogRelevantStatus \"^4(?!04\"", "regex parse error"),
        ("SecAuditLogType Tape", "\"Tape\" is not Serial or Concurrent"),
        ("SecAuditLogFormat XML", "\"XML\" is not JSON or Native"),
        ("SecAuditLogFileMode 0888", "\"0888\" is not a set of permissions, such as 0640"),
        ("SecAction \"id:1,phase:1,pass,ctl:auditLogParts=-A\"", "\"-A\" leaves out A or Z, which every record needs, as in ABCFHZ"),
    ] {
        let said = load(line).err().unwrap_or_default();
        assert!(said.contains(want), "{line}: {said}");
    }
}
