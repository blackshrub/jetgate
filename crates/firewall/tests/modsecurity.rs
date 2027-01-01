//! Runs the regression tests of ModSecurity 3. Point `MODSECURITY_DIR` at a checkout of owasp-modsecurity/ModSecurity.
use firewall::{
    audit::{self, About},
    engine::{Firewall, Inspection, Purpose, Request, Verdict},
    pattern::Pattern,
    program::load_text,
};
use serde_json::Value;
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Instant,
};

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        if path.is_dir() {
            files(&path, out)
        } else if path.extension().is_some_and(|e| e == "json") {
            out.push(path)
        }
    }
}

/// The runner of ModSecurity reads every text up to the first NUL.
fn text(v: &Value) -> &[u8] {
    let s = v.as_str().unwrap_or_default().as_bytes();
    &s[..memchr::memchr(0, s).unwrap_or(s.len())]
}

fn body(v: &Value) -> Vec<u8> {
    let lines: Vec<u8> = v["body"].as_array().into_iter().flatten().flat_map(|l| text(l).to_vec()).collect();
    lines.repeat(v["body_repeat"].as_u64().unwrap_or(1).max(1) as usize)
}

fn headers(v: &Value, length: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
    let value =
        |k: &str, v: &Value| if k.eq_ignore_ascii_case("content-length") { length.to_string().into_bytes() } else { text(v).to_vec() };
    v["headers"].as_object().into_iter().flatten().map(|(k, v)| (k.clone().into_bytes(), value(k, v))).collect()
}

fn borrow(h: &[(Vec<u8>, Vec<u8>)]) -> Vec<(&[u8], &[u8])> {
    h.iter().map(|(k, v)| (&k[..], &v[..])).collect()
}

fn address(v: &Value) -> SocketAddr {
    let ip = v["ip"].as_str().and_then(|ip| ip.parse().ok()).unwrap_or([127, 0, 0, 1].into());
    SocketAddr::new(ip, v["port"].as_u64().unwrap_or(0) as u16)
}

fn status(v: &Verdict) -> Option<u16> {
    match v {
        Verdict::Pass => None,
        Verdict::Deny(s) | Verdict::Redirect(s, _) => Some(*s),
        Verdict::Drop => Some(403),
    }
}

/// The status a test ends with, 200 when nothing objects, and its record in the audit log.
fn run(f: &Firewall, t: &Value) -> (u16, Vec<u8>, bool) {
    let (mut w, mut i) = (f.worker(), Inspection::default());
    let (request, response) = (&t["request"], &t["response"]);
    let (sent, received) = (body(request), body(response));
    let list = headers(request, sent.len());
    let version =
        request["http_version"].as_f64().map_or("1.1".to_owned(), |v| if v.fract() == 0.0 { format!("{v:.1}") } else { v.to_string() });
    let (protocol, list) = (format!("HTTP/{version}"), borrow(&list));
    let head = Request {
        method: text(&request["method"]),
        target: text(&request["uri"]),
        protocol: protocol.as_bytes(),
        headers: &list,
        client: address(&t["client"]),
        server: address(&t["server"]),
        watch: false,
        purpose: Purpose::Page,
        is_counted: false,
    };
    let mut seen = vec![f.request_head(&mut w, &mut i, &head), f.request_body(&mut w, &mut i, &sent)];
    let list = headers(response, received.len());
    let so_far = seen.iter().find_map(status).unwrap_or(200);
    seen.push(f.response_head(&mut w, &mut i, text(&response["protocol"]), so_far, &borrow(&list)));
    seen.push(f.response_body(&mut w, &mut i, Some(&received)));
    f.finish(&mut w, &mut i);
    if std::env::var_os("ONLY").is_some() {
        println!("{} {seen:?}", i.summary(&f.program));
        i.dump();
    }
    let (status, mut record) = (seen.iter().find_map(status).unwrap_or(200), Vec::new());
    if i.is_for_audit(&f.program, status) {
        let Request { method, target, protocol, headers, client, server, .. } = head;
        let answer_headers = &borrow(&list)[..];
        let (id, time) = ("a1B2c3D4", 1_798_465_800);
        let about = About { id, time, client, server, method, target, protocol, headers, status, answer_headers };
        audit::write(&f.program, &i, &about, &mut record);
    }
    (status, record, !i.events().is_empty())
}

/// Whether a record is what a test expects. In its patterns `\Q...\E` stands for itself, and so does a `{` without a number.
fn fits(pattern: &str, record: &[u8]) -> bool {
    if let Some(text) = pattern.strip_prefix(r"\Q").and_then(|p| p.strip_suffix(r"\E")) {
        return memchr::memmem::find(record, text.as_bytes()).is_some();
    }
    let pattern = regex::Regex::new(r"(^|[^\\])\{([^0-9])").unwrap().replace_all(pattern, r"$1\{$2").into_owned();
    Pattern::new(&pattern).is_ok_and(|p| p.is_match(record))
}

/// Where the engine does something else on purpose: the tests, the status they end with here, and why.
const DEVIATIONS: &[(&[&str], u16, &str)] = &[
    (&["actions 3"], 302, "306 redirects nobody"),
    (&["config-body_limits 3", "config-body_limits 29", "config-body_limits 34"], 413, "the status that says what is wrong"),
    (&["config-body_limits 1", "config-body_limits 21", "config-body_limits 22"], 500, "the client did nothing wrong"),
    (&["config-update-action-by-id 4"], 403, "a rule without deny or pass takes it from SecDefaultAction, as in ModSecurity 2"),
    (
        &["request-body-parser-xml-internal-subset 73", "request-body-parser-xml-internal-subset 76"],
        400,
        "unresolved external entities are XML errors",
    ),
    (
        &["request-body-parser-multipart-arguments-limit 15", "request-body-parser-multipart-arguments-limit 16"],
        200,
        "too many arguments are an error wherever they come from, as in ModSecurity 2",
    ),
    (
        &["request-body-parser-multipart-part-header-error 4", "request-body-parser-multipart-part-header-error 6"],
        401,
        "rules see the parts before the broken one",
    ),
    (&["request-body-parser-multipart-part-header-error 7"], 402, "rules see the parts before the broken one"),
    (&["request-body-parser-multipart-arguments-limit 9"], 405, "an error of the reader is a strict error too, as the manual says"),
    (&["request-body-parser-multipart 41"], 200, "the file limit sets both flags, retains two files and counts all three"),
    (&["request-body-parser-multipart 51"], 403, "a boundary counts also when no line end follows"),
    (&["request-body-parser-multipart 57"], 200, "the message names the header"),
    (&["request-body-parser-without-library 4"], 200, "a body without a byte cannot be malformed"),
    (&["request-target-forms 1", "request-target-forms 10"], 200, "REQUEST_URI is not decoded, as in ModSecurity 2"),
    (&["variable-MATCHED_VAR 4", "variable-MATCHED_VAR_NAME 6"], 403, "the next rules can see the last match, as in ModSecurity 2"),
    (&["variable-MULTIPART_PART_HEADERS-limit 12"], 400, "the limit counts everything that is kept"),
];

/// Records of the audit log that differ on purpose: the tests and why.
const OTHER_RECORDS: &[(&[&str], &str)] = &[
    (&["auditlog-producer 1"], "the program is jetgate"),
    (
        &["operator-rxGlobal 10", "operator-validate-byte-range 2", "operator-validate-byte-range 3"],
        "a record does not say where in a value the match is",
    ),
];

// Check the strict parser on the original file first, then exercise the action
// with the missing delimiter restored. Keep these distinct from identical outcomes.
const UNCLOSED: &[&str] = &["auditlog 11", "auditlog 12", "auditlog 13", "issue-1831 1", "issue-1831 2", "issue-1960 1", "rule-920200 1"];

#[test]
fn regression_tests() {
    let Some(dir) = std::env::var_os("MODSECURITY_DIR").map(PathBuf::from) else { return };
    let mut list = Vec::new();
    files(&dir.join("test/test-cases/regression"), &mut list);
    list.sort();
    let only = std::env::var("ONLY").unwrap_or_default();
    let mirror = tempfile::tempdir().unwrap();
    let root = mirror.path().join("remote/raw.githubusercontent.com/owasp-modsecurity/ModSecurity/refs/heads/v3/master/test");
    fs::create_dir_all(&root).unwrap();
    for file in ["modsecurity-regression-ip-list.txt", "modsecurity-regression-rules.txt"] {
        fs::copy(dir.join("test").join(file), root.join(file)).unwrap();
    }
    let (mut incomplete, mut rejected, mut checks) = (0, 0, 0);
    let (mut ran, mut strict, mut deviating, mut wrong) = (0, 0, 0, Vec::new());
    for path in list {
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        let tests: Value = serde_json::from_str(&String::from_utf8_lossy(&fs::read(&path).unwrap())).unwrap();
        for (n, t) in tests.as_array().unwrap().iter().enumerate() {
            let id = format!("{name} {}", n + 1);
            if !only.is_empty() && only != id {
                continue;
            }
            let title = t["title"].as_str().unwrap_or_default();
            let mut rules: Vec<&str> = t["rules"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            // Keep the files this fixture asks to retain inside a private directory for the duration of the test.
            let uploads = rules.contains(&"SecUploadKeepFiles On").then(|| tempfile::tempdir_in("/tmp").unwrap());
            let directory = uploads.as_ref().map(|d| format!("SecUploadDir {}", d.path().display()));
            if let Some(path) = &directory {
                for rule in &mut rules {
                    if *rule == "SecUploadDir /tmp" {
                        *rule = path;
                    }
                }
            }
            let path = if rules.iter().any(|r| r.contains("https://raw.githubusercontent.com/owasp-modsecurity/")) {
                mirror.path().join("x.conf")
            } else {
                dir.join("test/x.conf")
            };
            let mut program = load_text(&rules.join("\n"), &path);
            if UNCLOSED.contains(&id.as_str()) {
                assert!(program.as_ref().is_err_and(|e| e[0].message == "a quote is not closed"), "{id}");
                let fixed: Vec<_> = rules
                    .iter()
                    .map(|line| if line.starts_with("SecRule ") && !line.ends_with('"') { format!("{line}\"") } else { line.to_string() })
                    .collect();
                program = load_text(&fixed.join("\n"), &path);
                strict += 1;
            } else if id == "collection-regular_expression_key_escape 5" {
                assert!(program.as_ref().is_err_and(|e| e[0].message.contains("regex parse error")), "{id}");
                // Treat the unmatched parenthesis as a literal to exercise collection isolation.
                program = load_text(&rules.join("\n").replace("IP:/x(/", r"IP:/x\(/"), &path);
                strict += 1;
            }
            if program.as_ref().is_err_and(|e| e[0].to_string().ends_with("no rule follows")) {
                // ModSecurity reads such a rule and never runs it.
                incomplete += 1;
                rules.pop();
                program = load_text(&rules.join("\n"), &path);
            }
            let is_mistake = t["expected"]["parser_error"].as_str().is_some_and(|e| !e.is_empty());
            let program = match program {
                Ok(_) if is_mistake => {
                    wrong.push(format!("{id} loads, and should not: {title}"));
                    continue;
                }
                Ok(p) => p,
                Err(_) if is_mistake => {
                    rejected += 1;
                    ran += 1;
                    continue;
                }
                Err(e) => {
                    wrong.push(format!("{id} does not load: {}", e[0]));
                    continue;
                }
            };
            ran += 1;
            let (got, record, matched) =
                run(&Firewall::new(program).with_memory(std::sync::Arc::new(firewall::memory::Memory::new(1 << 20))), t);
            // For pass rules the HTTP status alone cannot prove which bytes were captured.
            let log = t["expected"]["debug_log"].as_str().unwrap_or_default();
            if name.starts_with("operator-verify")
                && let Some((_, value)) = log.split_once(" match TX.0: ")
            {
                assert!(value.bytes().all(|b| b.is_ascii_digit() || b" .-".contains(&b)));
                let check = format!(r#"SecRule TX:0 "@streq {value}" "id:9000001,phase:2,deny,status:412""#);
                let probe = load_text(&format!("{}\n{check}", rules.join("\n")), &path).unwrap();
                let (status, _, _) = run(&Firewall::new(probe), t);
                assert_eq!(status, 412, "wrong capture in {id}");
                checks += 1;
            }
            // A pass rule returns HTTP 200 with either result. For single inspection rules,
            // compare the match event directly with the bit in the reference log.
            if rules.iter().filter(|r| r.starts_with("SecRule ")).count() == 1
                && rules.iter().any(|r| r.contains("@inspectFile") || r.contains("@fuzzyHash") || r.contains("@ipMatchFromFile"))
            {
                let expected = if log.contains("Rule returned 1") || log.contains("Fuzzy hash: matched") {
                    Some(true)
                } else if log.contains("Rule returned 0") {
                    Some(false)
                } else {
                    None
                };
                if let Some(expected) = expected {
                    checks += 1;
                    if matched != expected {
                        wrong.push(format!("{id} returned {matched} instead of {expected}: {title}"));
                    }
                }
            }
            let deviation = DEVIATIONS.iter().find(|d| d.0.contains(&&id[..]));
            deviating += usize::from(deviation.is_some());
            let want = deviation.map_or_else(|| t["expected"]["http_code"].as_u64().unwrap_or(200) as u16, |d| d.1);
            if got != want {
                wrong.push(format!("{id} ends with {got} instead of {want}: {title}"));
            }
            if OTHER_RECORDS.iter().any(|d| d.0.contains(&&id[..])) {
                deviating += 1;
                // Check the fields we publish even when an upstream pattern cannot match them.
                let json: Value = serde_json::from_slice(&record).unwrap_or_else(|e| panic!("{id}: {e}"));
                let transaction = &json["transaction"];
                if name == "auditlog-producer" {
                    let product = concat!("jetgate v", env!("CARGO_PKG_VERSION"));
                    assert_eq!(transaction["producer"]["modsecurity"], product, "{id}");
                    assert_eq!(transaction["producer"]["connector"], product, "{id}");
                } else {
                    let details = &transaction["messages"][0]["details"];
                    assert_eq!(details["ruleId"], "1", "{id}");
                    assert_eq!(details["reference"], "", "{id}");
                    assert!(details["match"].as_str().is_some_and(|s| !s.is_empty()), "{id}");
                }
            } else if let Some(pattern) = t["expected"]["audit_log"].as_str().filter(|p| !p.is_empty())
                && !fits(pattern, &record)
            {
                wrong.push(format!("{id} has another record: {title}\n  {pattern}\n  {}", record.escape_ascii()));
            }
        }
    }
    println!("{rejected} expected parser errors, {incomplete} incomplete chains, {checks} operator results and captures");
    println!("{ran} tests, {deviating} differences in status or audit record, {strict} strict parser checks followed by corrected rules");
    assert!(ran > 0 || !wrong.is_empty(), "no ModSecurity test selected");
    if only.is_empty() {
        assert_eq!(strict, UNCLOSED.len() + 1);
        assert_eq!(incomplete, 23, "check the unfinished rule chains");
        assert_eq!(rejected, 45, "check the expected parser errors");
        assert!(ran >= 1736, "incomplete ModSecurity 3.0.19 fixtures");
        assert!(checks >= 29, "missing operator checks");
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
    assert!(
        !only.is_empty()
            || deviating == DEVIATIONS.iter().map(|d| d.0).chain(OTHER_RECORDS.iter().map(|d| d.0)).map(<[_]>::len).sum::<usize>(),
        "a listed test did not run"
    );
}

/// A rule can say of each value that it is harmless for another one. The time for that grows with the form, not with its square.
#[test]
fn many_harmless_values_are_not_slow() {
    let rules = r#"
        SecRuleEngine On
        SecRequestBodyAccess On
        SecRequestBodyNoFilesLimit 8388608
        SecArgumentsLimit 100000
        SecRule ARGS "@contains fine" "id:1,phase:2,pass,nolog,ctl:ruleRemoveTargetById=3;MATCHED_VAR"
        SecRule ARGS "@contains good" "id:2,phase:2,pass,nolog,ctl:ruleRemoveTargetById=4;MATCHED_VAR"
        SecRule ARGS "@contains union" "id:3,phase:2,deny,status:403"
        SecRule ARGS "@contains select" "id:4,phase:2,deny,status:404"
    "#;
    let f = Firewall::new(load_text(rules, Path::new("test.conf")).unwrap());
    let (mut w, mut i) = (f.worker(), Inspection::default());
    let mut ask = |body: &str| {
        let length = body.len().to_string();
        let headers = [(&b"content-type"[..], &b"application/x-www-form-urlencoded"[..]), (b"content-length", length.as_bytes())];
        let head = Request {
            method: b"POST",
            target: b"/",
            protocol: b"HTTP/1.1",
            headers: &headers,
            client: ([127, 0, 0, 1], 1).into(),
            server: ([127, 0, 0, 1], 80).into(),
            watch: false,
            purpose: Purpose::Page,
            is_counted: false,
        };
        let seen = [f.request_head(&mut w, &mut i, &head), f.request_body(&mut w, &mut i, body.as_bytes())];
        f.finish(&mut w, &mut i);
        seen.iter().find_map(status)
    };
    let many = "a=a fine union&a=a good select&".repeat(45_000);
    // Where others want the processor too, one try may take longer, so the fastest of five counts. A form of eight times the size takes about
    // eight times as long, and 64 times as long if every value were compared with all others.
    let mut fastest = |body: &str| {
        let tries = (0..5).map(|_| {
            let begin = Instant::now();
            assert_eq!(ask(body), None);
            begin.elapsed()
        });
        tries.min().unwrap()
    };
    let (short, long) = (fastest(&many[..many.len() / 8]), fastest(&many));
    assert!(long < short * 24, "{short:?} for an eighth, {long:?} for the whole form");
    // A value is harmless for the rule that was named and for no other one, and only in the request that has it.
    for (body, by) in
        [("a=a fine union&a=union", 403), ("a=a fine select", 404), ("a=a good union", 403), ("a=select&a=a good select", 404)]
    {
        assert_eq!(ask(body), Some(by), "{body}");
        assert_eq!(ask(&format!("{many}{body}")), Some(by), "many and {body}");
    }
}
