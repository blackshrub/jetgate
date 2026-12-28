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
fn run(f: &Firewall, t: &Value) -> (u16, Vec<u8>) {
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
    (status, record)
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
    (&["operator-verify-pcre-limits 2", "operator-verify-pcre-limits 3"], 403, "patterns have no limit that they could hit"),
    (&["operator-rxGlobal 2", "operator-verify-pcre-limits 16"], 200, "patterns have no limit that they could hit"),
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
    (&["auditlog 10"], "SecAuditLogPrefix has no effect"),
    (
        &["operator-rxGlobal 10", "operator-validate-byte-range 2", "operator-validate-byte-range 3"],
        "a record does not say where in a value the match is",
    ),
];

/// Settings without a meaning here load with any value, and a setting given twice counts as given last.
const LOADS_ANYWAY: &[&str] = &["config-secdefaultaction 6", "config-upload_file_mode 3"];

/// The engine does not start with rules that need these. A test that uses one of them stops at a message that names it.
const NOT_SUPPORTED: &[&str] = &[
    // Programs, files and lists outside of the rules.
    "SecRuleScript",
    "@inspectFile",
    "exec",
    "SecGeoLookupDb",
    "SecRemoteRules",
    "@fuzzyHash",
    "https://",
    // Things only the application or another module knows.
    "setenv",
    "ENV",
    // Bodies.
    "SecParseXmlIntoArgs",
    "SecXMLExternalEntity",
    "only XML:/* and XML://@* are supported",
    "FILES_TMP_CONTENT",
    "FILES_TMPNAMES",
    "SecUploadFileLimit",
    "MULTIPART_FILENAME_CHARSET",
    "MULTIPART_FILENAME_LANGUAGE",
    "MULTIPART_CRLF_LF_LINES",
    // Patterns that cannot run in linear time, and patterns that a request could change.
    "regex parse error",
    "a pattern cannot contain %{...}",
    "has to name one value, not a pattern",
    // Checks that nobody asked for yet.
    "@verifyCPF",
    "@verifySSN",
    "@verifySVNR",
    // A rule cannot test itself.
    "the variable RULE is not supported",
    // Mistakes that ModSecurity 3 lets pass.
    "a quote is not closed",
    "a single quote in the actions is not closed",
    "SecRule has too many values",
    "a rule needs an id",
    "TX.PARTIAL",
    "has no code page 1251",
    // Found from the folder that ModSecurity runs its tests in, not from the file that names it.
    "config_example2.txt",
];

#[test]
fn regression_tests() {
    let Some(dir) = std::env::var_os("MODSECURITY_DIR").map(PathBuf::from) else { return };
    let mut list = Vec::new();
    files(&dir.join("test/test-cases/regression"), &mut list);
    list.sort();
    let only = std::env::var("ONLY").unwrap_or_default();
    let (mut ran, mut left_out, mut deviating, mut wrong) = (0, 0, 0, Vec::new());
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
            let mut program = load_text(&rules.join("\n"), &dir.join("test/x.conf"));
            if program.as_ref().is_err_and(|e| e[0].to_string().ends_with("no rule follows")) {
                // ModSecurity reads such a rule and never runs it.
                rules.pop();
                program = load_text(&rules.join("\n"), &dir.join("test/x.conf"));
            }
            let is_mistake = t["expected"]["parser_error"].as_str().is_some_and(|e| !e.is_empty());
            let program = match program {
                Ok(_) if is_mistake && !LOADS_ANYWAY.contains(&&id[..]) => {
                    wrong.push(format!("{id} loads, and should not: {title}"));
                    continue;
                }
                Ok(p) => p,
                Err(_) if is_mistake => {
                    ran += 1;
                    continue;
                }
                Err(e) => {
                    let e = e[0].to_string();
                    if !NOT_SUPPORTED.iter().any(|w| e.to_ascii_lowercase().contains(&w.to_ascii_lowercase())) {
                        wrong.push(format!("{id} does not load: {e}"));
                    }
                    left_out += 1;
                    continue;
                }
            };
            ran += 1;
            let (got, record) = run(&Firewall::new(program).with_memory(std::sync::Arc::new(firewall::memory::Memory::new(1 << 20))), t);
            let deviation = DEVIATIONS.iter().find(|d| d.0.contains(&&id[..]));
            deviating += usize::from(deviation.is_some());
            let want = deviation.map_or_else(|| t["expected"]["http_code"].as_u64().unwrap_or(200) as u16, |d| d.1);
            if got != want {
                wrong.push(format!("{id} ends with {got} instead of {want}: {title}"));
            }
            if OTHER_RECORDS.iter().any(|d| d.0.contains(&&id[..])) {
                deviating += 1;
            } else if let Some(pattern) = t["expected"]["audit_log"].as_str().filter(|p| !p.is_empty())
                && !fits(pattern, &record)
            {
                wrong.push(format!("{id} has another record: {title}\n  {pattern}\n  {}", record.escape_ascii()));
            }
        }
    }
    println!("{ran} tests, {deviating} of them different on purpose, {left_out} more need what the engine leaves out");
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
    assert!(
        !only.is_empty()
            || deviating == DEVIATIONS.iter().map(|d| d.0).chain(OTHER_RECORDS.iter().map(|d| d.0)).map(<[_]>::len).sum::<usize>(),
        "a listed test did not run"
    );
}
