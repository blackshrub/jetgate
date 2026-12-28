//! Reads the regression tests of the OWASP Core Rule Set and turns each into the request its runner would send.
#![allow(dead_code)]
use firewall::engine::{Firewall, Inspection, Purpose, Request, Worker};
use regex::{Captures, Regex};
use std::{
    fs,
    path::{Path, PathBuf},
};
use yaml_rust2::{Yaml, YamlLoader};

pub struct Stage {
    /// The bytes on the wire.
    pub raw: Vec<u8>,
    pub status: Option<i64>,
    pub expect_error: bool,
    pub expect_ids: Vec<i64>,
    pub no_expect_ids: Vec<i64>,
    pub match_regex: Option<String>,
    pub no_match_regex: Option<String>,
}

pub struct Test {
    /// `942100-1`
    pub name: String,
    pub stages: Vec<Stage>,
}

/// The rule set under test with the settings of its own test run, or nothing when `CRS_DIR` and `MODSECURITY_DIR` are not set.
pub fn rules(extra: &str) -> Option<(PathBuf, String)> {
    let dir = PathBuf::from(std::env::var_os("CRS_DIR")?);
    let conf = PathBuf::from(std::env::var_os("MODSECURITY_DIR")?).join("modsecurity.conf-recommended");
    let plugins = [dir.join("tests/regression/plugins"), dir.join("plugins")].into_iter().find(|p| p.is_dir()).unwrap();
    let text = format!(
        "Include {conf}\n\
         SecResponseBodyMimeType text/plain text/html text/xml application/json\n\
         Include {dir}/crs-setup.conf.example\n\
         SecAction \"id:900998,phase:1,pass,nolog,t:none,setvar:tx.blocking_paranoia_level=4,setvar:tx.arg_length=400,\
         setvar:tx.total_arg_length=6400,setvar:tx.max_file_size=64100,setvar:tx.combined_file_sizes=65535\"\n\
         {extra}\n\
         Include {plugins}/*-config.conf\n\
         Include {plugins}/*-before.conf\n\
         Include {dir}/rules/*.conf\n\
         Include {plugins}/*-after.conf\n",
        conf = conf.display(),
        dir = dir.display(),
        plugins = plugins.display(),
    );
    Some((dir, text))
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        if path.is_dir() {
            files(&path, out);
        } else if path.extension().is_some_and(|e| e == "yaml") {
            out.push(path);
        }
    }
}

pub fn tests(crs: &Path) -> Vec<Test> {
    let mut list = Vec::new();
    files(&crs.join("tests/regression/tests"), &mut list);
    list.sort();
    let mut out = Vec::new();
    for path in list {
        let docs = YamlLoader::load_from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let Some(doc) = docs.first() else { continue };
        let rule = doc["rule_id"].as_i64().map_or_else(|| path.file_stem().unwrap().to_string_lossy().into_owned(), |n| n.to_string());
        for t in doc["tests"].as_vec().into_iter().flatten() {
            let stages = t["stages"].as_vec().unwrap().iter().map(stage).collect();
            out.push(Test { name: format!("{rule}-{}", t["test_id"].as_i64().unwrap()), stages });
        }
    }
    out
}

fn stage(s: &Yaml) -> Stage {
    let (input, output) = (&s["input"], &s["output"]);
    let ids = |k: &str| output["log"][k].as_vec().into_iter().flatten().filter_map(Yaml::as_i64).collect();
    let text = |k: &str| output["log"][k].as_str().map(str::to_owned);
    Stage {
        raw: request(input),
        status: output["status"].as_i64(),
        expect_error: output["expect_error"].as_bool() == Some(true),
        expect_ids: ids("expect_ids"),
        no_expect_ids: ids("no_expect_ids"),
        match_regex: text("match_regex"),
        no_match_regex: text("no_match_regex"),
    }
}

fn scalar(y: &Yaml) -> String {
    match y {
        Yaml::String(s) | Yaml::Real(s) => s.clone(),
        Yaml::Integer(n) => n.to_string(),
        Yaml::Boolean(b) => b.to_string(),
        _ => String::new(),
    }
}

/// Writes out `{{ "+" | repeat 500 }}`. The runner leaves other braces alone, they belong to the attack.
fn repeat(data: String) -> String {
    if !data.contains("| repeat ") {
        return data;
    }
    let template = Regex::new(r#"\{\{ "([^"]*)" \| repeat (\d+) \}\}"#).unwrap();
    template.replace_all(&data, |c: &Captures| c[1].repeat(c[2].parse().unwrap())).into_owned()
}

fn request(i: &Yaml) -> Vec<u8> {
    if let Some(encoded) = i["encoded_request"].as_str() {
        return base64(encoded);
    }
    let or = |k: &str, default: &str| if i[k].is_badvalue() { default.to_owned() } else { scalar(&i[k]) };
    let (method, uri, version) = (or("method", "GET"), or("uri", "/"), or("version", "HTTP/1.1"));
    let mut data = repeat(scalar(&i["data"])).into_bytes();
    let complete = i["autocomplete_headers"].as_bool() != Some(false);
    let mut headers: Vec<(String, String)> = i["headers"].as_hash().into_iter().flatten().map(|(k, v)| (scalar(k), scalar(v))).collect();
    let find = |h: &[(String, String)], name: &str| h.iter().find(|h| h.0.eq_ignore_ascii_case(name)).map(|h| h.1.clone());
    const FORM: &str = "application/x-www-form-urlencoded";
    if !data.is_empty() && complete {
        if find(&headers, "content-type").is_none() {
            headers.push(("Content-Type".into(), FORM.into()));
        }
        if find(&headers, "content-type").as_deref() == Some(FORM) && !data.iter().any(|b| matches!(b, b'%' | b'+')) {
            data = data.split(|b| *b == b'&').map(escape_pair).collect::<Vec<_>>().join(&b'&');
        }
    }
    if find(&headers, "content-type").is_some_and(|v| v.contains("multipart/form-data;")) {
        data = data.split(|b| *b == b'\n').collect::<Vec<_>>().join(&b"\r\n"[..]);
    }
    if complete {
        if find(&headers, "connection").is_none() {
            headers.push(("Connection".into(), "close".into()));
        }
        let has_body = method.starts_with("POST") || method.contains("PUT") || method.contains("PATCH") || method.ends_with("DELETE");
        if find(&headers, "content-length").is_none() && (!data.is_empty() || has_body) {
            headers.push(("Content-Length".into(), data.len().to_string()));
        }
    }
    let mut out = format!("{method} {uri} {version}\r\n").into_bytes();
    for (k, v) in headers {
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&data);
    out
}

fn escape_pair(pair: &[u8]) -> Vec<u8> {
    let escape = |s: &[u8]| -> Vec<u8> {
        s.iter()
            .flat_map(|b| match b {
                b' ' => vec![b'+'],
                b if b.is_ascii_alphanumeric() || b"-_.~".contains(b) => vec![*b],
                b => format!("%{b:02X}").into_bytes(),
            })
            .collect()
    };
    match pair.iter().position(|b| *b == b'=') {
        Some(at) => [escape(&pair[..at]), escape(&pair[at + 1..])].join(&b'='),
        None => escape(pair),
    }
}

pub fn base64(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    firewall::transform::Transform::Base64Decode.apply(s.as_bytes(), &mut out, None);
    out
}

#[derive(Clone)]
pub struct Parsed {
    pub method: Vec<u8>,
    pub target: Vec<u8>,
    pub protocol: Vec<u8>,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub body: Vec<u8>,
}

impl Parsed {
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers.iter().find(|h| h.0.eq_ignore_ascii_case(name.as_bytes())).map(|h| &h.1[..])
    }
}

/// Reads a request like a strict server. The error is the status it answers with.
pub fn parse(raw: &[u8]) -> Result<Parsed, u16> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or(400u16)?;
    let mut lines = raw[..end].split(|b| *b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let line = lines.next().ok_or(400u16)?;
    let mut parts = line.split(|b| *b == b' ');
    let (Some(method), Some(target), Some(protocol), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(400);
    };
    let is_form = target.starts_with(b"/") || target.starts_with(b"http://") || target.starts_with(b"https://") || target == b"*";
    if method.is_empty() || !method.iter().all(u8::is_ascii_graphic) || !is_form || target.contains(&b'#') {
        return Err(400);
    }
    let mut headers = Vec::new();
    for l in lines {
        let colon = l.iter().position(|b| *b == b':').ok_or(400u16)?;
        let is_token = |b: &u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b);
        if colon == 0 || !l[..colon].iter().all(is_token) || l.contains(&0) || l.contains(&b'\r') {
            return Err(400);
        }
        headers.push((l[..colon].to_vec(), l[colon + 1..].trim_ascii().to_vec()));
    }
    let mut p = Parsed { method: method.into(), target: target.into(), protocol: protocol.into(), headers, body: Vec::new() };
    match protocol {
        b"HTTP/1.1" if p.header("host").is_none() => return Err(400),
        b"HTTP/1.0" | b"HTTP/1.1" => {}
        [b'H', b'T', b'T', b'P', b'/', b'2'..=b'9', b'.', b'0'..=b'9'] => return Err(505),
        _ => return Err(400),
    }
    let is_host = |h: &[u8]| !h.is_empty() && h.iter().all(|b| b.is_ascii_alphanumeric() || b".-_:[]".contains(b));
    if p.header("host").is_some_and(|h| !is_host(h)) {
        return Err(400);
    }
    let rest = &raw[end + 4..];
    if p.header("transfer-encoding").is_some() {
        if p.header("content-length").is_some() {
            return Err(400);
        }
        p.body = chunks(rest).ok_or(400u16)?;
    } else if let Some(n) = p.header("content-length") {
        let n: usize = std::str::from_utf8(n).ok().and_then(|n| n.parse().ok()).ok_or(400u16)?;
        p.body = rest[..n.min(rest.len())].to_vec();
    }
    Ok(p)
}

fn chunks(mut s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let end = s.windows(2).position(|w| w == b"\r\n")?;
        let size = usize::from_str_radix(std::str::from_utf8(&s[..end]).ok()?.split(';').next()?.trim(), 16).ok()?;
        s = &s[end + 2..];
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(s.get(..size)?);
        s = s.get(size + 2..)?;
    }
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub body: Vec<u8>,
}

/// Answers like the backend of the official test run: `POST /reflect` returns what the body asks for.
pub fn backend(r: &Parsed) -> Response {
    let path = r.target.split(|b| *b == b'?').next().unwrap();
    if r.method != b"POST" || !(path == b"/reflect" || path.starts_with(b"/reflect/")) {
        return Response { status: 200, headers: Vec::new(), body: Vec::new() };
    }
    let Ok(spec) = serde_json::from_slice::<serde_json::Value>(&r.body) else {
        return Response {
            status: 400,
            headers: vec![(b"Content-Type".into(), b"text/plain; charset=utf-8".into())],
            body: b"Invalid JSON in request body".into(),
        };
    };
    let mut headers: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for (k, v) in spec["headers"].as_object().into_iter().flatten() {
        headers.push((k.as_bytes().into(), v.as_str().unwrap_or_default().as_bytes().into()));
    }
    let mut body = spec["body"].as_str().unwrap_or_default().as_bytes().to_vec();
    if body.is_empty() {
        body = base64(spec["encodedBody"].as_str().unwrap_or_default());
    }
    if !body.is_empty() && !headers.iter().any(|h| h.0.eq_ignore_ascii_case(b"content-type")) {
        let kind: &[u8] =
            if body.trim_ascii_start().starts_with(b"<") { b"text/html; charset=utf-8" } else { b"text/plain; charset=utf-8" };
        headers.push((b"Content-Type".into(), kind.into()));
    }
    Response { status: spec["status"].as_u64().unwrap_or(200) as u16, headers, body }
}

/// What a thread of a server has.
pub type Thread = (Worker, Inspection);

/// Sends one request through all phases. Returns the status of the backend and the log.
pub fn send(f: &Firewall, (w, t): &mut Thread, r: &Parsed, use_filter: bool) -> (u16, String) {
    fn borrow(h: &[(Vec<u8>, Vec<u8>)]) -> Vec<(&[u8], &[u8])> {
        h.iter().map(|(k, v)| (&k[..], &v[..])).collect()
    }
    let headers = borrow(&r.headers);
    let head = Request {
        method: &r.method,
        target: &r.target,
        protocol: &r.protocol,
        headers: &headers,
        client: "127.0.0.1:40000".parse().unwrap(),
        server: "127.0.0.1:80".parse().unwrap(),
        watch: false,
        purpose: Purpose::Page,
        is_counted: false,
    };
    t.use_filter = use_filter;
    f.request_head(w, t, &head);
    f.request_body(w, t, &r.body);
    let response = backend(r);
    let headers = borrow(&response.headers);
    f.response_head(w, t, b"HTTP/1.1", response.status, &headers);
    f.response_body(w, t, Some(&response.body));
    f.finish(w, t);
    let mut log = Vec::new();
    for e in t.events() {
        // Some tests look for the word that starts the line of a match on Apache.
        log.extend_from_slice(b"Warning.");
        t.write_event(&f.program, e, &mut log);
        log.push(b'\n');
    }
    (response.status, String::from_utf8(log).unwrap())
}
