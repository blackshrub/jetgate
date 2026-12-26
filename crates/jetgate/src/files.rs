//! A folder whose files are answered from memory. Every answer is made when the server starts, so a request costs one look
//! into a table, and nobody can ask for a file that is not in it.
//!
//! `index.html` answers for its folder. `NAME.br` and `NAME.gz` are smaller forms of `NAME`. `404.html`, and any other page
//! named after a status, is sent with that status. `_headers` adds headers, in the format of Netlify and Cloudflare Pages.
use crate::http::{self, Request};
use std::{
    collections::HashMap,
    fs,
    hash::{DefaultHasher, Hasher},
    io,
    path::Path,
};

/// An answer, whose date and empty line are still missing.
pub struct Answer {
    pub head: Vec<u8>,
    pub body: Vec<u8>,
}

/// One encoding of a file.
struct Form {
    encoding: &'static str,
    etag: String,
    full: Answer,
    /// For a client that has it already.
    unchanged: Answer,
}

pub struct Files {
    /// By path, the smallest form first and the plain one last.
    pages: HashMap<Vec<u8>, Vec<Form>>,
    /// Folders whose name was asked for without the slash at the end.
    folders: HashMap<Vec<u8>, Answer>,
    by_status: HashMap<u16, Answer>,
    missing: Answer,
    not_allowed: Answer,
}

const ENCODINGS: [(&str, &str); 2] = [(".br", "br"), (".gz", "gzip")];

fn kind(path: &str) -> &'static str {
    match path.rsplit_once('.').map_or("", |(_, end)| end) {
        "html" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "txt" | "md" => "text/plain; charset=utf-8",
        "json" | "map" => "application/json",
        "xml" => "application/xml",
        "webmanifest" => "application/manifest+json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        _ => "application/octet-stream",
    }
}

/// The rules of `_headers`: a path, which may end with `*`, and its headers.
#[derive(Default)]
struct Headers(Vec<(String, Vec<(String, String)>)>);

impl Headers {
    fn read(text: &str) -> Result<Self, String> {
        let mut rules = Self::default();
        for (n, line) in text.lines().enumerate() {
            let wrong = |what| Err(format!("_headers line {}: {what}", n + 1));
            let indented = line.starts_with([' ', '\t']);
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if !indented {
                rules.0.push((line.to_owned(), Vec::new()));
                continue;
            }
            let Some((name, value)) = line.split_once(':').map(|(name, value)| (name.trim(), value.trim())) else {
                return wrong("a header has the form `Name: value`");
            };
            if !http::is_field(name.as_bytes(), value.as_bytes()) {
                return wrong("this cannot be sent as a header");
            }
            let Some((_, headers)) = rules.0.last_mut() else { return wrong("the path is missing above this header") };
            headers.push((name.to_owned(), value.to_owned()));
        }
        Ok(rules)
    }

    /// The headers for this path. A later rule replaces an earlier one.
    fn write(&self, path: &str, out: &mut Vec<u8>) {
        let mut found: Vec<&(String, String)> = Vec::new();
        for (pattern, headers) in &self.0 {
            if pattern.strip_suffix('*').map_or(path == pattern, |start| path.starts_with(start)) {
                for header in headers {
                    found.retain(|old| !old.0.eq_ignore_ascii_case(&header.0));
                    found.push(header);
                }
            }
        }
        found.iter().for_each(|(name, value)| http::write_field(name.as_bytes(), value.as_bytes(), out));
    }
}

fn head(status: u16) -> Vec<u8> {
    format!("HTTP/1.1 {status} {}\r\n", http::reason(status)).into_bytes()
}

/// The path that a target asks for, without its query and with its `%XX` written out.
fn path(target: &[u8]) -> Vec<u8> {
    let path = target.split(|&c| c == b'?').next().unwrap_or_default();
    let mut out = Vec::with_capacity(path.len());
    let mut rest = path;
    while let Some((&c, after)) = rest.split_first() {
        let digit = |at: usize| after.get(at).and_then(|&d| char::from(d).to_digit(16));
        if c == b'%'
            && let (Some(high), Some(low)) = (digit(0), digit(1))
        {
            out.push((high * 16 + low) as u8);
            rest = &after[2..];
        } else {
            out.push(c);
            rest = after;
        }
    }
    out
}

/// Whether a list such as `gzip, br;q=0.8` has this name. A quality of zero means no.
fn accepts(list: &[u8], name: &str) -> bool {
    list.split(|&c| c == b',').any(|item| {
        let mut parts = item.split(|&c| c == b';').map(<[u8]>::trim_ascii);
        let is_it = parts.next().is_some_and(|n| n.eq_ignore_ascii_case(name.as_bytes()));
        is_it && !parts.any(|p| p.strip_prefix(b"q=").is_some_and(|q| q.iter().all(|c| matches!(c, b'0' | b'.'))))
    })
}

fn form(path: &str, encoding: &'static str, has_others: bool, body: Vec<u8>, headers: &Headers) -> Form {
    let mut hash = DefaultHasher::new();
    hash.write(encoding.as_bytes());
    hash.write(&body);
    let etag = format!("\"{:016x}\"", hash.finish());
    let shared = |out: &mut Vec<u8>| {
        http::write_field(b"etag", etag.as_bytes(), out);
        if has_others {
            http::write_field(b"vary", b"accept-encoding", out);
        }
        headers.write(path, out);
    };
    let (mut full, mut unchanged) = (head(200), head(304));
    http::write_field(b"content-type", kind(path).as_bytes(), &mut full);
    http::write_field(b"content-length", body.len().to_string().as_bytes(), &mut full);
    if !encoding.is_empty() {
        http::write_field(b"content-encoding", encoding.as_bytes(), &mut full);
    }
    shared(&mut full);
    shared(&mut unchanged);
    Form { encoding, etag, full: Answer { head: full, body }, unchanged: Answer { head: unchanged, body: Vec::new() } }
}

/// All files below a folder with their paths. Links are left out, because they may lead somewhere else.
fn walk(folder: &Path, prefix: &str, found: &mut Vec<(String, Vec<u8>)>) -> io::Result<()> {
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().ok_or_else(|| io::Error::other(format!("{}: the name is not UTF-8", entry.path().display())))?;
        let kind = entry.file_type()?;
        if name.starts_with('.') && name != ".well-known" {
            continue;
        }
        if kind.is_dir() {
            walk(&entry.path(), &format!("{prefix}{name}/"), found)?;
        } else if kind.is_file() {
            found.push((format!("{prefix}{name}"), fs::read(entry.path())?));
        }
    }
    Ok(())
}

impl Files {
    pub fn load(folder: &Path) -> io::Result<Self> {
        let mut found = Vec::new();
        walk(folder, "/", &mut found)?;
        let mut raw: HashMap<String, Vec<u8>> = found.into_iter().collect();
        let headers = match raw.remove("/_headers").map(String::from_utf8) {
            None => Headers::default(),
            Some(text) => text.map_err(|e| e.to_string()).and_then(|text| Headers::read(&text)).map_err(io::Error::other)?,
        };
        let mut names: Vec<String> = raw.keys().cloned().collect();
        names.sort();
        names.retain(|name| !ENCODINGS.iter().any(|(end, _)| name.strip_suffix(end).is_some_and(|plain| raw.contains_key(plain))));

        let plain = |status: u16, more: &[(&[u8], &[u8])]| {
            let mut head = head(status);
            http::write_field(b"content-length", b"0", &mut head);
            more.iter().for_each(|(name, value)| http::write_field(name, value, &mut head));
            Answer { head, body: Vec::new() }
        };
        let mut files = Self {
            pages: HashMap::new(),
            folders: HashMap::new(),
            by_status: HashMap::new(),
            missing: plain(404, &[]),
            not_allowed: plain(405, &[(b"allow", b"GET, HEAD")]),
        };
        for name in names {
            let smaller: Vec<_> =
                ENCODINGS.iter().filter_map(|(end, encoding)| Some((*encoding, raw.remove(&format!("{name}{end}"))?))).collect();
            let body = raw.remove(&name).unwrap_or_default();
            // A page such as 404.html belongs to a status and is no page of its own.
            let status = name.strip_prefix('/').and_then(|n| n.strip_suffix(".html")).filter(|n| n.len() == 3);
            if let Some(status) = status.and_then(|n| n.parse().ok()) {
                let mut head = head(status);
                http::write_field(b"content-type", kind(&name).as_bytes(), &mut head);
                http::write_field(b"content-length", body.len().to_string().as_bytes(), &mut head);
                headers.write(&name, &mut head);
                let answer = Answer { head, body };
                if status == 404 {
                    files.missing = answer;
                } else {
                    files.by_status.insert(status, answer);
                }
                continue;
            }
            let address = name.strip_suffix("index.html").filter(|folder| folder.ends_with('/')).unwrap_or(&name).to_owned();
            if let Some(folder) = address.strip_suffix('/').filter(|folder| !folder.is_empty()) {
                files.folders.insert(folder.into(), plain(308, &[(b"location", address.as_bytes())]));
            }
            let has_others = !smaller.is_empty();
            let mut forms: Vec<Form> =
                smaller.into_iter().map(|(encoding, body)| form(&name, encoding, has_others, body, &headers)).collect();
            forms.sort_by_key(|form| form.full.body.len());
            forms.push(form(&name, "", has_others, body, &headers));
            files.pages.insert(address.into_bytes(), forms);
        }
        Ok(files)
    }

    pub fn answer(&self, r: &Request) -> &Answer {
        if !matches!(r.method, b"GET" | b"HEAD") {
            return &self.not_allowed;
        }
        let path = path(r.target);
        let Some(forms) = self.pages.get(&path) else { return self.folders.get(&path).unwrap_or(&self.missing) };
        let named = |name: &'static [u8]| r.headers.iter().filter(move |(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, value)| *value);
        let form = forms
            .iter()
            .find(|form| form.encoding.is_empty() || named(b"accept-encoding").any(|list| accepts(list, form.encoding)))
            .expect("the plain form is always there");
        // A cache in between may have marked the tag as weak, which makes no difference here.
        let known = |tag: &[u8]| tag == b"*" || tag.strip_prefix(b"W/").unwrap_or(tag) == form.etag.as_bytes();
        if named(b"if-none-match").any(|list| list.split(|&c| c == b',').any(|tag| known(tag.trim_ascii()))) {
            return &form.unchanged;
        }
        &form.full
    }

    /// The page for a request that the server itself refuses.
    pub fn page_for(&self, status: u16) -> Option<&Answer> {
        self.by_status.get(&status)
    }

    pub fn count(&self) -> usize {
        self.pages.len()
    }
}

/// The date as HTTP writes it, from the seconds since 1970.
pub fn date(seconds: u64) -> String {
    let days = seconds / 86_400;
    // Years that begin in March have their extra day at the end.
    let since_era = days + 719_468;
    let (era, day) = (since_era / 146_097, since_era % 146_097);
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let (day, month) = (day - (153 * month + 2) / 5 + 1, (month + 2) % 12);
    let year = year + era * 400 + u64::from(month < 2);
    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(days % 7) as usize];
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][month as usize];
    let (hour, minute, second) = (seconds / 3_600 % 24, seconds / 60 % 60, seconds % 60);
    format!("{weekday}, {day:02} {month} {year} {hour:02}:{minute:02}:{second:02} GMT")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{Fields, Head, request};

    fn folder(name: &str, files: &[(&str, &str)]) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("jetgate-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for (path, text) in files {
            let path = root.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        root
    }

    fn ask(files: &Files, request_head: &str) -> (String, String) {
        let raw = format!("{request_head}\r\nHost: x\r\n\r\n");
        let mut fields = Fields::new();
        let Head::Ok(r) = request(raw.as_bytes(), &mut fields) else { panic!("refused: {request_head}") };
        let answer = files.answer(&r);
        (String::from_utf8(answer.head.clone()).unwrap(), String::from_utf8(answer.body.clone()).unwrap())
    }

    #[test]
    fn answers_from_a_folder() {
        let root = folder(
            "folder",
            &[
                ("index.html", "home"),
                ("docs/index.html", "docs"),
                ("docs/a b.txt", "text"),
                ("app.js", "a long script"),
                ("app.js.br", "br"),
                ("app.js.gz", "gzip"),
                ("404.html", "nothing here"),
                ("403.html", "refused"),
                (".git/config", "secret"),
                ("_headers", "# all\n/*\n  X-One: 1\n  Cache-Control: no-cache\n/app.js\n  cache-control: immutable\n"),
            ],
        );
        let files = Files::load(&root).unwrap();
        fs::remove_dir_all(&root).unwrap();

        let (head, body) = ask(&files, "GET /?from=here HTTP/1.1");
        assert!(head.starts_with("HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: 4\r\n"), "{head}");
        assert!(head.contains("\r\nX-One: 1\r\nCache-Control: no-cache\r\n"), "{head}");
        assert_eq!(body, "home");
        assert_eq!(ask(&files, "GET /docs/a%20b.txt HTTP/1.1").1, "text");
        assert!(ask(&files, "GET /docs HTTP/1.1").0.contains("308 Permanent Redirect\r\ncontent-length: 0\r\nlocation: /docs/\r\n"));

        for (accept, body) in [("br, gzip", "br"), ("gzip", "gzip"), ("br;q=0, gzip;q=0.0", "a long script"), ("zstd", "a long script")] {
            let (head, found) = ask(&files, &format!("GET /app.js HTTP/1.1\r\nAccept-Encoding: {accept}"));
            assert_eq!(found, body, "{accept}");
            assert!(
                head.contains("vary: accept-encoding\r\n") && head.contains("cache-control: immutable\r\n") && !head.contains("no-cache")
            );
        }

        let (head, _) = ask(&files, "GET /app.js HTTP/1.1\r\nAccept-Encoding: br");
        let tag = head.lines().find_map(|l| l.strip_prefix("etag: ")).unwrap().to_owned();
        for known in [tag.clone(), format!("\"other\", W/{tag}"), "*".to_owned()] {
            let (head, body) = ask(&files, &format!("GET /app.js HTTP/1.1\r\nAccept-Encoding: br\r\nIf-None-Match: {known}"));
            assert!(head.starts_with("HTTP/1.1 304 ") && head.contains(&tag) && !head.contains("content-length"), "{head}");
            assert_eq!(body, "");
        }
        assert!(ask(&files, &format!("GET /app.js HTTP/1.1\r\nIf-None-Match: {tag}")).0.starts_with("HTTP/1.1 200 "));

        for missing in ["/nothing", "/404.html", "/.git/config", "/../index.html", "/%2e%2e/index.html", "/docs/a", "/_headers", "/app.js/"]
        {
            let (head, body) = ask(&files, &format!("GET {missing} HTTP/1.1"));
            assert!(head.starts_with("HTTP/1.1 404 Not Found\r\n") && body == "nothing here", "{missing}: {head}");
        }
        assert!(ask(&files, "POST / HTTP/1.1").0.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
        assert_eq!(files.page_for(403).unwrap().body, b"refused");
        assert!(files.page_for(502).is_none());
    }

    #[test]
    fn refuses_headers_that_cannot_be_sent() {
        for wrong in ["  X: 1", "/*\n  no colon", "/*\n  Bad Name: 1", "/*\n  X: \u{7f}"] {
            assert!(Headers::read(wrong).is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn writes_dates() {
        for (seconds, text) in [
            (0, "Thu, 01 Jan 1970 00:00:00 GMT"),
            (784_111_777, "Sun, 06 Nov 1994 08:49:37 GMT"),
            (951_782_400, "Tue, 29 Feb 2000 00:00:00 GMT"),
            (1_798_761_599, "Thu, 31 Dec 2026 23:59:59 GMT"),
            (4_107_542_400, "Mon, 01 Mar 2100 00:00:00 GMT"),
        ] {
            assert_eq!(date(seconds), text);
        }
    }
}
