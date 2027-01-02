//! The addresses and certificates of HAProxy.
use super::{is_in, lists, sites::Sites};
use crate::{
    load,
    nginx::{make, word},
    tree::{Line, Word},
};
use plain::named;
use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
};

/// Words of a line "bind" that have no value behind them.
const ALONE: &str = " accept-proxy allow-0rtt defer-accept force-sslv3 force-tlsv10 force-tlsv11 force-tlsv12 force-tlsv13 \
                     generate-certificates no-alpn no-ca-names no-sslv3 no-strict-sni no-tls-tickets no-tlsv10 no-tlsv11 no-tlsv12 \
                     no-tlsv13 prefer-client-ciphers quic-force-retry ssl strict-sni tfo transparent v4v6 v6only ";

const FOR_TLS: &str = " allow-0rtt ca-ignore-err ca-verify-file ciphers ciphersuites client-sigalgs crt-ignore-err \
                       curves ecdhe force-sslv3 force-tlsv10 force-tlsv11 ktls no-ca-names no-sslv3 no-strict-sni no-tls-tickets \
                       no-tlsv10 no-tlsv11 ocsp-update prefer-client-ciphers sigalgs strict-sni tls-ticket-keys ";

const FOR_PROGRAM: &str = " backlog cc defer-accept expose-fd gid group guid-prefix id idle-ping level maxconn mode mss name nbconn nice \
                           process quic-cc-algo quic-force-retry quic-socket severity-output shards tcp-md5sig tcp-ut tfo thread uid \
                           user v4v6 v6only ";

pub(super) enum Address<'t> {
    /// A host, which may be empty, and a port, which may be missing.
    Port(String, &'t str),
    Socket(&'t str),
    /// Something with a kind of its own before an @.
    Other(&'t str),
}

/// Takes an address of HAProxy apart. The port stands behind the last colon.
pub(super) fn address(text: &str) -> Address<'_> {
    let text = ["ipv4@", "ipv6@"].iter().find_map(|kind| text.strip_prefix(kind)).unwrap_or(text);
    if text.starts_with('/') {
        return Address::Socket(text);
    }
    match text.split_once('@') {
        Some(("unix", path)) => return Address::Socket(path),
        Some((kind, _)) => return Address::Other(kind),
        None => {}
    }
    let (host, port) = if text.ends_with(']') { (text, "") } else { text.rsplit_once(':').unwrap_or((text, "")) };
    let is_bare = host.contains(':') && !host.starts_with('[');
    Address::Port(if is_bare { format!("[{host}]") } else { host.to_owned() }, port)
}

/// One port, or all of a range such as 8000-8010.
fn ports(text: &str) -> Option<Vec<u16>> {
    let (first, last) = text.split_once('-').unwrap_or((text, text));
    let (first, last) = (first.parse::<u16>().ok()?, last.parse::<u16>().ok()?);
    (first > 0 && first <= last && last - first < 100).then(|| (first..=last).collect())
}

pub(super) struct Certificate {
    pub file: Word,
    key: Option<String>,
    pub names: Vec<String>,
}

impl Certificate {
    /// The key is mostly in the same file, otherwise in one beside it.
    pub fn new(from: &Word, path: &Path) -> Self {
        let text = named::read_to_string(path).unwrap_or_default();
        let beside = [PathBuf::from(format!("{}.key", path.display())), path.with_extension("key")];
        let key = beside.iter().find(|key| !text.contains("PRIVATE KEY-----") && named::is_file(key)).map(|key| key.display().to_string());
        Self { file: word(from, path.display().to_string()), key, names: names_in(&text).unwrap_or_default() }
    }

    pub fn line(&self) -> Line {
        let files = [Some(&self.file.text), self.key.as_ref()].into_iter().flatten().map(|text| word(&self.file, text));
        Line { words: [word(&self.file, "certificate")].into_iter().chain(files).collect(), ..Line::default() }
    }
}

/// The names of the first certificate in a file, out of its extension 2.5.29.17.
fn names_in(pem: &str) -> Option<Vec<String>> {
    let (_, rest) = pem.split_once("-----BEGIN CERTIFICATE-----")?;
    let der = from_base64(rest.split_once("-----")?.0);
    let at = der.windows(5).position(|bytes| bytes == [0x06, 0x03, 0x55, 0x1d, 0x11])?;
    let mut value = element(&der[at + 5..])?;
    // Before the value may stand whether everybody has to understand it.
    if value.0 == 0x01 {
        value = element(value.2)?;
    }
    let (_, mut list, _) = element(value.1)?;
    let mut names = Vec::new();
    while let Some((kind, name, rest)) = element(list) {
        if kind == 0x82 {
            names.push(String::from_utf8_lossy(name).to_ascii_lowercase());
        }
        list = rest;
    }
    Some(names)
}

/// The first element of DER: its kind, what is in it, and what stands behind it.
fn element(der: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&[kind, first], mut rest) = der.split_first_chunk::<2>()?;
    let mut length = usize::from(first);
    if first > 0x80 {
        let (bytes, behind) = rest.split_at_checked(length - 0x80).filter(|(bytes, _)| bytes.len() <= 4)?;
        (length, rest) = (bytes.iter().fold(0, |sum, &byte| sum << 8 | usize::from(byte)), behind);
    }
    let (inner, behind) = rest.split_at_checked(length)?;
    Some((kind, inner, behind))
}

fn from_base64(text: &str) -> Vec<u8> {
    let (mut out, mut bits, mut count) = (Vec::new(), 0u32, 0);
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        (bits, count) = (bits << 6 | u32::from(value), count + 6);
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    out
}

/// What one line "bind" says.
pub(super) struct Bind {
    pub listens: Vec<Line>,
    pub certificates: Vec<Certificate>,
    /// The line "tls", when there is only one version, and which certificates visitors need.
    pub rules: Vec<Line>,
}

impl Bind {
    /// Each certificate, with the names it is for.
    pub fn files(&self) -> Vec<(&str, &[String])> {
        self.certificates.iter().map(|certificate| (&*certificate.file.text, &*certificate.names)).collect()
    }

    pub fn join(&mut self, other: Self) {
        let text = |line: &Line| line.words.iter().map(|word| word.text.clone()).collect::<Vec<_>>();
        for line in other.listens {
            if !self.listens.iter().any(|one| text(one) == text(&line)) {
                self.listens.push(line);
            }
        }
        if self.certificates.is_empty() {
            (self.certificates, self.rules) = (other.certificates, other.rules);
        }
    }
}

impl<'a> Sites<'a> {
    /// A path below the folder that "crt-base" or "ca-base" names.
    pub fn based(&self, base: &str, path: &str) -> PathBuf {
        let base = self.global(base).and_then(|line| line.words.get(1)).filter(|_| !path.starts_with('/'));
        base.map_or_else(|| PathBuf::from(path), |base| Path::new(&base.text).join(path))
    }

    /// One file, or every file of a folder.
    fn certificates(&mut self, file: &Word) -> Vec<Certificate> {
        let path = self.based("crt-base", &file.text);
        let mut paths = match named::list(&path) {
            Ok(paths) => paths,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory | ErrorKind::PermissionDenied) => {
                return vec![Certificate::new(file, &path)];
            }
            Err(e) => {
                let text = format!("cannot list the certificates in {}: {e}", path.display());
                self.wrong(file.at, text, "See what is wrong with the folder, for example with: ls -la");
                return Vec::new();
            }
        };
        let is_other = |path: &Path| {
            let is_hidden = path.file_name().is_some_and(|name| name.to_string_lossy().starts_with('.'));
            is_hidden || path.extension().is_some_and(|end| ["issuer", "key", "ocsp", "sctl"].iter().any(|other| end == *other))
        };
        paths.retain(|path| named::is_file(path) && !is_other(path));
        paths.sort();
        if paths.is_empty() {
            self.wrong(file.at, format!("there is no certificate in {}", path.display()), "Write the path of a file or of another folder.");
        }
        paths.iter().map(|path| Certificate::new(file, path)).collect()
    }

    /// A list has a certificate in each line, then perhaps words of a "bind" in brackets, and the names it is for.
    fn list(&mut self, file: &Word) -> Vec<Certificate> {
        let text = match named::read_to_string(Path::new(&file.text)) {
            Ok(text) => text,
            Err(why) => {
                self.problems.push(load::cannot_read(file.at, Path::new(&file.text), why.to_string()));
                return Vec::new();
            }
        };
        let mut all = Vec::new();
        for line in text.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#')) {
            let (path, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            let (options, names) = rest.trim().strip_prefix('[').and_then(|rest| rest.split_once(']')).unwrap_or(("", rest));
            if options.contains("verify") {
                self.not_read(file.at, "verify", Some("Give the names that need a certificate of the visitor a frontend of their own."));
            }
            let mut one = Certificate::new(file, &self.based("crt-base", path));
            let names = names.split_whitespace().filter(|name| !name.starts_with('!') && *name != "*");
            let names: Vec<String> = names.map(str::to_ascii_lowercase).collect();
            if !names.is_empty() {
                one.names = names;
            }
            all.push(one);
        }
        all
    }

    pub fn bind(&mut self, line: &'a Line) -> Option<Bind> {
        let at = line.words.get(1)?;
        let usual = self.global("ssl-default-bind-options").map_or(&[][..], |line| &line.words[1..]);
        let mut words = usual.iter().chain(&line.words[2..]);
        let (mut flags, mut certificates) = (Vec::new(), Vec::new());
        let (mut has_two, mut has_three) = (true, true);
        let (mut asked, mut authorities, mut revoked) = (None, None, None);
        while let Some(option) = words.next() {
            let value = if is_in(ALONE, &option.text) { None } else { words.next() };
            let says = |text: &str| value.is_some_and(|value| value.text.eq_ignore_ascii_case(text));
            match (&*option.text, value) {
                ("ssl", _) => flags.insert(0, word(option, "tls")),
                ("accept-proxy", _) => flags.push(word(option, "proxy")),
                ("crt" | "default-crt", Some(file)) => certificates.extend(self.certificates(file)),
                ("crt-list", Some(file)) => certificates.extend(self.list(file)),
                ("ssl-min-ver", _) => has_two &= !says("TLSv1.3"),
                ("ssl-max-ver", _) => has_three &= says("TLSv1.3"),
                ("force-tlsv13" | "no-tlsv12", _) => has_two = false,
                ("force-tlsv12" | "no-tlsv13", _) => has_three = false,
                ("verify", _) if says("none") => asked = None,
                ("verify", _) if says("required") || says("optional") => asked = value,
                ("ca-file", _) => authorities = value,
                ("crl-file", _) => revoked = value,
                ("alpn" | "no-alpn" | "npn" | "proto", _) => self.note(option.at, lists::PROTOCOLS, &option.text),
                (name, _) if is_in(FOR_TLS, name) => self.note(option.at, lists::TLS, name),
                (name, _) if is_in(FOR_PROGRAM, name) => self.note(option.at, lists::PROGRAM, name),
                (name, _) => self.not_read(option.at, name, None),
            }
        }
        let mut listens = Vec::new();
        for one in at.text.split(',') {
            let (host, port) = match address(one) {
                Address::Port(host, port) => (host, port),
                Address::Other(kind) if kind.starts_with("quic") => {
                    self.note(at.at, lists::PROTOCOLS, &format!("{kind}@"));
                    continue;
                }
                Address::Socket(_) | Address::Other(_) => {
                    self.wrong(
                        at.at,
                        format!("jetgate does not listen on \"{one}\""),
                        "Write an address with a port, such as bind 127.0.0.1:8080",
                    );
                    continue;
                }
            };
            let Some(ports) = ports(port) else {
                let text = format!("\"{one}\" has no port, or more than 100 of them");
                self.wrong(at.at, text, "Write the port behind the address, such as bind :80");
                continue;
            };
            let is_all = matches!(&*host, "" | "*" | "0.0.0.0" | "[::]" | "[]");
            for port in ports {
                let address = if is_all { port.to_string() } else { format!("{host}:{port}") };
                listens.push(make(line, "listen", [word(at, address)].into_iter().chain(flags.iter().cloned()).collect()));
            }
        }
        let version = match (has_two, has_three) {
            (false, true) => Some("1.3"),
            (true, false) => Some("1.2"),
            _ => None,
        };
        let version = version.filter(|_| !certificates.is_empty()).map(|version| make(line, "tls", vec![word(at, version)]));
        let mut rules = Vec::from_iter(version);
        if let Some(asked) = asked {
            let path = |file: &Word| word(file, self.based("ca-base", &file.text).display().to_string());
            match authorities.filter(|file| !file.text.starts_with('@')) {
                Some(file) => {
                    let mut words = vec![path(file)];
                    words.extend((asked.text == "optional").then(|| asked.clone()));
                    words.extend(revoked.into_iter().flat_map(|lists| [word(lists, "revoked"), path(lists)]));
                    rules.push(make(line, "client-certificates", words));
                }
                None => {
                    let text = "nothing says whose certificates visitors may have";
                    self.wrong(asked.at, text, "Name the file with the certificate of the authority: ca-file /etc/ssl/ca.pem");
                }
            }
        }
        (!listens.is_empty()).then_some(Bind { listens, certificates, rules })
    }
}
