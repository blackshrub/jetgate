//! The DNS at a server of the owner. It takes changes as messages of the DNS itself (RFC 2136), signed with a key that both sides have
//! (TSIG, RFC 8945).

use crate::{
    Control,
    client::{Client, Timed, split},
    dns::{TXT, name_at, wire},
    text::from_base64,
};
use aws_lc_rs::{hmac, rand};
use plain::named;
use std::{
    io::{self, ErrorKind, Read, Write},
    net::IpAddr,
    ops::Range,
    path::Path,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

/// How long the server may take to connect, and again for each answer.
const LIMIT: Duration = Duration::from_secs(10);
/// How many seconds the clocks of both sides may differ.
const FUDGE: u16 = 300;

const CNAME: u16 = 5;
const SOA: u16 = 6;
const TSIG: u16 = 250;

const IN: u16 = 1;
const NONE: u16 = 254;
const ANY: u16 = 255;

const KINDS: [(&str, hmac::Algorithm); 4] = [
    ("hmac-sha256", hmac::HMAC_SHA256),
    ("hmac-sha384", hmac::HMAC_SHA384),
    ("hmac-sha512", hmac::HMAC_SHA512),
    ("hmac-sha224", hmac::HMAC_SHA224),
];

/// The key that both sides have.
struct Key {
    name: String,
    kind: &'static str,
    secret: hmac::Key,
    /// Where it was read, for the messages.
    file: String,
}

impl Key {
    /// Reads a file as `tsig-keygen` writes it, each time anew, so that a new key counts at once. No message shows what is in it but the
    /// name of the key.
    fn read(file: &Path) -> Result<Self, String> {
        let path = file.display().to_string();
        let text = named::read_to_string(Path::new(file))
            .map_err(|error| format!("The key for the DNS server cannot be read from {path}: {error}."))?;
        let form = r#"key "NAME" { algorithm hmac-sha256; secret "..."; };"#;
        let broken = || format!("{path} has to hold one key as tsig-keygen writes it: {form}");
        let words = words(&text).ok_or_else(broken)?;
        let ["key", name, "{", inner @ .., "}"] = words.strip_suffix(&[";"]).unwrap_or(&words) else { return Err(broken()) };
        let (["algorithm", kind, ";", "secret", secret, ";"] | ["secret", secret, ";", "algorithm", kind, ";"]) = inner else {
            return Err(broken());
        };
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let secret = from_base64(secret).filter(|secret| !secret.is_empty()).ok_or_else(broken)?;
        if wire(&name).is_none() || !name.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(broken());
        }
        let kind = kind.to_ascii_lowercase();
        if kind.starts_with("hmac-md5") || kind == "hmac-sha1" {
            return Err(format!(
                "The key in {path} uses {kind}, which is too weak. Make a new one with tsig-keygen -a hmac-sha256 {name}, also for the DNS server."
            ));
        }
        let Some((kind, how)) = KINDS.into_iter().find(|(known, _)| *known == kind) else {
            let known = KINDS.map(|(known, _)| known).join(", ");
            return Err(format!("The key in {path} is of a kind that is not known here. These are: {known}."));
        };
        Ok(Self { name, kind, secret: hmac::Key::new(how, &secret), file: path })
    }

    /// What a signature is made of (RFC 8945, section 4.3). `before` is the one of the request if this is about its answer.
    fn covered(&self, before: &[u8], message: &[u8], with: &Signature) -> Vec<u8> {
        let mut out = Vec::new();
        if !before.is_empty() {
            out.extend((before.len() as u16).to_be_bytes());
            out.extend(before);
        }
        out.extend(message);
        out.extend(wire(&self.name).unwrap_or_default());
        out.extend(ANY.to_be_bytes());
        out.extend([0; 4]);
        out.extend(wire(self.kind).unwrap_or_default());
        out.extend(&with.time.to_be_bytes()[2..]);
        for number in [with.fudge, with.error, with.other.len() as u16] {
            out.extend(number.to_be_bytes());
        }
        out.extend(&with.other);
        out
    }

    /// Signs the message and returns the bare signature, which the one of the answer covers too.
    fn sign(&self, message: &mut Vec<u8>, before: &[u8], mut with: Signature) -> Vec<u8> {
        with.mac = hmac::sign(&self.secret, &self.covered(before, message, &with)).as_ref().to_vec();
        self.attach(message, &with);
        with.mac
    }

    fn attach(&self, message: &mut Vec<u8>, with: &Signature) {
        let mut data = wire(self.kind).unwrap_or_default();
        data.extend(&with.time.to_be_bytes()[2..]);
        data.extend(with.fudge.to_be_bytes());
        data.extend((with.mac.len() as u16).to_be_bytes());
        data.extend(&with.mac);
        data.extend(&message[..2]);
        data.extend(with.error.to_be_bytes());
        data.extend((with.other.len() as u16).to_be_bytes());
        data.extend(&with.other);
        message.extend(record(&wire(&self.name).unwrap_or_default(), TSIG, ANY, 0, &data));
        // Messages from here have nothing else in their last part.
        message[11] = 1;
    }

    /// Whether the answer to the request with the signature `before` was signed with this key. `last` is its last record.
    fn has_signed(&self, before: &[u8], answer: &[u8], last: &Found, with: &Signature) -> bool {
        let mut message = answer[..last.at].to_vec();
        // As it was before the signature came to it.
        message[..2].copy_from_slice(&with.id);
        let others = u16::from_be_bytes([message[10], message[11]]).saturating_sub(1);
        message[10..12].copy_from_slice(&others.to_be_bytes());
        last.name.eq_ignore_ascii_case(&self.name)
            && with.kind.eq_ignore_ascii_case(self.kind)
            && hmac::verify(&self.secret, &self.covered(before, &message, with), &with.mac).is_ok()
    }
}

/// The words of a file in the language of BIND, without the comments. `None` if a quote or a comment has no end.
fn words(mut text: &str) -> Option<Vec<&str>> {
    let mut words = Vec::new();
    loop {
        text = text.trim_start();
        if text.is_empty() {
            return Some(words);
        }
        if text.starts_with('#') || text.starts_with("//") {
            text = text.split_once('\n').map_or("", |(_, rest)| rest);
        } else if let Some(comment) = text.strip_prefix("/*") {
            text = comment.split_once("*/")?.1;
        } else if let Some(quoted) = text.strip_prefix('"') {
            let (word, rest) = quoted.split_once('"')?;
            words.push(word);
            text = rest;
        } else {
            let end = text.find(|letter: char| letter.is_whitespace() || "{};\"".contains(letter)).unwrap_or(text.len());
            let (word, rest) = text.split_at(end.max(1));
            words.push(word);
            text = rest;
        }
    }
}

/// What the last record of a signed message holds (RFC 8945, section 4.2).
#[derive(Default)]
struct Signature {
    kind: String,
    time: u64,
    fudge: u16,
    mac: Vec<u8>,
    /// The number of the message when it was signed.
    id: [u8; 2],
    error: u16,
    other: Vec<u8>,
}

impl Signature {
    fn now() -> Self {
        Self { time: now(), fudge: FUDGE, ..Self::default() }
    }

    fn read(answer: &[u8], data: &Range<usize>) -> Option<Self> {
        let (kind, start) = name_at(answer, data.start)?;
        let data = answer.get(start..data.end)?;
        let end = 10 + usize::from(number(data, 8)?);
        let other = usize::from(number(data, end + 4)?);
        Some(Self {
            kind,
            time: seconds(data)?,
            fudge: number(data, 6)?,
            mac: data.get(10..end)?.to_vec(),
            id: data.get(end..end + 2)?.try_into().ok()?,
            error: number(data, end + 2)?,
            other: data.get(end + 6..end + 6 + other)?.to_vec(),
        })
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |time| time.as_secs())
}

fn number(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]))
}

/// A time takes six bytes here.
fn seconds(bytes: &[u8]) -> Option<u64> {
    Some(bytes.get(..6)?.iter().fold(0, |time, byte| time << 8 | u64::from(*byte)))
}

/// The beginning of a message, with how many records each of its parts has.
fn message(kind: u8, parts: [u8; 3]) -> Result<Vec<u8>, String> {
    let mut id = [0; 2];
    rand::fill(&mut id).map_err(|_| "This server has no random numbers.")?;
    Ok(vec![id[0], id[1], kind, 0, 0, parts[0], 0, parts[1], 0, parts[2], 0, 0])
}

fn record(name: &[u8], kind: u16, class: u16, lifetime: u32, data: &[u8]) -> Vec<u8> {
    let length = (data.len() as u16).to_be_bytes();
    [name, &kind.to_be_bytes(), &class.to_be_bytes(), &lifetime.to_be_bytes(), &length, data].concat()
}

/// A record of an answer.
struct Found {
    /// 1 for the answer itself, 2 for what is said about the zone, 3 for the rest.
    part: usize,
    at: usize,
    name: String,
    kind: u16,
    data: Range<usize>,
}

/// All records of an answer. `None` if it is broken.
fn records(answer: &[u8]) -> Option<Vec<Found>> {
    let mut at = 12;
    for _ in 0..number(answer, 4)? {
        at = name_at(answer, at)?.1 + 4;
    }
    let mut found = Vec::new();
    for part in 1..4 {
        for _ in 0..number(answer, 4 + 2 * part)? {
            let (name, next) = name_at(answer, at)?;
            let start = next + 10;
            let data = start..start + usize::from(number(answer, next + 8)?);
            let end = data.end;
            found.push(Found { part, at, name, kind: number(answer, next)?, data });
            at = end;
        }
    }
    (at == answer.len()).then_some(found)
}

/// The server and the key that it takes changes with.
pub struct Server<'a> {
    place: &'a str,
    key: Key,
    client: Client,
    control: Arc<Control>,
}

impl<'a> Server<'a> {
    pub fn new(place: &'a str, key: &Path, control: Arc<Control>) -> Result<Self, String> {
        Ok(Self { place, key: Key::read(key)?, client: Client::new(&[], control.clone())?, control })
    }

    /// `zone` is set as soon as there may be a record.
    pub fn add(&self, name: &str, value: &str, zone: &mut Option<String>) -> Result<(), String> {
        let found = self.zone_of(name)?;
        let said = self.change(zone.insert(found), name, value, true)?;
        if said.is_err() {
            *zone = None;
        }
        said
    }

    /// Takes one value away. Others under the same name stay.
    pub fn remove(&self, zone: &str, name: &str, value: &str) -> Result<(), String> {
        self.change(zone, name, value, false)?
    }

    /// The zone that the server has for this name. Its first answer usually tells, also if there is no such name yet.
    fn zone_of(&self, name: &str) -> Result<String, String> {
        let place = self.place;
        let mut asked = name;
        loop {
            let mut question = message(0, [1, 0, 0])?;
            question.extend(wire(asked).ok_or_else(|| format!("{name:?} is no name for the DNS."))?);
            question.extend([SOA.to_be_bytes(), IN.to_be_bytes()].concat());
            let answer = self.ask(&question)?;
            let code = answer[3] & 15;
            if code == 2 {
                return Err(format!("{place} cannot answer for {asked} (SERVFAIL). Its log says why."));
            }
            // Only a server that has the zone itself says so with this bit.
            let is_its_own = answer[2] & 4 != 0 && matches!(code, 0 | 3);
            let found = records(&answer).filter(|_| is_its_own).unwrap_or_default();
            let is_alias = found.iter().any(|record| record.part == 1 && record.kind == CNAME);
            let above = |zone: &str| {
                let start = name.len().checked_sub(zone.len()).filter(|_| !zone.is_empty());
                start.is_some_and(|at| {
                    name.get(at..).is_some_and(|end| end.eq_ignore_ascii_case(zone)) && (at == 0 || name.as_bytes()[at - 1] == b'.')
                })
            };
            let zone = found.into_iter().find(|record| record.kind == SOA && record.part < 3 && above(&record.name));
            match (zone, asked.split_once('.')) {
                (Some(zone), _) if !is_alias => return Ok(zone.name.to_ascii_lowercase()),
                // An alias, perhaps from a record with a star, leads to another zone. The name above tells more.
                (_, Some((_, next))) if is_alias => asked = next,
                _ => return Err(format!("{place} has no zone for {name}. Name the server where the zone is changed.")),
            }
        }
    }

    /// Adds this value or takes it away. The outer error leaves open whether that has happened, the inner one is a refusal.
    fn change(&self, zone: &str, name: &str, value: &str, add: bool) -> Result<Result<(), String>, String> {
        let wire = |name: &str| wire(name).ok_or_else(|| format!("{name:?} is no name for the DNS."));
        // 40 stands for a change. It names the zone, what has to be so before, and what changes.
        let mut message = message(40, [1, u8::from(add), 1])?;
        message.extend(wire(zone)?);
        message.extend([SOA.to_be_bytes(), IN.to_be_bytes()].concat());
        if add {
            // Beside an alias there is no room for a record, and without this the server would pass over the change in silence.
            message.extend(record(&wire(name)?, CNAME, NONE, 0, &[]));
        }
        let text: Vec<_> = value.as_bytes().chunks(255).flat_map(|part| [&[part.len() as u8], part].concat()).collect();
        let (class, lifetime) = if add { (IN, 60) } else { (NONE, 0) };
        message.extend(record(&wire(name)?, TXT, class, lifetime, &text));
        let signature = self.key.sign(&mut message, &[], Signature::now());
        let answer = self.ask(&message)?;
        self.judge(zone, name, &signature, &answer)
    }

    /// What the answer to a change means. That it is made counts only with the signature of the key.
    fn judge(&self, zone: &str, name: &str, sent: &[u8], answer: &[u8]) -> Result<Result<(), String>, String> {
        let (place, Key { name: key, kind, file, .. }) = (self.place, &self.key);
        let broken = || format!("The answer of {place} cannot be read.");
        let found = records(answer).ok_or_else(broken)?;
        let last = found.last().filter(|record| record.part == 3 && record.kind == TSIG);
        let signed = last.map(|last| Signature::read(answer, &last.data).map(|with| (last, with)).ok_or_else(broken)).transpose()?;
        let is_good = signed.as_ref().is_some_and(|(last, with)| self.key.has_signed(sent, answer, last, with));
        let with = signed.map(|(_, with)| with).unwrap_or_default();
        let code = answer[3] & 15;
        // A server that does not know the key or its secret cannot sign its refusal.
        if !is_good && (code == 0 || !with.mac.is_empty()) {
            return Err(format!(
                "The answer of {place} is not signed with the key {key}, so it does not count. Is there something between that changes it?"
            ));
        }
        let clocks = |theirs: Option<u64>| {
            let apart = theirs.map_or("too far".to_string(), |theirs| format!("{} seconds", now().abs_diff(theirs)));
            format!("The clocks of this server and of {place} are {apart} apart, and {FUDGE} seconds are allowed. Set both right.")
        };
        if code == 0 {
            return if now().abs_diff(with.time) > u64::from(FUDGE) { Err(clocks(Some(with.time))) } else { Ok(Ok(())) };
        }
        Ok(Err(match (with.error, code) {
            (16, _) => format!("{place} has another secret for the key {key} than {file}. Both need the same."),
            (17, _) => format!("{place} does not know the key {key} with {kind}. It needs the same key as in {file}."),
            (18, _) => clocks(seconds(&with.other)),
            (_, 2) => format!(
                "{place} could not store the change (SERVFAIL). Its log says why. Often it may not write to the folder with the zone {zone}."
            ),
            (_, 4) => format!("{place} takes no changes over the DNS (RFC 2136). Allow them there for the zone {zone}."),
            (_, 5) => format!(
                "{place} does not let the key {key} change this record (REFUSED). It has to be the primary server of the zone, and BIND needs \
                 this line in the zone {zone}: update-policy {{ grant {key} name {name}. TXT; }};"
            ),
            (_, 7) => "The name is an alias (CNAME) there, and beside it there is no room for a TXT record. Remove the alias.".to_string(),
            (_, 9) => format!("{place} is not the primary server of the zone {zone}. Name the server where the zone is changed."),
            (_, 10) => format!("{place} does not count this name to the zone {zone}. Is there another zone between them?"),
            (_, code) => format!("{place} refuses the change with the error {code}. Its log may say more."),
        }))
    }

    /// Sends one message over TCP and waits for its answer.
    fn ask(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        let place = self.place;
        let bare = place.parse::<IpAddr>().is_ok().then_some((place, 53));
        let (host, port) = bare.or_else(|| split(place, 53)).ok_or_else(|| format!("{place:?} is no address of a DNS server."))?;
        let answer = self.client.reach(host, port, Instant::now() + LIMIT, false).and_then(|socket| {
            let stream = Timed { socket, until: Instant::now() + LIMIT };
            exchange(stream, message).map_err(|error| match error.kind() {
                ErrorKind::UnexpectedEof if !self.control.stopped() => {
                    format!("{place} ends the connection without an answer. Is it a DNS server, and may this server ask it?")
                }
                _ => self.client.explain(place, &error, LIMIT),
            })
        });
        self.control.release();
        let answer = answer.map_err(|why| if self.control.stopped() { "The server is stopping.".to_string() } else { why })?;
        // The same number, and the bit of an answer.
        if answer.len() < 12 || answer[..2] != message[..2] || answer[2] & 128 == 0 {
            return Err(format!("What {place} sends is no answer of a DNS server."));
        }
        Ok(answer)
    }
}

/// Over TCP the length stands before each message.
fn exchange(mut stream: Timed, message: &[u8]) -> io::Result<Vec<u8>> {
    stream.write_all(&[&(message.len() as u16).to_be_bytes(), message].concat())?;
    let mut length = [0; 2];
    stream.read_exact(&mut length)?;
    let mut answer = vec![0; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut answer)?;
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Dns, Way, dns::Records};
    use std::{env, fs, net::TcpListener, path::PathBuf, process, thread};

    const NAME: &str = "_acme-challenge.www.example.com";
    const GOOD: &str = r#"key "jet.example" { algorithm hmac-sha256; secret "c2VjcmV0"; };"#;
    const OTHER: &str = r#"key "jet.example" { algorithm hmac-sha256; secret "b3RoZXI="; };"#;

    fn file(name: &str, text: &str) -> PathBuf {
        let file = env::temp_dir().join(format!("jetgate-update-{}-{name}", process::id()));
        fs::write(&file, text).unwrap();
        file
    }

    fn key(name: &str, text: &str) -> Result<Key, String> {
        let file = file(name, text);
        let key = Key::read(&file);
        fs::remove_file(file).unwrap();
        key
    }

    #[test]
    fn a_key_file_is_read_and_a_broken_one_is_told_without_the_secret() {
        let turned = "# mine\nkey Jet.Example. { // two\n secret c2Vj/cmV0//8=; /* three\n */ algorithm HMAC-SHA512; }";
        for (name, text, kind) in [("good", GOOD, "hmac-sha256"), ("turned", turned, "hmac-sha512")] {
            let key = key(name, text).unwrap();
            assert_eq!((key.name.as_str(), key.kind), ("jet.example", kind));
        }
        for kind in ["hmac-md5", "hmac-md5.sig-alg.reg.int", "hmac-sha1"] {
            let why = key("weak", &GOOD.replace("hmac-sha256", kind)).err().unwrap();
            assert!(why.contains(&format!(" uses {kind}, ")) && why.contains("tsig-keygen -a hmac-sha256 jet.example"), "{why}");
        }
        assert!(key("strange", &GOOD.replace("sha256", "sha3")).err().unwrap().contains("not known here"));
        let two = [GOOD, OTHER].concat();
        let cut = GOOD.replace("\"; }", "; }");
        for text in ["", "c2VjcmV0", &two, &cut, &GOOD.replace("c2VjcmV0", "c2VjcmV0!"), &GOOD.replace("c2VjcmV0", "")] {
            let why = key("broken", text).err().unwrap();
            assert!(why.contains(" has to hold one key as tsig-keygen writes it: ") && !why.contains("c2Vj"), "{why}");
        }
        assert!(Key::read(Path::new("/nowhere/key")).err().unwrap().contains("cannot be read from /nowhere/key"));
    }

    /// The values come from another program that follows RFC 8945.
    #[test]
    fn the_signature_covers_what_the_standard_says() {
        let key = key("vector", GOOD).unwrap();
        let mut asked = b"\x12\x34\x28\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x06\0\x01".to_vec();
        let mut answer = b"\x12\x34\xa8\x05\0\0\0\0\0\0\0\0".to_vec();
        let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let at = |time| Signature { time, fudge: 300, ..Signature::default() };
        let first = key.sign(&mut asked, &[], at(1_800_000_000));
        assert_eq!(hex(&first), "158d68ba48b6baf9ea8f4dac07b3293c8573704fbded6d4f6fe29c57ae8d1ace");
        let second = key.sign(&mut answer, &first, at(1_800_000_001));
        assert_eq!(hex(&second), "e3a3e3063fadcc86b7316c036216580a9e3e6c4c8b8dc1cc899bdf9ba64d05af");
    }

    /// How the made-up server answers a change: the code, the error in the signature, and the key it signs with.
    #[derive(Clone, Copy)]
    struct Reply(u8, u16, Signed);

    #[derive(Clone, Copy, PartialEq)]
    enum Signed {
        With(&'static str),
        /// The record is there, but without a signature in it.
        Empty,
        Not,
    }

    /// A question for the zone gets example.com, each change the next reply. Ends after the last one and returns the changes.
    fn server(replies: &'static [Reply]) -> (String, thread::JoinHandle<Vec<Vec<u8>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let place = listener.local_addr().unwrap().to_string();
        let work = move || {
            let mut changes = Vec::new();
            while changes.len() < replies.len() {
                let mut socket = listener.accept().unwrap().0;
                let mut length = [0; 2];
                socket.read_exact(&mut length).unwrap();
                let mut asked = vec![0; usize::from(u16::from_be_bytes(length))];
                socket.read_exact(&mut asked).unwrap();
                let mut answer = if asked[2] == 0 {
                    let zone = record(&wire("Example.com").unwrap(), SOA, IN, 60, &[0; 22]);
                    [&asked[..2], &[0x84, 3, 0, 1, 0, 0, 0, 1, 0, 0], &asked[12..], &zone].concat()
                } else {
                    [&asked[..2], &[0xa8, replies[changes.len()].0, 0, 0, 0, 0, 0, 0, 0, 0]].concat()
                };
                if asked[2] != 0 {
                    let Reply(_, error, signed) = replies[changes.len()];
                    let last = records(&asked).unwrap().pop().unwrap();
                    let sent = Signature::read(&asked, &last.data).unwrap();
                    let good = key(&format!("server-{}", place_of(&listener)), GOOD).unwrap();
                    assert!(good.has_signed(&[], &asked, &last, &sent));
                    // One whose clock is wrong tells its own time.
                    let other = if error == 18 { (now() - 4000).to_be_bytes()[2..].to_vec() } else { Vec::new() };
                    let with = Signature { error, other, ..Signature::now() };
                    match signed {
                        Signed::With(text) => {
                            key(&format!("signs-{}", place_of(&listener)), text).unwrap().sign(&mut answer, &sent.mac, with);
                        }
                        Signed::Empty => good.attach(&mut answer, &with),
                        Signed::Not => {}
                    }
                    changes.push(asked);
                }
                socket.write_all(&[&(answer.len() as u16).to_be_bytes(), &answer[..]].concat()).unwrap();
            }
            changes
        };
        (place, thread::spawn(work))
    }

    fn place_of(listener: &TcpListener) -> u16 {
        listener.local_addr().unwrap().port()
    }

    /// Adds a record and removes it. Returns both results and the changes that the server was asked for.
    fn change(name: &str, replies: &'static [Reply]) -> (Result<(), String>, Vec<String>, Vec<Vec<u8>>) {
        let (key, (server, asked)) = (file(&format!("change-{name}"), GOOD), server(replies));
        let (dns, control) = (Dns { way: Way::Update { server, key: key.clone() }, seen_at: None }, Arc::default());
        let mut records = Records::new(&dns, &control);
        let added = records.add("www.example.com", "abc".to_string());
        // The record goes also when the server stops.
        control.stop();
        let left = records.remove();
        fs::remove_file(key).unwrap();
        (added, left, asked.join().unwrap())
    }

    const DONE: Reply = Reply(0, 0, Signed::With(GOOD));

    #[test]
    fn a_record_comes_and_goes() {
        let (added, left, asked) = change("good", &[DONE, DONE]);
        assert_eq!((added, left), (Ok(()), Vec::new()));
        let zone = b"\x07example\x03com\0\0\x06\0\x01";
        let name = wire(NAME).unwrap();
        let no_alias = record(&name, CNAME, NONE, 0, &[]);
        let add = [&zone[..], &no_alias, &record(&name, TXT, IN, 60, b"\x03abc")].concat();
        let remove = [&zone[..], &record(&name, TXT, NONE, 0, b"\x03abc")].concat();
        for (asked, parts, body) in [(&asked[0], [0, 1, 0, 1, 0, 1], add), (&asked[1], [0, 1, 0, 0, 0, 1], remove)] {
            assert_eq!((&asked[2..4], &asked[4..10]), (&[0x28, 0][..], &parts[..]));
            assert!(asked[12..].starts_with(&body));
        }
    }

    #[test]
    fn an_answer_that_nobody_signed_does_not_count() {
        for (name, signed) in [("other", Signed::With(OTHER)), ("empty", Signed::Empty), ("bare", Signed::Not)] {
            // It may be there, so it is taken away.
            let replies: &[Reply] = Box::leak(Box::new([Reply(0, 0, signed), DONE]));
            let (added, left, _) = change(name, replies);
            assert!(added.unwrap_err().contains(" is not signed with the key jet.example, so it does not count. "));
            assert_eq!(left, Vec::<String>::new());
        }
    }

    #[test]
    fn a_refusal_says_what_to_do_and_leaves_nothing_to_remove() {
        let signed = Signed::With(GOOD);
        let cases = [
            (Reply(9, 17, Signed::Empty), " does not know the key jet.example with hmac-sha256. "),
            (Reply(9, 16, Signed::Empty), " has another secret for the key jet.example than "),
            (Reply(9, 18, signed), " are 4000 seconds apart, and 300 seconds are allowed. "),
            (Reply(5, 0, signed), "grant jet.example name _acme-challenge.www.example.com. TXT; };"),
            (Reply(5, 0, Signed::Not), " (REFUSED). "),
            (Reply(9, 0, signed), " is not the primary server of the zone example.com. "),
            (Reply(10, 0, signed), " does not count this name to the zone example.com. "),
            (Reply(2, 0, signed), " (SERVFAIL). "),
            (Reply(4, 0, Signed::Not), " takes no changes over the DNS "),
            (Reply(7, 0, signed), " is an alias (CNAME) there"),
        ];
        for (at, (reply, part)) in cases.into_iter().enumerate() {
            let (added, left, _) = change(&format!("refusal-{at}"), Box::leak(Box::new([reply])));
            let why = added.unwrap_err();
            assert!(why.starts_with("The record _acme-challenge.www.example.com could not be added. ") && why.contains(part), "{why}");
            assert!(!why.contains("c2Vj"), "{why}");
            assert_eq!(left, Vec::<String>::new());
        }
    }

    #[test]
    fn a_server_that_says_nothing_is_named() {
        let key = file("silent", GOOD);
        let why = |place: &str, control| Server::new(place, &key, control).unwrap().add(NAME, "abc", &mut None).unwrap_err();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let place = listener.local_addr().unwrap().to_string();
        // The end of the server ends the wait too.
        let control = Arc::new(Control::default());
        let stops = control.clone();
        let started = Instant::now();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            stops.stop();
        });
        assert_eq!(why(&place, control), "The server is stopping.");
        assert!(started.elapsed() < Duration::from_secs(5));
        // Each connection ends at once.
        thread::spawn(move || listener.incoming().for_each(drop));
        let said = why(&place, Arc::default());
        assert!(said.contains(&place), "{said}");
        assert!(why("127.0.0.1:1", Arc::default()).starts_with("No connection to 127.0.0.1. "));
        assert!(why("ns.example.com:x", Arc::default()).contains(" is no address of a DNS server."));
        fs::remove_file(key).unwrap();
    }

    /// Only with a server of one's own: JETGATE_DNS="ADDRESS KEY-FILE NAME". The second of two values stays there.
    #[test]
    fn a_real_server_takes_changes() {
        let Ok(set) = env::var("JETGATE_DNS") else { return };
        let [place, key, name] = set.split(' ').collect::<Vec<_>>().try_into().unwrap();
        let server = Server::new(place, Path::new(key), Arc::default()).unwrap();
        let mut zone = None;
        server.add(name, "one", &mut zone).unwrap();
        server.add(name, "two", &mut zone).unwrap();
        server.remove(&zone.unwrap(), name, "one").unwrap();
    }
}
