//! What a page needs, told before the page itself: 103 Early Hints, RFC 8297. Nobody has to write it down, because the pages say it.
//! What the application had in the head of a page is told to whoever opens it after. A page that is here already is read when it is asked
//! for: a browser needs some time before it looks into a page, but follows a hint at once.
use super::{Client, Plan};
use crate::{
    clock,
    files::File,
    http::{self, Headers, values},
    known::Known,
    route,
};
use cache::{Forms, Room, Stored};
use compress::Unzip;
use config::quick::Mixer;
use std::{
    collections::HashMap,
    hash::{BuildHasher, Hasher, RandomState},
    mem,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

/// Files that are told for one page.
const MOST: usize = 20;
/// Bytes of a page in which its head has to end.
const FAR: usize = 512 * 1024;
/// Bytes of a tag. A longer one brings a whole picture along.
const TAG: usize = 4096;
/// Bytes of an address.
const LONG: usize = 500;
/// Pages that are known, and hosts. After that all of them start anew.
const PAGES: usize = 4096;

/// What a file is, as it is said in a line `Link`.
type Name = Arc<str>;

/// What all workers know about the pages of all sites.
#[derive(Default)]
pub struct Hints {
    hasher: RandomState,
    seen: Seen,
    lists: Mutex<Lists>,
}

#[derive(Default)]
struct Lists {
    /// What the last answer for a page has named.
    pages: HashMap<u64, Vec<Named>>,
    hosts: HashMap<u64, Host>,
}

struct Named {
    name: Name,
    /// Two answers have named it, so it is not made for one visitor.
    is_sure: bool,
}

/// What the pages of a host have in common.
#[derive(Default)]
struct Host {
    last: u64,
    named: Vec<Name>,
    common: Vec<Name>,
}

/// Which paths may have a page: a bit for each. An answer that is no page asks here first, so that because of it no worker waits for the
/// others. Two paths may share a bit, which costs no more than a look at the lists.
struct Seen([AtomicU64; 256]);

impl Default for Seen {
    fn default() -> Self {
        Self([const { AtomicU64::new(0) }; 256])
    }
}

impl Seen {
    fn bit(&self, path: &[u8]) -> (&AtomicU64, u64) {
        let mut mixer = Mixer::default();
        mixer.write(path);
        let hash = mixer.finish();
        (&self.0[(hash >> 6) as usize % self.0.len()], 1 << (hash % 64))
    }

    fn add(&self, path: &[u8]) {
        let (word, bit) = self.bit(path);
        word.fetch_or(bit, Relaxed);
    }

    fn may_have(&self, path: &[u8]) -> bool {
        let (word, bit) = self.bit(path);
        word.load(Relaxed) & bit != 0
    }

    fn clear(&self) {
        self.0.iter().for_each(|word| word.store(0, Relaxed));
    }
}

impl Hints {
    fn lists(&self) -> MutexGuard<'_, Lists> {
        self.lists.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn keys(&self, host: &[u8], path: &[u8]) -> (u64, u64) {
        (self.hasher.hash_one(host), self.hasher.hash_one((host, path)))
    }

    /// What this page needs, or what all pages of its host need if nobody has opened it yet.
    fn line(&self, host: &[u8], path: &[u8]) -> Option<String> {
        let ((host, page), lists) = (self.keys(host, path), self.lists());
        let names: Vec<&str> = match lists.pages.get(&page) {
            Some(named) => named.iter().filter(|one| one.is_sure).map(|one| &*one.name).collect(),
            None => lists.hosts.get(&host)?.common.iter().map(|name| &**name).collect(),
        };
        line(names)
    }

    /// An address that only one answer has named may be made for one visitor, or for one moment. So two have to name it: those for this
    /// page, or for two pages of the host. An answer for somebody who is known (not `is_open`) only shows what is still needed.
    fn learn(&self, host: &[u8], path: &[u8], named: Vec<Name>, is_open: bool) {
        let ((host, page), mut lists) = (self.keys(host, path), self.lists());
        let Lists { pages, hosts } = &mut *lists;
        if pages.len() >= PAGES {
            pages.clear();
            self.seen.clear();
        }
        if hosts.len() >= PAGES {
            hosts.clear();
        }
        // Before the page is there: whoever has to forget it from now on waits for the lock.
        self.seen.add(path);
        let host = hosts.entry(host).or_default();
        if is_open {
            let of_all: Vec<_> = named.iter().filter(|name| is_for_all(name, path)).cloned().collect();
            if host.last == page {
                // A new version can retire a file immediately. A new file still needs a second page.
                host.common.retain(|name| of_all.contains(name));
            } else {
                host.common = host.named.iter().filter(|name| of_all.contains(name)).cloned().collect();
            }
            (host.last, host.named) = (page, of_all);
        } else if !named.is_empty() && !named.iter().any(|name| host.common.contains(name)) {
            // The site looks different by now.
            host.common.clear();
        }
        let before = pages.remove(&page).unwrap_or_default();
        let named = named.into_iter().filter_map(|name| {
            let same = before.iter().map(|one| &one.name).chain(&host.common).find(|one| **one == name).cloned();
            let is_sure = same.is_some();
            (is_open || is_sure).then(|| Named { name: same.unwrap_or(name), is_sure })
        });
        pages.insert(page, named.collect());
    }

    /// There is no page any more, or one that cannot be read.
    fn forget(&self, host: &[u8], path: &[u8]) {
        let ((_, page), mut lists) = (self.keys(host, path), self.lists());
        if let Some(named) = lists.pages.get_mut(&page) {
            named.clear();
        }
    }
}

fn order(name: &str) -> usize {
    ["; as=style", "; as=font"].iter().position(|kind| name.contains(kind)).unwrap_or(2)
}

/// The style sheets come first, then the fonts. A browser asks in this order, and without the style sheets it shows nothing.
fn line(mut names: Vec<&str>) -> Option<String> {
    names.sort_by_key(|name| order(name));
    (!names.is_empty()).then(|| format!("link: {}\r\n", names.join(", ")))
}

/// Whether other pages may need this file as well. One that has a word of the address of its page in its own does not: the word may be
/// a secret, as in a link that somebody was sent.
fn is_for_all(name: &str, path: &[u8]) -> bool {
    let (address, path) = (name.trim_start_matches('<').split('>').next().unwrap_or_default(), String::from_utf8_lossy(path));
    let words = |text| str::split(text, |c: char| !c.is_ascii_alphanumeric()).filter(|word| !word.is_empty());
    address.starts_with('/') && !words(address).any(|word| words(&path).any(|one| one.eq_ignore_ascii_case(word)))
}

/// Whether somebody may want to open a page. A program does not say so.
fn may_open(known: &Known) -> bool {
    let (settings, is_get) = (&known.area.settings, !known.sends() && !known.is_head());
    // Where jetgate changes the text, a page may need other files than it says.
    let is_wanted = settings.early_hints && settings.replace.is_empty() && settings.includes.is_none() && is_get;
    is_wanted && known.header(b"sec-fetch-dest").next().is_none_or(|what| what == b"document")
}

/// Whether a browser opens a page, and not a program that may not know what a 103 is.
fn is_opened(known: &Known) -> bool {
    may_open(known) && known.header(b"sec-fetch-dest").next().is_some()
}

fn is_html(kind: Option<&[u8]>) -> bool {
    const HTML: &[u8] = b"text/html";
    kind.and_then(|kind| kind.get(..HTML.len())).is_some_and(|kind| kind.eq_ignore_ascii_case(HTML))
}

/// The coding of a page that can be read: gzip or none.
fn is_zipped(coding: Option<&[u8]>) -> Option<bool> {
    match coding {
        None => Some(false),
        Some(coding) => coding.eq_ignore_ascii_case(b"gzip").then_some(true),
    }
}

/// Whether everybody would get the same answer, as far as the request and the configuration tell.
fn is_open(known: &Known) -> bool {
    let settings = &known.area.settings;
    let for_all = settings.access.iter().find(|(_, net, _)| net.is_none()).is_none_or(|&(lets_in, ..)| lets_in);
    let has = |name| known.header(name).next().is_some();
    let is_known = known.visitor.secure.as_ref().is_some_and(|secure| secure.identity.is_some());
    let asks = settings.login.is_some()
        || settings.token.is_some()
        || settings.sign_in.is_some()
        || settings.ask.is_some()
        || settings.signed.is_some();
    // A login on the way there may have let them in.
    let is_known = is_known || known.rare.signed_in.is_some() || !known.user.is_empty();
    for_all && !asks && !is_known && !has(b"cookie") && !has(b"authorization")
}

fn host(known: &Known) -> Vec<u8> {
    known.header(b"host").next().unwrap_or_default().to_ascii_lowercase()
}

/// Tells a browser what the page will need, while the application still works on it.
pub fn tell(client: &Client<'_>, plan: &mut Plan<'_>) {
    let Client::Many(client) = client else { return };
    if !mem::replace(&mut plan.is_told, true)
        && is_opened(&plan.known)
        && let Some(line) = plan.known.setup.live.hints.line(&host(&plan.known), plan.known.asked_path())
    {
        client.hint(line.as_bytes());
    }
}

/// The same for a page that is here already.
pub fn tell_whole(client: &Client<'_>, plan: &mut Plan<'_>) {
    if let (Client::Many(client), Some(lines), false) = (client, plan.hint.take(), plan.is_told) {
        plan.is_told = true;
        client.hint(&lines);
    }
}

/// What a page out of the store needs. This names nothing that the visitor does not get anyway.
pub fn of_page(known: &Known, page: &Stored) -> Option<Vec<u8>> {
    let value = |name| values(page.head(), name).next();
    if !is_opened(known) || page.status() != 200 || !is_html(value(b"content-type")) {
        return None;
    }
    let room = |bytes| super::cached::store(known)?.room(bytes, clock::since_1970());
    of_whole(known, page.forms(), room, |host| {
        let mut head = Head::new(host, is_zipped(value(b"content-encoding"))?);
        values(page.head(), b"link").for_each(|value| head.header(value));
        let _ = page.pieces().iter().any(|piece| head.take(piece));
        Some(head)
    })
}

pub fn of_file(known: &Known, file: &File) -> Option<Vec<u8>> {
    if !is_opened(known) || !is_html(Some(route::kind_of(&known.area.settings, known.path()).as_bytes())) {
        return None;
    }
    of_whole(
        known,
        file.forms(),
        |bytes| file.room(bytes),
        |host| {
            let mut head = Head::new(host, false);
            head.take(file.held()?);
            Some(head)
        },
    )
}

/// What stands beside the smaller forms of a page, or what `read` finds in it.
fn of_whole(
    known: &Known,
    forms: &Forms,
    room: impl FnOnce(u64) -> Option<Room>,
    read: impl FnOnce(&[u8]) -> Option<Head>,
) -> Option<Vec<u8>> {
    // Whether an address is of the same host depends on the host.
    let host = host(known);
    let own = |note: &[u8]| note.strip_prefix(&host[..])?.strip_prefix(b"\n").map(<[u8]>::to_vec);
    let lines = match forms.note().and_then(own) {
        Some(lines) => lines,
        None => {
            let head = read(&host)?;
            let lines = line(head.named.iter().map(|name| &**name).collect()).unwrap_or_default().into_bytes();
            let note = [&host, &b"\n"[..], &lines].concat();
            if let Some(room) = forms.note().is_none().then(|| room(note.len() as u64)).flatten() {
                forms.keep_note(note.into(), room);
            }
            lines
        }
    };
    (!lines.is_empty()).then_some(lines)
}

/// Hands on what an application says before its answer.
pub fn hand_on(client: &Client<'_>, known: &Known<'_>, head: &[u8]) {
    let Client::Many(client) = client else { return };
    let mut fields = http::Fields::new();
    if let http::Head::Ok(r) = http::response(head, false, &mut fields)
        && r.status == 103
        && is_opened(known)
    {
        let mut lines = Vec::new();
        for (name, value) in r.headers.iter().filter(|field| field.0.eq_ignore_ascii_case(b"link")) {
            http::write_field(name, value, &mut lines);
        }
        if !lines.is_empty() {
            client.hint(&lines);
        }
    }
}

/// Reads the head of a page while it passes by.
pub struct Learner {
    hints: Arc<Hints>,
    host: Vec<u8>,
    path: Vec<u8>,
    is_open: bool,
    head: Head,
}

impl Learner {
    pub fn new(known: &Known, r: &http::Response) -> Option<Box<Self>> {
        // With a query it may be another page, or the same one for somebody who comes from an advertisement.
        if !may_open(known) || known.is_page || known.target().contains(&b'?') || matches!(r.status, 304 | 500..) {
            return None;
        }
        let hints = &known.setup.live.hints;
        let is_page = r.status == 200 && is_html(r.header(b"content-type"));
        let Some(is_zipped) = is_page.then(|| is_zipped(r.header(b"content-encoding"))).flatten() else {
            if hints.seen.may_have(known.asked_path()) {
                hints.forget(&host(known), known.asked_path());
            }
            return None;
        };
        let (host, path) = (host(known), known.asked_path().to_vec());
        let mut head = Head::new(&host, is_zipped);
        r.all(b"link").for_each(|value| head.header(value));
        Some(Box::new(Self { hints: hints.clone(), host, path, is_open: is_open(known), head }))
    }

    /// Returns whether it has seen enough.
    pub fn read(&mut self, part: &[u8], is_last: bool) -> bool {
        let is_done = self.head.take(part) || is_last;
        if is_done {
            self.hints.learn(&self.host, &self.path, mem::take(&mut self.head.named), self.is_open);
        }
        is_done
    }
}

/// The head of a page, as far as it has come.
#[derive(Default)]
struct Head {
    host: Vec<u8>,
    /// Some applications compress their pages.
    zip: Option<Box<Unzip>>,
    /// The start of a tag whose end has not come yet.
    rest: Vec<u8>,
    seen: usize,
    /// The end of what is no part of the page itself, such as a script.
    until: Option<&'static [u8]>,
    has_base: bool,
    named: Vec<Name>,
}

impl Head {
    fn new(host: &[u8], is_zipped: bool) -> Self {
        Self { host: host.to_vec(), zip: is_zipped.then(Box::default), ..Self::default() }
    }

    /// Reads these bytes of the answer. Returns whether that was enough.
    fn take(&mut self, part: &[u8]) -> bool {
        let Some(mut zip) = self.zip.take() else { return self.read(part) };
        let wants_more = zip.read(part, |text| self.read(text));
        self.zip = Some(zip);
        !wants_more
    }

    fn read(&mut self, part: &[u8]) -> bool {
        self.seen += part.len();
        self.rest.extend_from_slice(part);
        let text = mem::take(&mut self.rest);
        let mut rest = &text[..];
        loop {
            if let Some(end) = self.until {
                let Some(at) = rest.windows(end.len()).position(|part| part.eq_ignore_ascii_case(end)) else {
                    rest = &rest[(rest.len() + 1).saturating_sub(end.len())..];
                    break;
                };
                (rest, self.until) = (&rest[at + end.len()..], None);
            }
            let Some(at) = rest.iter().position(|&c| c == b'<') else {
                rest = &[];
                break;
            };
            rest = &rest[at..];
            if rest.starts_with(b"<!--") {
                (rest, self.until) = (&rest[4..], Some(&b"-->"[..]));
                continue;
            }
            let Some(end) = find(rest, b'>').filter(|_| rest.len() >= 4) else { break };
            let tag = &rest[1..end];
            rest = &rest[end + 1..];
            let name = tag.split(|c| c.is_ascii_whitespace() || *c == b'/').next().unwrap_or_default();
            match &*name.to_ascii_lowercase() {
                b"link" => self.link(&tag[name.len()..]),
                b"base" => self.has_base = true,
                b"script" => self.until = Some(b"</script"),
                b"style" => self.until = Some(b"</style"),
                b"noscript" => self.until = Some(b"</noscript"),
                b"template" => self.until = Some(b"</template"),
                b"title" => self.until = Some(b"</title"),
                b"body" => return true,
                b"" if tag.get(1..5).is_some_and(|name| name.eq_ignore_ascii_case(b"head")) => return true,
                _ => {}
            }
        }
        self.rest = rest.to_vec();
        self.seen > FAR || self.rest.len() > TAG
    }

    /// An application can name files in front of its page as well: `</a.css>; rel=preload; as=style, </b.woff2>; rel=preload; as=font`.
    fn header(&mut self, mut value: &[u8]) {
        while let Some(start) = value.iter().position(|&c| c == b'<') {
            let Some(end) = value[start..].iter().position(|&c| c == b'>') else { return };
            let (address, rest) = (&value[start + 1..start + end], &value[start + end + 1..]);
            let (more, rest) = rest.split_at(find(rest, b',').unwrap_or(rest.len()));
            if !address.contains(&b'"') {
                let more: Vec<u8> = more.iter().map(|&c| if c == b';' { b' ' } else { c }).collect();
                self.link(&[b"href=\"", address, b"\" ", &more].concat());
            }
            value = rest;
        }
    }

    fn link(&mut self, mut tag: &[u8]) {
        let (mut rel, mut href, mut kind, mut more) = (Vec::new(), Vec::new(), Vec::new(), String::new());
        while let Some((name, value)) = next_attribute(&mut tag) {
            match &*name {
                b"rel" => rel = value.to_ascii_lowercase(),
                b"href" => href = value,
                b"as" => kind = value.to_ascii_lowercase(),
                b"crossorigin" if value.eq_ignore_ascii_case(b"use-credentials") => more.push_str("; crossorigin=use-credentials"),
                b"crossorigin" => more.push_str("; crossorigin"),
                b"type" if value.iter().all(|c| c.is_ascii_alphanumeric() || b"/+-.".contains(c)) => {
                    more.push_str(&format!("; type=\"{}\"", String::from_utf8_lossy(&value)));
                }
                b"fetchpriority" if value == b"high" => more.push_str("; fetchpriority=high"),
                b"media" if value.is_empty() || value == b"all" || value == b"screen" => {}
                // It may not be wanted here, or has to be the same in every detail.
                b"media" | b"disabled" | b"integrity" | b"imagesrcset" => return,
                _ => {}
            }
        }
        let is = |word: &[u8]| rel.split(u8::is_ascii_whitespace).any(|one| one == word);
        let kind = match &*kind {
            _ if is(b"stylesheet") && !is(b"alternate") => {
                more = more.replace("; type=\"text/css\"", "");
                "style"
            }
            b"style" if is(b"preload") => "style",
            b"font" if is(b"preload") => "font",
            b"image" if is(b"preload") => "image",
            _ => return,
        };
        if self.named.len() == MOST && kind == "image" {
            return;
        }
        let Some(address) = self.address(&href) else { return };
        let name = format!("<{address}>; rel=preload; as={kind}{more}");
        let start = &name[..=name.find('>').unwrap_or_default()];
        // A style sheet is often named twice, for the preload and for the page.
        if self.named.iter().any(|known| known.starts_with(start)) {
            return;
        }
        if self.named.len() == MOST {
            // Keep earlier links of the same kind. Make room at the expense of the last, least urgent link.
            let Some((at, last)) = self.named.iter().enumerate().max_by_key(|(_, known)| order(known)) else { return };
            if order(&name) >= order(last) {
                return;
            }
            self.named.remove(at);
        }
        self.named.push(name.into());
    }

    /// How a file of the same host is asked for. Others may depend on who asks.
    fn address(&self, href: &[u8]) -> Option<String> {
        let href = str::from_utf8(href).ok()?.trim().replace("&amp;", "&").replace("&#038;", "&").replace("&#38;", "&");
        let own = href.strip_prefix("https:").filter(|own| own.starts_with("//")).unwrap_or(&href);
        let path = match own.strip_prefix("//") {
            Some(whole) => {
                let (host, path) = whole.split_at(whole.find('/')?);
                host.as_bytes().eq_ignore_ascii_case(&self.host).then_some(path)?
            }
            None => own,
        };
        let is_fine = (1..=LONG).contains(&path.len())
            && path.bytes().all(|c| c.is_ascii_graphic() && !b"<>\"\\".contains(&c))
            && (path.starts_with('/') || !self.has_base && !path.contains(':') && !path.starts_with(['?', '#']));
        is_fine.then(|| path.to_owned())
    }
}

/// Where this sign is. What stands in quotes does not count.
fn find(text: &[u8], sign: u8) -> Option<usize> {
    let mut quote = None;
    text.iter().position(|&c| {
        match quote {
            Some(end) if c == end => quote = None,
            None if c == b'"' || c == b'\'' => quote = Some(c),
            None => return c == sign,
            Some(_) => {}
        }
        false
    })
}

/// Takes the next name with its value from the start of a tag. The name is in small letters.
fn next_attribute(tag: &mut &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let start = tag.iter().position(|c| !c.is_ascii_whitespace() && *c != b'/')?;
    let rest = &tag[start..];
    let end = rest.iter().position(|c| c.is_ascii_whitespace() || *c == b'=').unwrap_or(rest.len());
    let (name, rest) = rest.split_at(end);
    let Some(value) = rest.trim_ascii_start().strip_prefix(b"=").map(<[u8]>::trim_ascii_start) else {
        *tag = rest;
        return Some((name.to_ascii_lowercase(), Vec::new()));
    };
    let (value, rest) = match value.first() {
        Some(&quote @ (b'"' | b'\'')) => {
            let end = value[1..].iter().position(|&c| c == quote).map_or(value.len(), |at| at + 1);
            (&value[1..end], value.get(end + 1..).unwrap_or_default())
        }
        _ => value.split_at(value.iter().position(u8::is_ascii_whitespace).unwrap_or(value.len())),
    };
    *tag = rest;
    Some((name.to_ascii_lowercase(), value.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a head names, however it is cut into pieces.
    fn named(text: &str) -> Vec<String> {
        let read = |size: usize| {
            let mut head = Head { host: b"example.com".to_vec(), ..Head::default() };
            let is_done = text.as_bytes().chunks(size).any(|part| head.read(part));
            (is_done, head.named.iter().map(|name| name.to_string()).collect::<Vec<_>>())
        };
        let whole = read(text.len().max(1));
        for size in [1, 2, 3, 7, 50] {
            assert_eq!(read(size), whole, "in pieces of {size}");
        }
        whole.1
    }

    #[test]
    fn what_a_head_names() {
        assert_eq!(
            named(
                "<!DOCTYPE html><html><head><title>a <link rel=stylesheet href=/title.css></title>
                <LINK REL='stylesheet' HREF='/a.css?ver=1&#038;x=2' media=all>
                <link rel=\"preload\" href=\"/fonts/b.woff2\" as=\"font\" type=\"font/woff2\" crossorigin>
                <link rel=stylesheet href=c.css type=\"text/css\" /><link rel=\"stylesheet\" crossorigin href=\"https://example.com/d.css\">
                <link rel=preload as=image href=//EXAMPLE.com/e.avif fetchpriority=high>
                <link rel=preload as=style href=/a.css?ver=1&amp;x=2 onload=\"this.rel='stylesheet'\">
                </head><body><link rel=stylesheet href=/late.css>"
            ),
            [
                "</a.css?ver=1&x=2>; rel=preload; as=style",
                "</fonts/b.woff2>; rel=preload; as=font; type=\"font/woff2\"; crossorigin",
                "<c.css>; rel=preload; as=style",
                "</d.css>; rel=preload; as=style; crossorigin",
                "</e.avif>; rel=preload; as=image; fetchpriority=high",
            ]
        );
    }

    #[test]
    fn what_is_left_out() {
        for tag in [
            "<link rel=stylesheet href=https://example.org/a.css>",
            "<link rel=stylesheet href=//cdn.example.com/a.css>",
            "<link rel=stylesheet href=http://example.com/a.css>",
            "<link rel=stylesheet href=https://example.com:8443/a.css>",
            "<link rel=stylesheet href=https:/a.css>",
            "<link rel=stylesheet href=/\\example.org/a.css>",
            "<link rel=stylesheet href='/a b.css'>",
            "<link rel=stylesheet href='/a>.css'>",
            "<link rel=stylesheet href=data:text/css,a>",
            "<link rel=stylesheet href>",
            "<link rel=stylesheet>",
            "<link rel=stylesheet href=/a.css media=print>",
            "<link rel=stylesheet href=/a.css media='(min-width: 60em)'>",
            "<link rel=stylesheet href=/a.css disabled>",
            "<link rel=stylesheet href=/a.css integrity=sha256-x>",
            "<link rel='alternate stylesheet' href=/a.css>",
            "<link rel=preload as=script href=/a.js>",
            "<link rel=preload as=image imagesrcset='/a.webp 1x' href=/a.webp>",
            "<link rel=modulepreload href=/a.js>",
            "<link rel=icon href=/a.png>",
            "<base href=/x/><link rel=stylesheet href=a.css>",
            "<!-- <link rel=stylesheet href=/a.css> -->",
            "<!--[if IE]><link rel=stylesheet href=/a.css><![endif]-->",
            "<script>'<link rel=stylesheet href=/a.css>'</script>",
            "<style>/* <link rel=stylesheet href=/a.css> */</style>",
            "<noscript><link rel=stylesheet href=/a.css></noscript>",
            "<template><link rel=stylesheet href=/a.css></template>",
            "</head><link rel=stylesheet href=/a.css>",
            "<BODY class=x><link rel=stylesheet href=/a.css>",
            "<header-x rel=stylesheet href=/a.css>",
        ] {
            assert_eq!(named(tag), [""; 0], "{tag}");
        }
        assert_eq!(named("<script>\"</scrip\"</SCRIPT ><link rel=stylesheet href=/a.css>").len(), 1);
        assert_eq!(named(&"<link rel=stylesheet href=/X.css>".repeat(9)).len(), 1);
        let many: String = (0..99).map(|i| format!("<link rel=stylesheet href=/{i}.css>")).collect();
        assert_eq!(named(&many).len(), MOST);
    }

    #[test]
    fn the_limit_leaves_room_for_styles_and_fonts() {
        let mut page: String = (0..MOST).map(|i| format!("<link rel=preload as=image href=/{i}.png>")).collect();
        page.push_str("<link rel=preload as=font href=/ui.woff2><link rel=stylesheet href=/style.css>");
        let links = named(&page);
        assert_eq!(links.len(), MOST);
        let header = line(links.iter().map(String::as_str).collect()).unwrap();
        assert!(header.starts_with("link: </style.css>; rel=preload; as=style, </ui.woff2>; rel=preload; as=font, </0.png>"));
        assert!(header.contains("</17.png>") && !header.contains("</18.png>"));
        let fonts: String = (0..MOST).map(|i| format!("<link rel=preload as=font href=/{i}.woff2>")).collect();
        let links = named(&format!("{fonts}<link rel=stylesheet href=/style.css>"));
        assert_eq!(links.len(), MOST);
        assert!(links.last().unwrap().starts_with("</style.css>"));
    }

    #[test]
    fn what_stands_in_front_of_a_page() {
        let mut head = Head { host: b"example.com".to_vec(), ..Head::default() };
        head.header(b"<https://example.com/api/>; rel=\"https://api.w.org/\", </a.css>; rel=preload; as=style; nopush,");
        head.header(b"</b.woff2>; rel=preload; as=\"font\"; crossorigin=\"\"; type=\"font/woff2\",</c.js>;rel=preload;as=script");
        head.header(b"</d.webp>; rel=\"preload\"; as=image; imagesrcset=\"/d.webp 1x, /e.webp 2x\", </f\"g.css>; rel=preload; as=style, <");
        head.read(b"<link rel=stylesheet href=/a.css><link rel=stylesheet href=/h.css>");
        assert_eq!(
            head.named.iter().map(|name| &**name).collect::<Vec<_>>(),
            [
                "</a.css>; rel=preload; as=style",
                "</b.woff2>; rel=preload; as=font; crossorigin; type=\"font/woff2\"",
                "</h.css>; rel=preload; as=style",
            ]
        );
    }

    #[test]
    fn two_have_to_name_it() {
        let hints = Hints::default();
        let of = |names: &[&str]| names.iter().map(|&name| name.into()).collect();
        let learn = |path: &str, names: &[&str]| hints.learn(b"a", path.as_bytes(), of(names), true);
        let line = |host: &str, path: &str| hints.line(host.as_bytes(), path.as_bytes()).unwrap_or_default().replace("\r\n", "");
        learn("/", &["</a>", "</b>", "<c>"]);
        assert_eq!((&*line("a", "/"), &*line("a", "/x")), ("", ""));
        // The same page once more.
        learn("/", &["</a>", "</b2>", "<c>"]);
        assert_eq!((&*line("a", "/"), &*line("a", "/x")), ("link: </a>, <c>", ""));
        // Another page: what both name is needed by all.
        learn("/x", &["</y>", "</a>", "<c>"]);
        assert_eq!((&*line("a", "/x"), &*line("a", "/new"), &*line("b", "/new")), ("link: </a>", "link: </a>", ""));
        // A page that needs nothing is told nothing.
        assert!(!hints.seen.may_have(b"/plain"));
        learn("/plain", &[]);
        assert_eq!(line("a", "/plain"), "");
        // Only what may be a page is looked for when an answer is none.
        assert!([&b"/"[..], b"/x", b"/plain"].iter().all(|path| hints.seen.may_have(path)));
        assert!((0..100).filter(|n| hints.seen.may_have(format!("/style{n}.css").as_bytes())).count() < 5);
        // A new version of the site.
        learn("/", &["</n>"]);
        assert_eq!((&*line("a", "/"), &*line("a", "/new")), ("", ""));
        learn("/x", &["</n>"]);
        learn("/", &["</n>"]);
        assert_eq!((&*line("a", "/"), &*line("a", "/x"), &*line("a", "/new")), ("link: </n>", "link: </n>", "link: </n>"));
        hints.forget(b"a", b"/");
        hints.forget(b"a", b"/other");
        assert_eq!((&*line("a", "/"), &*line("a", "/other")), ("", "link: </n>"));
    }

    #[test]
    fn a_new_stylesheet_replaces_the_old_one_on_the_next_distinct_page() {
        let hints = Hints::default();
        let learn =
            |path: &str, names: &[&str]| hints.learn(b"shop", path.as_bytes(), names.iter().map(|&name| name.into()).collect(), true);
        let another = || hints.line(b"shop", b"/unseen").unwrap_or_default();
        let old = ["</base.css>", "</old.css>"];
        let new = ["</base.css>", "</new.css>"];
        learn("/one", &old);
        learn("/two", &old);
        assert_eq!(another(), "link: </base.css>, </old.css>\r\n");
        learn("/two", &new);
        assert_eq!(another(), "link: </base.css>\r\n");
        learn("/two", &new);
        assert_eq!(another(), "link: </base.css>\r\n");
        learn("/three", &new);
        assert_eq!(another(), "link: </base.css>, </new.css>\r\n");
        learn("/three", &[]);
        assert_eq!(another(), "");
    }

    #[test]
    fn nobody_hears_what_belongs_to_somebody() {
        let hints = Hints::default();
        let learn = |path: &str, names: &[&str], is_open| {
            hints.learn(b"a", path.as_bytes(), names.iter().map(|&name| name.into()).collect(), is_open);
        };
        let line = |path: &str| hints.line(b"a", path.as_bytes()).unwrap_or_default().replace("\r\n", "");
        // Two pages of a link that somebody was sent.
        learn("/invite/s3cret", &["</themes/s3cret.css>", "</all.css>"], true);
        learn("/invite/s3cret/next", &["</themes/s3cret.css>", "</all.css>"], true);
        assert_eq!((&*line("/"), &*line("/invite/s3cret/next")), ("link: </all.css>", "link: </all.css>"));
        // Whoever is known only takes away.
        for _ in 0..3 {
            learn("/account", &["</of/me.css>", "</all.css>"], false);
        }
        assert_eq!(line("/account"), "link: </all.css>");
        learn("/account", &["</of/me.css>"], false);
        assert_eq!((&*line("/account"), &*line("/")), ("", ""));
    }
}
