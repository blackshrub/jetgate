//! What a page needs, told before the application has the page ready: 103 Early Hints, RFC 8297. Nobody has to write it down, because
//! the pages say it themselves. What the head of a page names is told to whoever opens it after.
use super::{Client, Plan};
use crate::{http, known::Known};
use std::{
    collections::HashMap,
    hash::{BuildHasher, RandomState},
    mem,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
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
        (!names.is_empty()).then(|| format!("link: {}\r\n", names.join(", ")))
    }

    /// An address that only one answer has named may be made for one visitor, or for one moment. So two have to name it: those for this
    /// page, or for two pages of the host. An answer for somebody who is known (not `is_open`) only shows what is still needed.
    fn learn(&self, host: &[u8], path: &[u8], named: Vec<Name>, is_open: bool) {
        let ((host, page), mut lists) = (self.keys(host, path), self.lists());
        let Lists { pages, hosts } = &mut *lists;
        if pages.len() >= PAGES {
            pages.clear();
        }
        if hosts.len() >= PAGES {
            hosts.clear();
        }
        let host = hosts.entry(host).or_default();
        if is_open && host.last != page {
            let of_all: Vec<_> = named.iter().filter(|name| is_for_all(name, path)).cloned().collect();
            host.common = host.named.iter().filter(|name| of_all.contains(name)).cloned().collect();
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

/// Whether other pages may need this file as well. One that has a word of the address of its page in its own does not: the word may be
/// a secret, as in a link that somebody was sent.
fn is_for_all(name: &str, path: &[u8]) -> bool {
    let (address, path) = (name.trim_start_matches('<').split('>').next().unwrap_or_default(), String::from_utf8_lossy(path));
    let words = |text| str::split(text, |c: char| !c.is_ascii_alphanumeric()).filter(|word| !word.is_empty());
    address.starts_with('/') && !words(address).any(|word| words(&path).any(|one| one.eq_ignore_ascii_case(word)))
}

/// Whether a browser opens a page, and not a program that may not know what a 103 is.
fn is_opened(known: &Known) -> bool {
    let is_get = !known.sends() && !known.is_head();
    known.area.settings.early_hints && is_get && known.header(b"sec-fetch-dest").next() == Some(b"document")
}

/// Whether everybody would get the same answer, as far as the request and the configuration tell.
fn is_open(known: &Known) -> bool {
    let settings = &known.area.settings;
    let for_all = settings.access.iter().find(|(_, net)| net.is_none()).is_none_or(|&(lets_in, _)| lets_in);
    let has = |name| known.header(name).next().is_some();
    let is_known = known.visitor.secure.as_ref().is_some_and(|secure| secure.identity.is_some());
    let asks = settings.login.is_some() || settings.ask.is_some() || settings.signed.is_some();
    for_all && !asks && !is_known && !has(b"cookie") && !has(b"authorization")
}

fn host(known: &Known) -> Vec<u8> {
    known.header(b"host").next().unwrap_or_default().to_ascii_lowercase()
}

/// Tells a browser what the page will need. It asks for that while the application still works.
pub fn tell(client: &Client<'_>, plan: &mut Plan<'_>) {
    let Client::Many(client) = client else { return };
    if !mem::replace(&mut plan.is_told, true)
        && is_opened(&plan.known)
        && let Some(line) = plan.known.setup.live.hints.line(&host(&plan.known), plan.known.asked_path())
    {
        client.hint(line.as_bytes());
    }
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
        const HTML: &[u8] = b"text/html";
        // With a query it may be another page, or the same one for somebody who comes from an advertisement.
        if !is_opened(known) || known.is_page || known.target().contains(&b'?') || matches!(r.status, 304 | 500..) {
            return None;
        }
        let (hints, host, path) = (&known.setup.live.hints, host(known), known.asked_path().to_vec());
        let is_html = r.header(b"content-type").and_then(|kind| kind.get(..HTML.len())).is_some_and(|kind| kind.eq_ignore_ascii_case(HTML));
        if r.status != 200 || !is_html || r.header(b"content-encoding").is_some() {
            hints.forget(&host, &path);
            return None;
        }
        let head = Head { host: host.clone(), ..Head::default() };
        Some(Box::new(Self { hints: hints.clone(), host, path, is_open: is_open(known), head }))
    }

    /// Returns whether it has seen enough.
    pub fn read(&mut self, part: &[u8], is_last: bool) -> bool {
        let is_done = self.head.read(part) || is_last;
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
    /// The start of a tag whose end has not come yet.
    rest: Vec<u8>,
    seen: usize,
    /// The end of what is no part of the page itself, such as a script.
    until: Option<&'static [u8]>,
    has_base: bool,
    named: Vec<Name>,
}

impl Head {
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
            let Some(end) = end_of_tag(rest).filter(|_| rest.len() >= 4) else { break };
            let tag = &rest[1..end];
            rest = &rest[end + 1..];
            let name = tag.split(|c| c.is_ascii_whitespace() || *c == b'/').next().unwrap_or_default();
            match &*name.to_ascii_lowercase() {
                b"link" => {
                    self.link(&tag[name.len()..]);
                    if self.named.len() == MOST {
                        return true;
                    }
                }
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
        let Some(address) = self.address(&href) else { return };
        let name = format!("<{address}>; rel=preload; as={kind}{more}");
        let start = &name[..=name.find('>').unwrap_or_default()];
        // A style sheet is often named twice, for the preload and for the page.
        if !self.named.iter().any(|known| known.starts_with(start)) {
            self.named.push(name.into());
        }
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

/// Where the tag ends that starts here. What stands in quotes does not count.
fn end_of_tag(text: &[u8]) -> Option<usize> {
    let mut quote = None;
    text.iter().position(|&c| {
        match quote {
            Some(end) if c == end => quote = None,
            None if c == b'"' || c == b'\'' => quote = Some(c),
            None => return c == b'>',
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
        learn("/plain", &[]);
        assert_eq!(line("a", "/plain"), "");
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
