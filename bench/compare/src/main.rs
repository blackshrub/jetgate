//! Asks two servers in turns for the same pages, and says where their answers differ and which of them is faster.
//!
//! usage: compare OLD NEW PAGES [--rounds N] [--protocols 123] [--from ADDRESS] [--at-once N] [--largest KB] [--roots FILE] [--exchange new|usual] [--raw FOLDER]
//!                [--old-http3 ADDRESS]
//!
//! OLD and NEW are addresses with a port. PAGES is a file with one page in each line, such as https://example.org/about. Every host is
//! asked over HTTP/1.1, HTTP/2 and HTTP/3: first with a new connection for its first timed page, as on a first visit, then for one page after
//! the other on connections that stay open. Both servers are asked right after each other, and take turns in who goes first, so whatever
//! else the machine does meets both. Where they do not answer with the same status, or one of them says that this visitor has asked too
//! often, neither time counts.
mod visitor;

use rustls::{ClientConfig, RootCertStore, client::Resumption, crypto::aws_lc_rs, pki_types::pem::PemObject};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::Write as _,
    fs,
    io::Read,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    process::exit,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed},
    },
    thread,
    time::{Duration, Instant},
};
use visitor::{Answer, Visitor};

/// A new pair of connections after so many pages, so that nobody runs into a limit for a single visitor.
const PAGES_PER_CONNECTION: usize = 20;
/// The status for a visitor who has asked too often.
const TOO_MANY: u16 = 429;
/// Lines of an answer that say nothing about the page, or something else each time.
const NOT_COMPARED: [&str; 11] = [
    "age",
    "alt-svc",
    "connection",
    "content-encoding",
    "content-length",
    "date",
    "etag",
    "keep-alive",
    "server",
    "transfer-encoding",
    "vary",
];

struct Plan {
    to: [SocketAddr; 2],
    /// The old server may have another port for HTTP/3, when something in front of it gives it the packets of port 443.
    old_http3: SocketAddr,
    rounds: usize,
    /// Larger answers are compared once and never timed: they only show how fast this machine copies bytes.
    largest: usize,
    protocols: Vec<u8>,
    from: Option<IpAddr>,
    visitors: AtomicU32,
    tls: Arc<ClientConfig>,
}

/// What a server took for a page, and how large it was on its way.
#[derive(Clone, Copy, Default)]
struct Took {
    ms: f64,
    sent: usize,
}

/// What both servers took for the same page.
type Pair = [Took; 2];

/// What came out for one host over one protocol.
#[derive(Default)]
struct Outcome {
    first_page: String,
    first: Vec<Pair>,
    next: BTreeMap<String, Vec<Pair>>,
    /// What was not the same, for each page.
    differences: BTreeMap<String, Vec<String>>,
    same: usize,
    /// Pairs that do not count, because the answers were not of the same kind.
    unequal: usize,
    errors: Vec<String>,
}

impl Outcome {
    /// The bytes of all pages as a server sent them, so made smaller or not. Of each page, what it took on average.
    fn sent(&self, server: usize) -> f64 {
        let average = |pairs: &Vec<Pair>| pairs.iter().map(|pair| pair[server].sent as f64).sum::<f64>() / pairs.len() as f64;
        self.next.values().map(average).sum()
    }
}

fn stop(why: &str) -> ! {
    eprintln!(
        "{why}\n\nusage: compare OLD NEW PAGES [--rounds N] [--protocols 123] [--from ADDRESS] [--at-once N] [--largest KB] [--roots FILE] \
         [--exchange new|usual] [--raw FOLDER] [--old-http3 ADDRESS]"
    );
    exit(2)
}

fn plain(answer: &Answer) -> Vec<u8> {
    let body = &answer.body;
    let mut plain = Vec::new();
    match answer.field("content-encoding") {
        Some("br") => {
            let _ = brotli_decompressor::Decompressor::new(&body[..], 64 << 10).read_to_end(&mut plain);
        }
        Some("gzip") if body.len() > 18 => plain = miniz_oxide::inflate::decompress_to_vec(&body[10..]).unwrap_or_default(),
        Some("zstd") => {
            plain = vec![0; 64 << 20];
            let length = zstd_safe::decompress(&mut plain[..], body).unwrap_or(0);
            plain.truncate(length);
        }
        _ => plain.clone_from(body),
    }
    plain
}

/// How many words one text has and the other does not.
fn apart(one: &[u8], other: &[u8]) -> usize {
    let mut count = HashMap::<&[u8], i32>::new();
    let words = |text| <[u8]>::split(text, |byte: &u8| !byte.is_ascii_alphanumeric());
    words(one).for_each(|word| *count.entry(word).or_default() += 1);
    words(other).for_each(|word| *count.entry(word).or_default() -= 1);
    count.values().map(|n| n.unsigned_abs() as usize).sum()
}

/// A relative lifetime advances with Date. A missing, repeated or invalid field still needs a literal comparison.
fn lifetime(answer: &Answer) -> Option<u64> {
    let now = std::time::UNIX_EPOCH.elapsed().ok()?.as_secs();
    let time = |name: &str| {
        let mut values = answer.fields.iter().filter(|(key, _)| key == name);
        let (_, value) = values.next()?;
        if values.next().is_some() { None } else { cache::read_date(value.as_bytes(), now) }
    };
    time("expires")?.checked_sub(time("date")?)
}

/// What is not the same in these answers. `again` is a second one of the old server: what changes there by itself may change here too.
fn differences(old: &Answer, again: &Answer, new: &Answer) -> Vec<String> {
    let mut found = Vec::new();
    if old.status != new.status {
        found.push(format!("status: {} and now {}", old.status, new.status));
    }
    let lines = |answer: &Answer| {
        let mut lines = BTreeMap::<String, Vec<String>>::new();
        for (name, value) in &answer.fields {
            // Of a cookie, its name and what is asked of the browser. What is in it is nobody's business.
            let value = if name == "set-cookie" {
                let (cookie, rest) = value.split_once(';').unwrap_or((value, ""));
                format!("{}=...;{rest}", cookie.split('=').next().unwrap_or_default())
            } else {
                value.clone()
            };
            lines.entry(name.clone()).or_default().push(value);
        }
        // Nobody reads the same line twice, or cares which one comes first.
        for values in lines.values_mut() {
            values.sort();
            values.dedup();
        }
        lines
    };
    let (before, twice, now) = (lines(old), lines(again), lines(new));
    for name in before.keys().chain(now.keys().filter(|name| !before.contains_key(*name))) {
        if NOT_COMPARED.contains(&&**name) {
            continue;
        }
        let fixed = before.get(name) == twice.get(name);
        if fixed && before.get(name) == now.get(name) {
            continue;
        }
        if name == "expires"
            && let Some(age) = lifetime(old)
            && lifetime(again) == Some(age)
        {
            let current = lifetime(new);
            if current != Some(age) {
                let current = current.map_or_else(|| "no valid lifetime".to_owned(), |seconds| format!("{seconds} s"));
                found.push(format!("expires: {age} s after Date and now {current}"));
            }
        } else if fixed {
            let show = |lines: Option<&Vec<String>>| lines.map_or("nothing".to_owned(), |values| values.join(" | "));
            found.push(format!("{name}: {} and now {}", show(before.get(name)), show(now.get(name))));
        }
    }
    let [one, two, three] = [old, again, new].map(plain);
    if one != three {
        let (itself, now) = (apart(&one, &two), apart(&one, &three));
        if now > 4.max(3 * itself) {
            found.push(format!(
                "body: {} and now {} bytes, {now} words are not the same ({itself} change by themselves)",
                one.len(),
                three.len()
            ));
        }
    }
    found
}

impl Plan {
    fn visit(&self, server: usize, protocol: u8, host: &str, from: Option<IpAddr>) -> std::io::Result<Visitor> {
        let to = if (server, protocol) == (0, 3) { self.old_http3 } else { self.to[server] };
        Visitor::new(protocol, from, to, host, &self.tls)
    }

    /// The address of the next visitor.
    fn address(&self) -> Option<IpAddr> {
        let number = self.visitors.fetch_add(1, Relaxed);
        self.from.map(|from| match from {
            IpAddr::V4(from) => IpAddr::V4((u32::from(from) + number % 60_000).into()),
            IpAddr::V6(from) => IpAddr::V6(from),
        })
    }

    fn compare(&self, host: &str, pages: &[String], protocol: u8) -> Outcome {
        let mut result = Outcome::default();
        let mut timed = Vec::new();
        let took = |time: Duration, answer: &Answer| Took { ms: time.as_secs_f64() * 1000.0, sent: answer.body.len() };
        let is_fair = |statuses: [u16; 2]| statuses[0] == statuses[1] && statuses[0] != TOO_MANY;
        // Once without a clock: what is the same, and everything that is only done once is done.
        for page in pages {
            let from = self.address();
            let ask = |server| self.visit(server, protocol, host, from).and_then(|mut visitor| visitor.get(page));
            match (ask(0), ask(0), ask(1), ask(1)) {
                (Ok(old), Ok(again), Ok(_), Ok(new)) => {
                    match differences(&old, &again, &new) {
                        found if found.is_empty() => result.same += 1,
                        found => drop(result.differences.insert(page.clone(), found)),
                    }
                    if old.body.len().max(new.body.len()) <= self.largest {
                        timed.push(page);
                    }
                }
                (Err(e), ..) | (_, Err(e), ..) => result.errors.push(format!("{page}: the old server: {e}")),
                (.., Err(e), _) | (.., Err(e)) => result.errors.push(format!("{page}: the new server: {e}")),
            }
        }
        if !result.errors.is_empty() || timed.is_empty() {
            return result;
        }
        result.first_page.clone_from(timed[0]);
        for round in 0..self.rounds {
            let (mut pair, mut statuses) = (Pair::default(), [0; 2]);
            let from = self.address();
            let mut went_well = true;
            for server in [round % 2, 1 - round % 2] {
                let since = Instant::now();
                match self.visit(server, protocol, host, from).and_then(|mut visitor| visitor.get(timed[0])) {
                    Ok(answer) => (pair[server], statuses[server]) = (took(since.elapsed(), &answer), answer.status),
                    Err(e) => {
                        result.errors.push(format!("a first visit to the {} server: {e}", ["old", "new"][server]));
                        went_well = false;
                    }
                }
            }
            match went_well {
                true if is_fair(statuses) => result.first.push(pair),
                true => result.unequal += 1,
                false => {}
            }
        }
        let mut asked = 0;
        let mut open: Option<[Visitor; 2]> = None;
        for round in 0..self.rounds {
            for &page in &timed {
                if asked % PAGES_PER_CONNECTION == 0 {
                    open = None;
                }
                asked += 1;
                let both = match &mut open {
                    Some(both) => both,
                    none => {
                        let from = self.address();
                        match (self.visit(0, protocol, host, from), self.visit(1, protocol, host, from)) {
                            (Ok(old), Ok(new)) => none.insert([old, new]),
                            (Err(e), _) | (_, Err(e)) => {
                                result.errors.push(format!("a new connection: {e}"));
                                continue;
                            }
                        }
                    }
                };
                let (mut pair, mut statuses) = (Pair::default(), [0; 2]);
                let mut fault = None;
                for server in [round % 2, 1 - round % 2] {
                    match both[server].get(page) {
                        Ok(answer) => (pair[server], statuses[server]) = (took(answer.whole, &answer), answer.status),
                        Err(e) => {
                            fault = Some(format!("{page}, the {} server on a connection that stays open: {e}", ["old", "new"][server]))
                        }
                    }
                }
                match fault {
                    None if is_fair(statuses) => result.next.entry(page.clone()).or_default().push(pair),
                    None => result.unequal += 1,
                    // Every server may end a connection that stays open. The next page gets a new one.
                    Some(fault) => {
                        result.errors.push(fault);
                        asked = 0;
                    }
                }
            }
        }
        result
    }
}

/// The value that this share of them stays below.
fn at(pairs: &[Pair], server: usize, share: f64) -> f64 {
    let mut values: Vec<f64> = pairs.iter().map(|pair| pair[server].ms).collect();
    values.sort_by(f64::total_cmp);
    values.get(((values.len() as f64 * share) as usize).min(values.len().saturating_sub(1))).copied().unwrap_or(f64::NAN)
}

fn show(old: f64, new: f64) -> String {
    if old == 0.0 { format!("{old:8.2} {new:8.2}    -") } else { format!("{old:8.2} {new:8.2} {:>3.0}%", 100.0 * new / old) }
}

/// Whether the new one is faster, counting only the pairs in which one server won.
fn verdict(pairs: &[Pair]) -> &'static str {
    if pairs.is_empty() {
        return "no times";
    }
    let wins = pairs.iter().filter(|pair| pair[1].ms < pair[0].ms).count() as f64;
    let losses = pairs.iter().filter(|pair| pair[1].ms > pair[0].ms).count() as f64;
    let all = wins + losses;
    if all == 0.0 {
        return "the same";
    }
    match (wins - all / 2.0) / (all / 4.0).sqrt() {
        z if z >= 3.0 => "faster",
        z if z <= -3.0 => "SLOWER",
        _ => "the same",
    }
}

/// Keep the first occurrence of each page, including the one used on a new connection.
fn by_host(list: &str) -> Vec<(String, Vec<String>)> {
    let mut hosts: Vec<(String, Vec<String>)> = Vec::new();
    let mut seen = HashSet::new();
    for page in list.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#')) {
        let rest = page.strip_prefix("https://").unwrap_or_else(|| stop(&format!("{page} does not begin with https://")));
        let rest = rest.split_once('#').map_or(rest, |(url, _)| url);
        let (host, target) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        if host.is_empty() {
            stop(&format!("{page} needs a host after https://, for example https://example.org/"));
        }
        let target = target.strip_prefix('/').unwrap_or(target);
        if !seen.insert((host, target)) {
            continue;
        }
        let target = format!("/{target}");
        match hosts.iter_mut().find(|(name, _)| name == host) {
            Some((_, targets)) => targets.push(target),
            None => hosts.push((host.to_owned(), vec![target])),
        }
    }
    hosts
}

fn record(table: &mut String, host: &str, protocol: u8, kind: &str, page: &str, [old, new]: Pair) {
    let _ = writeln!(table, "{host}\t{protocol}\t{kind}\t{page}\t{}\t{}\t{}\t{}", old.ms, new.ms, old.sent, new.sent);
}

fn main() {
    let mut words = std::env::args().skip(1);
    let (mut plain, mut options) = (Vec::new(), HashMap::new());
    while let Some(word) = words.next() {
        match word.strip_prefix("--") {
            Some(name @ ("rounds" | "protocols" | "from" | "at-once" | "largest" | "roots" | "exchange" | "raw" | "old-http3")) => {
                options.insert(name.to_owned(), words.next().unwrap_or_else(|| stop(&format!("--{name} needs a value"))));
            }
            Some(name) => stop(&format!("unknown option --{name}, use one of the options below")),
            None => plain.push(word),
        }
    }
    let [old, new, pages] = &plain[..] else { stop("compare needs three things: the old server, the new server and a file with pages") };
    let number = |name: &str, usual: usize| {
        options.get(name).map_or(usual, |value| value.parse().unwrap_or_else(|_| stop(&format!("--{name} needs a number, not {value}"))))
    };
    let at_once = number("at-once", 1);
    if at_once == 0 {
        stop("--at-once needs at least one worker, for example --at-once 1");
    }
    let protocols = options.get("protocols").map_or("123", String::as_str);
    if protocols.is_empty() || !protocols.bytes().all(|byte| matches!(byte, b'1'..=b'3')) {
        stop("--protocols needs one or more of 1, 2 and 3, for example --protocols 12");
    }
    let mut roots = RootCertStore::empty();
    let file = options.get("roots").map_or("/etc/ssl/certs/ca-certificates.crt", |file| &**file);
    let found = rustls::pki_types::CertificateDer::pem_file_iter(file).unwrap_or_else(|e| stop(&format!("{file} cannot be read: {e}")));
    roots.add_parsable_certificates(found.flatten());
    // The key exchange of today's browsers, and always the whole of it. With `--exchange usual` that of browsers from before quantum
    // computers were a worry: a server that knows only that one is then measured against the same work, not against more of it.
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768, aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1];
    match options.get("exchange").map(|text| &**text) {
        None | Some("new") => {}
        Some("usual") => drop(provider.kx_groups.remove(0)),
        Some(other) => stop(&format!("--exchange is new or usual, not {other}")),
    }
    let tls = ClientConfig::builder_with_provider(Arc::new(provider)).with_safe_default_protocol_versions().unwrap();
    let mut tls = tls.with_root_certificates(roots).with_no_client_auth();
    tls.resumption = Resumption::disabled();
    let address =
        |text: &String| text.parse().unwrap_or_else(|_| stop(&format!("{text} is not an address with a port, such as 127.0.0.1:443")));
    let plan = Plan {
        to: [address(old), address(new)],
        old_http3: address(options.get("old-http3").unwrap_or(old)),
        rounds: number("rounds", 40),
        largest: number("largest", 2048) << 10,
        protocols: protocols.bytes().map(|byte| byte - b'0').collect(),
        from: options.get("from").map(|text| text.parse().unwrap_or_else(|_| stop(&format!("{text} is not an address")))),
        visitors: AtomicU32::new(0),
        tls: Arc::new(tls),
    };
    let list = fs::read_to_string(pages).unwrap_or_else(|e| stop(&format!("{pages} cannot be read: {e}")));
    let hosts = by_host(&list);
    if hosts.is_empty() {
        stop(&format!("{pages} has no pages, add one https:// URL per line"));
    }
    let raw = options.get("raw").map(PathBuf::from);
    if let Some(folder) = &raw {
        fs::create_dir_all(folder).unwrap_or_else(|e| stop(&format!("{}: {e}", folder.display())));
    }
    println!(
        "{:32} {:>4} {:>5} {:>22} {:>22} {:>22} {:>22}  answers",
        "", "HTTP", "pages", "first visit p50 ms", "next page p50 ms", "next page p95 ms", "KB sent"
    );
    let (at_work, tables) = (AtomicUsize::new(0), Mutex::new([String::new(), String::new()]));
    thread::scope(|scope| {
        for _ in 0..at_once.min(hosts.len()) {
            scope.spawn(|| {
                while let Some((host, pages)) = hosts.get(at_work.fetch_add(1, Relaxed)) {
                    for &protocol in &plan.protocols {
                        let result = plan.compare(host, pages, protocol);
                        let next: Vec<Pair> = result.next.values().flatten().copied().collect();
                        let missing = || format!("{:>22}", "-");
                        let both = |pairs: &[Pair], share| {
                            if pairs.is_empty() { missing() } else { show(at(pairs, 0, share), at(pairs, 1, share)) }
                        };
                        let [old, new] = [0, 1].map(|server| result.sent(server) / 1024.0);
                        let mut lines = format!(
                            "{host:32} {protocol:>4} {:>5} {} {} {} {}  {} same, {} not, {} faults, {} left out; {} / {}\n",
                            pages.len(),
                            both(&result.first, 0.5),
                            both(&next, 0.5),
                            both(&next, 0.95),
                            if next.is_empty() { missing() } else { show(old, new) },
                            result.same,
                            result.differences.len(),
                            result.errors.len(),
                            result.unequal,
                            verdict(&result.first),
                            verdict(&next),
                        );
                        let mut tables = tables.lock().unwrap();
                        for (page, found) in &result.differences {
                            found.iter().for_each(|what| _ = writeln!(tables[1], "{host}\t{protocol}\t{page}\t{what}"));
                        }
                        result.errors.iter().for_each(|what| _ = writeln!(tables[1], "{host}\t{protocol}\t-\tFAULT {what}"));
                        let first = result.first.iter().map(|pair| ("first", &result.first_page, pair));
                        let next = result.next.iter().flat_map(|(page, pairs)| pairs.iter().map(move |pair| ("next", page, pair)));
                        for (kind, page, pair) in first.chain(next) {
                            record(&mut tables[0], host, protocol, kind, page, *pair);
                        }
                        if raw.is_none() {
                            result.errors.iter().take(3).for_each(|what| _ = writeln!(lines, "    fault: {what}"));
                            for (page, found) in result.differences.iter().take(5) {
                                found.iter().for_each(|what| _ = writeln!(lines, "    {page}: {what}"));
                            }
                        }
                        print!("{lines}");
                    }
                }
            });
        }
    });
    if let Some(folder) = raw {
        let [times, differences] = tables.into_inner().unwrap();
        fs::write(folder.join("times.tsv"), times).unwrap();
        fs::write(folder.join("differences.tsv"), differences).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_entry_per_page_on_each_host() {
        let hosts = by_host("https://one.test/a\nhttps://one.test\nhttps://two.test/a\nhttps://one.test/a\nhttps://one.test/\n");
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].1, ["/a", "/"]);
        assert_eq!(hosts[1].1, ["/a"]);
    }

    #[test]
    fn send_the_query_with_the_page_and_leave_the_fragment_at_home() {
        let hosts = by_host(
            "https://shop.test?year=2026\nhttps://shop.test/?year=2026#sale\nhttps://shop.test/new?q=7#top\nhttps://shop.test#home\nhttps://shop.test//info%23a\n",
        );
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].0, "shop.test");
        assert_eq!(hosts[0].1, ["/?year=2026", "/new?q=7", "/", "//info%23a"]);
    }

    #[test]
    fn the_record_keeps_the_difference_that_decided_the_pair() {
        let mut row = String::new();
        let pair = [Took { ms: 1.0004, sent: 1024 }, Took { ms: 1.0001, sent: 768 }];
        record(&mut row, "one.test", 2, "next", "/a", pair);
        assert_eq!(row, "one.test\t2\tnext\t/a\t1.0004\t1.0001\t1024\t768\n");
    }

    #[test]
    fn a_tie_is_neither_a_win_nor_a_loss() {
        let took = |ms| Took { ms, sent: 0 };
        let mut pairs = vec![[took(1.0), took(1.0)]; 10];
        assert_eq!(verdict(&pairs), "the same");
        pairs.extend([[took(2.0), took(1.0)]; 10]);
        assert_eq!(verdict(&pairs), "faster");
        for pair in &mut pairs {
            pair.swap(0, 1);
        }
        assert_eq!(verdict(&pairs), "SLOWER");
        assert_eq!(verdict(&[]), "no times");
        assert_eq!(show(0.0, 1.0).split_whitespace().last(), Some("-"));
        assert_eq!(show(2.0, 1.0).split_whitespace().last(), Some("50%"));
    }

    fn timed_response(sent: u8, expires: u8) -> Answer {
        let fields = vec![
            ("date".into(), format!("Thu, 31 Dec 2026 09:55:{sent:02} GMT")),
            ("expires".into(), format!("Sat, 30 Jan 2027 09:55:{expires:02} GMT")),
        ];
        Answer { fields, ..Answer::default() }
    }

    #[test]
    fn the_same_lifetime_can_end_one_second_later() {
        let old = timed_response(14, 14);
        let next = timed_response(15, 15);
        assert!(differences(&old, &old, &next).is_empty());
        assert!(differences(&old, &next, &timed_response(16, 16)).is_empty());
        assert!(!differences(&old, &old, &timed_response(15, 16)).is_empty());
        assert!(!differences(&old, &next, &timed_response(16, 17)).is_empty());
        // The two references show a relative lifetime. Keeping the first timestamp would shorten it.
        let changed = differences(&old, &next, &timed_response(16, 14));
        assert_eq!(changed, ["expires: 2592000 s after Date and now 2591998 s"]);
    }

    #[test]
    fn a_fixed_expiry_or_an_unusable_clock_still_counts() {
        let old = timed_response(14, 14);
        let fixed = timed_response(15, 14);
        assert!(differences(&old, &fixed, &fixed).is_empty());
        assert!(!differences(&old, &fixed, &timed_response(16, 16)).is_empty());
        let mut next = timed_response(15, 15);
        next.fields.push(next.fields[0].clone());
        assert!(!differences(&old, &old, &next).is_empty());
        next.fields.retain(|(key, _)| key != "date");
        assert!(!differences(&old, &old, &next).is_empty());
    }
}
