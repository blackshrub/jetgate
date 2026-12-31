//! Counts what the rules refuse of a file of requests: `accuracy RULES REQUESTS NAMES [refused FILE | passed FILE]`
//!
//! `bench/accuracy/pack.py` makes the file from the public WAF comparison dataset: for each request the number of its group, its length and the
//! request as it goes over the wire. `refused` writes what each rule has found in the refused requests, `passed` the requests that passed.
use firewall::{
    engine::{Firewall, Inspection, Purpose, Request, Verdict, Worker},
    program::load,
};
use std::{
    collections::{HashMap, hash_map::DefaultHasher},
    fs::File,
    hash::{Hash, Hasher},
    io::{BufReader, BufWriter, Read, Write},
    path::Path,
    sync::{Mutex, mpsc},
    time::Instant,
};

/// Rules that only add up what the others found.
const SUMS: &[u32] = &[949110, 949111, 949190, 959100, 980120, 980130, 980140, 980150, 980170];

#[derive(Default)]
struct Counts {
    /// By group: requests, and those refused.
    groups: HashMap<u16, [usize; 2]>,
    /// By status.
    statuses: HashMap<u16, usize>,
    /// By rule: refused requests in which it found something, and those in which nobody else did.
    rules: HashMap<u32, [usize; 2]>,
    /// The most work that a request was, compared with what it may cause.
    work: f64,
    lines: Vec<(usize, String)>,
}

/// The three words of the first line, the header fields and the body.
type Parsed<'a> = ([&'a [u8]; 3], Vec<(&'a [u8], &'a [u8])>, &'a [u8]);

fn parse(raw: &[u8]) -> Option<Parsed<'_>> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let mut lines = raw[..end].split(|b| *b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let first = lines.next()?;
    let method = first.iter().position(|b| *b == b' ')?;
    let version = first.iter().rposition(|b| *b == b' ')?;
    let headers = lines.filter_map(|l| {
        let colon = l.iter().position(|b| *b == b':')?;
        Some((&l[..colon], l[colon + 1..].trim_ascii()))
    });
    Some(([&first[..method], first.get(method + 1..version)?, &first[version + 1..]], headers.collect(), &raw[end + 4..]))
}

fn text(bytes: &[u8], most: usize) -> String {
    let cut = &bytes[..bytes.len().min(most)];
    format!("{}{}", String::from_utf8_lossy(cut).escape_debug(), if cut.len() < bytes.len() { "..." } else { "" })
}

#[derive(Clone, Copy, PartialEq)]
enum Wanted {
    Nothing,
    Refused,
    Passed,
}

struct Task<'a> {
    firewall: &'a Firewall,
    wanted: Wanted,
}

impl Task<'_> {
    fn judge(&self, w: &mut Worker, t: &mut Inspection, number: usize, group: u16, raw: &[u8], c: &mut Counts) {
        let f = self.firewall;
        let Some(([method, target, protocol], headers, body)) = parse(raw) else { return };
        let request = Request {
            method,
            target,
            protocol,
            headers: &headers,
            client: "203.0.113.9:40000".parse().unwrap(),
            server: "203.0.113.1:443".parse().unwrap(),
            watch: false,
            purpose: Purpose::Page,
            is_counted: false,
        };
        let mut verdict = f.request_head(w, t, &request);
        if verdict == Verdict::Pass {
            verdict = f.request_body(w, t, body);
        }
        c.work = c.work.max(t.work());
        let of_group = c.groups.entry(group).or_default();
        of_group[0] += 1;
        if verdict == Verdict::Pass {
            if self.wanted == Wanted::Passed {
                c.lines.push((number, format!("{group}\t{} {}\t{}", text(method, 9), text(target, 2000), text(body, 2000))));
            }
            return;
        }
        of_group[1] += 1;
        *c.statuses.entry(if let Verdict::Deny(status) = verdict { status } else { 0 }).or_default() += 1;
        let mut rules: Vec<u32> = t.events().iter().map(|e| f.program.rules[e.rule].id).filter(|id| !SUMS.contains(id)).collect();
        rules.sort_unstable();
        rules.dedup();
        for id in &rules {
            let of_rule = c.rules.entry(*id).or_default();
            of_rule[0] += 1;
            of_rule[1] += usize::from(rules.len() == 1);
        }
        if self.wanted == Wanted::Refused {
            for e in t.events() {
                let id = f.program.rules[e.rule].id;
                if !SUMS.contains(&id) {
                    let fields: Vec<_> = t.fields(e).map(|name| text(name, 80)).collect();
                    let mut said = Vec::new();
                    t.write_event(&f.program, e, &mut said);
                    c.lines.push((
                        number,
                        format!("{group}\t{id}\t{}\t{}\t{}\t{}", rules.len(), fields.join(" "), text(t.piece(e), 200), text(&said, 400)),
                    ));
                }
            }
        }
    }
}

/// Which of the five parts a group belongs to, for a model that was taught without one of them: ONLY=PART counts only this part.
fn part(group: u16) -> u64 {
    let mut hasher = DefaultHasher::new();
    (u32::from(group), 7u8).hash(&mut hasher);
    hasher.finish() % 5
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [rules, requests, names, more @ ..] = &args[..] else {
        eprintln!("usage: accuracy RULES REQUESTS NAMES [refused FILE | passed FILE]");
        std::process::exit(2);
    };
    let names: Vec<String> = std::fs::read_to_string(names).expect("the names").lines().map(String::from).collect();
    let program = load(Path::new(rules)).unwrap_or_else(|e| panic!("{}", e.iter().map(|e| format!("{e}\n")).collect::<String>()));
    let firewall = Firewall::new(program);
    let wanted = match more.first().map(String::as_str) {
        Some("refused") => Wanted::Refused,
        Some("passed") => Wanted::Passed,
        _ => Wanted::Nothing,
    };
    let task = Task { firewall: &firewall, wanted };
    let start = Instant::now();
    let threads = std::env::var("THREADS").ok().and_then(|n| n.parse().ok()).unwrap_or(24);
    let (sender, receiver) = mpsc::sync_channel::<Vec<(usize, u16, Vec<u8>)>>(threads * 2);
    let (receiver, total) = (Mutex::new(receiver), Mutex::new(Counts::default()));
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                let (mut w, mut t, mut c) = (Worker::default(), Inspection::default(), Counts::default());
                loop {
                    let next = receiver.lock().unwrap().recv();
                    let Ok(batch) = next else { break };
                    batch.iter().for_each(|(number, group, raw)| task.judge(&mut w, &mut t, *number, *group, raw, &mut c));
                }
                let mut all = total.lock().unwrap();
                for (group, n) in c.groups {
                    let sum = all.groups.entry(group).or_default();
                    (sum[0], sum[1]) = (sum[0] + n[0], sum[1] + n[1]);
                }
                c.statuses.into_iter().for_each(|(status, n)| *all.statuses.entry(status).or_default() += n);
                for (id, n) in c.rules {
                    let sum = all.rules.entry(id).or_default();
                    (sum[0], sum[1]) = (sum[0] + n[0], sum[1] + n[1]);
                }
                all.work = all.work.max(c.work);
                all.lines.extend(c.lines);
            });
        }
        let (mut file, mut number, mut batch, mut size) =
            (BufReader::with_capacity(1 << 20, File::open(requests).expect("the requests")), 0, Vec::new(), 0);
        let mut head = [0; 6];
        let only: Option<u64> = std::env::var("ONLY").ok().and_then(|n| n.parse().ok());
        while file.read_exact(&mut head).is_ok() {
            let mut raw = vec![0; u32::from_le_bytes([head[2], head[3], head[4], head[5]]) as usize];
            file.read_exact(&mut raw).expect("a whole request");
            size += raw.len();
            let group = u16::from_le_bytes([head[0], head[1]]);
            if only.is_none_or(|only| only == part(group)) {
                batch.push((number, group, raw));
            }
            number += 1;
            if size > 1 << 18 {
                sender.send(std::mem::take(&mut batch)).unwrap();
                size = 0;
            }
        }
        sender.send(batch).unwrap();
        drop(sender);
    });
    let mut c = total.into_inner().unwrap();
    let [all, refused] = c.groups.values().fold([0, 0], |sum, n| [sum[0] + n[0], sum[1] + n[1]]);
    println!(
        "{refused} of {all} refused, {:.3}%, by status {:?}, {:.1} s",
        refused as f64 * 100.0 / all as f64,
        c.statuses,
        start.elapsed().as_secs_f64()
    );
    println!("the most work: {:.4} of what a request may cause", c.work);
    let mut groups: Vec<_> = c.groups.iter().filter(|(_, n)| n[1] > 0).collect();
    groups.sort_by_key(|(group, n)| (std::cmp::Reverse(n[1]), **group));
    let of_groups: Vec<_> = groups.iter().take(12).map(|(g, n)| format!("{} {}/{}", names[usize::from(**g)], n[1], n[0])).collect();
    println!("{} groups with one: {}", groups.len(), of_groups.join(", "));
    let mut rules: Vec<_> = c.rules.iter().collect();
    rules.sort_by_key(|(id, n)| (std::cmp::Reverse(n[0]), **id));
    let of_rules: Vec<_> = rules.iter().take(60).map(|(id, n)| format!("{id} {}/{}", n[0], n[1])).collect();
    println!("rules (refusals with it / alone): {}", of_rules.join(", "));
    if let Some(path) = more.get(1) {
        c.lines.sort();
        let mut file = BufWriter::new(File::create(path).expect("the file to write"));
        c.lines.iter().for_each(|(number, line)| writeln!(file, "{number}\t{line}").unwrap());
    }
}
