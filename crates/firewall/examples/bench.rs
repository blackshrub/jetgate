//! Measures what the rules cost per request: `bench RULES [NAME [again|known|new]]`
//!
//! Every request goes through all five phases on one core. The figures are medians of many short runs, in microseconds:
//! for the same request again, for a known client that asks for something new, and for a client nobody has seen before.
use firewall::{
    engine::{Firewall, Inspection, Purpose, Request, Verdict, Worker},
    program::load,
};
use std::{path::Path, time::Instant};

// `#` stands for a number that differs in every request, `@` for one that differs for every client.
const AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.@.0 Safari/537.36";
const COOKIE: &str = "session=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIx@In0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U; theme=dark";

type Header = (&'static str, String);

struct Case {
    name: &'static str,
    method: &'static str,
    target: String,
    headers: Vec<Header>,
    body: String,
}

impl Case {
    fn variant(&self, request: usize, client: usize) -> Self {
        let fill = |s: &str| s.replace('#', &(100_000 + request).to_string()).replace('@', &(100_000 + client).to_string());
        let headers = self.headers.iter().map(|(k, v)| (*k, fill(v))).collect();
        Self { target: fill(&self.target), headers, body: fill(&self.body), ..*self }
    }
}

fn browser(more: &[(&'static str, &str)]) -> Vec<Header> {
    let base = [
        ("Host", "www.example.org"),
        ("Connection", "keep-alive"),
        ("sec-ch-ua", "\"Chromium\";v=\"143\", \"Google Chrome\";v=\"143\", \"Not_A Brand\";v=\"24\""),
        ("sec-ch-ua-mobile", "?0"),
        ("sec-ch-ua-platform", "\"Windows\""),
        ("User-Agent", AGENT),
        ("Sec-Fetch-Site", "same-origin"),
        ("Sec-Fetch-Mode", "navigate"),
        ("Sec-Fetch-Dest", "document"),
        ("Accept-Encoding", "gzip, deflate, br, zstd"),
        ("Accept-Language", "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7"),
    ];
    base.iter().chain(more).map(|(k, v)| (*k, v.to_string())).collect()
}

fn cases() -> Vec<Case> {
    let small = [("Host", "api.example.org"), ("User-Agent", "Mozilla/5.@"), ("Accept", "application/json")];
    let small: Vec<Header> = small.iter().map(|(k, v)| (*k, v.to_string())).collect();
    let mut cookies = small.clone();
    cookies.push(("Cookie", COOKIE.into()));
    cookies.push(("Referer", "https://example.org/members/#".into()));
    cookies.push(("Accept-Language", "id-ID,id;q=0.9,en;q=0.8".into()));
    let page = [
        ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8"),
        ("Upgrade-Insecure-Requests", "1"),
        ("Referer", "https://www.example.org/products?category=bottles&page=#"),
        ("Cookie", COOKIE),
    ];
    let form = "email=budi.santoso#%40example.org&password=Rahasia%21#&remember=on&next=%2Fmembers%2Fhome&csrf=8f14e45fceea167a5a36dedd4b#";
    let item = |n: usize| {
        format!(
            "{{\"id\":{n}#,\"name\":\"Botol kaca {n}# ml\",\"price\":{},\"tags\":[\"kaca\",\"amber\"],\"note\":\"Kirim sebelum jam {} pagi\"}}",
            n * 1250,
            n % 12
        )
    };
    let json = format!("{{\"customer\":\"PT Maju Bersama\",\"items\":[{}]}}", (1..=20).map(item).collect::<Vec<_>>().join(","));
    let words = "Kami membutuhkan contoh botol kaca amber untuk produk serum, lengkap dengan pipet dan tutup. ";
    let long = format!("message=#+{}", words.repeat(110).replace(' ', "+").replace(',', "%2C"));
    let post = |kind: &str, body: String| {
        let mut h = browser(&[("Accept", "application/json"), ("Origin", "https://www.example.org"), ("Cookie", COOKIE)]);
        h.push(("Content-Type", kind.into()));
        h.push(("Content-Length", body.len().to_string()));
        (h, body)
    };
    let get = |name, target: &str, headers| Case { name, method: "GET", target: target.into(), headers, body: String::new() };
    let send = |name, (headers, body)| Case { name, method: "POST", target: "/api/contact".into(), headers, body };
    vec![
        get("small GET", "/1k?page=#&sort=name", small.clone()),
        get("GET with cookies", "/1k?q=budi+santoso+#&page=2", cookies),
        get("page in a browser", "/products/amber-bottle-#ml?ref=home", browser(&page)),
        get("asset in a browser", "/assets/app-3f2a#.js", browser(&[("Accept", "*/*"), ("Referer", "https://www.example.org/")])),
        send("login form", post("application/x-www-form-urlencoded", form.into())),
        send("JSON of 2 KB", post("application/json", json)),
        send("form of 10 KB", post("application/x-www-form-urlencoded", long)),
        get("SQL injection", "/1k?id=#%27%20UNION%20SELECT%20username,password%20FROM%20users--%20-", small.clone()),
        get("script injection", "/1k?q=#%3Cscript%3Ealert(document.cookie)%3C/script%3E", small),
        // One that comes over a WebSocket connection.
        Case {
            name: "message in a chat",
            method: "",
            target: "/chat?room=7".into(),
            headers: browser(&[("Upgrade", "websocket"), ("Sec-WebSocket-Version", "13"), ("Cookie", COOKIE)]),
            body: "{\"type\":\"message\",\"id\":#,\"text\":\"Selamat pagi, apakah barangnya masih ada? Saya mau ambil 2.\"}".into(),
        },
    ]
}

fn run(f: &Firewall, w: &mut Worker, t: &mut Inspection, c: &Case) -> Verdict {
    let headers: Vec<(&[u8], &[u8])> = c.headers.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
    let is_message = c.method.is_empty();
    let head = Request {
        method: if is_message { b"GET" } else { c.method.as_bytes() },
        target: c.target.as_bytes(),
        protocol: b"HTTP/1.1",
        headers: &headers,
        client: "203.0.113.9:40000".parse().unwrap(),
        server: "203.0.113.1:443".parse().unwrap(),
        watch: false,
        purpose: Purpose::Page,
        is_counted: is_message,
    };
    if is_message {
        let verdict = f.message(w, t, &head, c.body.as_bytes());
        f.finish(w, t);
        return verdict;
    }
    let mut verdict = f.request_head(w, t, &head);
    if verdict == Verdict::Pass {
        verdict = f.request_body(w, t, c.body.as_bytes());
    }
    if verdict == Verdict::Pass {
        let response: [(&[u8], &[u8]); 3] =
            [(b"Content-Type", b"application/json"), (b"Content-Length", b"1024"), (b"Cache-Control", b"no-store")];
        verdict = f.response_head(w, t, b"HTTP/1.1", 200, &response);
        if verdict == Verdict::Pass {
            verdict = f.response_body(w, t, None);
        }
    }
    f.finish(w, t);
    verdict
}

/// The median time of one request. The variants take turns.
fn median(f: &Firewall, w: &mut Worker, t: &mut Inspection, variants: &[Case], seconds: f64) -> f64 {
    const ROUND: usize = 20;
    let (mut runs, mut next, begin) = (Vec::new(), variants.iter().cycle(), Instant::now());
    while begin.elapsed().as_secs_f64() < seconds {
        let start = Instant::now();
        next.by_ref().take(ROUND).for_each(|c| drop(std::hint::black_box(run(f, w, t, c))));
        runs.push(start.elapsed().as_secs_f64() / ROUND as f64 * 1e6);
    }
    runs.sort_by(f64::total_cmp);
    runs[runs.len() / 2]
}

/// The memory of this process in MB: what is in use now, and the most it ever was.
fn memory() -> (f64, f64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name| status.lines().find_map(|l| l.strip_prefix(name)?.split_whitespace().next()?.parse::<f64>().ok());
    (field("VmRSS:").unwrap_or(0.0) / 1024.0, field("VmHWM:").unwrap_or(0.0) / 1024.0)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rules = args.first().expect("usage: bench RULES [NAME [again|known|new]]");
    let wanted = |n: usize, name: &str| args.get(n).is_none_or(|a| a == name);
    let start = Instant::now();
    let program = load(Path::new(rules)).unwrap_or_else(|e| panic!("{}", e.iter().map(|e| format!("{e}\n")).collect::<String>()));
    let f = Firewall::new(program);
    let (now, most) = memory();
    println!("loaded in {:.0} ms, {now:.1} MB in use, {most:.1} MB at most", start.elapsed().as_secs_f64() * 1e3);
    println!("{}\n{:20} {:>8} {:>8} {:>8}", f.summary(), "", "again", "known", "new");
    let (mut w, mut t) = (Worker::default(), Inspection::default());
    let seconds = if args.len() > 1 { 4.0 } else { 0.4 };
    for c in cases().iter().filter(|c| wanted(1, c.name)) {
        print!("{:20}", c.name);
        // More variants than a worker remembers.
        let many = |new_client: bool| (0..4000).map(|n| c.variant(n, if new_client { n } else { 0 })).collect::<Vec<_>>();
        for (kind, variants) in [("again", vec![c.variant(0, 0)]), ("known", many(false)), ("new", many(true))] {
            if wanted(2, kind) {
                print!(" {:8.1}", median(&f, &mut w, &mut t, &variants, seconds));
            } else {
                print!(" {:8}", "");
            }
        }
        let verdict = run(&f, &mut w, &mut t, &c.variant(0, 0));
        println!("  {verdict:?} {}", t.summary(&f.program));
    }
    println!("{:.1} MB in use after the traffic", memory().0);
}
