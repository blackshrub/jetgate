//! Looks for input that costs far more than its size: `hostile RULES [KILOBYTES [NAME]]`
//!
//! Every line is one kind of text, repeated until it fills a form field, a query, a header and cookies. The figures are
//! milliseconds per request, for the size asked for and for a quarter of it, so a cost that grows faster than the size shows.
use firewall::{
    engine::{Firewall, Inspection, Purpose, Request, Worker},
    program::load,
};
use std::{path::Path, time::Instant};

/// Texts that make some part of a firewall work hard.
const TEXTS: &[&str] = &[
    "a",
    " ",
    "1",
    "'",
    "\"",
    "`",
    "(",
    ")",
    "\\",
    "/",
    "..",
    "../",
    "<",
    ">",
    "=",
    "%25",
    "%2525",
    "%u0061",
    "&#x61;",
    "&lt;",
    "\0",
    "\n",
    "\r\n",
    "/*",
    "*/",
    "--",
    "#",
    ";",
    ",",
    "{",
    "[",
    "$(",
    "${",
    "{{",
    "|",
    "a ",
    "1 ",
    "a,",
    "1,",
    "a=",
    "1 or ",
    "or ",
    "select ",
    "union select ",
    "a \"b\" cross join (select ",
    "jdbc:h2:mem:a;init=create schema b",
    "Our address is jdbc:",
    "A b c 'd'.execute() ",
    "a.b.",
    "x'x'",
    "'or'",
    "1'1",
    "\"a\"",
    "/**/",
    "@@",
    "@a",
    "0x",
    "1e",
    "<a ",
    "<a href=",
    "<div ",
    "<form action=//a ",
    "<form action=//a></form>",
    "</title>",
    "some words `npm install` ",
    "some words `id",
    "<svg ><style ",
    "<svg ><style>url(#",
    "<svg ><animate attributeName=\"r\"",
    "\" onclick=\"x()",
    "',a='",
    "<!--",
    "<svg/on",
    "on=",
    "javascript:",
    "http://",
    "a:b:",
    "AAAA",
    "é",
    "\u{ff1c}",
    "cat ",
    "/etc/",
    ";ls ",
    "`a`",
    "is`a`",
    "is.",
    "\\x61",
    "\\u0061",
    "a\\",
    "O:1:",
    "php://",
    "<?",
    "<%",
    "__proto__",
    ".constructor",
    "aA1! ",
    "\n+\n",
    "n\\",
    "<%=",
    "=<svg",
    "${a#",
    "<iframe src=",
    ";grant select",
    ";copy ",
    "&b=forward:",
];

fn request(f: &Firewall, w: &mut Worker, t: &mut Inspection, target: &[u8], header: &[u8], kind: &[u8], body: &[u8]) {
    let length = body.len().to_string();
    let headers: [(&[u8], &[u8]); 6] = [
        (b"Host", b"www.example.org"),
        (b"User-Agent", b"Mozilla/5.0"),
        (b"X-Text", header),
        (b"Cookie", header),
        (b"Content-Type", kind),
        (b"Content-Length", length.as_bytes()),
    ];
    let head = Request {
        method: b"POST",
        target,
        protocol: b"HTTP/1.1",
        headers: &headers,
        client: "203.0.113.9:40000".parse().unwrap(),
        server: "203.0.113.1:443".parse().unwrap(),
        watch: false,
        purpose: Purpose::Page,
        is_counted: false,
    };
    f.request_head(w, t, &head);
    f.request_body(w, t, body);
    f.response_head(w, t, b"HTTP/1.1", 200, &[(b"Content-Type", b"text/html")]);
    f.response_body(w, t, None);
    f.finish(w, t);
}

/// The fastest of a few runs, in milliseconds.
fn fastest(mut run: impl FnMut() -> f64) -> f64 {
    (0..3).map(|_| run()).fold(f64::MAX, f64::min)
}

fn encode(text: &[u8]) -> Vec<u8> {
    text.iter().flat_map(|b| if b.is_ascii_alphanumeric() { vec![*b] } else { format!("%{b:02X}").into_bytes() }).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rules = args.first().expect("usage: hostile RULES [KILOBYTES [NAME]]");
    let size = args.get(1).map_or(128, |k| k.parse::<usize>().unwrap()) << 10;
    let program = load(Path::new(rules)).unwrap_or_else(|e| panic!("{}", e.iter().map(|e| format!("{e}\n")).collect::<String>()));
    let f = Firewall::new(program);
    let mut t = Inspection::default();
    let fill = |text: &[u8], size: usize| -> Vec<u8> { text.iter().copied().cycle().take(size).collect() };
    let mut lines = Vec::new();
    let mut measure = |name: String, make: &dyn Fn(usize) -> [Vec<u8>; 4]| {
        if args.get(2).is_some_and(|wanted| *wanted != name) {
            return;
        }
        let mut run = |size| {
            let [target, header, kind, body] = make(size);
            // The engine knows a text that it has read before, so each run begins with a worker that has seen nothing but a small form.
            let run = || {
                let mut w = Worker::default();
                request(&f, &mut w, &mut t, b"/", b"", b"application/x-www-form-urlencoded", b"a=1");
                let start = Instant::now();
                request(&f, &mut w, &mut t, &target, &header, &kind, &body);
                start.elapsed().as_secs_f64() * 1e3
            };
            fastest(run)
        };
        lines.push((run(size), run(size / 4), name));
    };
    let form = b"application/x-www-form-urlencoded".to_vec();
    for text in TEXTS {
        let text = text.as_bytes();
        let shown = String::from_utf8_lossy(text).escape_debug().to_string();
        measure(format!("field of {shown}"), &|n| {
            [b"/".to_vec(), Vec::new(), form.clone(), [b"a=".to_vec(), encode(&fill(text, n))].concat()]
        });
        measure(format!("query, header and cookies of {shown}"), &|n| {
            let printable: Vec<u8> = fill(text, n / 16).into_iter().filter(|b| !matches!(b, 0 | b'\r' | b'\n')).collect();
            [[b"/?a=".to_vec(), encode(&fill(text, n / 16))].concat(), printable, Vec::new(), Vec::new()]
        });
    }
    for (name, front, text) in [
        ("tags in an address", "javascript:a(1)", "<b"),
        ("comments in a function", "function(){alert(1)\n", "//\n"),
        ("lines of a head", "a:b\r\n", "Content-Type:text/plain\r\n"),
        ("lists in a query", "1'", "end/**/in(1)"),
    ] {
        measure(name.into(), &|n| {
            let value = [front.as_bytes(), &fill(text.as_bytes(), n)].concat();
            [b"/".to_vec(), Vec::new(), form.clone(), [b"a=".to_vec(), encode(&value)].concat()]
        });
    }
    let plain = |kind: &str, body: Vec<u8>| [b"/".to_vec(), Vec::new(), kind.as_bytes().to_vec(), body];
    measure("dots and signs behind one slash".into(), &|n| {
        plain("application/x-www-form-urlencoded", [b"a=/".to_vec(), encode(&fill(b"..\x07", n))].concat())
    });
    measure("many fields".into(), &|n| plain("application/x-www-form-urlencoded", fill(b"a=1&", n)));
    measure("many different fields".into(), &|n| {
        plain("application/x-www-form-urlencoded", (0..n / 10).flat_map(|i| format!("a{i}={i}&").into_bytes()).collect())
    });
    for text in ["a;id", "$(\\u0", "' or 1=1", "&Tab;%0d", "`,<\\.e"] {
        measure(format!("many fields of {text}"), &|n| {
            let text = encode(text.as_bytes());
            let fields = (0..n / (text.len() + 8)).flat_map(|i| [b"a=", &text[..], format!("{i}&").as_bytes()].concat());
            plain("application/x-www-form-urlencoded", fields.collect())
        });
    }
    for depth in 1..=6 {
        measure(format!("a field in base64 within itself, {depth} times"), &|n| {
            let mut text = fill(b"1' or (a*b)/2 = 'x ", n * 3usize.pow(depth) / 4usize.pow(depth));
            for _ in 0..depth {
                let mut packed = Vec::new();
                firewall::transform::Transform::Base64Encode.apply(&text, &mut packed, None);
                text = packed;
            }
            plain("application/x-www-form-urlencoded", [b"a=".to_vec(), encode(&text)].concat())
        });
    }
    measure("many fields without a value".into(), &|n| plain("application/x-www-form-urlencoded", fill(b"&", n)));
    measure("deep JSON".into(), &|n| plain("application/json", fill(b"[", n)));
    measure("deep JSON objects".into(), &|n| plain("application/json", fill(b"{\"a\":", n)));
    measure("JSON of many numbers".into(), &|n| plain("application/json", [b"[1".to_vec(), fill(b",1", n), b"]".to_vec()].concat()));
    measure("JSON of many keys".into(), &|n| {
        plain(
            "application/json",
            format!("{{{}}}", (0..n / 10).map(|i| format!("\"a{i}\":{i}")).collect::<Vec<_>>().join(",")).into_bytes(),
        )
    });
    measure("JSON of many empty objects".into(), &|n| {
        plain(
            "application/json",
            format!("{{{}}}", (0..n / 10).map(|i| format!("\"a{i}\":{{}}")).collect::<Vec<_>>().join(",")).into_bytes(),
        )
    });
    measure("JSON of numbers under a long key".into(), &|n| {
        plain("application/json", [b"{\"".to_vec(), fill(b"k", n / 2), b"\":[1".to_vec(), fill(b",1", n / 2), b"]}".to_vec()].concat())
    });
    measure("JSON of objects under a long key".into(), &|n| {
        plain(
            "application/json",
            [b"{\"".to_vec(), fill(b"k", n / 2), b"\":[0".to_vec(), fill(b",{\"\":{}}", n / 18 * 9), b"]}".to_vec()].concat(),
        )
    });
    measure("JSON string of escapes".into(), &|n| {
        plain("application/json", [b"[\"".to_vec(), fill(b"\\u0061", n / 6 * 6), b"\"]".to_vec()].concat())
    });
    measure("deep XML".into(), &|n| plain("text/xml", fill(b"<a>", n)));
    measure("XML of many attributes".into(), &|n| {
        plain(
            "text/xml",
            [b"<a ".to_vec(), (0..n / 10).flat_map(|i| format!("a{i}=\"{i}\" ").into_bytes()).collect(), b"/>".to_vec()].concat(),
        )
    });
    measure("XML of many elements".into(), &|n| {
        plain("text/xml", [b"<a>".to_vec(), fill(b"<b>1</b>", n / 8 * 8), b"</a>".to_vec()].concat())
    });
    measure("XML of many entities".into(), &|n| plain("text/xml", [b"<a>".to_vec(), fill(b"&amp;", n / 5 * 5), b"</a>".to_vec()].concat()));
    let part = b"--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n";
    measure("many parts".into(), &|n| {
        plain("multipart/form-data; boundary=x", [fill(part, n / part.len() * part.len()), b"--x--\r\n".to_vec()].concat())
    });
    measure("a part of many headers".into(), &|n| {
        plain(
            "multipart/form-data; boundary=x",
            [b"--x\r\n".to_vec(), fill(b"A: b\r\n", n / 6 * 6), b"\r\n1\r\n--x--\r\n".to_vec()].concat(),
        )
    });
    measure("a part of a long name and many headers".into(), &|n| {
        let headers = (0..500).flat_map(|i| format!("H{i}: b\r\n").into_bytes()).collect();
        plain(
            "multipart/form-data; boundary=x",
            [
                b"--x\r\nContent-Disposition: form-data; name=\"".to_vec(),
                fill(b"k", n),
                b"\"\r\n".to_vec(),
                headers,
                b"\r\n1\r\n--x--\r\n".to_vec(),
            ]
            .concat(),
        )
    });
    measure("many parts of a file name".into(), &|n| {
        let part = b"--x\r\nContent-Disposition: form-data; name=\"a\"; filename=\"a.txt\"\r\n\r\n1\r\n";
        plain("multipart/form-data; boundary=x", [fill(part, n / part.len() * part.len()), b"--x--\r\n".to_vec()].concat())
    });
    measure("a part of dashes".into(), &|n| {
        plain(
            "multipart/form-data; boundary=x",
            [b"--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n".to_vec(), fill(b"\r\n--", n), b"\r\n--x--\r\n".to_vec()].concat(),
        )
    });
    lines.sort_by(|a, b| b.0.total_cmp(&a.0));
    println!("{:>10} {:>10}  {} KB of", "all", "a quarter", size >> 10);
    lines.iter().take(45).for_each(|(all, quarter, name)| println!("{all:10.2} {quarter:10.2}  {name}"));
    if let Some((all, ..)) = lines.get(lines.len() / 2) {
        println!("median of {} kinds: {all:.2} ms", lines.len());
    }
}
