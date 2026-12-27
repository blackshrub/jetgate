//! Checks who gets a file: links with a signature, and links in the file system.
mod common;

use common::*;
use firewall::transform::md5;
use std::{
    fs,
    os::unix::fs::{lchown, symlink},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn digits(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sha256(text: &str) -> String {
    digits(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, text.as_bytes()).as_ref())
}

fn seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

#[test]
fn a_link_needs_its_signature() {
    let lines = "files www\nerrors 410 /over.html\n/s/* { signed {query.s} until {query.until} of \"{query.until}{path} key\" }
        /for-ever/* { signed {query.s} of \"{path} key\" }\n/app/* { signed {query.s} of \"{path} key\"; try {path} /app/one.html }
        /told/* { signed {query.s},{query.until} of \"{signed.until}{path} key\" md5 pass; respond 200 \"{signed}|{signed.until}\" }
        /itself/* { signed {signed.until},{query.s} of \"{signed}{signed.until}\" pass; respond 200 \"[{signed}]\" }";
    let files = [("www/s/a.txt", "good"), ("www/for-ever/a.txt", "good"), ("www/app/one.html", "the page"), ("www/over.html", "too late")];
    let server = Server::with(&format!("example.org {{\nlisten 127.0.0.1:0\nrules off\n{lines}\n}}"), &files);
    let get = |target: String| {
        let (status, body) = server.get(&target);
        (status, String::from_utf8(body).unwrap())
    };
    let (soon, past) = (seconds() + 600, seconds() - 10);
    let good = sha256(&format!("{soon}/s/a.txt key"));
    assert_eq!(get(format!("/s/a.txt?s={good}&until={soon}")), (200, "good".to_owned()));
    assert_eq!(get(format!("/s/../s/%61.txt?until={soon}&s={good}")), (200, "good".to_owned()));
    for wrong in [
        String::new(),
        format!("s={good}"),
        format!("s={good}&until={}", soon + 1),
        format!("s={good},{soon}&until={soon}"),
        format!("s={}&until={soon}", sha256(&format!("{soon}/s/b.txt key"))),
        format!("s={}&until=", sha256("/s/a.txt key")),
        format!("s={}&until=0", sha256("0/s/a.txt key")),
        format!("s={}&until=+{soon}", sha256(&format!("+{soon}/s/a.txt key"))),
        format!("s={}&until={soon}", digits(&md5(format!("{soon}/s/a.txt key").as_bytes()))),
    ] {
        assert_eq!(get(format!("/s/a.txt?{wrong}")).0, 403, "{wrong}");
    }
    assert_eq!(get(format!("/s/a.txt?until={past}&s={}", sha256(&format!("{past}/s/a.txt key")))), (410, "too late".to_owned()));
    // Without a time it is good for ever. One that nobody has asked for counts all the same.
    let always = sha256("/for-ever/a.txt key");
    assert_eq!(get(format!("/for-ever/a.txt?s={always}")).0, 200);
    assert_eq!(get(format!("/for-ever/a.txt?s={always},{past}")).0, 410);
    // Whoever has been let in goes on to the page that stands for it.
    assert_eq!(get(format!("/app/any?s={}", sha256("/app/any key"))), (200, "the page".to_owned()));
    assert_eq!(get("/app/any?s=".to_owned()).0, 403);
    // The steps of the file decide by themselves.
    let told = |until: u64| get(format!("/told/a?s={}&until={until}", digits(&md5(format!("{until}/told/a key").as_bytes())))).1;
    assert_eq!((told(soon), told(past)), (format!("1|{soon}"), format!("0|{past}")));
    assert_eq!(get("/told/a?s=x&until=5".to_owned()).1, "|5");
    assert_eq!(get("/itself/a?s=5".to_owned()), (200, "[]".to_owned()));
}

#[test]
fn a_signature_counts_as_with_nginx() {
    let config = r#"events {}
        http { server { listen 127.0.0.1:0; root www;
            location /s/ {
                secure_link $arg_md5,$arg_expires;
                secure_link_md5 "$secure_link_expires$uri key";
                if ($secure_link = "") { return 403; }
                if ($secure_link = "0") { return 410; }
                try_files $uri /s/a.txt;
            } } }"#;
    let server = Server::with(config, &[("www/s/a.txt", "good")]);
    let signed = |until: u64, path: &str| {
        // As the applications do it that give such links: base64 without the signs that mean something in one.
        let text = format!("{until}{path} key");
        server.get(&format!("{path}?md5={}&expires={until}", digits(&md5(text.as_bytes())))).0
    };
    let soon = seconds() + 600;
    assert_eq!((signed(soon, "/s/a.txt"), signed(soon, "/s/none.txt"), signed(5, "/s/a.txt")), (200, 200, 410));
    assert_eq!((server.get("/s/a.txt").0, server.get(&format!("/s/a.txt?md5=x&expires={soon}")).0), (403, 403));
}

#[test]
fn links_are_followed_where_they_may_be() {
    let site =
        |name: &str, lines: &str| format!("{name}.test {{\nlisten 127.0.0.1:0\nrules off\nfiles current\nready-made on\n{lines}\n}}\n");
    let config = [
        site("all", ""),
        site("none", "links off\n/try/* { try {path} /a.txt }"),
        site("root", "links off from /"),
        site("owner", "links same-owner"),
    ]
    .concat();
    let files = [("real/a.txt", "a"), ("real/b.txt", "a longer text"), ("real/folder/index.html", "page"), ("outside.txt", "out")];
    let server = Server::with(&config, &files);
    let real = server.folder.join("real");
    let link = |to: &str, name: &str| symlink(to, real.join(name)).unwrap();
    symlink("real", server.folder.join("current")).unwrap();
    link("a.txt", "near.txt");
    link("../outside.txt", "far.txt");
    link("folder", "other");
    link("nowhere", "broken.txt");
    fs::create_dir(real.join("try")).unwrap();
    link("../a.txt", "try/x.txt");
    // Smaller forms that lie next to a file count as files too.
    fs::write(real.join("small"), "small").unwrap();
    link("small", "b.txt.gz");
    let ask = |name: &str, path: &str| {
        let more = "Accept-Encoding: gzip\r\nConnection: close\r\n";
        let answer = server.send(&format!("GET {path} HTTP/1.1\r\nHost: {name}.test\r\n{more}\r\n"));
        let (status, body) = parts(&answer);
        (status, if status < 300 { String::from_utf8(body).unwrap() } else { String::new() })
    };
    let good = |text: &str| (200, text.to_owned());
    let closed = || (403, String::new());
    let start = Instant::now();
    while ask("all", "/a.txt") != good("a") {
        assert!(start.elapsed() < Duration::from_secs(5), "the folder is not there");
        thread::sleep(Duration::from_millis(20));
    }
    for (path, text) in [("/near.txt", "a"), ("/far.txt", "out"), ("/other/", "page"), ("/folder/", "page"), ("/b.txt", "small")] {
        assert_eq!((ask("all", path), ask("owner", path)), (good(text), good(text)), "{path}");
    }
    assert_eq!(ask("none", "/a.txt"), good("a"));
    assert_eq!(ask("none", "/folder/"), good("page"));
    assert_eq!(ask("none", "/b.txt"), good("a longer text"));
    assert_eq!(ask("none", "/try/x.txt"), good("a"));
    for path in ["/near.txt", "/far.txt", "/other/index.html"] {
        assert_eq!(ask("none", path), closed(), "{path}");
    }
    assert!(server.logged("near.txt is a link or lies behind one, and \"links off\" keeps those out. Put the file itself there, or write"));
    assert_eq!(ask("none", "/a.txt/").0, 404);
    assert_eq!((ask("none", "/none.txt").0, ask("all", "/broken.txt").0, ask("owner", "/broken.txt").0), (404, 404, 404));
    // The folder of the site is a link itself, and here that counts too.
    assert_eq!(ask("root", "/a.txt"), closed());
    // Links of somebody else do not lead to files that are not theirs.
    let give = |name: &str| lchown(real.join(name), Some(12345), None).is_ok();
    if give("near.txt") && give("other") {
        thread::sleep(Duration::from_millis(1100));
        assert_eq!((ask("owner", "/near.txt"), ask("owner", "/other/index.html")), (closed(), closed()));
        assert_eq!((ask("owner", "/far.txt"), ask("all", "/near.txt")), (good("out"), good("a")));
        assert!(server.logged("near.txt leads through a link of another user than its file"));
        assert!(give("a.txt"));
        thread::sleep(Duration::from_millis(1100));
        assert_eq!(ask("owner", "/near.txt"), good("a"));
    }
}
