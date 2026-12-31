//! Each rule that can keep a visitor out knows the line it is written on.

use config::{
    model::{Access, Settings},
    report::{Checked, check, check_text},
};
use std::{
    fs,
    path::{Path, PathBuf},
};

/// Reads lines that have no mistakes.
fn own(text: &str) -> Checked {
    let checked = check_text("jetgate.conf", text.to_owned(), "");
    assert!(checked.problems.is_empty(), "{:?}", checked.problems);
    checked
}

/// Reads a file of another server, which has to lie in a folder.
fn read_file(name: &str, text: &str) -> Checked {
    let file = folder().join(name);
    fs::write(&file, text).unwrap();
    let checked = check(&file);
    assert!(checked.problems.is_empty(), "{:?}", checked.problems);
    checked
}

fn folder() -> PathBuf {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join("lines");
    fs::create_dir_all(&folder).unwrap();
    folder
}

/// What holds for a path of the first site.
fn at<'a>(checked: &'a Checked, path: &str) -> &'a Settings {
    &checked.config.as_ref().unwrap().sites[0].find(path.as_bytes()).settings
}

/// Whether each entry lets somebody in, and its line.
fn quotes(checked: &Checked, access: &Access) -> Vec<(bool, String, String)> {
    let quote = |&(allow, _, at): &(bool, _, config::model::Written)| {
        let (place, text) = checked.quote(at.0);
        (allow, place, text)
    };
    access.iter().map(quote).collect()
}

fn rule(allow: bool, line: u32, text: &str) -> (bool, String, String) {
    (allow, format!("jetgate.conf:{line}"), text.to_owned())
}

#[test]
fn rules_for_addresses_know_their_lines() {
    let checked = own(
        "example.org {\n  deny 192.0.2.1 192.0.2.2\n  files /srv\n  /office/* {\n    allow\t10.0.0.0/8\n  }\n  /open/* {\n    index a.html\n  }\n}\n",
    );
    let site = [rule(false, 2, "deny 192.0.2.1 192.0.2.2"), rule(false, 2, "deny 192.0.2.1 192.0.2.2")];
    assert_eq!(quotes(&checked, &at(&checked, "/").access), site);
    // The block has none of its own, so it is the line of the site that decides.
    assert_eq!(quotes(&checked, &at(&checked, "/open/a").access), site);
    // Everybody else is kept out because of the line that lets some in.
    let office = [rule(true, 5, "allow 10.0.0.0/8"), rule(false, 5, "allow 10.0.0.0/8")];
    assert_eq!(quotes(&checked, &at(&checked, "/office/a").access), office);

    // Those above the sites hold for all of them, and for streams.
    let checked = own("deny 192.0.2.1\nallow all\nexample.org {\n  files /srv\n}\ntcp://:3306 {\n  app 10.0.0.5:3306\n}\n");
    let all = [rule(false, 1, "deny 192.0.2.1"), rule(true, 2, "allow all")];
    assert_eq!(quotes(&checked, &at(&checked, "/").access), all);
    assert_eq!(quotes(&checked, &checked.config.as_ref().unwrap().streams[0].access), all);

    let checked = own("example.org {\n  files /srv\n  except GET { allow 10.0.0.0/8 }\n}\n");
    let (methods, access) = at(&checked, "/").other_methods.as_ref().unwrap();
    assert_eq!(methods, &["GET"]);
    assert_eq!(quotes(&checked, access), [rule(true, 3, "allow 10.0.0.0/8"), rule(false, 3, "allow 10.0.0.0/8")]);
}

const ALL: &str = "login /etc/jetgate/users
ask /check
signed {query.s} until {query.until} of \"{query.until}{path} key\"
internal
upload 5MB
rules watch
limit 20/s per client burst 40 as pages
limit 10 connections per client as visitors
deny 192.0.2.1";

#[test]
fn all_other_rules_know_their_lines() {
    let checked = own(&format!("example.org {{\nfiles /srv\n/a/* {{\n{ALL}\n}}\n}}\n"));
    let settings = at(&checked, "/a/b");
    let lines = settings.lines;
    let limits = settings.limits.iter().map(|limit| Some(limit.at.0));
    let found = [lines.login, lines.ask, lines.signed, lines.internal, lines.upload, lines.rules].into_iter().chain(limits);
    let found: Vec<_> = found.map(|at| checked.quote(at.unwrap())).collect();
    let wanted = ALL.lines().take(8).enumerate().map(|(number, line)| (format!("jetgate.conf:{}", number + 4), line.to_owned()));
    assert_eq!(found, wanted.collect::<Vec<_>>());
    // Nobody has written down what holds without a line.
    let lines = at(&checked, "/").lines;
    assert!(lines.upload.is_none() && lines.rules.is_none() && lines.login.is_none());
}

#[test]
fn blocks_are_the_same_wherever_they_stand() {
    let checked = own(&format!("example.org {{\nfiles /srv\n/a/* {{\n{ALL}\n}}\n/b/* {{\n\n{ALL}\n}}\n/c/* {{\n{ALL}2\n}}\n}}\n"));
    let [a, b, c] = ["/a/x", "/b/x", "/c/x"].map(|path| at(&checked, path));
    assert_ne!(checked.quote(a.lines.login.unwrap()), checked.quote(b.lines.login.unwrap()));
    assert!(a == b && a.asks_like(b));
    assert!(a != c && !a.asks_like(c));
}

#[test]
fn a_line_is_quoted_without_its_neighbours_in_a_block() {
    let many: String = (1..40).map(|number| format!(" 10.0.0.{number}")).collect();
    let checked = own(&format!("example.org {{\n  files /srv\n  deny{many}\n  /a/* {{ upload 1MB; header X-Key secret }}\n}}\n"));
    let (place, text) = checked.quote(at(&checked, "/").access[0].2.0);
    assert_eq!((place.as_str(), text.len()), ("jetgate.conf:3", 120));
    assert!(text.starts_with("deny 10.0.0.1 10.0.0.2 "), "{text}");
    assert_eq!(checked.quote(at(&checked, "/a/b").lines.upload.unwrap()), ("jetgate.conf:4".to_owned(), "upload 1MB".to_owned()));
}

#[test]
fn an_included_file_is_named() {
    let folder = folder();
    fs::write(folder.join("jetgate.conf"), "include office.conf\nexample.org {\n  files /srv\n}\n").unwrap();
    fs::write(folder.join("office.conf"), "# Only the office.\nallow 10.0.0.0/8\n").unwrap();
    let mut checked = check(&folder.join("jetgate.conf"));
    assert!(checked.problems.is_empty(), "{:?}", checked.problems);
    let access = at(&checked, "/").access.clone();
    // The server takes the configuration out before anybody is refused.
    checked.config = None;
    let place = format!("{}:2", folder.join("office.conf").display());
    assert_eq!(quotes(&checked, &access)[1], (false, place, "allow 10.0.0.0/8".to_owned()));
}

const HAPROXY: &str = "defaults\n  mode http\n  timeout connect 5s\n  timeout client 30s\n  timeout server 30s\nfrontend web\n  bind :80\n  \
                       http-request deny if { src 192.0.2.1 }\n  default_backend app\nbackend app\n  server one 127.0.0.1:3000\n";

#[test]
fn files_of_other_servers_are_quoted_as_they_are() {
    let text = "events {}\nhttp {\n  limit_req_zone $binary_remote_addr zone=one:1m rate=2r/s;\n  server {\n    listen 80;\n    root /srv;\n    \
                client_max_body_size 5m;\n    location /a/ {deny 192.0.2.1; allow all;}\n    location /b/ {\n      limit_req zone=one;\n      \
                auth_basic \"for ${host}\";\n      auth_basic_user_file /etc/users;\n      internal;\n    }\n  }\n}\n";
    let checked = read_file("nginx.conf", text);
    let quote = |at: Option<_>| checked.quote(at.unwrap());
    let line = |number: u32, text: &str| (format!("{}/nginx.conf:{number}", folder().display()), text.to_owned());
    let (a, b) = (at(&checked, "/a/x"), at(&checked, "/b/x"));
    assert_eq!(quote(a.access.first().map(|rule| rule.2.0)), line(8, "deny 192.0.2.1"));
    assert_eq!(quote(a.lines.upload), line(7, "client_max_body_size 5m;"));
    assert_eq!(quote(b.limits.first().map(|limit| limit.at.0)), line(10, "limit_req zone=one;"));
    assert_eq!(quote(b.lines.login), line(11, "auth_basic \"for ${host}\";"));
    assert_eq!(quote(b.lines.internal), line(13, "internal;"));

    let text = "Listen 80\nServerName example.com\nDocumentRoot /srv\n<Directory /srv>\nRequire ip 10.0.0.0/8\n</Directory>\nLimitRequestBody 5000\n";
    let checked = read_file("httpd.conf", text);
    let settings = at(&checked, "/");
    let line = |number: u32, text: &str| (format!("{}/httpd.conf:{number}", folder().display()), text.to_owned());
    assert_eq!(checked.quote(settings.lines.upload.unwrap()), line(7, "LimitRequestBody 5000"));
    assert_eq!(checked.quote(settings.access[0].2.0), line(5, "Require ip 10.0.0.0/8"));
    // Of several lines it is not known which one decided, so the section is named.
    let rules = [
        ("Order deny,allow\nDeny from 192.0.2.1\nSatisfy All", 6, "Deny from 192.0.2.1"),
        ("<RequireAll>\nRequire all granted\nRequire not ip 192.0.2.1\n</RequireAll>", 7, "Require not ip 192.0.2.1"),
        ("Require ip 10.0.0.0/8\nRequire ip 192.0.2.0/24", 4, "<Directory /srv>"),
    ];
    for (rule, number, says) in rules {
        let text = format!("Listen 80\nServerName example.com\nDocumentRoot /srv\n<Directory /srv>\n{rule}\n</Directory>\n");
        let checked = read_file("httpd.conf", &text);
        assert_eq!(checked.quote(at(&checked, "/").access[0].2.0), line(number, says));
    }

    let checked = read_file("haproxy.cfg", HAPROXY);
    let config = checked.config.as_ref().unwrap();
    let steps = format!("{:?} {:?}", config.sites[0].steps, config.sites[0].area.settings.access);
    assert!(steps.contains("Written(At { file: 0, line: 8"), "{steps}");

    let checked = read_file("Caddyfile", "example.com {\n\troot * /srv\n\tfile_server\n\trequest_body {\n\t\tmax_size 5MB\n\t}\n}\n");
    let upload = at(&checked, "/").lines.upload.unwrap();
    assert_eq!(checked.quote(upload), (format!("{}/Caddyfile:5", folder().display()), "max_size 5MB".to_owned()));
}
