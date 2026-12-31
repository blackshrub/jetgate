//! Checks what stays closed although somebody has left it open, and what `jetgate check` says about that.
mod common;

use common::*;
use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

const LEFT: [&str; 45] = [
    "dump.sql",
    "shop.sql.gz",
    "index.html~",
    "wp-config.php.bak",
    "wp-config.txt",
    "server.key",
    "id_rsa",
    "deep/jetgate.conf",
    // Whoever packs or counts such files has them in mind still less.
    "dump.sql.br",
    "server.key.gz",
    "server.key.br",
    "id_rsa.gz",
    "index.html~.zst",
    "config.php.bak",
    "config.php.bak.gz",
    "config.php.br",
    "config.php.1",
    "config.PHP.12",
    // And so has whoever counts or dates them, in whatever order.
    "server.key.1",
    "server.key.gz.1",
    "server.key.1.gz",
    "server.p12.2",
    "id_rsa.1",
    "id_ed25519.1",
    "id_ed25519_sk",
    "site.conf.1",
    "dump.sql.1",
    "dump.sql-20261231",
    "dump.sql.2026-12-31.gz",
    "dump.sql.Z",
    "dump.sql.7z",
    "dump.sql.lz4",
    "dump.sql.lzma",
    "dump.sql.tar.gz",
    "users.sql.rar",
    "shop.sqlite3",
    "shop.dump",
    "shop.backup",
    "config.php.7z",
    "config.php_",
    "config.php_old",
    "config.php-bak.2",
    "config.php.copy",
    "config.php.txt.1",
    "#config.php#",
];
/// These only look a little like the others.
const MEANT: [&str; 15] = [
    "release.zip",
    "app.js.br",
    "manual.1",
    "backup.tar.gz",
    "film.mp4",
    "song.7z",
    "old",
    "public-key",
    "post-2026-12-31",
    "library-1.2.3.tgz",
    "a.old.html",
    "id_rsa.pub",
    "index.php.html",
    "key.svg",
    "12",
];

fn site(files: &Path) {
    fs::create_dir_all(files.join("deep")).unwrap();
    for name in LEFT.iter().chain(&MEANT).chain(&["index.html", "inc.php", "deep/a.html"]) {
        fs::write(files.join(name), format!("it is {name}")).unwrap();
    }
}

fn status(server: &Server, path: &str) -> u16 {
    server.get(path).0
}

#[test]
fn what_was_left_in_the_folder_of_a_site_stays_there() {
    let folder = tempfile("left");
    site(&folder);
    let files = folder.display();
    let nginx = format!("http {{ server {{ listen 127.0.0.1:0; server_name example.org; root {files}; location / {{ }} }} }}");
    let own = Server::answering(&format!("files {files}\nlist on\ntry {{path}} {{path}}/ /index.html"), None);
    let open = Server::answering(&format!("files {files}\nguard-files off\nlist on"), None);
    let asks = Server::answering(&format!("files {files}\n/inner/* {{\nfiles {files}\nallow 127.0.0.1\ndeny all\n}}"), None);
    let of_nginx = Server::with(&nginx, &[]);
    for name in LEFT {
        let path = format!("/{}", name.replace('#', "%23"));
        assert_eq!((status(&own, &path), status(&open, &path)), (404, 200), "{name}");
        assert_eq!(status(&of_nginx, &path), 200, "a file of another server says nothing about it: {name}");
        assert_eq!(status(&asks, &format!("/inner{path}")), 200, "a line says who may come here: {name}");
    }
    // Nobody wants to show the source of a program, whatever the file.
    for (server, wanted) in [(&own, 404), (&of_nginx, 404), (&asks, 404), (&open, 200)] {
        assert_eq!(status(server, "/inc.php"), wanted);
        MEANT.iter().for_each(|name| assert_eq!(status(server, &format!("/{name}")), 200, "{name}"));
    }
    let list = |server: &Server| String::from_utf8(server.get("/deep/").1).unwrap();
    assert!(list(&own).contains("a.html") && !list(&own).contains("jetgate.conf"), "{}", list(&own));
    assert!(list(&open).contains("jetgate.conf"));
    fs::remove_dir_all(folder).unwrap();
}

#[test]
fn a_script_that_somebody_has_uploaded_does_not_run() {
    let folder = tempfile("uploaded");
    fs::create_dir_all(folder.join("wp-content/uploads/2026")).unwrap();
    for name in ["index.php", "wp-content/uploads/2026/a.php", "wp-content/uploads/2026/a.jpg"] {
        fs::write(folder.join(name), "x").unwrap();
    }
    // Nobody listens there, so a script that would run is answered with 502.
    let lines = format!("files {}\nphp 127.0.0.1:1", folder.display());
    let (own, open) = (Server::answering(&lines, None), Server::answering(&format!("{lines}\nguard-files off"), None));
    for (path, wanted) in
        [("/index.php", [502, 502]), ("/wp-content/uploads/2026/a.php", [404, 502]), ("/wp-content/uploads/2026/a.jpg", [200, 200])]
    {
        assert_eq!([status(&own, path), status(&open, path)], wanted, "{path}");
    }
    fs::remove_dir_all(folder).unwrap();
}

/// What `jetgate check` says about these lines of a site.
fn said(folder: &Path, name: &str, text: &str) -> String {
    fs::write(folder.join(name), text).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_jetgate")).args(["check", name]).current_dir(folder).output().unwrap();
    String::from_utf8([output.stdout, output.stderr].concat()).unwrap()
}

#[test]
fn a_check_tells_about_exceptions_for_rules_that_are_not_in_use() {
    let folder = tempfile("idle");
    let rule = "SecRule REQUEST_URI \"@beginsWith /a\" \"id:7,phase:1,pass,nolog,ctl:ruleRemoveTargetById=941110;ARGS:text,ctl:ruleRemoveById=202026\"\n";
    fs::write(folder.join("own.conf"), format!("SecRuleRemoveById 942100 942200-942299 202022\n{rule}")).unwrap();
    for (rules, there, not_there) in [
        // Somebody who writes exceptions for the engine wants the engine.
        ("on own.conf", "own.conf: exceptions for 941110 have no effect. These are OWASP rules", "202026"),
        ("owasp own.conf", "own.conf: exceptions for 202026 have no effect. These are rules of the engine", "941110"),
        ("own.conf", "is valid", "have no effect"),
    ] {
        let text = said(&folder, "site.conf", &format!("example.com {{\nrules {rules}\napp 127.0.0.1:3000\n}}"));
        assert!(text.contains("is valid") && text.contains(there) && !text.contains(not_there), "{text}");
    }
    fs::write(folder.join("allowed.rules"), "example.com/a 942100 ARGS:text\n").unwrap();
    let text = said(&folder, "site.conf", "example.com {\napp 127.0.0.1:3000\n}");
    assert!(text.contains("allowed.rules: the lines for 942100 are for the OWASP rules, so these rules stay"), "{text}");
    fs::write(folder.join("allowed.rules"), "example.com/a 942100 ARGS:text\nexample.com/a 202024 ARGS:text\n").unwrap();
    for (rules, number) in [("on", "942100"), ("owasp", "202024")] {
        let text = said(&folder, "site.conf", &format!("example.com {{\nrules {rules}\napp 127.0.0.1:3000\n}}"));
        assert!(text.contains(&format!("allowed.rules: exceptions for {number} have no effect.")), "{text}");
    }
    fs::remove_dir_all(folder).unwrap();
}

/// In version 1.0 the OWASP rules stood behind "rules on", so a stricter level for them must not get lost with a new version.
#[test]
fn a_site_with_lines_for_the_owasp_rules_keeps_these_rules() {
    let application = Application::start();
    let site = |name: &str, rules: &str| format!("{name} {{\nlisten 127.0.0.1:0\nrules {rules}\napp http://{}\n}}\n", application.address);
    let own = "SecRuleUpdateActionById 901120 \"setvar:'tx.blocking_paranoia_level=2'\"\n";
    let server = Server::with(&(site("old.test", "on own.conf") + &site("new.test", "on")), &[("own.conf", own)]);
    let send = |host: &str, body: &str| {
        let head = format!("POST / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: a\r\nAccept: */*\r\nContent-Type: application/json\r\n");
        parts(&server.send(&format!("{head}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()))).0
    };
    // Only the OWASP rules refuse JSON without its end.
    assert_eq!(["old.test", "new.test"].map(|host| send(host, "{\"a\":")), [400, 200]);
    assert_eq!(["old.test", "new.test"].map(|host| send(host, "{\"a\":\"1\"}")), [200, 200]);
    // What only the OWASP rules know: a number, a level, a threshold, a tag or a message. What the engine has too, or nobody, changes nothing.
    for (line, name) in [
        (own, "901120"),
        ("SecAction \"id:7,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=3\"\n", "tx.blocking_paranoia_level"),
        ("SecAction \"id:7,phase:1,pass,nolog,setvar:tx.inbound_anomaly_score_threshold=20\"\n", "tx.inbound_anomaly_score_threshold"),
        ("SecRule TX:BLOCKING_INBOUND_ANOMALY_SCORE \"@ge 9\" \"id:7,phase:2,pass,nolog\"\n", "tx.blocking_inbound_anomaly_score"),
        ("SecRuleRemoveByTag \"attack-fixation\"\n", "the tag \"attack-fixation\""),
        ("SecRuleRemoveByMsg \"SQL Injection Attack Detected via libinjection\"\n", "the message \"SQL Injection Attack Detected via"),
        (
            "SecRule REQUEST_URI \"@beginsWith /api\" \"id:7,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:q\"\n",
            "the tag \"OWASP_CRS\"",
        ),
        ("SecRuleRemoveByTag \"attack-sqli\"\n", ""),
        ("SecAction \"id:7,phase:1,pass,nolog,setvar:tx.my_own=1\"\n", ""),
        ("SecAction \"id:7,phase:1,pass,nolog,setvar:'tx.allowed_methods=GET HEAD'\"\n", ""),
    ] {
        fs::write(server.folder.join("again.rules"), line).unwrap();
        for rules in ["on", "owasp"] {
            let text = said(&server.folder, "again.conf", &format!("example.com {{\nrules {rules} again.rules\napp 127.0.0.1:3000\n}}"));
            let wanted = format!("the lines for {name}");
            assert!(text.contains("is valid") && text.contains(&wanted) == (rules == "on" && !name.is_empty()), "{line}{text}");
        }
    }
}

#[test]
fn a_check_tells_about_habits_that_open_a_door() {
    let folder = tempfile("habits");
    let files = folder.join("www");
    site(&files);
    fs::write(folder.join("users"), "ann:$2y$10$abcdefghijklmnopqrstuuvwxyzabcdefghijklmnopqrstuvwxyzab\n").unwrap();
    fs::set_permissions(folder.join("users"), fs::Permissions::from_mode(0o666)).unwrap();
    fs::write(folder.join("old-users"), "ann:$apr1$abcdefgh$abcdefghijklmnopqrstu/\nbob:{SHA}qUqP5cyxm6YcTAhz05Hph5gvu9M=\n").unwrap();
    let www = files.display();
    let good = said(&folder, "good.conf", "example.com {\napp 127.0.0.1:3000\n}");
    assert!(good.contains("is valid") && !good.contains("Notes"), "{good}");
    for (lines, texts) in [
        (
            format!("example.com {{\nfiles {www}\n}}"),
            &["and 42 more. Visitors get 404 for them", "holds PHP scripts, and no line says who runs them"][..],
        ),
        ("example.com {\nrules off\napp 127.0.0.1:3000\n}".to_owned(), &["the firewall is off here"]),
        ("example.com {\nrules watch\napp 127.0.0.1:3000\n}".to_owned(), &["the firewall only watches here"]),
        ("example.com {\nredirect {query.next}\n}".to_owned(), &["a link to your site can end on a false one"]),
        ("example.com {\napp-certificate any\napp https://10.0.0.7\n}".to_owned(), &["whether this is the right application"]),
        ("example.com {\nupload unlimited\napp 127.0.0.1:3000\n}".to_owned(), &["everybody can fill the disk"]),
        (
            "http://example.com {\nlogin ./users\napp 127.0.0.1:3000\n}".to_owned(),
            &["names and passwords cross the network readable here", "every user of this machine can change"],
        ),
        ("example.com {\nlogin ./old-users\napp 127.0.0.1:3000\n}".to_owned(), &["finds 2 of its passwords quickly", "htpasswd -B"]),
    ] {
        let text = said(&folder, "site.conf", &lines);
        texts.iter().for_each(|wanted| assert!(text.contains(wanted), "{wanted} is not in {text}"));
        assert!(text.contains("is valid"), "{text}");
    }
    let nginx = format!(
        "http {{ server {{ listen 80; root {www}; set_real_ip_from 0.0.0.0/0; real_ip_header X-Real-IP; location /a {{ proxy_pass http://$arg_to; }} }} }}"
    );
    let text = said(&folder, "nginx.conf", &nginx);
    for wanted in ["Visitors can get them", "believes every address", "because they choose where it leads", "the firewall only watches"] {
        assert!(text.contains(wanted) && text.contains("is valid"), "{wanted} is not in {text}");
    }
    fs::remove_dir_all(folder).unwrap();
}

/// A folder of its own for a test.
fn tempfile(name: &str) -> std::path::PathBuf {
    let folder = std::env::temp_dir().join(format!("jetgate-careless-{name}-{}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    folder
}

/// `/img*` ends in the middle of a name. What follows there is no way out of its folder, for no answer that the block may give.
#[test]
fn a_name_with_underscores_is_judged_like_the_one_with_hyphens() {
    let rules = "SecRuleEngine On\nSecRule REQUEST_HEADERS:X-Api-Key \"@streq evil\" \"id:1,phase:1,deny,status:403\"\n";
    for (line, status) in [("app-underscore on", 403), ("", 502)] {
        let config = format!("example.org {{\nlisten 127.0.0.1:0\nrules ./own.rules\napp 127.0.0.1:1\n{line}\n}}\n");
        let server = Server::with(&config, &[("own.rules", rules)]);
        for (name, status) in [("X-Api-Key", 403), ("X_Api_Key", status)] {
            assert_eq!(parts(ask(&server, "/", &format!("{name}: evil\r\n")).as_bytes()).0, status, "{line} {name}");
        }
    }
}

#[test]
fn a_location_of_nginx_without_a_slash_finds_the_files_beside_it() {
    let files =
        [("www/docs/a", "in it"), ("www/docs.html", "beside it"), ("www/docs2/a", "another"), ("manual/a", "manual"), ("above", "above")];
    let server = |lines: &str| {
        let config = format!("events {{}}\nhttp {{\nserver {{\nlisten 127.0.0.1:0;\n{lines}\n}}\n}}\n");
        Server::with(&config, &files)
    };
    let own = server("location /docs { root www; }\nlocation /m { alias manual; }\nlocation /n { alias manual/; }");
    for (path, text) in [
        ("/docs/a", "in it"),
        ("/docs.html", "beside it"),
        ("/docs2/a", "another"),
        ("/m/a", "manual"),
        ("/n/a", "manual"),
        ("/na", "manual"),
    ] {
        assert_eq!(own.get(path), (200, text.into()), "{path}");
    }
    for path in ["/docs../above", "/docs/../../above", "/m../above", "/n../above", "/n..%2fabove"] {
        assert!([400, 404].contains(&own.get(path).0), "{path}");
    }
}

#[test]
fn a_block_for_a_part_of_a_name_stays_in_its_folder() {
    let folder = tempfile("part");
    fs::create_dir_all(folder.join("img/1")).unwrap();
    fs::create_dir_all(folder.join("img/.git")).unwrap();
    for name in ["above.txt", "img/a.txt", "img/1/a.txt", "img/.git/config"] {
        fs::write(folder.join(name), name).unwrap();
    }
    let top = folder.display();
    let own = Server::answering(&format!("/img* {{\nfiles {top}/img\nlist on\nguard-files off\n}}"), None);
    let nginx = |lines: &str| {
        let config =
            format!("http {{ server {{ listen 127.0.0.1:0; server_name example.org; location /img {{ {lines} autoindex on; }} }} }}");
        Server::with(&config, &[])
    };
    for (server, name) in [(own, "own"), (nginx(&format!("root {top};")), "root"), (nginx(&format!("alias {top}/img;")), "alias")] {
        for path in ["/img../above.txt", "/img%2e%2e/above.txt", "/img../", "/img..", "/img.git/config", "/img../img/a.txt"] {
            assert_eq!(status(&server, path), 404, "{name} {path}");
        }
        assert_eq!(server.get("/img/a.txt"), (200, b"img/a.txt".to_vec()), "{name}");
    }
    fs::remove_dir_all(folder).unwrap();
    let application = Application::start();
    let server = Server::answering(&format!("/api* {{\napp http://{}/v1/\n}}", application.address), None);
    server.get("/api../x");
    server.get("/api/..x");
    let seen = application.seen.lock().unwrap().join("\n");
    assert!(seen.contains("GET /v1../x ") && !seen.contains("/../"), "{seen}");
}

/// Rules count where a request ends up, also if it began in a block that has none.
#[test]
fn a_way_through_a_block_without_rules_leads_to_the_rules() {
    let folder = tempfile("way");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("index.html"), "x").unwrap();
    let lines = format!("listen 127.0.0.1:0\nfiles {}\n/open {{\nrules off\nrewrite /.* /\n}}\n/off {{\nrules off\n}}", folder.display());
    let server = Server::with(&format!("http://example.org {{\n{lines}\n}}\n"), &[]);
    let attack = "?q=%3Cscript%3Ealert(1)%3C/script%3E";
    let status = |path: &str| parts(&server.send(&request(path, "User-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n"))).0;
    assert_eq!([status("/open"), status(&format!("/{attack}")), status(&format!("/open{attack}"))], [200, 403, 403]);
    fs::remove_dir_all(folder).unwrap();
}

/// Applications disagree about such forms, so the rules may have seen another one than they.
#[test]
fn a_form_that_can_be_read_in_two_ways_is_refused() {
    let application = Application::start();
    let config = format!("http://example.org {{\nlisten 127.0.0.1:0\napp http://{}\n}}\n", application.address);
    let server = Server::with(&config, &[]);
    let send = |kind: &str, body: &str| {
        let more = format!(
            "User-Agent: Mozilla/5.0\r\nAccept: */*\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close",
            body.len()
        );
        parts(&server.send(&format!("POST /form HTTP/1.1\r\nHost: example.org\r\n{more}\r\n\r\n{body}"))).0
    };
    let kind = "multipart/form-data; boundary=----form1";
    let good = "------form1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\none\ntwo\r\n------form1\r\n\
                Content-Disposition: form-data; name=\"b\"; filename=\"b.txt\"\r\nContent-Type: text/plain\r\n\r\none\n--two\r\n------form1--\r\n";
    // As browsers and curl write it, also with quotes around the boundary, and without the last end of a line.
    let quoted = "multipart/form-data; boundary=\"----form1\"";
    assert_eq!([send(kind, good), send(quoted, good), send(kind, good.trim_end())], [200; 3]);
    let odd = [
        ("a name in other quotes", good.replace("\"a\"", "'a'")),
        ("a second name", good.replace("name=\"a\"", "name=\"a\"; name=\"c\"")),
        ("a head twice", good.replacen("Content-D", "Content-Disposition: form-data; name=\"c\"\r\nContent-D", 1)),
        ("a head in two lines", good.replace("form-data; name=\"a\"", "form-data;\r\n name=\"a\"")),
        ("something before the first part", format!("x\r\n{good}")),
        ("something after the last part", format!("{good}more")),
        ("ends of lines without a return", good.replace("\r\n", "\n")),
        ("no end", good.trim_end().trim_end_matches('-').to_owned()),
    ];
    for (what, body) in odd {
        assert_eq!(send(kind, &body), 400, "{what}");
    }
    assert_eq!(send("multipart/form-data boundary=----form1", good), 400);
    // What the rules do not know they read up to the same length as a form.
    assert!([403, 413].contains(&send("application/unknown", &"x".repeat(9 << 20))));
}

#[test]
fn a_check_finds_out_whether_the_dns_can_be_changed() {
    let folder = tempfile("dns");
    fs::create_dir_all(&folder).unwrap();
    for (name, mode) in [("run", 0o755), ("no-program", 0o644), ("open.token", 0o644), ("good.token", 0o600)] {
        fs::write(folder.join(name), "top-secret").unwrap();
        fs::set_permissions(folder.join(name), fs::Permissions::from_mode(mode)).unwrap();
    }
    for (dns, wanted) in [
        ("run ./run", ""),
        ("run ./nothing", "nothing cannot be found: No such file or directory"),
        ("run ./no-program", "no-program cannot be run\n"),
        ("cloudflare good.token", ""),
        ("cloudflare no.token", "no.token cannot be read: No such file or directory"),
        ("cloudflare open.token", "every user of this machine can open the token"),
        ("hetzner good.token", ""),
        ("hetzner open.token", "every user of this machine can open the token"),
        ("digitalocean good.token", ""),
        ("digitalocean no.token", "Make a token at DigitalOcean and write it into this file"),
        ("route53 good.token", ""),
        ("route53 open.token", "every user of this machine can open the key"),
        ("route53 no.key", "Make an access key in the console of AWS and write it into this file"),
        ("route53 wJalrXUtnFEMI/K7MDENG/bPxRfiCYABCDEFGKEY", "\"route53\" needs the path of a file with the key"),
        ("rfc2136 192.0.2.53 good.token", ""),
        ("rfc2136 192.0.2.53 open.token", "every user of this machine can open the key"),
        ("rfc2136 ns1.example.com no.key", "Make one with \"tsig-keygen acme > "),
        ("rfc2136 192.0.2.53", "\"rfc2136\" needs the address of the DNS server and the path of a file with the key"),
        ("cloudflare v1x0ABCDEFGHIJKLMNOPQRSTUVWXYZ-abcdefghi", "\"cloudflare\" needs the path of a file with the token"),
    ] {
        let said = said(&folder, "dns.conf", &format!("certificates letsencrypt dns {dns}\n*.example.com {{\napp 127.0.0.1:3000\n}}"));
        assert_eq!(said.contains("1 mistake in 1 file"), !wanted.is_empty(), "{said}");
        assert!(said.contains(wanted), "{said}");
        assert!(wanted.is_empty() || said.contains("dns.conf:1:"), "{said}");
        assert!(!said.contains("ABCDEFG") && !said.contains("top-secret"), "{said}");
    }
    fs::remove_dir_all(folder).unwrap();
}

/// A site for many names takes its folder from the host. The one around it has the folders of all others in it, whose rules nobody has asked.
#[test]
fn no_value_of_a_request_leads_to_the_folder_of_all_sites() {
    let all = tempfile("all-sites");
    let secret = ["b.example/secret.txt", "secret.txt", ".git/secret.txt", "drives/bob/secret.txt"];
    for name in secret.iter().chain(&["a.example/index.html", "a.example/deep/index.html", ".own/index.html", "b.example/index.html"]) {
        fs::create_dir_all(all.join(name).parent().unwrap()).unwrap();
        fs::write(all.join(name), name).unwrap();
    }
    let top = all.display();
    let maps = "map {mapped} from {query.m} {\na a.example\nown .own\ntheirs {query.x}\n}";
    let own = format!(
        "{maps}\nhttp://b.example {{\nlisten 127.0.0.1:0\nrules off\nfiles {top}/b.example\ndeny all\n}}
        http:// {{\nlisten 127.0.0.1:0\nrules off\nfiles {top}/{{host}}\n/themes/* files {top}/{{cookie.theme}}
        /mapped/* files {top}/{{mapped}}\n/whole/* files {{mapped}}\n/set/* {{\nset chosen .own\nfiles {top}/{{chosen}}\n}}
        /told/* {{\nset chosen {{cookie.theme}}\nfiles {top}/{{chosen}}\n}}\n/part/* files {top}/a{{cookie.theme}}
        /found/* {{\n~ ^/found/([^/]*) files {top}/{{1}}\n}}\n}}\n"
    );
    let nginx = format!(
        "map $arg_m $mapped {{ a a.example; own .own; theirs $arg_x; }}\nserver {{ listen 127.0.0.1:0; server_name b.example; root {top}/b.example; deny all; }}
        server {{ listen 127.0.0.1:0 default_server; server_name _; root {top}/$host;
        location /themes/ {{ alias {top}/$cookie_theme/; }} location /mapped/ {{ alias {top}/$mapped/; }}
        location /set/ {{ set $chosen .own; alias {top}/$chosen/; }} location /told/ {{ set $chosen $cookie_theme; alias {top}/$chosen/; }} }}"
    );
    let servers = [(Server::with(&own, &[]), "own"), (Server::with(&format!("events {{}}\nhttp {{\n{nginx}\n}}\n"), &[]), "nginx")];
    for (server, name) in &servers {
        let get = |host: &str, target: &str, more: &str| {
            let answer = server.send(&format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{more}\r\n"));
            (parts(&answer).0, String::from_utf8_lossy(&answer).into_owned())
        };
        let is_kept = |host: &str, target: &str, more: &str| {
            let (status, text) = get(host, target, more);
            assert!(matches!(status, 400 | 403 | 404) && !text.contains("secret.txt\r\n\r\n"), "{name} {host:?} {target} {more}: {text}");
            for path in secret {
                assert!(!text.ends_with(&format!("\r\n\r\n{path}")), "{name} {host:?} {target} {more}: {text}");
            }
        };
        // The second may be another one by the time of the next answer.
        let undated = |(status, text): (u16, String)| (status, text.lines().filter(|line| !line.starts_with("date:")).collect::<String>());
        assert_eq!(undated(get("a.example", "/", "")), undated(get("a.example.:80", "/", "")));
        assert!(get("a.example", "/", "").1.ends_with("\r\n\r\na.example/index.html"), "{name}: {}", get("a.example", "/", "").1);
        for host in ["", ".", "..", "...", ".:80", ".git", "..x", "x..", "b.example.."] {
            for path in ["/secret.txt", "/b.example/secret.txt", "/.git/secret.txt"] {
                is_kept(host, path, "");
            }
        }
        let theme = |place: &str, theme: &str, path: &str| (format!("/{place}/{path}"), format!("Cookie: theme={theme}\r\n"));
        for place in ["themes", "told"] {
            let (path, line) = theme(place, "a.example", "deep/");
            assert_eq!(get("a.example", &path, &line).0, 200, "{name} {place}");
            for value in [".", "..", ".git", "./.git", "b.example/../.git", "b.example/.."] {
                for path in ["secret.txt", "b.example/secret.txt"] {
                    let (path, line) = theme(place, value, path);
                    is_kept("a.example", &path, &line);
                }
            }
            // A file of nginx says itself what holds without a value. There it is the folder of all of them.
            if *name == "own" {
                for value in ["", "/", "//"] {
                    let (path, line) = theme(place, value, "b.example/secret.txt");
                    is_kept("a.example", &path, &line);
                }
                is_kept("a.example", "/mapped/b.example/secret.txt", "");
                is_kept("a.example", &format!("/whole{top}/secret.txt"), "");
            }
        }
        // What the configuration says itself is meant so, but not what it hands on.
        for (target, wanted) in [("/mapped/?m=a", 200), ("/mapped/?m=own", 200), ("/set/", 200)] {
            assert_eq!(get("a.example", target, "").0, wanted, "{name} {target}");
        }
        for value in [".git", "."] {
            is_kept("a.example", &format!("/mapped/secret.txt?m=theirs&x={value}"), "");
        }
    }
    let (server, _) = &servers[0];
    let get = |target: &str, more: &str| {
        parts(&server.send(&format!("GET {target} HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n{more}\r\n"))).0
    };
    // Only a part of a name may be empty.
    assert_eq!([get("/part/", "Cookie: theme=.example\r\n"), get("/part/", "Cookie: theme=/../.git\r\n")], [200, 404]);
    assert_eq!([get("/found/.git/secret.txt", ""), get("/found/%2e/secret.txt", "")], [404, 404]);
    fs::remove_dir_all(all).unwrap();
}

/// Whoever names a file with something from the request does not want to send all that lies there.
#[test]
fn a_file_with_a_value_in_its_name_is_held_back_as_any_other() {
    let folder = tempfile("named");
    fs::create_dir_all(folder.join("sub")).unwrap();
    let closed = [".env", "sub/.env", "config.php", "backup.sql", "index.php~", "server.key"];
    for name in closed.iter().chain(&["a.txt", "sub/b.txt"]) {
        fs::write(folder.join(name), format!("it is {name}")).unwrap();
    }
    let top = folder.display();
    let lines = format!(
        "/get file {top}/{{query.f}}\n~ ^/again/(.*)$ {{ file {top}/{{1}} }}\n/fixed file {top}/config.php\n/key file {top}/server.key"
    );
    let own = Server::answering(&lines, None);
    let nginx = format!(
        "http {{ server {{ listen 127.0.0.1:0; server_name example.org; location ~ ^/again/(.*)$ {{ alias {top}/$1; }}
        location = /get {{ alias {top}/$arg_f; }} location = /fixed {{ alias {top}/config.php; }} location = /key {{ alias {top}/server.key; }} }} }}"
    );
    let nginx = Server::with(&nginx, &[]);
    for (server, kind) in [(&own, "own"), (&nginx, "nginx")] {
        for name in ["a.txt", "sub/b.txt"] {
            let wanted = (200, format!("it is {name}").into_bytes());
            assert_eq!(
                [server.get(&format!("/get?f={name}")), server.get(&format!("/again/{name}"))],
                [wanted.clone(), wanted],
                "{kind} {name}"
            );
        }
        // With a file of nginx, only the source of a program and names with a dot stay closed, as in every other folder.
        for name in closed.iter().filter(|name| kind == "own" || name.ends_with(".env") || name.ends_with(".php")) {
            assert_eq!([server.get(&format!("/get?f={name}")).0, server.get(&format!("/again/{name}")).0], [404, 404], "{kind} {name}");
        }
        for path in ["/get?f=", "/get?f=..", "/get?f=../named", "/get?f=sub/../.env", "/get"] {
            assert!(server.get(path).0 >= 400, "{kind} {path}");
        }
        // Here the line itself says which file it is.
        assert_eq!([server.get("/fixed").0, server.get("/key").0], [200, 200], "{kind}");
    }
    fs::remove_dir_all(folder).unwrap();
}
