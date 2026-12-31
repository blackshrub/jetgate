//! Checks what stays closed although somebody has left it open, and what `jetgate check` says about that.
mod common;

use common::*;
use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

const LEFT: [&str; 8] =
    ["dump.sql", "shop.sql.gz", "index.html~", "wp-config.php.bak", "wp-config.txt", "server.key", "id_rsa", "deep/jetgate.conf"];

fn site(files: &Path) {
    fs::create_dir_all(files.join("deep")).unwrap();
    for name in LEFT.iter().chain(&["index.html", "inc.php", "release.zip", "deep/a.html"]) {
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
        let path = format!("/{name}");
        assert_eq!((status(&own, &path), status(&open, &path)), (404, 200), "{name}");
        assert_eq!(status(&of_nginx, &path), 200, "a file of another server says nothing about it: {name}");
        assert_eq!(status(&asks, &format!("/inner{path}")), 200, "a line says who may come here: {name}");
    }
    // Nobody wants to show the source of a program, whatever the file.
    for (server, wanted) in [(&own, 404), (&of_nginx, 404), (&asks, 404), (&open, 200)] {
        assert_eq!(status(server, "/inc.php"), wanted);
        assert_eq!(status(server, "/release.zip"), 200);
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
            &["and 5 more. Visitors get 404 for them", "holds PHP scripts, and no line says who runs them"][..],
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
