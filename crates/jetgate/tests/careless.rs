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
