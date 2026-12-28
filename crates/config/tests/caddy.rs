//! Configurations of Caddy, and what they become.
mod common;

use common::there_and_back;
use config::{
    caddy::sites::LATER,
    report::{Checked, Kind, check, check_text},
    tree::write,
};
use std::{env, fs, path::PathBuf};

/// Writes files into a folder of their own, and reads that folder.
fn folder(name: &str, files: &[(&str, &str)]) -> (PathBuf, Checked) {
    let folder = env::temp_dir().join(format!("jetgate-caddy-{name}-{}", std::process::id()));
    for (path, text) in files {
        let path = folder.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let checked = check(&folder);
    there_and_back(&checked, &folder);
    fs::remove_dir_all(&folder).unwrap();
    assert!(checked.kind == Kind::Caddy);
    (folder, checked)
}

/// The sites in our language, without the first line about the firewall.
fn sites(name: &str, text: &str) -> String {
    let (_, checked) = folder(name, &[("Caddyfile", text)]);
    let all = write(&checked.lines);
    assert!(checked.problems.is_empty(), "{:#?}\n{all}", checked.problems);
    all.split_once("rules watch\n").unwrap().1.trim().to_owned()
}

/// Every problem with the number of its line.
fn problems(name: &str, text: &str) -> Vec<String> {
    let (_, checked) = folder(name, &[("Caddyfile", text)]);
    checked.problems.iter().map(|problem| format!("{} {}", problem.at.line, problem.text)).collect()
}

#[test]
fn a_site_with_files() {
    let text = "example.com, www.example.com {\n\troot * /var/www\n\tfile_server browse\n}\n";
    let (_, checked) = folder("files", &[("Caddyfile", text)]);
    let all = write(&checked.lines);
    assert!(checked.config.is_some(), "{:#?}\n{all}", checked.problems);
    assert!(all.starts_with("# Caddy did not check requests here."), "{all}");
    let site = "example.com, www.example.com {\n    files /var/www\n    index index.html index.txt\n    list on\n}";
    assert_eq!(all.split_once("rules watch\n").unwrap().1.trim(), site);
}

#[test]
fn words_are_split_as_caddy_does_it() {
    let one = |name: &str, words: &str| {
        let all = sites(name, &format!(":8080 {{\n\trespond {words}\n}}\n"));
        all.lines().nth(1).unwrap().trim().trim_start_matches("respond ").to_owned()
    };
    assert_eq!(one("plain", "Hello#1 # a remark"), "200 Hello#1");
    assert_eq!(one("quoted", "\"a # b\" 201"), "201 \"a # b\"");
    assert_eq!(one("goes-on", "\"a b\" \\\n\t\t404"), "404 \"a b\"");
    assert_eq!(one("back", "`a \\ b` 200"), one("double", "\"a \\ b\" 200"));
    assert_eq!(one("unset", "{$JETGATE_TEST_NOBODY:usual} 200"), "200 usual");
    let text = ":8080 {\n\trespond <<END\n\t\tone\n\n\t\t  two\n\t\tEND 201\n}\n";
    let (_, checked) = folder("heredoc", &[("Caddyfile", text)]);
    let answer = &checked.lines[1].block.as_ref().unwrap()[0];
    assert_eq!((&*answer.words[1].text, &*answer.words[2].text), ("201", "one\n\n  two"));
}

#[test]
fn imports_bring_files_and_snippets() {
    let main = "import snippets/*.caddy\nimport sites/one\nexample.org {\n\timport answer Bye 410\n}\n";
    let files = [
        ("Caddyfile", main),
        ("snippets/answer.caddy", "(answer) {\n\trespond \"{args[0]}!\" {args[1:]}\n}\n"),
        ("sites/one", "example.com {\n\timport answer Hello 200\n}\n"),
    ];
    let (_, checked) = folder("imports", &files);
    let all = write(&checked.lines);
    assert!(checked.problems.is_empty(), "{:#?}", checked.problems);
    assert!(all.contains("example.com {\n    respond 200 Hello!\n}"), "{all}");
    assert!(all.contains("example.org {\n    respond 410 Bye!\n}"), "{all}");
    let block = "(wrap) {\n\t{block}\n}\n:8080 {\n\timport wrap {\n\t\trespond 204\n\t}\n}\n";
    assert_eq!(sites("block", block), ":8080 {\n    respond 204\n}");
}

#[test]
fn imports_that_lead_nowhere() {
    let one = |name, text| problems(name, text).first().cloned().unwrap_or_default();
    assert_eq!(one("circle", "(a) {\n\timport a\n}\n:80 {\n\timport a\n}\n"), "2 the imports lead in a circle");
    assert_eq!(one("nowhere", ":80 {\n\timport b\n}\n"), "2 there is no file and no snippet named b");
    let missing = "2 {args[1]} asks for a value that the import does not give: it has 1, and they count from 0";
    assert_eq!(one("values", "(a) {\n\trespond {args[1]}\n}\n:80 {\n\timport a 1\n}\n"), missing);
    assert_eq!(one("variable", ":80 {\n\trespond \"{$JETGATE_TEST_NOBODY}\"\n}\n"), "2 the variable JETGATE_TEST_NOBODY has no value here");
}

#[test]
fn addresses_say_how_visitors_come() {
    let head = |name: &str, text: &str| {
        let all = sites(name, &format!("{text} {{\n\trespond 204\n}}\n"));
        all.replace(" {\n    respond 204\n}", "").replace("\n\n", "\n")
    };
    assert_eq!(head("port", ":8080"), ":8080");
    assert_eq!(head("all", ":80"), "http://*");
    assert_eq!(head("http", "http://example.com,\nhttp://a.example.com:8080"), "http://example.com, http://a.example.com:8080");
    assert_eq!(head("https", "https://example.com"), "example.com");
    assert_eq!(head("here", "localhost, localhost:8443"), "http://localhost, http://localhost:8443");
    let both = "http://example.com {\n\trespond 204\n}\nexample.com";
    assert_eq!(head("both", both), "http://example.com\nhttps://example.com");
    let other = "https://example.com:8443\nhttp://example.com {\n    redirect 308 https://example.com:8443{uri}\n}";
    assert_eq!(head("other-port", "example.com:8443"), other);
    let moved = "https://example.com:8443\nhttp://example.com:8080 {\n    redirect 308 https://example.com{uri}\n}";
    assert_eq!(head("moved", "{\n\thttp_port 8080\n\thttps_port 8443\n}\nexample.com"), moved);
    assert_eq!(head("alone", "{\n\tauto_https disable_redirects\n}\nexample.com"), "https://example.com");
}

#[test]
fn one_site_needs_no_braces() {
    assert_eq!(sites("no-braces", "example.com\n\nroot * /var/www\nfile_server\n").lines().nth(1), Some("    files /var/www"));
    let all = problems("no-address", "root * /var/www\nfile_server\n");
    assert_eq!(all[0], "1 the file begins with \"root\", and the address of the site is missing");
    assert!(problems("open", "example.com {\n\trespond 204\n").len() == 1);
    assert!(problems("closed", "example.com {\n\trespond 204\n}\n}\n").len() == 1);
}

#[test]
fn settings_and_certificates() {
    let text = "{\n\temail me@example.com\n\tadmin off\n\tservers {\n\t\tprotocols h1 h2\n\t}\n}\n\
        example.com {\n\ttls you@example.com {\n\t\tprotocols tls1.3\n\t}\n\trespond 204\n}\n";
    let site = "certificates letsencrypt me@example.com\n\nexample.com {\n    certificates letsencrypt you@example.com\n    tls 1.3\n    \
        http3 off\n    respond 204\n}";
    assert_eq!(sites("settings", text).replace("\n\n\n", "\n\n"), site);
    let (_, checked) = folder("own", &[("Caddyfile", "app.internal {\n\ttls /etc/a.pem /etc/a.key\n\trespond 204\n}\n")]);
    assert!(write(&checked.lines).contains("app.internal {\n    certificate /etc/a.pem /etc/a.key\n"));
    let one = |name, text| problems(name, text).first().cloned().unwrap_or_default();
    let internal = "1 \"tls internal\" and \"local_certs\" want a certificate authority on this server, and jetgate has none";
    assert_eq!(one("internal", "example.com {\n\ttls internal\n\trespond 204\n}\n"), internal);
    assert_eq!(one("lan", "app.internal {\n\trespond 204\n}\n"), "1 jetgate cannot get a certificate for app.internal by itself");
    assert_eq!(one("off", "{\n\tauto_https off\n}\nexample.com {\n}\n"), "4 \"auto_https\" leaves example.com without a certificate");
    assert_eq!(one("path", "example.com/a {\n}\n"), "1 the address example.com/a has a path, which is an old form");
}

#[test]
fn nothing_is_left_out_in_silence() {
    let mut mistakes = Vec::new();
    for (names, instead) in LATER {
        for name in *names {
            let all = problems(&format!("later-{name}"), &format!(":8080 {{\n\trespond 204\n\t{name} x\n}}\n"));
            assert_eq!(all, [format!("3 jetgate does not read \"{name}\" of Caddy yet")]);
        }
        // What the advice says is a line that works. PHP needs to know where the scripts are.
        let folder = if instead.starts_with("php") { "files /var/www\n" } else { "" };
        let text = if instead.starts_with("map") {
            format!("{instead}\n:8080 respond 204")
        } else {
            format!("example.com {{\n{folder}{instead}\n/ok respond 204\n}}")
        };
        let checked = check_text("jetgate.conf", text, "");
        mistakes.extend(checked.problems.iter().map(|problem| format!("{instead}: {}", problem.text)));
    }
    assert_eq!(mistakes, Vec::<String>::new());
    let all = problems(
        "others",
        ":80 {\n\t@api path /api/*\n\trespond @api 404\n\troot /a /var/www\n\tcrowdsec\n\ttemplates\n\tfile_server {\n\t\thide .git\n\t}\n}\n",
    );
    assert_eq!(all.len(), 6, "{all:#?}");
    assert_eq!(problems("setting", "{\n\tacme_dns cloudflare\n}\n:80 {\n}\n").len(), 1);
}
