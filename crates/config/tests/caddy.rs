//! Configurations of Caddy, and what they become.
mod common;

use common::{place, there_and_back};
use config::{
    caddy::sites::LATER,
    report::{Checked, Kind, check, check_text},
    tree::write,
};
use std::{fs, path::PathBuf};

/// Writes files into a folder of their own, and reads that folder.
fn folder(name: &str, files: &[(&str, &str)]) -> (PathBuf, Checked) {
    let folder = place(name);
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
        ":80 {\n\t@api method POST\n\trespond @api 404\n\trespond @other 404\n\tcrowdsec\n\ttemplates\n\tfile_server {\n\t\thide .git\n\t}\n}\n",
    );
    assert_eq!(all.len(), 5, "{all:#?}");
    assert_eq!(problems("setting", "{\n\tacme_dns cloudflare\n}\n:80 {\n}\n").len(), 1);
}

const FOR: &str = "app-header X-Forwarded-For {client}";
const INDEX: &str = "index index.html index.txt";

/// The lines inside a site, without the space in front of them.
fn inside(name: &str, text: &str) -> Vec<String> {
    let all = sites(name, &format!("example.com {{\n{text}}}\n"));
    let lines: Vec<_> = all.lines().map(str::trim).filter(|line| !line.is_empty()).collect();
    lines[1..lines.len() - 1].iter().map(|&line| line.to_owned()).collect()
}

#[test]
fn paths_become_blocks() {
    let text = "\troot * /var/www\n\tfile_server\n\treverse_proxy /api/* 127.0.0.1:3000\n\trespond /health OK\n\
        \t@old {\n\t\tpath /old\n\t\tpath /older/*\n\t}\n\trespond @old 410\n";
    let old = ["~* ^/older/ {", "respond 410", "}", "~* ^/old$ {", "respond 410", "}"];
    let others = ["/health {", "respond 200 OK", "}", "/api/* {", "app 127.0.0.1:3000", FOR, "}"];
    assert_eq!(inside("paths", text), [&["files /var/www", INDEX][..], &old, &others].concat());
    // The folder of a block is the one for its path.
    let text = "\troot * /var/www/\n\t@some path /docs/* /a/b.txt /img*\n\tfile_server @some\n";
    let docs = ["/docs/* {", "files /var/www/docs", INDEX, "}"];
    let others = ["/a/b.txt {", "files /var/www/a", INDEX, "}", "/img* {", "~ ^/ {", "files /var/www/", INDEX, "}", "}"];
    assert_eq!(inside("folders", text), [&["respond 200"][..], &docs, &others].concat());
}

#[test]
fn a_block_can_take_the_start_of_the_path_away() {
    let text = "\thandle_path /api/* {\n\t\treverse_proxy /v1/* 127.0.0.1:3000\n\t\treverse_proxy unix//run/api.sock\n\t}\n\
        \thandle_path /static* {\n\t\troot * /var/www/files\n\t\tfile_server\n\t}\n\
        \thandle {\n\t\troot * /var/www\n\t\tfile_server browse\n\t}\n";
    let site = ["files /var/www", INDEX, "list on"];
    let files = ["/static/* {", "files /var/www/files", INDEX, "list off", "}", "/static {", "redirect 308 /static/", "}"];
    let api = ["/api/* {", "app unix:/run/api.sock:/", FOR, "}", "/api/v1/* {", "app 127.0.0.1:3000/v1/", FOR, "}"];
    assert_eq!(inside("cut", text), [&site[..], &files, &api].concat());
}

#[test]
fn the_first_line_that_fits_in_the_order_of_caddy_answers() {
    let text = ":8080 {
        @style path *.css *.min.css
        respond @style 203
        respond /admin/* 403
        respond /admin/open/* 200
        handle /shop/* {
            respond /shop/old/* 404
            reverse_proxy 10.0.0.5:3000 10.0.0.6:3000
        }
        handle /shop* {
            respond 201
        }
        handle_path /files/* {
            root * /var/www/files
            respond /secret 401
            file_server
        }
        route /way/* {
            respond /way/* 202
            respond /way/closed 403
        }
        reverse_proxy 127.0.0.1:3000
        file_server
    }";
    let (_, checked) = folder("order", &[("Caddyfile", text)]);
    let all = write(&checked.lines);
    assert!(checked.problems.is_empty(), "{:#?}\n{all}", checked.problems);
    // Nobody gets to these.
    let never: Vec<_> = checked.notes.iter().filter(|note| note.text.starts_with("nobody")).map(|note| note.at.line).collect();
    assert_eq!(never, [20, 23]);
    let config = checked.config.unwrap();
    // What is written in other letters may be refused where Caddy lets it in, and never the other way round.
    let expected = [
        ("/a.css /a.min.css /A.CSS /admin/a.css /ADMIN/a.css /admin/open/a.css", 3),
        ("/admin/ /admin/a /ADMIN/a /Admin/Open/a", 4),
        ("/admin/open/a", 5),
        ("/shop/old/a /SHOP/old/a /shop/OLD/a.css", 7),
        ("/shop/ /shop/a /shop/a.css", 8),
        ("/shop /shopping", 11),
        ("/files/secret /FILES/Secret /files/SECRET", 15),
        ("/files/ /files/a /files/a.css /files/secret/a", 16),
        ("/way/a /way/closed", 19),
        ("/ /admin /other /files /way", 1),
    ];
    for (paths, line) in expected {
        for path in paths.split(' ') {
            let found = config.sites[0].find(path.as_bytes());
            let is_site = std::ptr::eq(&**found, &*config.sites[0].area);
            assert_eq!(if is_site { 1 } else { found.at.line }, line, "{path}\n{all}");
        }
    }
}

#[test]
fn applications_are_reached_as_caddy_does_it() {
    let one = |name: &str, words: &str| inside(name, &format!("\treverse_proxy {words}\n"));
    assert_eq!(one("this-machine", ":3000"), ["app 127.0.0.1:3000", FOR]);
    assert_eq!(one("no-port", "* http://shop.internal"), ["app shop.internal:80", FOR]);
    assert_eq!(one("socket", "unix//run/app.sock"), ["app unix:/run/app.sock", FOR]);
    assert_eq!(one("several", "10.0.0.5:8080 [fd00::2]:8080"), ["app 10.0.0.5:8080, [fd00::2]:8080", FOR]);
    assert_eq!(one("h2c", "h2c://10.0.0.5:50051"), ["app grpc://10.0.0.5:50051", FOR]);
    let https = ["app-certificate checked", FOR];
    assert_eq!(one("two-https", "https://10.0.0.5 https://10.0.0.6")[1..], https);
    // A block has the headers of the site around it.
    let api = ["/api/* {", "app 127.0.0.1:3000", FOR, "app-header Host {header.host}", "}"];
    let all = [&["app https://shop.internal:8443"][..], &https, &["app-header Host shop.internal:8443"], &api].concat();
    assert_eq!(one("https", "https://shop.internal:8443\n\treverse_proxy /api/* :3000"), all);
}

#[test]
fn what_is_not_read_of_paths_and_applications() {
    let one = |name: &str, text: &str| {
        let all = problems(name, &format!(":8080 {{\n\t{text}\n\trespond 204\n}}\n"));
        assert_eq!(all.len(), 1, "{all:#?}");
        all[0].clone()
    };
    let nested = "handle /a/* {\n\t\troute {\n\t\t\trespond 201\n\t\t}\n\t}";
    assert_eq!(one("nested", nested), "3 jetgate does not read \"route\" inside another block");
    assert_eq!(one("middle", "respond /a/*/b 201"), "2 jetgate does not read this form of a path of Caddy: /a/*/b");
    assert_eq!(one("no-name", "respond @a 201"), "2 there is no matcher @a");
    assert_eq!(one("no-path", "handle_path {\n\t\trespond 201\n\t}"), "2 \"handle_path\" needs a path and a block");
    let open = "2 the lines in this \"handle_path\" do not answer every request";
    assert_eq!(one("open", "handle_path /a/* {\n\t\trespond /b 201\n\t}"), open);
    let ends = "@css path *.css\n\thandle_path /a/* {\n\t\treverse_proxy @css :3000\n\t\treverse_proxy :3001\n\t}";
    assert_eq!(one("ends", ends), "4 jetgate cannot leave out the start of a path for a matcher such as *.css or /img*");
    assert!(one("option", "reverse_proxy :3000 {\n\t\tlb_policy first\n\t\tflush_interval -1\n\t}").contains("lb_policy"));
    assert_eq!(one("no-address", "reverse_proxy /a/*"), "2 \"reverse_proxy\" needs an address");
    assert_eq!(one("range", "reverse_proxy :8001-8003"), "2 \"8001-8003\" is not a port");
    assert_eq!(one("behind", "reverse_proxy http://10.0.0.5/a"), "2 only a host and a port can stand here, and not 10.0.0.5/a");
    let other = "2 all addresses of a \"reverse_proxy\" are reached in the same way, and this one has another scheme";
    assert_eq!(one("schemes", "reverse_proxy 10.0.0.5:80 https://10.0.0.6"), other);
}
