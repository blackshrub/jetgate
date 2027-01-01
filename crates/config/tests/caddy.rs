//! Configurations of Caddy, and what they become.
mod common;

use common::{place, there_and_back};
use config::{
    caddy::sites::LATER,
    report::{Checked, Kind, check, check_text},
    tree::{Fix, write},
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

/// The sites in our language, without the first lines about the firewall and uploads.
fn sites(name: &str, text: &str) -> String {
    let (_, checked) = folder(name, &[("Caddyfile", text)]);
    let all = write(&checked.lines);
    assert!(checked.problems.is_empty(), "{:#?}\n{all}", checked.problems);
    all.split_once("upload unlimited\n").unwrap().1.trim().to_owned()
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
    let site = "example.com, www.example.com {\n    files /var/www\n    index index.html index.txt\n    list on\n    charset utf-8\n}";
    assert_eq!(all.split_once("upload unlimited\n").unwrap().1.trim(), site);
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
    let answer = &checked.lines.last().unwrap().block.as_ref().unwrap()[0];
    assert_eq!((&*answer.words[1].text, &*answer.words[2].text), ("201", "one\n\n  two"));
}

#[test]
fn a_relative_root_starts_at_the_file_that_names_it() {
    let files = [
        ("Caddyfile", "import sites/one\n"),
        ("sites/one", "example.org {\n\troot * .//books\n\tfile_server\n}\n"),
        ("sites/books/index.html", "Hello"),
    ];
    let (folder, checked) = folder("books", &files);
    let all = write(&checked.lines);
    assert!(checked.is_fine(), "{:?}", checked.problems);
    assert!(all.contains(&format!("files {}/sites/books\n", folder.display())), "{all}");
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
    assert_eq!(head("here", "localhost, localhost:8443"), "https://localhost, https://localhost:8443");
    assert_eq!(head("house", "nas.lan, 192.168.1.5, http://nas.home"), "https://nas.lan, https://192.168.1.5, http://nas.home");
    assert_eq!(head("house-too", "shop.localhost, example.com"), "https://shop.localhost\nexample.com");
    assert_eq!(head("house-off", "{\n\tauto_https disable_redirects\n}\nnas.lan"), "https://nas.lan");
    assert_eq!(head("house-plain", "{\n\tauto_https off\n}\nlocalhost, localhost:8080"), "http://localhost, http://localhost:8080");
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
    let internal =
        "1 \"tls internal\" and \"local_certs\" are for names such as shop.localhost and nas.lan. This machine vouches for no others";
    assert_eq!(one("internal", "example.com {\n\ttls internal\n\trespond 204\n}\n"), internal);
    let own = "{\n\tlocal_certs\n}\napp.internal {\n\ttls internal\n\trespond 204\n}\n";
    assert_eq!(sites("lan", own), "https://app.internal {\n    respond 204\n}");
    assert_eq!(one("far", "app.example {\n\trespond 204\n}\n"), "1 jetgate cannot get a certificate for app.example by itself");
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
        let text = format!("example.com {{\n{folder}{instead}\n/ok respond 204\n}}");
        let checked = check_text("jetgate.conf", text, "");
        mistakes.extend(checked.problems.iter().map(|problem| format!("{instead}: {}", problem.text)));
    }
    assert_eq!(mistakes, Vec::<String>::new());
    let all = problems(
        "others",
        ":80 {\n\t@api tls early_data\n\trespond @api 404\n\trespond @other 404\n\tcrowdsec\n\ttemplates\n\tfile_server {\n\t\thide .git\n\t}\n}\n",
    );
    assert_eq!(all.len(), 5, "{all:#?}");
    assert_eq!(problems("setting", "{\n\tacme_dns cloudflare\n}\n:80 {\n}\n").len(), 1);
}

const FOR: &str = "app-header X-Forwarded-For {client}";
const LONG: &str = "timeout answer 1h";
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
    let others = ["/health {", "respond 200 OK", "}", "/api/* {", "app 127.0.0.1:3000", FOR, LONG, "charset off", "}"];
    assert_eq!(inside("paths", text), [&["files /var/www", INDEX, "charset utf-8"][..], &old, &others].concat());
    // The folder of a block is the one for its path.
    let text = "\troot * /var/www/\n\t@some path /docs/* /a/b.txt /img*\n\tfile_server @some\n";
    let docs = ["/docs/* {", "files /var/www/docs", INDEX, "charset utf-8", "}"];
    let others = [
        "/a/b.txt {",
        "files /var/www/a",
        INDEX,
        "charset utf-8",
        "}",
        "/img* {",
        "~ ^/ {",
        "files /var/www/",
        INDEX,
        "charset utf-8",
        "}",
        "}",
    ];
    assert_eq!(inside("folders", text), [&["respond 200"][..], &docs, &others].concat());
}

#[test]
fn a_block_can_take_the_start_of_the_path_away() {
    let text = "\thandle_path /api/* {\n\t\treverse_proxy /v1/* 127.0.0.1:3000\n\t\treverse_proxy unix//run/api.sock\n\t}\n\
        \thandle_path /static* {\n\t\troot * /var/www/files\n\t\tfile_server\n\t}\n\
        \thandle {\n\t\troot * /var/www\n\t\tfile_server browse\n\t}\n";
    let site = ["files /var/www", INDEX, "list on", "charset utf-8"];
    let files = ["/static/* {", "files /var/www/files", INDEX, "list off", "charset utf-8", "}", "/static {", "redirect 308 /static/", "}"];
    let api = [
        "/api/* {",
        "app unix:/run/api.sock:/",
        FOR,
        LONG,
        "charset off",
        "}",
        "/api/v1/* {",
        "app 127.0.0.1:3000/v1/",
        FOR,
        LONG,
        "charset off",
        "}",
    ];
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
    assert_eq!(one("this-machine", ":3000"), ["app 127.0.0.1:3000", FOR, LONG]);
    assert_eq!(one("no-port", "* http://shop.internal"), ["app shop.internal:80", FOR, LONG]);
    assert_eq!(one("socket", "unix//run/app.sock"), ["app unix:/run/app.sock", FOR, LONG]);
    assert_eq!(one("several", "10.0.0.5:8080 [fd00::2]:8080"), ["app 10.0.0.5:8080, [fd00::2]:8080", FOR, LONG]);
    assert_eq!(one("h2c", "h2c://10.0.0.5:8080 h2c://10.0.0.6"), ["app h2c://10.0.0.5:8080, h2c://10.0.0.6:80", FOR, LONG]);
    assert_eq!(one("grpc", "h2c://10.0.0.5:50051"), ["app grpc://10.0.0.5:50051", FOR, LONG]);
    assert_eq!(one("grpc-name", "h2c://grpc.internal:9000"), ["app grpc://grpc.internal:9000", FOR, LONG]);
    let named = sites("grpc-site", "grpc.example.com {\n\treverse_proxy h2c://10.0.0.5:9000\n}\n");
    assert!(named.contains("app grpc://10.0.0.5:9000\n"), "{named}");
    let https = ["app-certificate checked", FOR, LONG];
    assert_eq!(one("two-https", "https://10.0.0.5 https://10.0.0.6")[1..], https);
    // A block has the headers of the site around it.
    let api = ["/api/* {", "app 127.0.0.1:3000", FOR, "app-header Host {header.host}", LONG, "}"];
    let all = [&["app https://shop.internal:8443"][..], &https[..2], &["app-header Host shop.internal:8443", LONG], &api].concat();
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
    assert_eq!(one("no-address", "reverse_proxy /a/*"), "2 \"reverse_proxy\" needs an address");
    assert_eq!(one("range", "reverse_proxy :8001-8003"), "2 \"8001-8003\" is not a port");
    assert_eq!(one("behind", "reverse_proxy http://10.0.0.5/a"), "2 only a host and a port can stand here, and not 10.0.0.5/a");
    let other = "2 all addresses of a \"reverse_proxy\" are reached in the same way, and this one has another scheme";
    assert_eq!(one("schemes", "reverse_proxy 10.0.0.5:80 https://10.0.0.6"), other);
}

/// The group for an application with two addresses and these options, in one line.
fn group(name: &str, options: &str) -> String {
    let all = sites(name, &format!(":8080 {{\n\treverse_proxy 10.0.0.5:80 10.0.0.6:80 {{\n\t\t{options}\n\t}}\n}}\n"));
    let (group, site) = all.split_once("\n}").unwrap();
    assert!(group.starts_with("group apps {") && site.contains("app apps\n"), "{all}");
    group.lines().skip(1).map(str::trim).collect::<Vec<_>>().join(", ")
}

#[test]
fn several_addresses_share_the_work_as_caddy_does_it() {
    let policies = [
        ("random", "pick random"),
        ("least_conn", "pick least-busy"),
        ("ip_hash", "pick by {peer}"),
        ("client_ip_hash", "pick by {client}"),
        ("uri_hash", "pick by {uri}"),
        ("header X-Shop", "pick by {header.x-shop}"),
        ("query shop", "pick by {query.shop}"),
        ("cookie", "sticky lb"),
        ("cookie stay secret", "sticky stay"),
    ];
    for (number, (policy, line)) in policies.into_iter().enumerate() {
        let found = group(&format!("policy-{number}"), &format!("lb_policy {policy}"));
        assert_eq!(found, format!("10.0.0.5:80, 10.0.0.6:80, {line}"));
    }
    assert_eq!(group("first", "lb_policy first"), "10.0.0.5:80, 10.0.0.6:80 backup");
    let weights = "10.0.0.5:80 weight 3, 10.0.0.6:80 weight 1";
    assert_eq!(group("weights", "lb_policy weighted_round_robin 3 1"), weights);
    let failures = "10.0.0.5:80 failures 3 pause 30s, 10.0.0.6:80 failures 3 pause 30s";
    assert_eq!(group("failures", "fail_duration 30s\n\t\tmax_fails 3"), failures);
    let check = "10.0.0.5:80, 10.0.0.6:80, check /up every 30s within 5s fails 1 passes 1 status 200-299";
    assert_eq!(group("check", "health_uri /up"), check);
    let times = "health_path /up\n\t\thealth_interval 10s\n\t\thealth_timeout 2s";
    let own = format!("{times}\n\t\thealth_fails 3\n\t\thealth_passes 2\n\t\thealth_status 204");
    let check = "10.0.0.5:80, 10.0.0.6:80, check /up every 10s within 2s fails 3 passes 2 status 204";
    assert_eq!(group("own-check", &own), check);
}

#[test]
fn equal_applications_share_a_group() {
    let app = "reverse_proxy https://10.0.0.5 {\n\t\tto https://10.0.0.6\n\t\tlb_policy least_conn\n\t\ttransport http {\n\t\t\ttls_server_name shop.internal\n\t\t}\n\t}";
    let other = app.replace("least_conn", "random");
    let site = |name: &str, app: &str| format!("{name}.example.com {{\n\t{app}\n}}\n");
    let all = sites("shared", &[site("a", app), site("b", app), site("c", &other)].concat());
    let count = |wanted: &str| all.lines().filter(|line| line.trim() == wanted).count();
    let found = ["group apps {", "group apps-2 {", "10.0.0.5:443", "app https://apps", "app https://apps-2"].map(count);
    assert_eq!(found, [1, 1, 2, 2, 1], "{all}");
}

#[test]
fn the_options_of_an_application_become_lines() {
    let one = |name: &str, options: &[&str], lines: &[&str]| {
        let found = inside(name, &format!("\treverse_proxy 10.0.0.5:8443 {{\n\t\t{}\n\t}}\n", options.join("\n\t\t")));
        assert_eq!(found, lines, "{name}");
    };
    let app = "app 10.0.0.5:8443";
    let turns = ["lb_policy round_robin", "lb_retries 3", "lb_try_duration 5s", "lb_try_interval 250ms"];
    let others = ["flush_interval -1", "verbose_logs", "stream_buffer_size 4KB", "max_fails 3", "health_interval 5s"];
    one("nothing", &[&turns[..], &others].concat(), &[app, FOR, LONG]);
    let buffers = ["buffer requests 1000000", "buffer answers unlimited"];
    one("buffers", &["request_buffers 1MB", "response_buffers unlimited"], &[app, FOR, buffers[0], buffers[1], LONG]);
    let precise = ["request_buffers 1.001KB", "response_buffers 0"];
    one("exact-buffers", &precise, &[app, FOR, "buffer requests 1001", "buffer answers off", LONG]);
    let sizes = ["request_buffers 1MiB", "response_buffers 1.5KB"];
    one("buffer-units", &sizes, &[app, FOR, "buffer requests 1MiB", "buffer answers 1500", LONG]);
    let headers = [
        "header_up X-Real-IP {remote_host}",
        "header_up -X-A",
        "header_up X-All {client_ip},{header.X-A},{http.request.header.X-B},{host}{uri}",
        "header_down X-A {method}",
        "header_down +X-A b",
        "header_down -Server",
    ];
    let own = [
        "app-header X-Real-IP {peer}",
        "app-header -X-A",
        "app-header X-All {client},{header.x-a},{header.x-b},{host}{uri}",
        "header X-A {method}",
        "header +X-A b",
        "header -Server",
    ];
    one("headers", &headers, &[&[app, FOR][..], &own, &[LONG]].concat());
    one("own-name", &["header_up Host {upstream_hostport}"], &[app, FOR, "app-header Host 10.0.0.5:8443", LONG]);
    one("same-name", &["header_up Host {host}"], &[app, FOR, "app-header Host {header.host}", LONG]);
    one("forwarded", &["header_up X-Forwarded-For {remote_host}"], &[app, "app-header X-Forwarded-For {peer}", LONG]);
    let trust = "trust 192.168.0.0/16 172.16.0.0/12 10.0.0.0/8 127.0.0.1/8 fd00::/8 ::1 203.0.113.0/24";
    one("trust", &["trusted_proxies private_ranges 203.0.113.0/24"], &[app, trust, FOR, LONG]);
}

#[test]
fn transports_say_how_an_application_is_reached() {
    let one = |name: &str, options: &[&str], lines: &[&str]| {
        let options = options.join("\n\t\t\t");
        let app = format!("\treverse_proxy 10.0.0.5:8443 {{\n\t\ttransport http {{\n\t\t\t{options}\n\t\t}}\n\t}}\n");
        assert_eq!(inside(name, &app), lines, "{name}");
    };
    let (app, host) = ("app https://10.0.0.5:8443", "app-header Host 10.0.0.5:8443");
    one("tls", &["tls"], &[app, "app-certificate checked", FOR, host, LONG]);
    let any = ["tls_insecure_skip_verify", "tls_server_name shop.internal"];
    one("any", &any, &[app, "app-certificate any as shop.internal", FOR, host, LONG]);
    let files = ["tls_trust_pool file /etc/ssl/ca.pem", "tls_client_auth /etc/ssl/app.pem /etc/ssl/app.key"];
    let own = ["app-certificate /etc/ssl/ca.pem", "app-client-certificate /etc/ssl/app.pem /etc/ssl/app.key"];
    one("files", &files, &[app, own[0], own[1], FOR, host, LONG]);
    one("h2", &[&files[..], &["versions 2"]].concat(), &[&app.replace("https://", "h2://"), own[0], own[1], FOR, host, LONG]);
    let times = ["dial_timeout 5s", "response_header_timeout 2m", "read_timeout 90s", "write_timeout 10s"];
    let others = ["versions 1.1 2", "keepalive 2m", "keepalive_idle_conns 10", "compression off", "max_conns_per_host 9"];
    let own = ["app 10.0.0.5:8443", FOR, "timeout connect 5s", "timeout answer 2m"];
    one("times", &[&times[..], &others].concat(), &own);
    one("h2c", &["versions h2c 2"], &["app h2c://10.0.0.5:8443", FOR, LONG]);
    one("h2-without-tls", &["versions 2"], &["app 10.0.0.5:8443", FOR, LONG]);
    let own = ["app 10.0.0.5:8443", "app-proxy v2", "app-from 10.0.0.9", FOR, LONG];
    for (number, address) in ["10.0.0.9", "10.0.0.9:0", "tcp4/10.0.0.9"].iter().enumerate() {
        one(&format!("told-{number}"), &["proxy_protocol v2", &format!("local_address {address}")], &own);
    }
}

#[test]
fn options_hold_for_their_own_application_only() {
    let options = "header_up X-A b\n\t\theader_down X-B c\n\t\trequest_buffers 1MB\n\t\ttrusted_proxies 10.0.0.0/8";
    let app = format!("\treverse_proxy :3002 {{\n\t\t{options}\n\t\ttransport http {{\n\t\t\tdial_timeout 9s\n\t\t}}\n\t}}\n");
    let site = ["app 127.0.0.1:3002", "trust 10.0.0.0/8", FOR, "app-header X-A b", "header X-B c", "buffer requests 1000000"];
    let health = ["timeout connect 9s", LONG, "/health {", "header none", "respond 200 OK", "}"];
    let api = ["/api/* {", "header none", "app-header default", "trust none", "buffer requests off", "timeout connect 3s"];
    let end = ["app 127.0.0.1:3000", FOR, LONG, "}"];
    let found = inside("own-options", &format!("{app}\treverse_proxy /api/* :3000\n\trespond /health OK\n"));
    assert_eq!(found, [&site[..], &health, &api, &end].concat());
}

#[test]
fn options_that_are_not_read() {
    let calls = "request_buffers 1MB\n\t\ttransport http {\n\t\t\tversions h2c\n\t\t}";
    let calls = problems("calls-held-back", &format!(":8080 {{\n\treverse_proxy 10.0.0.5:50051 {{\n\t\t{calls}\n\t}}\n}}\n"));
    assert_eq!(calls, ["3 gRPC passes every message on at once, so nothing is held back here"]);
    let one = |name: &str, option: &str| {
        let app = format!("reverse_proxy 10.0.0.5:80 10.0.0.6:80 {{\n\t\t{option}\n\t}}");
        let all = problems(name, &format!(":8080 {{\n\t{app}\n}}\n"));
        assert_eq!(all.len(), 1, "{option}: {all:#?}");
        all[0].clone()
    };
    let checks = ["health_body ok", "health_headers {\n\t\t\tX-A b\n\t\t}", "health_method HEAD", "health_request_body a"];
    let places = ["health_port 81", "health_upstream 10.0.0.7:80", "dynamic a shop.internal 80", "stream_timeout 1h"];
    let faults = ["unhealthy_latency 5s", "unhealthy_status 5xx", "unhealthy_request_count 10"];
    let answers = ["handle_response {\n\t\t\trespond 404\n\t\t}", "replace_status 404", "@bad status 5xx", "method GET", "rewrite /a"];
    for (number, option) in [&checks[..], &places, &faults, &answers].concat().into_iter().enumerate() {
        let name = option.split(' ').next().unwrap();
        let text = format!("3 jetgate does not read \"{name}\" of \"reverse_proxy\"");
        assert_eq!(one(&format!("refused-{number}"), option), text);
    }
    let version = "{http.request.tls.version}";
    let names = "3 Caddy asks each of these applications for its own name, and jetgate asks all of them for the same one";
    let others = [
        ("lb_policy random_choose 3", "3 jetgate does not read this form of the policy \"random_choose\""),
        ("lb_policy header X-A {\n\t\t\tfallback first\n\t\t}", "4 jetgate does not read \"fallback\" of \"lb_policy\""),
        ("lb_policy weighted_round_robin 3 0", "3 \"weighted_round_robin\" needs a number above 0 for each address"),
        ("lb_policy weighted_round_robin 3 1 1", "3 \"weighted_round_robin\" has 3 numbers for 2 addresses"),
        ("header_up +X-A b", "3 jetgate gives an application each header once"),
        ("header_up X-A a b", "3 \"header_up\" changes a part of a value here, and jetgate writes whole values"),
        ("header_down -X-*", "3 jetgate takes out a header by its whole name"),
        (&format!("header_up X-A {version}"), &format!("3 jetgate does not read what Caddy puts in for each request here: {version}")),
        ("header_up Host {upstream_hostport}", names),
        ("health_interval 1.5s", "3 \"health_interval\" needs a time in whole numbers"),
        ("health_status ok", "3 \"health_status\" needs a status"),
        ("transport fastcgi", "3 jetgate does not read \"transport fastcgi\" of \"reverse_proxy\""),
        ("transport http {\n\t\t\tresolvers 10.0.0.53\n\t\t}", "4 jetgate does not read \"resolvers\" of \"transport http\""),
        ("transport http {\n\t\t\tproxy_protocol v3\n\t\t}", "4 \"proxy_protocol\" needs v1 or v2"),
        ("transport http {\n\t\t\tlocal_address 10.0.0.9:80\n\t\t}", "4 \"local_address\" needs an address of this machine without a port"),
    ];
    for (number, (option, text)) in others.into_iter().enumerate() {
        assert_eq!(one(&format!("wrong-{number}"), option), text);
    }
}

#[test]
fn a_group_over_https_has_one_name_in_its_certificates() {
    let one = |name: &str, addresses: &str, options: &str| {
        let app = format!("reverse_proxy {addresses} {{\n\t\thealth_uri /up\n{options}\t}}");
        let all = sites(name, &format!("example.com {{\n\t{app}\n}}\n"));
        assert!(all.contains("app https://apps\n"), "{all}");
        all.lines().find(|line| line.contains("app-certificate")).unwrap().trim().to_owned()
    };
    assert_eq!(one("one-name", "https://shop.internal", ""), "app-certificate checked as shop.internal");
    let any = "\t\ttransport http {\n\t\t\ttls_insecure_skip_verify\n\t\t}\n";
    assert_eq!(one("no-name", "https://10.0.0.5:8006 https://10.0.0.6:8006", any), "app-certificate any as 10.0.0.5");
    let two = ":8080 {\n\treverse_proxy https://a.internal https://b.internal {\n\t\thealth_uri /up\n\t}\n}\n";
    let text = "2 Caddy looks for the host of each address in its certificate, and jetgate for one name in all certificates of a group";
    assert_eq!(problems("two-names", two), [text]);
}

#[test]
fn redirects_come_before_blocks() {
    let text = "\thandle /old/* {\n\t\trespond 204\n\t}\n\tredir /old/* /new\n\tredir /shop https://{http.request.host}/a?{query} permanent\n\
        \tredir /hop {scheme}://{hostport}{http.request.uri} 307\n\tredir /see /there{http.request.uri.path} 303\n\
        \thandle_path /docs/* {\n\t\tredir https://docs.example.com temporary\n\t}\n\trespond 204\n";
    let old = ["/old/* {", "redirect 302 /new", "}", "/shop {", "redirect 301 https://{host}/a?{query}", "}"];
    let hop = ["/hop {", "redirect 307 {scheme}://{header.host}{uri}", "}", "/see {", "redirect 303 /there{path}", "}"];
    let docs = ["/docs/* {", "redirect 302 https://docs.example.com", "}"];
    assert_eq!(inside("redir", text), [&["respond 204"][..], &old, &hop, &docs].concat());
    assert_eq!(inside("redir-all", "\tredir https://www.example.com{uri}\n"), ["redirect 302 https://www.example.com{uri}"]);
    let both = "http://example.com {\n\tredir https://example.com{uri} 302\n}\nexample.com {\n\trespond 204\n}\n";
    let moved = sites("redir-both", both);
    assert_eq!(moved, "http://example.com {\n    redirect 302 https://example.com{uri}\n}\n\nhttps://example.com {\n    respond 204\n}");
}

#[test]
fn abort_and_error_keep_visitors_out() {
    let text = "\tabort /private/*\n\terror /broken Broken\n\terror /gone \"Nothing here\" 410\n\trespond /gone 200\n\trespond 204\n";
    let closed = ["~* ^/private/ {", "respond 444", "}", "~* ^/broken$ {", "respond 500", "}", "~* ^/gone$ {", "respond 410", "}"];
    assert_eq!(inside("abort", text), [&["respond 204"][..], &closed].concat());
}

#[test]
fn a_site_says_what_it_compresses_and_how_much_it_takes() {
    let text = "\tencode zstd gzip\n\trequest_body {\n\t\tmax_size 10MiB\n\t}\n\trespond 204\n";
    assert_eq!(inside("encode", text), ["upload 10MiB", "compress zstd gzip", "respond 204"]);
    let text = "\tencode\n\trequest_body {\n\t\tmax_size 1.5MB\n\t}\n\trespond 204\n";
    assert_eq!(inside("encode-usual", text), ["upload 1500000", "compress zstd gzip", "respond 204"]);
    let notes = |name: &str, text: &str| {
        let (_, checked) = folder(name, &[("Caddyfile", text)]);
        let mut lines: Vec<_> = checked.notes.iter().map(|note| note.at.line).collect();
        lines.sort_unstable();
        (write(&checked.lines).split_once("upload unlimited\n").unwrap().1.trim().to_owned(), lines)
    };
    let text = "example.com {\n\tencode /a/* {\n\t\tgzip 6\n\t\tzstd better\n\t\tbr\n\t\tminimum_length 1024\n\t\tmatch status 200\n\t}\n\
        \trequest_body {\n\t\tmax_size 10MB\n\t}\n\trespond 204\n}\n";
    let site = "example.com {\n    upload 10000000\n    compress gzip 6 zstd 7 brotli over 1024\n    respond 204\n}";
    assert_eq!(notes("encode-more", text), (site.to_owned(), vec![2, 7]));
    // Without a line Caddy compresses nothing.
    assert_eq!(notes("encode-none", "\nexample.com {\n\trespond 204\n}\n").1, [2]);
}

#[test]
fn a_site_can_be_bound_to_addresses() {
    let site = "https://example.com {\n    listen 192.0.2.5:443 tls\n    listen [::1]:443 tls\n    respond 204\n}\n\n\
        http://example.com {\n    listen 192.0.2.5:80\n    listen [::1]:80\n    redirect 308 https://example.com{uri}\n}";
    assert_eq!(sites("bind", "example.com {\n\tbind 192.0.2.5 [::1]\n\trespond 204\n}\n"), site);
    let site = ":8080 {\n    listen 127.0.0.1:8080\n    respond 204\n}";
    assert_eq!(sites("bind-local", ":8080 {\n\tbind localhost\n\trespond 204\n}\n"), site);
    let site = "http://example.com {\n    listen 80\n    respond 204\n}";
    assert_eq!(sites("bind-all", "http://example.com {\n\tbind [::]\n\trespond 204\n}\n"), site);
}

#[test]
fn smaller_lines_that_are_not_read() {
    let placeholder = "2 jetgate does not read what Caddy puts in for each request here:";
    let cut = "in \"handle_path\" Caddy leaves out the start of the path here, and jetgate puts in the whole path";
    let cases = [
        ("redir /a", "2 \"redir\" needs an address, and takes one status behind it".to_owned()),
        ("redir /a /b html", "2 jetgate has no page that sends visitors on, and \"html\" asks for one".to_owned()),
        ("redir /a /b 304", "2 jetgate does not redirect with \"304\"".to_owned()),
        ("redir /a /{re.old.1}", format!("{placeholder} /{{re.old.1}}")),
        ("redir /a /b{%query}", format!("{placeholder} /b{{%query}}")),
        ("handle_path /old/* {\n\t\tredir https://example.org{uri}\n\t}", format!("3 {cut}")),
        ("abort /a now", "2 \"abort\" takes one matcher and nothing else".to_owned()),
        ("error /a 302", "2 \"error\" needs a status from 400 to 599, and 302 is not one".to_owned()),
        ("encode lz4", "2 jetgate does not compress with \"lz4\"".to_owned()),
        ("header", "2 \"header\" needs the name of a header and a value, or - and a name".to_owned()),
        ("header ?X-A b", "2 \"?X-A\" is for answers without that header, and jetgate writes a header into every answer".to_owned()),
        ("header /a X-A a b", "2 \"header\" changes a part of a value here, and jetgate writes whole values".to_owned()),
        ("header {\n\t\t-X-*\n\t}", "3 jetgate takes out a header by its whole name".to_owned()),
        (
            "header {\n\t\tX-A b\n\t\tmatch status 2xx\n\t}",
            "4 \"match\" picks the answers that get these headers, and jetgate writes them into every answer".to_owned(),
        ),
        ("header X-A {re.old.1}", format!("{placeholder} {{re.old.1}}")),
        ("handle_path /old/* {\n\t\theader X-A {uri}\n\t\trespond OK\n\t}", format!("3 {cut}")),
        ("log {\n\t\toutput net 10.0.0.9:514\n\t}", "3 jetgate does not read \"output net\" of \"log\"".to_owned()),
        ("log {\n\t\tformat filter {\n\t\t\tuser_id delete\n\t\t}\n\t}", "3 jetgate does not read \"format filter\" of \"log\"".to_owned()),
        ("log {\n\t\tsampling {\n\t\t\tfirst 9\n\t\t}\n\t}", "3 jetgate does not read \"sampling\" of \"log\"".to_owned()),
        ("log {\n\t\thostnames a.example.com\n\t}", "3 jetgate does not read \"hostnames\" of \"log\"".to_owned()),
        ("request_header +X-A b", "2 jetgate gives an application each header once".to_owned()),
        ("request_header X-A a b", "2 \"request_header\" changes a part of a value here, and jetgate writes whole values".to_owned()),
        ("handle /a/* {\n\t\tlog_skip\n\t}", "3 jetgate does not read \"log_skip\" inside another block".to_owned()),
        ("request_body /a {\n\t}", "2 jetgate reads \"request_body\" only for a whole site, without a matcher".to_owned()),
        ("request_body {\n\t\tmax_size ten\n\t}", "3 \"ten\" is not a size".to_owned()),
        ("handle /a {\n\t\trequest_body\n\t}", "3 \"request_body\" is for a whole site, and here it stands in a block".to_owned()),
        ("bind eth0", "2 jetgate binds a site to an address, and eth0 is not one".to_owned()),
        ("bind unix//run/caddy.sock", "2 jetgate binds a site to an address, and unix//run/caddy.sock is not one".to_owned()),
        ("bind fd/3", "2 jetgate binds a site to an address, and fd/3 is not one".to_owned()),
    ];
    for (number, (line, text)) in cases.into_iter().enumerate() {
        assert_eq!(problems(&format!("smaller-{number}"), &format!("example.com {{\n\t{line}\n\trespond 204\n}}\n")), [text]);
    }
    let all = problems("bind-ports", "http://example.com, https://example.com {\n\tbind 192.0.2.5\n\trespond 204\n}\n");
    assert_eq!(all, ["2 jetgate reads \"bind\" in a site with one port, and this one has several"]);
    // What the advice says is a line that works.
    for line in ["rewrite ^/old/(.*)$ https://example.com/{1} 302", "listen unix:/run/jetgate.sock", "/upload/* {\n    upload 10MB\n}"] {
        let checked = check_text("jetgate.conf", format!("example.com {{\n{line}\n/ok respond 204\n}}"), "");
        assert!(checked.problems.is_empty(), "{line}: {:#?}", checked.problems);
    }
}

#[test]
fn headers_go_into_every_answer_that_they_fit() {
    let text = "\theader X-A site\n\theader /api/* {\n\t\tX-B \"a b\"\n\t\t+X-C {host}\n\t}\n\theader /api/* >X-D late\n\trespond /health OK\n\treverse_proxy :3000\n";
    let app = ["app 127.0.0.1:3000", FOR, LONG];
    let api = ["/api/* {", "header +X-C {host}", "header X-B \"a b\"", "header X-D late"];
    let health = ["/health {", "respond 200 OK", "}"];
    assert_eq!(inside("headers", text), [&["header X-A site"][..], &app, &api, &app, &["}"], &health].concat());

    // Caddy looks at the line with the path first, so the one for the whole site wins, unless the other one waits for the answer.
    let text = "\theader X-A site\n\theader /a/* X-A path\n\theader /b/* >X-A path\n\trespond OK\n";
    let (site, path, ok) = ("header X-A site", "header X-A path", "respond 200 OK");
    let found = ["/a/* {", "header none", path, site, ok, "}", "/b/* {", "header none", site, path, ok, "}"];
    assert_eq!(inside("headers-twice", text), [&[site, ok][..], &found].concat());
}

#[test]
fn headers_of_blocks_stay_there() {
    let text =
        "\theader -Server\n\thandle /a/* {\n\t\theader X-A b\n\t\trespond A\n\t}\n\thandle /b/* {\n\t\theader X-B b\n\t}\n\trespond OK\n";
    let blocks = ["/a/* {", "header X-A b", "respond 200 A", "}", "/b/* {", "header X-B b", "respond 200 OK", "}"];
    assert_eq!(inside("headers-handle", text), [&["header -Server", "respond 200 OK"][..], &blocks].concat());

    let text = "\t@assets path *.css *.js\n\theader @assets Cache-Control max-age=3600\n\troot * /srv\n\tfile_server\n";
    let files = ["files /srv", "index index.html index.txt", "charset utf-8"];
    let cache = "header Cache-Control max-age=3600";
    let found = [&files[..], &["*.css {", cache], &files, &["}", "*.js {", cache], &files, &["}"]].concat();
    assert_eq!(inside("headers-assets", text), found);
}

#[test]
fn an_application_gets_the_headers_of_a_request() {
    let text = "\trequest_header X-Real-IP {remote_host}\n\trequest_header /api/* -Cookie\n\treverse_proxy :3000\n";
    let app = ["app-header X-Real-IP {peer}", "app 127.0.0.1:3000", FOR, LONG];
    assert_eq!(inside("request-headers", text), [&app[..], &["/api/* {", "app-header -Cookie"], &app, &["}"]].concat());
}

/// The example of Caddy's documentation.
#[test]
fn headers_for_the_security_of_a_site() {
    let block = "# enable HSTS\n\t\tStrict-Transport-Security max-age=31536000;\n\n\t\t# keep the type\n\t\tX-Content-Type-Options nosniff\n\t\t-Server\n";
    let text = format!("\theader {{\n\t\t{block}\t}}\n\tredir /old /new\n\troot * /var/www\n\tfile_server\n");
    let headers = ["header Strict-Transport-Security \"max-age=31536000;\"", "header X-Content-Type-Options nosniff", "header -Server"];
    let files = ["files /var/www", "index index.html index.txt", "charset utf-8", "/old {", "redirect 302 /new", "}"];
    assert_eq!(inside("headers-security", &text), [&headers[..], &files].concat());
}

#[test]
fn a_site_has_a_log_of_its_own() {
    let log = |name: &str, options: &str| inside(name, &format!("\tlog{options}\n\trespond OK\n"))[0].clone();
    assert_eq!(log("log", ""), "log /var/log/jetgate/access.log");
    assert_eq!(log("log-output", " {\n\t\toutput stderr\n\t}"), "log /var/log/jetgate/access.log");
    assert_eq!(log("log-off", " {\n\t\toutput discard\n\t\tformat json\n\t}"), "log off");
    let file = " shop {\n\t\toutput file /var/log/shop.log {\n\t\t\troll_size 1gb\n\t\t}\n\t\tlevel INFO\n\t\tformat console\n\t}";
    assert_eq!(log("log-file", file), "log /var/log/shop.log");
    let (_, checked) = folder("log-notes", &[("Caddyfile", &format!("example.com {{\n\tlog{file}\n\trespond OK\n}}\n"))]);
    assert!(checked.notes.iter().any(|note| note.at.line == 4 && note.text.contains("logrotate")), "{:#?}", checked.notes);

    let site = |name: &str| {
        format!("{name}.example.com {{\n\tlog {{\n\t\toutput file /var/log/{name}.json\n\t\tformat json\n\t}}\n\trespond OK\n}}\n")
    };
    let (_, checked) = folder("log-json", &[("Caddyfile", &[site("a"), site("b")].concat())]);
    let all = write(&checked.lines);
    assert!(checked.problems.is_empty(), "{:#?}\n{all}", checked.problems);
    let formats: Vec<_> = all.lines().filter(|line| line.starts_with("log-format ")).collect();
    let fields = r#""client":"{client}","host":"{host}","request":"{method} {path}","status":{status}"#;
    let format = format!(r#"\{{"time":"{{time.iso}}",{fields},"bytes":{{sent.body}},"seconds":{{seconds}}}}"#).replace('"', "\\\"");
    assert_eq!(formats, [format!("log-format json \"{format}\"")]);
    assert!(all.contains("    log /var/log/a.json json\n") && all.contains("    log /var/log/b.json json\n"), "{all}");
}

#[test]
fn requests_stay_out_of_the_logs() {
    let text = "\tlog {\n\t\toutput file /var/log/shop.log\n\t}\n\tlog_skip /health\n\trespond OK\n";
    let found = ["log /var/log/shop.log", "respond 200 OK", "/health {", "log off", "respond 200 OK", "}"];
    assert_eq!(inside("log-skip", text), found);
    assert_eq!(
        inside("skip-log", "\tskip_log\n\trespond /a A\n\trespond OK\n"),
        ["log off", "respond 200 OK", "/a {", "respond 200 A", "}"]
    );
}

#[test]
fn files_that_are_looked_for() {
    let text = "example.com {\n root * /var/www/app\n try_files {path} /index.html\n file_server\n}\n";
    assert_eq!(
        sites("single-page", text),
        r"example.com {
    try exact {path} /index.html
    files /var/www/app
    index index.html index.txt
    charset utf-8
}"
    );
}

#[test]
fn files_in_blocks() {
    let text = "example.com {\n root * /var/www\n handle_path /app/* {\n  try_files {path} /index.html\n  file_server\n }\n handle /static/* {\n  file_server\n }\n handle {\n  try_files {path} {path}.html\n  file_server\n }\n}\n";
    assert_eq!(
        sites("try-in-blocks", text),
        r"example.com {
    try exact {path} {path}.html {path}/ 404
    files /var/www
    index index.html index.txt
    charset utf-8

    /static/* {
        try {path} {path}/ 404
        files /var/www/static
        index index.html index.txt
        charset utf-8
    }

    /app/* {
        try exact {path} /app/index.html
        files /var/www
        index index.html index.txt
        charset utf-8
    }
}"
    );
}

#[test]
fn php_for_a_whole_site() {
    let text = "example.com {\n root * /var/www/wordpress\n encode\n php_fastcgi unix//run/php/php-fpm.sock\n file_server\n}\n";
    assert_eq!(
        sites("wordpress", text),
        r"example.com {
    compress zstd gzip
    files /var/www/wordpress
    charset utf-8
    php /run/php/php-fpm.sock
}"
    );
    let text =
        "example.com {\n root * /var/www\n header /media/* X-Kind media\n php_fastcgi 127.0.0.1:9000 {\n  root /app\n }\n file_server\n}\n";
    assert_eq!(
        sites("php-below-a-path", text),
        r"example.com {
    files /var/www
    charset utf-8

    php 127.0.0.1:9000 {
        root /app
    }

    /media/* {
        header X-Kind media
        files /var/www/media
        charset utf-8

        php 127.0.0.1:9000 {
            root /app/media
        }
    }
}"
    );
}

#[test]
fn php_next_to_files() {
    let text = "example.com {\n root * /var/www\n handle_path /blog/* {\n  root * /var/www/blog\n  php_fastcgi localhost:9000 10.0.0.5:9000 {\n   root /app/public\n   env APP_ENV production\n  }\n  file_server\n }\n file_server\n}\n";
    assert_eq!(
        sites("php-next-to-files", text),
        r"example.com {
    files /var/www
    index index.html index.txt
    charset utf-8

    *.php {
        respond 404
    }

    /blog/* {
        files /var/www/blog
        charset utf-8
        try {path} {path}/ /blog/index.php{?query}

        php localhost:9000, 10.0.0.5:9000 {
            root /app/public
            param APP_ENV production
        }
    }
}"
    );
}

#[test]
fn other_paths() {
    let text = "example.com {\n root * /var/www\n rewrite /old /new\n rewrite /docs/* /docs/index.html\n handle /api/* {\n  uri strip_prefix /api\n  reverse_proxy app:3000\n }\n file_server\n}\n";
    assert_eq!(
        sites("other-paths", text),
        r"example.com {
    files /var/www
    index index.html index.txt
    charset utf-8

    /docs/* {
        rewrite ^ /docs/index.html
    }

    /docs/index.html {
        files /var/www/docs
        index index.html index.txt
        charset utf-8
    }

    /old {
        rewrite ^ /new
    }

    /api/* {
        app app:3000/
        app-header X-Forwarded-For {client}
        timeout answer 1h
        charset off
    }
}"
    );
}

/// The lines of a site, all in one row.
fn row(name: &str, lines: &str) -> String {
    let all = sites(name, &format!(":8080 {{\n\t{}\n}}\n", lines.replace('\n', "\n\t")));
    let all = all.split_whitespace().collect::<Vec<_>>().join(" ");
    all.strip_prefix(":8080 { ").unwrap().strip_suffix(" }").unwrap().to_owned()
}

#[test]
fn a_matcher_becomes_a_condition() {
    let all = [
        ("method GET POST", "{method} is GET POST"),
        ("host A.org *.b.org", "{host} is a.org or {host} ~ ^[^.]+\\.b\\.org$"),
        ("protocol https", "{scheme} is https"),
        ("protocol grpc", "{header.content-type} ~ ^application/grpc"),
        ("remote_ip 10.0.0.0/8 private_ranges", "{peer} is 10.0.0.0/8 private 127.0.0.0/8 ::1"),
        ("client_ip 192.0.2.7", "{client} is 192.0.2.7"),
        ("header X-Kind a", "{header-lines.x-kind} ~ (?m)^a$"),
        ("header Accept a", "{header-lines.accept} ~ (?m)^a$"),
        ("header X-Kind \"\"", "{header-lines.x-kind} ~ (?m)^\\n"),
        ("header X-Kind {host}", "{header-lines.x-kind} is {host}"),
        ("header X-Kind a.b*", "{header-lines.x-kind} ~ (?m)^a\\.b"),
        ("header X-Kind *a", "{header-lines.x-kind} ~ (?m)a$"),
        ("header X-Kind *", "{header-lines.x-kind}"),
        ("header !X-Kind", "not {header-lines.x-kind}"),
        (
            "{\n\theader X-Kind a\n\theader X-Kind *b*\n\theader X-One 1\n}",
            "{header-lines.x-kind} ~ (?m)^a$|b and {header-lines.x-one} ~ (?m)^1$",
        ),
        ("query a=1 a=2 k=*", "{query} ~ (?:^|&)(?:a|%61)(?:=(?:1|%31)|=(?:2|%32))(?:&|$) and {query} ~ (?:^|&)(?:k|%6[bB])(?:[=&]|$)"),
        ("query a=", "{query} ~ (?:^|&)(?:a|%61)(?:=?)(?:&|$)"),
        ("query a={host}", "{query.a} is {host}"),
        ("query \"\"", "not {query}"),
        ("header_regexp X-Kind ^a+$", "{header-lines.x-kind} ~ (?m)^a+$"),
        ("header_regexp X-Kind [^$]\\$|\\Ab\\z", "{header-lines.x-kind} ~ (?m)[^\\n$]\\$|^b$"),
        ("header_regexp X-Kind ^(a)", "{header-lines.x-kind} ~ (?m)^(a)"),
        ("header_regexp X-Kind a.*", "{header-lines.x-kind} ~ a[^\\n]*"),
        ("header_regexp X-Kind .*", "{header-lines.x-kind} ~ (?:[^\\n]*)[^\\n]*\\n"),
        ("header_regexp X-Kind [^,]\\s[^-a]\\S", "{header-lines.x-kind} ~ [^\\n,][\\x09\\x0b-\\x0d\\x20][^\\n\\-a]\\S"),
        ("path_regexp ^/[a-z]{2}/old$", "{path} ~ ^/[a-z]{2}/old$"),
        ("not method GET", "{method} is not GET"),
        ("not {\n\tmethod GET\n\theader X-Kind a\n}", "{method} is not GET or {header-lines.x-kind} !~ (?m)^a$"),
        ("{\n\tnot method GET\n\tnot header X-Kind a*\n}", "{method} is not GET and {header-lines.x-kind} !~ (?m)^a"),
        ("not {\n\tpath /a/* *.css\n\tmethod GET\n}", "{path} !~* ^/a/|\\.css$ or {method} is not GET"),
        ("file /down.html", "file /var/www/down.html"),
        ("file", "file /var/www{path} or {path} ~ /$ and folder /var/www{path}"),
        ("file {\n\ttry_files {path}.html {path}/\n\troot /srv\n}", "file /srv{path}.html or folder /srv{path}"),
        ("`{method} == \"POST\" && !path('/a/*')`", "{method} is POST and {path} !~* ^/a/"),
        ("expression {host} in ['a.org', 'b.org'] || {path}.startsWith(\"/a\")", "{host} is a.org b.org or {path} ~ ^/a"),
        ("expression `!({method} != 'GET' || header({'X-Kind': '*a*'}))`", "{method} is GET and {header-lines.x-kind} !~ a"),
        ("expression `{path}.matches(r'\\.php$')`", "{path} ~ \\.php$"),
    ];
    let mut others = Vec::new();
    for (number, (matcher, condition)) in all.iter().enumerate() {
        let is = row(&format!("matcher-{number}"), &format!("root * /var/www\n@a {matcher}\nrespond @a 201\nrespond 204"));
        if is.replace('"', "") != format!("if {condition} {{ respond 201 }} else {{ respond 204 }}") {
            others.push(is);
        }
    }
    assert!(others.is_empty(), "{others:#?}");
}

#[test]
fn a_matcher_decides_who_answers() {
    let post = "@a method POST\n";
    let all = [
        (
            "two",
            "@b header X-B *\nrespond @a 201\nrespond @b 202\nrespond 204",
            "if {method} is POST { respond 201 } else if {header-lines.x-b} { respond 202 } else { respond 204 }",
        ),
        (
            "path",
            "@b {\n\tpath /api/*\n\tmethod POST\n}\nrespond @b 201\nrespond 204",
            "respond 204 /api/* { if {method} is POST { respond 201 } else { respond 204 } }",
        ),
        ("not-path", "@b not path /api/*\nrespond @b 403\nrespond 204", "respond 403 /api/* { respond 204 }"),
        // Nobody gets around it with /ADMIN/.
        (
            "out",
            "@out {\n\tpath /admin/*\n\tnot client_ip private_ranges\n}\nrespond @out 403\nrespond 204",
            "respond 204 ~* ^/admin/ { if {client} is not private 127.0.0.0/8 ::1 { respond 403 } else { respond 204 } }",
        ),
        (
            "inside",
            "handle_path /admin/* {\n\t@out not client_ip private_ranges\n\trespond @out 403\n\trespond 201\n}\nrespond 204",
            "respond 204 /admin/* { if {client} is not private 127.0.0.0/8 ::1 { respond 403 } else { respond 201 } }",
        ),
        (
            "handle",
            "handle @a {\n\trespond /b 201\n\trespond 202\n}\nhandle /x/* {\n\trespond 203\n}\nhandle {\n\trespond 204\n}",
            "~ ^/ { if {method} is POST { respond 202 } else { respond 204 } } /b { if {method} is POST { respond 201 } else { respond 204 } } \
             /x/* { if {method} is POST { respond 202 } else { respond 203 } }",
        ),
        ("header", "header @a X-A b\nheader X-B c\nrespond 204", "header X-B c if {method} is POST { header X-A b } respond 204"),
        // Caddy goes on, and the line for everybody comes last.
        ("same-header", "header @a X-A b\nheader X-A c\nrespond 204", "header X-A c respond 204"),
        (
            "added",
            "header @a X-A b\nheader +X-A c\nrespond 204",
            "header +X-A c if {method} is POST { header X-A b header +X-A c } respond 204",
        ),
        (
            "shared",
            "header X-A a\nrespond @a 201\nrespond /b 202\nrespond 204",
            "header X-A a ~ ^/ { if {method} is POST { respond 201 } else { respond 204 } } /b { if {method} is POST { respond 201 } else { respond 202 } }",
        ),
        ("no-log", "log_skip @a\nrespond 204", "if {method} is POST { log off } respond 204"),
        (
            "redir",
            "@old path_regexp ^/old/(.*)$\nredir @old /new/{re.1} 301\nrespond 204",
            "if {path} ~ ^/old/(.*)$ { redirect 301 /new/{1} } else { respond 204 }",
        ),
        (
            "redir-name",
            "@old path_regexp was ^/old/(.*)$\nredir @old /new/{re.was.1} 301\nrespond 204",
            "if {path} ~ ^/old/(.*)$ { redirect 301 /new/{1} } else { respond 204 }",
        ),
        (
            "rewrite",
            "@phone header User-Agent *Mobile*\nrewrite @phone /m.html\nrespond /m.html 201\nrespond 204",
            "~ ^/ { if {header-lines.user-agent} ~ Mobile { rewrite ^ /m.html } else { respond 204 } } /m.html { respond 201 }",
        ),
        (
            "files",
            "root * /var/www\nfile_server\nrespond @a 405",
            "if {method} is POST { respond 405 } else { files /var/www index index.html index.txt charset utf-8 }",
        ),
        // All of these answer in the same way on every path, or not at once.
        (
            "doors",
            "handle_path /in/* {\n\trespond @a 403\n\trespond /b 201\n\tfile_server {\n\t\troot /srv\n\t}\n}\nrespond 204",
            "respond 204 /in/* { if {method} is POST { respond 403 } else { files /srv index index.html index.txt charset utf-8 } } \
             /in/b { if {method} is POST { respond 403 } else { respond 201 } }",
        ),
        (
            "moved",
            "rewrite /r/d/* /other\nrewrite /r/* /new\nrespond 204",
            "respond 204 /r/d/* { rewrite ^ /other } /r/* { ~ ^/ { rewrite ^ /new } }",
        ),
        (
            "inside-header",
            "header @a X-A b\nrespond /b 201\nrespond 204",
            "~ ^/ { if {method} is POST { header X-A b } respond 204 } /b { if {method} is POST { header X-A b } respond 201 }",
        ),
        // A block for a longer path would have the headers of the one around it.
        (
            "wider",
            "handle /p/* {\n\theader X-P p\n\trespond 201\n}\nhandle /p/d/* {\n\trespond 202\n}\nrespond 204",
            "respond 204 /p/d/* { header none respond 202 } /p/* { header X-P p respond 201 }",
        ),
        ("nobody", "@b geo ID\nrespond 204", "respond 204"),
    ];
    let mut others = Vec::new();
    for (name, lines, should) in all {
        let is = row(&format!("answer-{name}"), &format!("{post}{lines}"));
        if is.replace('"', "") != should {
            others.push(format!("{name}: {is}"));
        }
    }
    assert!(others.is_empty(), "{others:#?}");
    let all = row(
        "websocket",
        "@ws {\n\theader Connection *Upgrade*\n\theader Upgrade websocket\n}\nreverse_proxy @ws :3001\nreverse_proxy :3000",
    );
    assert!(
        all.contains("if {header-lines.connection} ~ Upgrade and {header-lines.upgrade} ~ (?m)^websocket$ { app 127.0.0.1:3001"),
        "{all}"
    );
    assert!(all.contains("else { app 127.0.0.1:3000"), "{all}");
}

#[test]
fn a_line_that_hides_files_has_another_one_in_its_place() {
    let site = |lines: &str| format!(":8080 {{\n\troot * /srv\n{lines}}}\n");
    let fix = |name: &str, hide: &str| {
        let (_, checked) = folder(name, &[("Caddyfile", &site(&format!("\tfile_server {{\n\t\thide {hide}\n\t}}\n")))]);
        let [problem] = &checked.problems[..] else { panic!("{:#?}", checked.problems) };
        let Fix::Do(fix) = &problem.fix else { panic!("{problem:#?}") };
        assert!(fix.starts_with("Do not only take it out: visitors could then open these files."), "{fix}");
        fix.split('"').skip(1).step_by(2).map(|line| format!("\t{line}\n")).collect::<String>()
    };
    let lines = fix("hide-names", ".git *.secret");
    assert_eq!(lines, "\t@hidden path_regexp (^|/)(\\.git|[^/]*\\.secret)(/|$)\n\trespond @hidden 404\n");
    for (number, lines) in [lines, fix("hide-paths", "/var/www/private")].iter().enumerate() {
        let all = sites(&format!("hide-{number}"), &site(&format!("{lines}\tfile_server\n")));
        assert!(all.contains("respond 404"), "{all}");
    }
}

#[test]
fn a_line_that_asks_for_certificates_has_another_one_in_its_place() {
    let tls = "tls {\n\t\tclient_auth {\n\t\t\tmode require_and_verify\n\t\t\ttrusted_ca_cert_file /etc/ca.pem\n\t\t}\n\t}";
    let (_, checked) = folder("client-auth", &[("Caddyfile", &format!("example.com {{\n\t{tls}\n\trespond 204\n}}\n"))]);
    let [problem] = &checked.problems[..] else { panic!("{:#?}", checked.problems) };
    let Fix::Do(fix) = &problem.fix else { panic!("{problem:#?}") };
    assert!(fix.contains("everybody would then get in") && fix.ends_with("with the line client-certificates /etc/ca.pem"), "{fix}");
}

#[test]
fn what_the_brackets_find_in_a_header_can_be_used() {
    let all = sites("header-groups", ":8080 {\n\t@b header_regexp X-B ^(.*)$\n\tredir @b /{re.b.1}\n\trespond 204\n}\n");
    assert!(all.contains("/{1}"), "{all}");
    let last = sites("header-last", ":8080 {\n\t@b header_regexp X-B \"([^, ]+)$\"\n\tredir @b /{re.b.1}\n\trespond 204\n}\n");
    assert!(last.contains("/{1}"), "{last}");
}

#[test]
fn what_is_not_read_of_matchers() {
    let odd = |name: &str| format!("2 jetgate does not read this form of the matcher \"{name}\"");
    let fixed = "2 jetgate needs a fixed text here, and *{host} is another one for each request";
    let expression = "2 jetgate does not read this expression of Caddy";
    let all = [
        ("vars a b", "2 jetgate does not read the matcher \"vars\" of Caddy".to_owned()),
        ("geo ID", "2 jetgate does not know the matcher \"geo\". It belongs to a plugin or to a newer Caddy".to_owned()),
        ("remote_ip forwarded 10.0.0.0/8", "2 jetgate believes X-Forwarded-For only if it comes from a server that it knows".to_owned()),
        ("protocol http/2", odd("protocol")),
        ("header X-A a b", odd("header")),
        ("method", odd("method")),
        ("query a", odd("query")),
        ("query \"a=b c\"", "2 jetgate compares the query as it is sent, and \"b c\" looks different there".to_owned()),
        ("header X-A *{host}", fixed.to_owned()),
        ("`{method} > 1`", expression.to_owned()),
        ("`remote_ip('10.0.0.0/8')`", expression.to_owned()),
        ("file", "2 this matcher looks for files, and no line says in which folder".to_owned()),
        ("", "2 @a says nothing about the requests that it is for".to_owned()),
    ];
    let mut others = Vec::new();
    for (number, (matcher, should)) in all.iter().enumerate() {
        let is = problems(&format!("no-matcher-{number}"), &format!(":8080 {{\n\t@a {matcher}\n\trespond @a 201\n\trespond 204\n}}\n"));
        if is != [should.clone()] {
            others.push((matcher, is));
        }
    }
    let other = ":8080 {\n\t@a path_regexp ^/a/(.*)$\n\t@b header_regexp X-B (.*)\n\troot @a /srv\n\tredir @b /{re.b.1}\n\tredir @a /{re.a.1}\n\trespond 204\n}\n";
    let between = "6 another matcher comes between this line and the pattern that finds its values";
    assert_eq!(problems("other-groups", other), [between]);
    let cut = ":8080 {\n\thandle_path /a/* {\n\t\t@b path_regexp ^/b\n\t\trespond @b 201\n\t\trespond 204\n\t}\n\trespond 204\n}\n";
    let path = "4 in \"handle_path\" Caddy leaves out the start of the path here, and jetgate asks for the whole path";
    assert_eq!(problems("matcher-cut", cut), [path]);
    assert!(others.is_empty(), "{others:#?}");
}

#[test]
fn a_login_has_its_names_in_the_block() {
    let hash = "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW";
    let names = format!("{{\n\talice {hash}\n}}");
    let own = format!("{{ user alice {hash} }}");
    let all = [
        (format!("basic_auth {names}\nrespond ok"), format!("login {own} respond ok")),
        (format!("basicauth bcrypt \"Members only\" {names}\nrespond ok"), format!("login \"Members only\" {own} respond ok")),
        // The same path in other letters asks as well.
        (format!("basic_auth /admin/* {names}\nrespond ok"), format!("respond ok ~* ^/admin/ {{ login {own} respond ok }}")),
        (
            format!("@most not path /health\nbasic_auth @most {names}\nrespond ok"),
            format!("login {own} respond ok /health {{ login off respond ok }}"),
        ),
    ];
    for (caddy, ours) in all {
        assert_eq!(row("login", &caddy), ours.replace("respond ok", "respond 200 \"ok\""), "{caddy}");
    }
}

#[test]
fn another_service_is_asked_who_may_come_in() {
    let begin = "app-header X-Forwarded-For {client} ask 127.0.0.1:9091/verify";
    let all = [
        ("copy_headers Remote-User Remote-Groups", format!("{begin} {{ pass Remote-User Remote-Groups }} respond ok")),
        (
            "copy_headers {\nRemote-User\nX-Mail\n}\nheader_up X-Real-IP {remote_host}",
            format!("{begin} {{ pass Remote-User X-Mail }} respond ok"),
        ),
        (
            "copy_headers Remote-User>X-User",
            format!("{begin} {{ set {{asked_x_user}} {{app.header.remote-user}} }} app-header X-User {{asked_x_user}} respond ok"),
        ),
        (
            "@no status 401\nhandle_response @no {\nredir * /in?to={uri}\n}",
            format!("{begin} errors 401 {{scheme}}://{{header.host}}/in?to={{uri}} respond ok"),
        ),
        (
            "@no status 401 403\nhandle_response @no {\nredir https://login.test/ permanent\n}",
            format!("{begin} errors 401 403 as 301 https://login.test/ respond ok"),
        ),
    ];
    for (block, ours) in all {
        let caddy = format!("forward_auth 127.0.0.1:9091 {{\nuri /verify\n{block}\n}}\nrespond ok");
        assert_eq!(row("ask", &caddy), ours.replace("respond ok", "respond 200 \"ok\""), "{caddy}");
    }
    // A path that Caddy answers before the question stays open, and one in other letters does not.
    let open = "route {\nrespond /open/* free\nforward_auth https://login.test {\nuri /verify?for=all\n}\nrespond ok\n}";
    let text = row("ask-open", open);
    let ours = "app-certificate checked app-header X-Forwarded-For {client} ask https://login.test/verify?for=all respond 200 \"ok\" \
                /open/* { ask off respond 200 free }";
    assert_eq!(text, ours);
    let admin = row("ask-path", "forward_auth /admin/* 127.0.0.1:9091 {\nuri /verify\n}\nrespond ok");
    assert_eq!(admin, format!("respond 200 \"ok\" ~* ^/admin/ {{ {begin} respond 200 \"ok\" }}"));
}

#[test]
fn a_question_that_cannot_be_asked_in_the_same_way_is_a_mistake() {
    let ask = |more: &str| format!("forward_auth 127.0.0.1:9091 {{\n{more}\n}}");
    let name = "alice $2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW";
    let all = [
        (ask("copy_headers A"), "does not say which path"),
        (ask("uri /verify?to={uri}"), "at one path only"),
        (ask("uri /verify\nheader_up X-Secret abc"), "with the headers of the visitor"),
        (ask("uri /verify\n@no status 4xx\nhandle_response @no {\nrespond no\n}"), "only a redirect"),
        (ask("uri /verify\ntransport http {\ntls_insecure_skip_verify\n}"), "does not read \"transport\""),
        (format!("@get method GET\n{}", ask("uri /verify").replace("auth ", "auth @get ")), "by the path only"),
        (format!("handle_path /app/* {{\n{}\nrespond ok\n}}", ask("uri /verify")), "tells it the whole path"),
        (format!("{}\n{}", ask("uri /all"), ask("uri /admins").replace("auth ", "auth /admin/* ")), "Caddy wants both to agree"),
        (format!("basic_auth {{\n{name}\n}}\nbasic_auth /admin/* {{\n{}\n}}", name.replace("alice", "bob")), "Caddy wants both to agree"),
    ];
    for (caddy, text) in all {
        let found = problems("ask-wrong", &format!(":8080 {{\n{caddy}\nrespond ok\n}}\n"));
        assert!(found.len() == 1 && found[0].contains(text), "{caddy}: {found:?}");
    }
}

/// Compared with Caddy 2.11: nobody gets a page here without the password.
#[test]
fn nothing_leads_around_a_login() {
    let names = "{\n\t\t\talice $2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW\n\t\t}";
    // The same path in other letters does not reach the block, so nobody else may answer it.
    let text = row(
        "login-cut",
        &format!("handle_path /admin/* {{\n\t\tbasic_auth {names}\n\t\trespond in\n\t}}\n\thandle {{\n\t\trespond out\n\t}}"),
    );
    let guard = "if {path} ~* ^/admin/ and {path} !~ ^/admin/ { respond 404 } /admin/* { login ";
    assert!(text.contains(guard), "{text}");
    // An answer in a condition waits for the password, and "redir" comes before it in Caddy too.
    let site = |line: &str| {
        let line = format!("@get method GET\n\t{line}\n\tbasic_auth /admin/* {names}\n\tfile_server\n\troot * /var/www");
        row(&format!("login-if-{}", line.len()), &line)
    };
    for (line, inside) in [
        ("respond @get got", "if {method} is GET { respond 200 got }"),
        ("respond @get 403", "if {method} is GET { respond 403 }"),
        ("redir @get /a.txt", "if {method} is GET { redirect 302 /a.txt } else { login {"),
    ] {
        let text = site(line);
        let block = text.split_once("~* ^/admin/ { ").unwrap_or_else(|| panic!("{text}")).1;
        assert!(block.starts_with("login {") != line.starts_with("redir") && block.contains(inside), "{line}: {text}");
    }
}

#[test]
fn errors_have_pages_and_texts() {
    let files = "root * /var/www/shop\nfile_server\n";
    for (caddy, ours) in [
        ("handle_errors 404 410 {\nrewrite * /lost.html\nfile_server\n}", "errors 404 410 /lost.html files /var/www/shop"),
        (
            "handle_errors 404 5xx {\nroot * /var/www/errors\nrewrite * /{err.status_code}.html\nfile_server\n}",
            "errors 404 /404.html errors 500 /500.html errors 502 /502.html errors 503 /503.html errors 504 /504.html files /var/www/shop \
             /404.html { files /var/www/errors charset utf-8 } /500.html { files /var/www/errors charset utf-8 } /502.html { files /var/www/errors charset utf-8 } \
             /503.html { files /var/www/errors charset utf-8 } /504.html { files /var/www/errors charset utf-8 }",
        ),
        ("handle_errors {\nrespond \"{err.status_code} {err.status_text}\"\n}", "files /var/www/shop"),
        (
            "handle_errors 502 {\nrespond \"Sorry: {http.error.status_text}\"\n}",
            "errors 502 @error-502 files /var/www/shop @error-502 { respond 502 \"Sorry: Bad Gateway\" }",
        ),
        (
            "handle_errors {\n@lost expression {err.status_code} in [404, 410]\nhandle @lost {\nrewrite * /lost.html\nfile_server\n}\n}",
            "errors 404 410 /lost.html files /var/www/shop",
        ),
    ] {
        let ours = ours.replace("files /var/www/shop", "files /var/www/shop index index.html index.txt charset utf-8");
        assert_eq!(row("errors", &format!("{files}{caddy}")), ours, "{caddy}");
    }
}

/// All that comes out of a file, in one line.
fn whole(name: &str, text: &str) -> String {
    let (_, checked) = folder(name, &[("Caddyfile", text)]);
    assert!(checked.problems.is_empty(), "{text}: {:#?}", checked.problems);
    let all = config::tree::write(&checked.lines);
    all.lines().filter(|line| !line.trim_start().starts_with('#')).flat_map(str::split_whitespace).collect::<Vec<_>>().join(" ")
}

#[test]
fn names_have_values() {
    let end = "respond 200 \"ok\"";
    for (caddy, ours) in [
        ("vars shop blue\nheader X-A {vars.shop}\nrespond ok", format!("set {{shop}} blue header X-A {{shop}} {end}")),
        // A name that is ours already gets another one.
        (
            "vars {\nshop blue\nclient {host}\n}\nheader X-A \"{http.vars.shop} {vars.client}\"\nrespond ok",
            format!("set {{shop}} blue set {{vars_client}} {{host}} header X-A \"{{shop}} {{vars_client}}\" {end}"),
        ),
        // The most special path has the last word.
        (
            "vars /a/b* x 1\nvars x 2\nvars /a/* x 3\nheader X-A {vars.x}\nrespond ok",
            format!(
                "set {{x}} 2 header X-A {{x}} {end} /a/* {{ set {{x}} 2 set {{x}} 3 {end} }} \
                 /a/b* {{ set {{x}} 2 set {{x}} 3 set {{x}} 1 {end} }}"
            ),
        ),
        (
            "@old header X-Old yes\nvars @old x 1\nvars x 2\nheader X-A {vars.x}\nrespond ok",
            format!("set {{x}} 2 header X-A {{x}} if {{header-lines.x-old}} ~ (?m)^yes$ {{ set {{x}} 1 }} {end}"),
        ),
        (
            "handle /a/* {\nheader X-A \"a{vars.x}\"\nrespond ok\n}\nhandle {\nvars x 1\nheader X-A \"b{vars.x}\"\nrespond ok\n}",
            format!("set {{x}} 1 header X-A b{{x}} {end} /a/* {{ header none set {{x}} \"\" header X-A a{{x}} {end} }}"),
        ),
        ("metrics /metrics\nreverse_proxy a:1", format!("app a:1 {FOR} {LONG} /metrics {{ metrics }}")),
    ] {
        assert_eq!(row("names", caddy), ours, "{caddy}");
    }
}

#[test]
fn maps_and_named_routes() {
    let mut wrong = Vec::new();
    for (caddy, ours) in [
        (
            ":80 {\nmap {header.user-agent} {kind} {size} {\n~(?i)phone small -\n~^Bot-([a-z]+)$ bot-${1} $1\nMy-App app 7\ndefault other 0\n}\n\
             header X-A {kind}{size}\nrespond ok\n}",
            "map {kind} from {header.user-agent} { ~*phone small ~^Bot-([a-z]+)$ bot-{1} ~^My-App$ app else other } \
             map {size} from {header.user-agent} { ~^Bot-([a-z]+)$ {1} ~^My-App$ 7 else 0 } \
             http://* { header X-A {kind}{size} respond 200 \"ok\" }",
        ),
        // Texts come before patterns here, so one that stands behind a pattern becomes a pattern as well.
        (
            "http://a.test {\nmap * {host} {x} {\na.test 1\n}\nheader X-A {x}\nrespond ok\n}\n\
             http://b.test {\nmap {query} {x} {\n12 {host}\n\"~^a b\" 2\n13 3\n}\nheader X-A {x}\nrespond ok\n}",
            "map {x} from {host} { a.test 1 } map {x_2} from {query} { 12 {host} ~ \"^a b\" 2 ~^13$ 3 } \
             http://a.test { header X-A {x} respond 200 \"ok\" } http://b.test { header X-A {x_2} respond 200 \"ok\" }",
        ),
        (
            "&(shop) {\nheader X-A 1\nrespond /s/a/* a\nrespond ok\n}\n:80 {\nhandle /s/* {\ninvoke shop\n}\nrespond ok\n}",
            "http://* { respond 200 \"ok\" /s/* { header X-A 1 respond 200 \"ok\" } /s/a/* { respond 200 a } }",
        ),
        (
            "&(shop) {\nrespond /a a\nrespond ok\n}\n:80 {\nhandle_path /t/* {\ninvoke shop\n}\ninvoke /u/* shop\nrespond ok\n}",
            "http://* { respond 200 \"ok\" /u/* { respond 200 \"ok\" } /t/* { respond 200 \"ok\" } /t/a { respond 200 a } }",
        ),
    ] {
        let ours = format!("rules watch upload unlimited {ours}");
        let all = whole("maps", caddy);
        if all != ours {
            wrong.push(format!("{caddy}\n  {all}\n  {ours}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

#[test]
fn names_that_mean_nothing_are_mistakes() {
    let placeholder = "jetgate does not read what Caddy puts in for each request here:";
    let cut = "in \"handle_path\" Caddy leaves out the start of the path here, and jetgate puts in the whole path";
    let mut wrong = Vec::new();
    for (text, line, said) in [
        ("vars x", 1, "\"vars\" needs a name and a value"),
        ("vars root /srv", 1, "\"root\" in \"vars\" is not a name of your own"),
        ("header X-A {vars.y}", 1, &format!("{placeholder} {{vars.y}}")),
        (
            "@a header A b\nvars @a x 1\nvars y {vars.x}",
            3,
            "this value is made of another one that \"vars\" gives with a matcher, and jetgate would not know it yet",
        ),
        ("handle_path /a/* {\nvars x {path}\nrespond ok\n}", 2, cut),
        ("map /a {host} {x} {\na 1\n}", 1, "jetgate gives the values of a \"map\" to every request, and this one has a matcher"),
        ("map {host} {x}", 1, "\"map\" needs a value, a name and a block"),
        ("map {host} {x} {\na 1 2\n}", 2, "this line of \"map\" needs a text and 1 behind it, one for each name"),
        ("map {host} x {\na 1\n}", 1, "\"map\" cannot give a value to x"),
        ("map {host} {x} {\n~a(.) $0\n}", 2, "behind a pattern jetgate reads text and groups such as ${1}, and not $0"),
        ("invoke", 1, "\"invoke\" needs the name of a route"),
        ("invoke other", 1, "there is no route with the name \"other\""),
        ("invoke own", -2, "the route \"own\" invokes itself"),
    ] {
        let all = problems("names-wrong", &format!("&(own) {{\ninvoke own\n}}\n:80 {{\n{text}\nrespond ok\n}}\n"));
        if all != [format!("{} {said}", line + 4)] {
            wrong.push(format!("{text}: {} {said}\n  {all:#?}", line + 4));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

#[test]
fn values_have_our_names() {
    let text = |value: &str| format!(":80 {{\nheader X-A \"{value}\"\nrespond \"a {value}\"\n}}\n");
    let mut wrong = Vec::new();
    for (theirs, ours) in [
        ("{?query}", "{?query}"),
        ("{http.request.uri.prefixed_query}", "{?query}"),
        ("{cookie.Sid}", "{cookie.Sid}"),
        ("{http.request.cookie.a-b}", "{cookie.a-b}"),
        ("{http.request.remote.host}", "{peer}"),
        ("{remote_port}", "{client.port}"),
        ("{http.request.remote.port}", "{client.port}"),
        ("{orig_uri}", "{uri}"),
        ("{http.request.orig_uri}", "{uri}"),
        ("{system.hostname}", "{server.name}"),
    ] {
        let (_, checked) = folder("values", &[("Caddyfile", &text(theirs))]);
        let lines = config::tree::write(&checked.lines);
        let is_read = [format!("header X-A {ours}"), format!("respond 200 \"a {ours}\"")].iter().all(|line| lines.contains(line));
        if !checked.problems.is_empty() || !is_read {
            wrong.push(format!("{theirs}: {ours}\n{lines}{:#?}", checked.problems));
        }
    }
    for (theirs, ours) in [
        ("{port}", "{front.port} is the port"),
        ("{remote}", "{peer} is the address"),
        ("{uuid}", "{id} is the number"),
        ("{file}", "{file} is the whole path"),
        ("{query.page}", "as it stands in the address"),
        ("{time.now.unix}", "{time.unix} has thousandths"),
        ("{tls_version}", "{tls} says TLSv1.3"),
        ("{http.request.tls.version}", "{tls} says TLSv1.3"),
        ("{tls_cipher}", "{tls.cipher} has shorter names"),
        ("{tls_client_subject}", "{tls.client.name} has its parts"),
        ("{tls_client_issuer}", "{tls.client.issuer} has its parts"),
        ("{tls_client_serial}", "{tls.client.serial} has hexadecimal"),
        ("{tls_client_fingerprint}", "{tls.client.print} is made with SHA-1"),
        ("{http.request.body}", "Write the text itself"),
    ] {
        let (_, checked) = folder("values", &[("Caddyfile", &text(theirs))]);
        let is_told = |problem| format!("{problem:?}").contains(ours);
        if checked.problems.len() != 2 || !checked.problems.iter().all(is_told) {
            wrong.push(format!("{theirs}: {ours}\n{:#?}", checked.problems));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

#[test]
fn a_text_has_no_value_that_means_something_else() {
    let port = "this is the port of the connection, and with \"trusted_proxies\" jetgate puts in the one of the visitor";
    let uri = "Caddy puts in the address behind \"rewrite\" here, and jetgate the one that the visitor sent";
    let cut = "in \"handle_path\" Caddy leaves out the start of the path here, and jetgate puts in the whole path";
    for (text, said) in [
        ("rewrite /old /new\nrespond {uri}", format!("3 {uri}")),
        ("handle_path /a/* {\nrespond {path}\n}", format!("3 {cut}")),
        ("reverse_proxy /a 10.0.0.5:80 {\ntrusted_proxies 10.0.0.0/8\n}\nrespond {remote_port}", format!("5 {port}")),
    ] {
        assert_eq!(problems("values-wrong", &format!(":80 {{\n{text}\n}}\n")), [said], "{text}");
    }
    assert!(problems("values-right", ":80 {\nrewrite /old /new{?query}\nrespond {orig_uri}\n}\n").is_empty());
}

#[test]
fn a_part_of_a_path_is_changed() {
    let app = "reverse_proxy app:3000";
    let files = "root * /srv\nfile_server";
    for (number, (text, expected)) in [
        (format!("route /a/* {{\nuri strip_prefix /a\n{app}\n}}"), "/a/* { app app:3000/ "),
        (format!("uri strip_prefix /a\n{app}"), "/a { app app:3000/ "),
        (format!("uri /a/* strip_prefix /a\nredir /a/x /y\n{app}"), "/a/x { redirect 302 /y } /a/* { app app:3000/ "),
        (format!("uri strip_prefix /a\ntry_files {{path}} /index.html\n{files}"), "/a/* { try exact {path} /a/index.html "),
        (format!("uri strip_suffix .html\n{app}"), r"rewrite ^(/.*)(?i:\.html)$ {1}"),
        (format!("uri path_regexp ^/v([0-9]{{1,2}})(?:-[a|b])?/ /${{1}}/\n{app}"), "rewrite ^/v([0-9]{1,2})(?:-[a|b])?/(.*)$ /{1}/{2}"),
        (format!("@a file {{path}} /index.html\nrewrite @a {{file_match.relative}}\n{files}"), "try exact {path} /index.html "),
        (
            format!("@a {{\nfile {{\ntry_files {{path}} /a.html\n}}\n}}\nrewrite @a {{http.matchers.file.relative}}\n{files}"),
            "try exact {path} /a.html ",
        ),
    ]
    .iter()
    .enumerate()
    {
        let row = row(&format!("part-of-a-path-{number}"), text);
        assert!(row.contains(expected) && row.contains(if text.contains(app) { "app app:3000" } else { "files /srv" }), "{text}\n{row}");
    }
}

#[test]
fn a_part_of_a_path_that_stays_a_mistake() {
    let (block, whole) = ("2 jetgate leaves out the start of a path for a whole block", "for a whole site only");
    let (several, before) = ("may change several places here", "jetgate changes the path before all other lines");
    for (number, (text, expected)) in [
        ("uri strip_prefix /a\nhandle /b/* {\nrespond b\n}", block),
        ("uri strip_prefix /a/", block),
        ("uri /b/* strip_prefix /a", block),
        ("route /a/* {\nrespond /a/x no\nuri strip_prefix /a\n}", "4 jetgate leaves out the start"),
        ("handle /a/* {\nlog_skip /a/x\nuri strip_prefix /a\n}", "4 jetgate leaves out the start"),
        ("handle {\nuri strip_suffix .html\n}", whole),
        ("uri /a/* strip_suffix .html", whole),
        ("uri strip_suffix /", "without a slash and without a placeholder"),
        ("uri strip_suffix .html\nredir /x.html /y", before),
        ("uri strip_suffix .html\nheader X-Path {path}", before),
        ("uri strip_suffix .html\nuri path_regexp ^/a/ /b/", before),
        ("uri path_regexp /a/ /b/", several),
        ("uri path_regexp ^/a|/b /c", several),
        ("uri path_regexp (?i)^/a /c", several),
        ("uri path_regexp ^/(a) /$2", several),
        ("uri path_regexp ^/(a) /$1x", several),
        ("uri path_regexp ^/a \"\"", several),
        ("uri path_regexp ^/a(*) /b", "this pattern cannot be read"),
        ("uri replace /a /b", "changes every place with this text"),
        ("uri query -token", "does not change the query"),
        ("@a {\nfile {path} /index.html\nmethod GET\n}\nrewrite @a {file_match.relative}", "\"rewrite\" with a fixed path"),
        ("@a file {path} /index.html\nrewrite @a {file_match.relative}", "\"try_files\" looks for files here"),
    ]
    .iter()
    .enumerate()
    {
        let found = problems(&format!("no-part-of-a-path-{number}"), &format!(":8080 {{\n{text}\nreverse_proxy app:3000\n}}\n"));
        assert!(found.iter().any(|problem| problem.contains(expected)), "{text}\n{found:#?}");
    }
}
