//! What an `include` of nginx finds, and what it does not.
use config::report::{Kind, check};
use std::{fs, path::Path};

/// How many sites jetgate finds in a folder with one of its own, an empty `conf.d` and a site in `sites`. FOLDER is where it stands.
fn sites(name: &str, include: &str) -> usize {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("includes-{name}"));
    fs::create_dir_all(folder.join("conf.d")).unwrap();
    fs::create_dir_all(folder.join("sites")).unwrap();
    let site = |name: &str| format!("server {{ listen 8080; server_name {name}; return 204; }}");
    fs::write(folder.join("sites/more.conf"), site("more.example.com")).unwrap();
    let include = include.replace("FOLDER", folder.to_str().unwrap());
    let path = folder.join("nginx.conf");
    fs::write(&path, format!("events {{}} http {{ include {include}; {} }}", site("www.example.com"))).unwrap();
    let checked = check(&path);
    assert!(checked.config.is_some(), "{include}: {}", checked.report(&path, true));
    checked.config.unwrap().sites.len()
}

#[test]
fn an_empty_folder_has_nothing_to_include() {
    assert_eq!(sites("empty", "FOLDER/conf.d/*.conf"), 1);
    assert_eq!(sites("part", "FOLDER/no-*/*.conf"), 1);
    assert_eq!(sites("full", "FOLDER/sites/*.conf"), 2);
}

#[test]
fn a_copy_is_read_where_it_lies() {
    assert_eq!(sites("copy", "/etc/nginx-of-another-server/sites/*.conf"), 2);
    // It never finds the file that it stands in.
    assert_eq!(sites("copy-empty", "/etc/nginx-of-another-server/conf.d/*.conf"), 1);
    assert_eq!(sites("copy-itself", "/etc/nginx-of-another-server/*.conf"), 1);
}

#[test]
fn punctuation_in_a_value_does_not_choose_the_language() {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("punctuation.conf");
    for start in [
        r#"pid "a#b.pid";"#,
        "pid 'a{b.pid';",
        r"pid a\#b.pid;",
        r##"pid "a\"#b.pid";"##,
        "pid 'a;b.pid';",
        "pid joe's.pid;",
        "pid a#b.pid;",
        r"pid a\{b.pid;",
        r#"pid '"a';"#,
    ] {
        fs::write(&path, format!("{start} http {{ server {{ listen 8080; return 204; }} }}")).unwrap();
        let checked = check(&path);
        assert!(checked.config.is_some(), "{start}: {}", checked.report(&path, true));
        assert_eq!(checked.kind, Kind::Nginx);
    }
    for line in [
        "header X-Example 'one; server { two }'",
        "header X-Example yes # ; http {",
        "header X-Example one;http",
        "log-format compact {method};http{status}",
        "log-format compact START;server{status}",
        "log-format compact {method};http{token.https://example.org/roles;v=1}",
    ] {
        fs::write(&path, format!("{line}\nexample.com:8080 {{\nrespond 204\n}}")).unwrap();
        let checked = check(&path);
        assert_eq!(checked.kind, Kind::Own, "{line}");
        assert!(checked.config.is_some(), "{line}: {}", checked.report(&path, true));
    }
}

#[test]
fn a_file_can_begin_with_a_table_or_a_group_and_have_no_site() {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("one-block.conf");
    for text in [
        "upstream app\n# Back ends\n{\n server 127.0.0.1:8081;\n}\n",
        "location /\n{ return 204; }",
        "geo $country\r\n{ default 0; }",
        "map $host $name { default shop; }",
        "map \"$host $uri\" $name # Where to send it\n{ default shop; }",
        "map\n ${host}\n $name\n { default shop; }",
        "split_clients \"$remote_addr\" $store { 50% a; * b; }",
        "pid app.pid; map $host $name\n{ default shop; }",
        "oidc_provider accounts {\n issuer https://id.example.org/;\n}\n",
        "if ($request_method = POST) {\n return 204;\n}\nadd_header X-Shop yes;\n",
        "if ($request_method = POST)\n{\n return 204;\n}\nadd_header X-Shop yes;\n",
        "if ($request_method\n    = POST)\n{\n return 204;\n}\nadd_header X-Shop yes;\n",
        "if ($request_method\n    =\n    POST) {\n return 204;\n}\nadd_header X-Shop yes;\n",
        "if ($request_method = POST) # before a block\n# another line\n{\n return 204;\n}\nadd_header X-Shop yes;\n",
        "proxy_set_header Host $host;\nlimit_except GET POST PUT {\n deny all;\n}\n",
        "user nobody;",
        "expires 1d;",
    ] {
        fs::write(&path, text).unwrap();
        assert_eq!(check(&path).kind, Kind::Nginx, "{text}");
    }
    for text in [
        "map {mobile} from {header.user-agent} { ~*phone 1 }\ngroup upstream\n{ 127.0.0.1:8080 }\na.test { app upstream }",
        "map choice from \"$street\" { * 1 }\na.test { respond 204 }",
        "upstream { respond 204 }",
        "location\n{ respond 204 }",
        "geo { respond 204 }",
        "match { respond 204 }",
        "metrics { respond 204 }",
        "mgmt { # our site\n respond 204; }",
        "otel_exporter { / { respond 204 } }",
        "mgmt { = /health { respond 204 } }",
        r#"mgmt { "/store news" { respond 204 } }"#,
        "otel_exporter { # service status\n '/health' { respond 204 } }",
        "mgmt {\n ^~ /health {\n respond 204\n }\n}",
        "otel_exporter { ~ ^/health { respond 204 } }",
        "otel_exporter { @health { respond 204 } }",
        "header X-Example 'one; two'; # shared header\na.test { respond 204 }",
        "expires 1d; header X-Shop yes;\na.test { respond 204 }",
        "expires 1d;\na.test { respond 204 }",
        "log-format sample {method};\na.test { respond 204 }",
    ] {
        fs::write(&path, text).unwrap();
        let checked = check(&path);
        assert_eq!(checked.kind, Kind::Own, "{text}");
        assert!(checked.config.is_some(), "{text}: {}", checked.report(&path, true));
    }
}

#[test]
fn a_condition_outside_a_one_line_site_belongs_inside_it() {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("one-line-site.conf");
    for text in [
        "if ($request_method = POST) { return 405; }\nexample.com files /var/www",
        "example.com files /var/www\nif ($request_method = POST)\n{ return 405; }",
    ] {
        fs::write(&path, text).unwrap();
        let checked = check(&path);
        assert_eq!(checked.kind, Kind::Own, "{text}");
        let [problem] = &checked.problems[..] else { panic!("{}", checked.report(&path, true)) };
        assert_eq!(problem.text, "nobody knows which site this is for");
        let (_, right) = checked.sources.advice(problem);
        assert!(right.contains("if {method} is POST") && right.contains("files /var/www"), "{right}");
        fs::write(&path, right).unwrap();
        assert!(check(&path).is_fine());
    }
}

#[test]
fn the_first_setting_in_a_folder_decides_its_language() {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join("first-group");
    fs::create_dir_all(&folder).unwrap();
    let group = folder.join("01-group.conf");
    let site = folder.join("02-site.conf");
    fs::write(folder.join("00-notes.conf"), "# Add local settings here\r\n\r\n").unwrap();
    let upstream = "upstream shop\n{ server 127.0.0.1:3000; }";
    let proxy = "server { listen 8080; location / { proxy_pass http://shop; } }";
    let shop = "server { listen 8080; server_name shop.example.org; return 204; }";
    for (first, second, kind) in [
        (upstream, proxy, Kind::Nginx),
        ("otel_exporter {\n endpoint localhost:4317;\n}\notel_trace on;\n", shop, Kind::Nginx),
        ("resolver 127.0.0.1:53;\nacme_issuer letsencrypt {\n uri https://acme-v02.api.letsencrypt.org/directory;\n}\n", shop, Kind::Nginx),
        ("charset_map windows-1251 utf-8 {\n 80 E282AC;\n C0 D090;\n}", shop, Kind::Nginx),
        ("match good\n# success\n{\n status 200;\n}", shop, Kind::Nginx),
        ("mgmt {\n license_token /etc/nginx/license.jwt;\n}", shop, Kind::Nginx),
        ("map $host $choice { default 1; }", "server { listen 8080; return 204; }", Kind::Nginx),
        ("", "server { listen 8080; return 204; }", Kind::Nginx),
        ("", "example.org:8080 { respond 204 }", Kind::Own),
        ("header X-Example 'one; two';", "example.org:8080 { respond 204 }", Kind::Own),
        ("expires 1d; header X-Shop yes;", "example.org:8080 { respond 204 }", Kind::Own),
    ] {
        fs::write(&group, first).unwrap();
        fs::write(&site, second).unwrap();
        let checked = check(&folder);
        assert_eq!(checked.kind, kind, "{first} {second}");
        assert!(checked.config.is_some(), "{}", checked.report(&folder, true));
        assert_eq!(checked.config.unwrap().sites.len(), 1);
    }
    fs::write(&group, "expires 1d;header X-Shop yes;").unwrap();
    let checked = check(&folder);
    let report = checked.report(&folder, true);
    assert_eq!(checked.kind, Kind::Own);
    assert!(checked.config.is_none() && report.contains("expires 1d; header X-Shop yes;"), "{report}");
    for text in ["expires later;header X-Shop yes;", "expires 1d;header X-Shop;", "expires '1d;header' X-Shop yes;"] {
        fs::write(&group, text).unwrap();
        let checked = check(&folder);
        assert!(checked.config.is_none());
        assert!(!checked.report(&folder, true).contains("put a space after the semicolon"), "{text}");
    }
    for (text, what) in [(upstream, "main file"), ("upstream shop { least_conn; }", "address and port")] {
        fs::write(&group, text).unwrap();
        let report = check(&group).report(&group, true);
        assert!(report.contains(what) && !report.contains("github.com"), "{report}");
    }
}
