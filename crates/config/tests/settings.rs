//! Lines that hold for the whole server, as the server reads them.
use config::{
    load::load,
    model::{Certificate, Pair},
    report::{Kind, check, check_text, explain},
    tree::{Sources, parse},
};
use std::path::Path;

/// Whether the OWASP rules stay as they are, whether a site has rules, and whether these only watch.
fn rules(lines: &str) -> (bool, bool, bool) {
    let mut sources = Sources::default();
    let file = sources.add("jetgate.conf".as_ref(), format!("{lines}\nexample.com {{\nfiles /var/www\n}}\n"));
    let (config, _) = load(&parse(&sources, file).ok().unwrap(), Path::new("")).ok().unwrap();
    let settings = &config.sites[0].find(b"/").settings;
    (config.keeps_rules, settings.rules.is_some(), settings.watch)
}

#[test]
fn newer_rules_are_asked_for_unless_a_line_says_no() {
    assert!(!rules("").0 && !rules("rules update on").0);
    assert!(rules("rules update off").0);
    // The other line still says what the rules do, before or after it.
    assert_eq!(rules("rules watch\nrules update off"), (true, true, true));
    assert_eq!(rules("rules update off\nrules off"), (true, false, false));
    // In quotes it is the name of a file.
    assert_eq!(rules("rules \"update\""), (false, true, false));
}

#[test]
fn a_locked_key_has_a_file_with_its_password() {
    let read = |line: &str| {
        let mut sources = Sources::default();
        let file = sources.add("jetgate.conf".as_ref(), format!("example.com {{\n{line}\napp https://10.0.0.5\n}}\n"));
        load(&parse(&sources, file).ok().unwrap(), Path::new("")).ok().unwrap().0
    };
    let pair =
        |chain: &str, key: &str, password: Option<&str>| Pair { chain: chain.into(), key: key.into(), password: password.map(Into::into) };
    let files = |line: &str| match &read(line).sites[0].tls.certificate {
        Certificate::Files(files) | Certificate::Automatic { files, .. } => files.clone(),
        Certificate::None | Certificate::Local { .. } => Vec::new(),
    };
    let locked = pair("/a.pem", "/a.key", Some("/a.txt"));
    assert_eq!(files("certificate /a.pem /a.key password /a.txt"), std::slice::from_ref(&locked));
    assert_eq!(files("certificate /a.pem /a.key password /a.txt renew"), std::slice::from_ref(&locked));
    // A second line adds another one, also if both parts are in one file.
    let both = pair("/both.pem", "/both.pem", Some("/a.txt"));
    assert_eq!(files("certificate /b.pem /b.key\ncertificate /both.pem password /a.txt"), [pair("/b.pem", "/b.key", None), both.clone()]);
    // In quotes it is the name of a file.
    assert_eq!(files("certificate /a.pem \"password\""), [pair("/a.pem", "password", None)]);
    let shown = |line: &str| read(line).sites[0].find(b"/").settings.app_identity.clone();
    assert_eq!(shown("app-client-certificate /a.pem /a.key password /a.txt"), Some(locked));
    assert_eq!(shown("app-client-certificate /both.pem password /a.txt"), Some(both));
}

#[test]
fn explain_names_the_conditions_that_may_change_its_answer() {
    let text = "http://example.org {
    app 127.0.0.1:3000
    rules off
    if {method} is TRACE { respond 405 }
    /api/* {
        set {a} 1
        if {cookie.beta} is 1 {
            app 127.0.0.1:3001
            if {header.x-a} { header X-A 1 }
        } else if {cookie.beta} is 2 { app 127.0.0.1:3002 }
        else {
            cache 1m
        }
    }
}
";
    let checked = check_text("jetgate.conf", text.to_owned(), "");
    let wanted = "example.org/api/x on port 80

  site      http://example.org  (jetgate.conf:1)
  block     /api/*  (jetgate.conf:5)
  steps     1 step before that
  answer    app 127.0.0.1:3000
  if        {method} is TRACE { respond 405 }  (jetgate.conf:4)
  if        {cookie.beta} is 1  (jetgate.conf:7)
  if        {header.x-a} { header X-A 1 }  (jetgate.conf:9)
  else      if {cookie.beta} is 2 { app 127.0.0.1:3002 }  (jetgate.conf:10)
  else      (jetgate.conf:11)
  rules     off
";
    assert_eq!(explain(&checked, "http://example.org/api/x").unwrap(), wanted);
}

#[test]
fn a_word_alone_in_a_file_of_nginx_is_still_a_file() {
    let text = "events {}\nhttp {\n  limit_req_zone all zone=all:1m rate=5r/s;\n  upstream shop { hash fixed; server 10.0.0.5; server 10.0.0.6; }\n  \
                server {\n    listen 80;\n    access_log access;\n    auth_basic shop;\n    auth_basic_user_file users;\n    limit_req zone=all;\n    \
                error_page 500 sorry;\n    location / { proxy_pass http://shop; }\n  }\n}\n";
    let folder = std::env::temp_dir().join(format!("jetgate-{}-word-alone", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("nginx.conf"), text).unwrap();
    let checked = check(&folder.join("nginx.conf"));
    std::fs::remove_file(folder.join("nginx.conf")).unwrap();
    std::fs::remove_dir(&folder).unwrap();
    let new = checked.converted(Path::new("/etc/nginx")).unwrap();
    for line in ["log /etc/nginx/access", "login /etc/nginx/users", "per \"all\"", "pick by \"fixed\"", "errors 500 \"sorry\""] {
        assert!(new.contains(line), "{line} is not in\n{new}");
    }
}

/// Two addresses on one line are as good as two lines, as they are behind "app".
#[test]
fn a_group_takes_its_addresses_on_one_line_too() {
    let members = |lines: &str| {
        let mut sources = Sources::default();
        let file = sources.add("jetgate.conf".as_ref(), format!("group all {{ {lines} }}\nexample.com {{\napp all\n}}\n"));
        let config = load(&parse(&sources, file).ok().unwrap(), Path::new("")).ok().unwrap().0;
        config.groups[0].members.iter().map(|one| (one.address.to_string(), one.weight)).collect::<Vec<_>>()
    };
    let wanted = [("127.0.0.1:1".to_owned(), 2), ("127.0.0.1:2".to_owned(), 1)];
    assert_eq!(members("127.0.0.1:1 weight 2, 127.0.0.1:2"), wanted);
    assert_eq!(members("127.0.0.1:1 weight 2; 127.0.0.1:2"), wanted);
}

/// nginx does not care where a line ends.
#[test]
fn a_file_of_nginx_is_known_however_its_lines_are_broken() {
    let folder = std::env::temp_dir().join(format!("jetgate-{}-lines", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("site.conf");
    let server = "server { listen 80; server_name a.test; return 204; }";
    let long = "server {\nlisten 80;\nserver_name a.test;\nreturn 204;\n}\n}\n";
    for text in [
        format!("worker_processes 1; pid x; events {{}} http {{\n{long}"),
        format!("user www; events {{ worker_connections 9; }} http {{ {server} }}"),
        format!("map $uri $x {{ default 1; }} {server}"),
        format!("map $uri $x {{ default 1; }} server\n{{\n{}", &long[9..long.len() - 2]),
        "location ~ \"^/a;b{2}$\" { return 204; }".to_owned(),
    ] {
        std::fs::write(&file, &text).unwrap();
        assert_eq!(check(&file).kind, Kind::Nginx, "{text}");
    }
    for text in
        ["header X-Test \"a; server {\"\na.test {\nrespond 204\n}\n", "group all { 127.0.0.1:1; 127.0.0.1:2 }\na.test {\napp all\n}\n"]
    {
        std::fs::write(&file, text).unwrap();
        let checked = check(&file);
        assert!(checked.kind == Kind::Own && checked.problems.is_empty(), "{text}");
    }
    std::fs::remove_dir_all(&folder).unwrap();
}

/// A site of nginx on port 80 alone is one without HTTPS, and its name may be a pattern.
#[test]
fn a_pattern_may_be_the_name_of_a_site_without_https() {
    let text = "events {}\nhttp {\n  server { listen 80; server_name a.test; return 204; }\n  server { listen 80; \
                server_name \"~^(?<Sub>[a-z]{2,9})\\.b\\.test$\"; return 200 $Sub; }\n}\n";
    let folder = std::env::temp_dir().join(format!("jetgate-{}-pattern", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("nginx.conf"), text).unwrap();
    let checked = check(&folder.join("nginx.conf"));
    std::fs::remove_dir_all(&folder).unwrap();
    let ours = check_text("jetgate.conf", checked.converted(Path::new("/etc/nginx")).unwrap(), "");
    for checked in [checked, ours] {
        let config = checked.config.as_ref().unwrap();
        assert!(config.listeners.iter().all(|listener| !listener.tls), "no port for HTTPS");
        let site = |host: &str| config.listeners[0].hosts.find(host).map(|target| target.site);
        assert_eq!((site("shop.b.test"), site("x.b.test")), (Some(1), Some(0)));
    }
}
