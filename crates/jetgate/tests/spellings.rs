//! Many applications answer a path that is written in another way like the one that they know. Rules for a path hold for these as well.
mod common;

use common::{
    Application, Server,
    logins::{USERS, basic},
};

/// Asks for a path just as it is written here.
fn says(server: &Server, target: &str, more: &str) -> u16 {
    let head = format!("GET {target} HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n{more}\r\n");
    String::from_utf8_lossy(&server.send(&head))[9..12].parse().unwrap()
}

/// All these paths, and what does not get this answer.
fn others(server: &Server, wanted: u16, targets: &[&str]) -> Vec<(String, u16)> {
    targets.iter().map(|target| ((*target).to_owned(), says(server, target, ""))).filter(|(_, status)| *status != wanted).collect()
}

fn site(application: &Application, lines: &str) -> Server {
    let config = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\napp http://{}/head{{uri}}\n{lines}\n}}\n", application.address);
    Server::with(&config, &[("users", USERS)])
}

#[test]
fn a_closed_path_stays_closed_however_it_is_written() {
    let application = Application::start();
    let server = site(&application, "/papp/* deny all\n/xmlrpc.php deny all\n*.sec deny all\n/Big/* deny all\n~ ^/word$ deny all");
    let closed = [
        "/papp/x",
        "/PAPP/x",
        "/pApp/x",
        "/papp;/x",
        "/papp;a=b/x",
        "/;/papp/x",
        "/%5cpapp/x",
        "/papp%5cx",
        "/papp%20/x",
        "/papp%C0%AFx",
        "/pap%c1%b0/x",
        "/papp./x",
        "/%2570app/x",
        "/papp%252fx",
        "/papp",
        "/PAPP",
        "/papp%0a",
        "/%09papp/x",
        "/papp%3fx",
        "/papp%23/x",
        "/papp%2500/x",
        // The name of a script, and what an application may leave out behind it.
        "/xmlrpc.php",
        "/xmlrpc.php/",
        "/xmlrpc.php/x",
        "/xmlrpc.php;x",
        "/xmlrpc.php%3fx",
        "/XMLRPC.php",
        "/xmlrpc.php%20",
        "/xmlrpc.php.",
        "/a.sec",
        "/a.SEC",
        "/a.sec/",
        "/a.sec;b",
        "/a.sec%0a",
        "/b/a.sec/c",
        "/big/x",
        "/BIG/x",
        "/Big",
        "/word",
        "/WORD",
        "/word/",
        "/word%0a",
    ];
    assert_eq!(others(&server, 403, &closed), []);
    // Nobody can say where such a path leads.
    let doubtful = [
        "/open/..;/papp/x",
        "/open/%c0%ae%c0%ae/papp/x",
        "/open/..%5cpapp/x",
        "/open/%252e%252e/papp/x",
        "/open/..%20/papp/x",
        "/%25252570app/x",
    ];
    assert_eq!(others(&server, 400, &doubtful), []);
}

#[test]
fn other_paths_stay_open() {
    let application = Application::start();
    let server = site(
        &application,
        "/papp/* deny all\n/xmlrpc.php deny all\n/PAPER/* allow all\n/paper/* deny all\n/desk/* deny all\n/desk allow all",
    );
    let open = [
        "/",
        "/Docs/a",
        "/docs/",
        "/wiki/What%3F",
        "/a/100%25",
        "/a/100%25/b",
        "/v1.2/users",
        "/shop;color=red/x",
        "/..a",
        "/wiki/...",
        "/A%20b.",
        "/wp-json/wp/v2/posts/",
        "/wp-content/plugins/a.b/c.js",
        "/pappa/x",
        "/pap",
        "/x/papp/y",
        "/xmlrpc",
        "/xmlrpc.phpx",
        "/PAPER/x",
        "/desk",
        "/a%5cb",
        "/%E6%9D%8E",
        "/a?b=/papp/x",
        "/a?;/../papp",
    ];
    assert_eq!(others(&server, 200, &open), []);
    assert_eq!(others(&server, 403, &["/paper/x", "/Paper/x", "/desk/x", "/desk/"]), []);
    // Without rules that go by the path there is nothing to protect.
    let server = site(&application, "");
    assert_eq!(others(&server, 200, &["/open/..;/papp/x", "/%25252570app/x", "/papp;/x"]), []);
}

/// Lists of folders are often closed like this, in front of a program that would show them.
#[test]
fn a_rule_for_every_folder_is_not_one_for_files() {
    let application = Application::start();
    let app = format!("proxy_pass http://{};", application.address);
    for (rule, status) in [
        ("location ~ /$ { return 404; }", 404),
        ("location ~ ^/files/.*/$ { deny all; }", 403),
        ("location ~ /$ { auth_basic x; auth_basic_user_file users; }", 401),
        ("if ($uri ~ /$) { return 404; }", 404),
        ("if ($is_folder) { return 404; }", 404),
        ("if ($whole ~ /$) { return 404; }", 404),
        ("location ~ /$ { return 404; } location ~ ^/admin/ { deny all; }", 404),
    ] {
        let config = format!(
            "events {{}}\nhttp {{\nmap $uri $is_folder {{ default ''; ~/$ 1; }}\nmap $uri $whole {{ default $host$uri; }}\n\
             server {{\nlisten 127.0.0.1:0;\nserver_name example.org;\n{rule}\nlocation / {{ {app} }}\n}}\n}}\n"
        );
        let server = Server::with(&config, &[("users", USERS)]);
        assert_eq!(others(&server, 200, &["/files/b.jpg", "/files/2026/b.jpg", "/files/B%20c.jpg", "/a"]), [], "{rule}");
        assert_eq!(others(&server, status, &["/files/c/", "/files/c/;x", "/files/c%2f", "/files/c//"]), [], "{rule}");
        let admin = if rule.contains("admin") { 403 } else { 200 };
        assert_eq!(others(&server, admin, &["/admin", "/ADMIN", "/admin;x"]), [], "{rule}");
    }
}

/// A path that one block answers would often fall to another one with a slash behind it: to `location /`, or to the site itself. Both are there for the
/// path without the slash as well, so the configuration has chosen between them, and that choice counts.
#[test]
fn a_block_that_was_passed_over_says_nothing_about_a_slash() {
    let application = Application::start();
    let app = format!("proxy_pass http://{};", application.address);
    // The rules, which paths get through, and which ones do not.
    let cases: [(&str, &[&str], &[&str]); 12] = [
        // Without `location /`, other paths get 404 from the site.
        ("USED location ~ ^/a/x/.+$ { deny 192.0.2.1; APP }", &["/a/used", "/a/x/1", "/a/x/1/"], &[]),
        ("USED location ~ ^/a/x/.+$ { internal; APP }", &["/a/used"], &[]),
        ("USED location / { limit_except POST { deny all; } return 200 a; } location ~ ^/x/.+ { internal; }", &["/a/used"], &["/a/b"]),
        // Only what is listed is open, and every other spelling stays closed.
        (
            "USED location ~ ^/files/.*/$ { APP } location ~ \\.css$ { APP } location / { deny all; }",
            &["/a/used", "/files/b/", "/files/b/c/", "/b.css"],
            &["/a/used/", "/a/used;x", "/A/used", "/files/b", "/b.css/", "/a;.css", "/a%3f.css", "/%2561/used"],
        ),
        ("USED location /a/ { deny all; } location ~ ^/a/.+/$ { deny all; } location / { APP }", &["/a/used", "/b"], &["/a/b", "/a/b/"]),
        ("USED location / { auth_basic x; auth_basic_user_file users; APP } location ~ ^/x/.+ { deny all; }", &["/a/used"], &["/x/y"]),
        // A rule for the path with the slash is about the slash.
        ("USED location ~ ^/a/used/$ { deny all; } location / { APP }", &["/a/b"], &["/a/used", "/a/used/"]),
        ("location ~ ^/a$ { APP } location ^~ /a/ { deny all; } location / { APP }", &["/b"], &["/a", "/a/", "/a/b"]),
        ("location ~ ^/a/$ { APP } location ~ ^/a$ { deny all; } location / { APP }", &["/b"], &["/a", "/a/"]),
        // This one is for the list of the folder, and not for what lies in it.
        (
            "location = /.well-known/ { return 403; } location / { APP }",
            &["/.well-known/a", "/.well-known/a/b"],
            &["/.well-known", "/.well-known/"],
        ),
        // A condition can be about the slash as well, wherever it stands.
        ("if ($uri ~ ^/shut/) { return 403; } location ~ ^/(a|shut)$ { APP } location / { deny all; }", &["/a"], &["/shut", "/b"]),
        ("location ~ ^/(a|shut)$ { APP } location / { if ($uri ~ ^/shut/) { return 403; } APP }", &["/a", "/b"], &["/shut", "/shut/"]),
    ];
    for (rules, open, closed) in cases {
        let config = format!(
            "events {{}}\nhttp {{\nserver {{\nlisten 127.0.0.1:0;\nserver_name example.org;\n{}\n}}\n}}\n",
            rules.replace("USED", "location ~ ^/a/used$ { APP }").replace("APP", &app)
        );
        let server = Server::with(&config, &[("users", USERS)]);
        assert_eq!(others(&server, 200, open), [], "{rules}");
        assert_eq!(others(&server, 403, closed), [], "{rules}");
    }
}

/// The same in our own language, in its own order and in that of nginx.
#[test]
fn a_block_of_our_own_that_was_passed_over_says_nothing_about_a_slash() {
    let application = Application::start();
    for closed in ["deny all", "match like nginx\n/* deny all"] {
        let lines = "~ ^/a/used$ allow all\n~ ^/files/.*/$ allow all\n~ ^/shut$ allow all\n~ ^/shut/ deny all";
        let server = site(&application, &format!("{closed}\n{lines}"));
        assert_eq!(others(&server, 200, &["/a/used", "/files/b/"]), [], "{closed}");
        assert_eq!(others(&server, 403, &["/a/used/", "/a/used;x", "/A/used", "/files/b", "/shut", "/shut/", "/b"]), [], "{closed}");
    }
    // A limit for what a pattern finds is not asked either, and nobody has to guess what it would find.
    let server = site(&application, "~ ^/of/all$ allow all\n~ ^/of/(\\w+) limit 1/h per {1} burst 0");
    assert_eq!(["/of/all", "/of/all", "/of/a", "/of/a"].map(|target| says(&server, target, "")), [200, 200, 200, 429]);
}

#[test]
fn every_kind_of_rule_holds_for_other_spellings() {
    let application = Application::start();
    let lines = "/staff/* login ./users Staff\n/login limit 1/h per client burst 0\n/inside/* internal\n/gone/* respond 403\n\
                 if {path} ~ ^/cond/ { deny all }\n/part/* { if {path} is /part/a { deny all } }\n~ ^/of/(\\w+)/ limit 1/h per {1} burst 0";
    let server = site(&application, lines);
    let bob = format!("Authorization: {}\r\n", basic("bob:bobs"));
    for target in ["/staff/a", "/STAFF/a", "/staff;x/a", "/staff"] {
        assert_eq!([says(&server, target, ""), says(&server, target, &bob)], [401, 200], "{target}");
    }
    // One limit for all of them, and each request counts once.
    assert_eq!(["/login", "/LOGIN", "/login/", "/login"].map(|target| says(&server, target, "")), [200, 429, 429, 429]);
    assert_eq!(others(&server, 404, &["/inside/a", "/INSIDE/a", "/inside"]), []);
    assert_eq!(others(&server, 403, &["/gone/a", "/Gone/a", "/gone;/a"]), []);
    assert_eq!(others(&server, 403, &["/cond/a", "/COND/a", "/cond;/a", "/cond", "/part/a", "/part/A", "/part/a/", "/PART/a"]), []);
    assert_eq!(others(&server, 200, &["/part/b", "/condor"]), []);
    // Which counter it is for, depends on the way in which the application reads it.
    assert_eq!(["/of/a/x", "/of/A/x", "/of/a/x", "/OF/a/x", "/of;/a/x"].map(|target| says(&server, target, "")), [200, 200, 429, 400, 400]);
}

/// What an application gets is written as it was sent, also if jetgate has followed a way up in it.
#[test]
fn a_way_up_does_not_lead_past_a_closed_folder() {
    let application = Application::start();
    let server = site(&application, "/papp/* deny all\n/open/* allow all");
    let targets = ["/papp/../open/x", "/papp/%2e%2e/open/x", "/PAPP/.%2e/open/x", "/papp%2f..%2fopen/x", "/papp;/../open/x"];
    assert_eq!(others(&server, 403, &targets), []);
    assert_eq!(others(&server, 200, &["/open/../open/x", "/open/a%2f..%2fb", "/open/./x", "//open//x"]), []);
}

/// A pattern with capitals means the same path in small letters, and one that comes first in the file hides none.
#[test]
fn a_pattern_with_capitals_holds_without_them() {
    let application = Application::start();
    let server = site(&application, "~ \\.php$ expires 1h\n~ ^/Upper/ deny all\n~ [A-Z]+\\.txt$ deny all");
    assert_eq!(others(&server, 403, &["/Upper/x", "/upper/x", "/UPPER/x", "/A.txt"]), []);
    assert_eq!(others(&server, 200, &["/up/x", "/a.txt", "/a.php"]), []);
}

/// The program that gets a request in the end may still go by the path that was asked for.
#[test]
fn no_way_inside_leads_around_a_spelling() {
    let application = Application::start();
    let to = application.address;
    let config = format!(
        "example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles www\nerrors 404 /lost.app\n/try/* {{ try {{path}} /index.app }}\n/try/shut/* deny all\n\
         /errors/shut/* deny all\n*.app {{ app http://{to}/head{{uri}} }}\n}}\n"
    );
    let server = Server::with(&config, &[("www/a", "text")]);
    assert_eq!(others(&server, 200, &["/a", "/try/x", "/try/Docs/x"]), []);
    assert_eq!(others(&server, 403, &["/try/shut/x", "/try/SHUT/x", "/try/shut;/x", "/errors/shut/x"]), []);
    let page = |target: &str| {
        let answer = server.send(&format!("GET {target} HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n"));
        String::from_utf8_lossy(&answer).contains("GET /head")
    };
    assert_eq!(["/none", "/errors/Docs", "/errors/SHUT/x", "/errors/shut%20/x"].map(page), [true, true, false, false]);
}

#[test]
fn files_go_by_their_own_names() {
    let application = Application::start();
    let config = format!(
        "example.org {{\nlisten 127.0.0.1:0\nrules off\nfiles www\n/papp/* deny all\n/app/* {{\ntry {{path}} @app\n}}\n/app/shut/* deny all\n\
         @app {{ app http://{}/head{{uri}} }}\n}}\n",
        application.address
    );
    let server = Server::with(&config, &[("www/PAPP/a", "text"), ("www/app/Shut/a", "text"), ("www/b;c/a", "text")]);
    assert_eq!(others(&server, 200, &["/PAPP/a", "/b;c/a", "/app/Shut/a", "/app/x"]), []);
    // What is no file goes to the application.
    assert_eq!(others(&server, 403, &["/app/SHUT/b", "/app/shut;/b", "/app/shut/b"]), []);
}

#[test]
fn files_of_nginx_close_other_spellings_as_well() {
    let application = Application::start();
    let to = application.address;
    let config = format!(
        "events {{}}\nhttp {{ server {{\nlisten 127.0.0.1:0;\nlocation / {{ proxy_pass http://{to}/head/; }}\n\
         location ~ ^/adm$ {{ deny all; }}\nlocation /shut/ {{ deny all; }}\nlocation = /one {{ deny all; }}\n\
         location /go/ {{ if (!-e $request_filename) {{ rewrite ^ /index.app last; }} }}\nlocation /go/shut/ {{ deny all; }}\n\
         location ~ \\.app$ {{ proxy_pass http://{to}/head/$uri; }}\n}} }}"
    );
    let server = Server::with(&config, &[]);
    assert_eq!(others(&server, 403, &["/go/shut/a", "/go/SHUT/a", "/go/shut;/a"]), []);
    assert_eq!(others(&server, 200, &["/go/a", "/go/Docs/a"]), []);
    assert_eq!(others(&server, 403, &["/adm", "/adm%0a", "/ADM", "/shut/a", "/SHUT/a", "/shut;/a", "/one", "/one/", "/One"]), []);
    assert_eq!(others(&server, 200, &["/admin", "/a/One", "/Docs/x"]), []);
}

/// Lines of a site that change the path in the order of the file see it as it is there, so a rule above them is only for what visitors ask for.
#[test]
fn a_rule_above_a_change_of_the_path_goes_by_the_path_before_it() {
    let application = Application::start();
    let server = site(&application, "if {path} ~ ^/Shut { deny all }\nif {path} ~ ^/in { login ./users }\nrewrite ^/open/(.*) /{1} go-on");
    let wrong = [
        others(&server, 200, &["/open/in/b", "/open/in/B/", "/open/Shut/x", "/open/a", "/other/"]),
        others(&server, 401, &["/in/b", "/in/b/", "/;/in/b", "/in%20/b"]),
        others(&server, 403, &["/Shut/x", "/Shut;/x", "/Shut%20"]),
    ];
    assert!(wrong.iter().all(Vec::is_empty), "{wrong:?}");
}
