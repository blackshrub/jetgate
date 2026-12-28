//! The rules of mod_rewrite, and the steps they become.
mod common;

use common::{place, there_and_back};
use config::{
    apache,
    report::check,
    tree::{Sources, write},
};
use std::fs;

/// The steps at the beginning of a site with these files, what is wrong with them, and the remarks. Paths begin with `/here`.
fn translated(name: &str, site: &str, files: &[(&str, &str)]) -> (String, String, String) {
    let folder = place(name);
    let root = folder.to_str().unwrap().to_owned();
    let rules = format!(
        "Listen 127.0.0.1:8080\nServerName shop.example\nDocumentRoot {root}/www\n<Directory {root}>\nAllowOverride All\nRequire all granted\n\
         </Directory>\n{}\n",
        site.replace("/here", &root)
    );
    for (path, text) in files.iter().copied().chain([("httpd.conf", &*rules), ("www/index.php", "")]) {
        let path = folder.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let checked = check(&folder);
    there_and_back(&checked, &folder);
    let report = checked.report(&folder, true).to_string();
    let mut sources = Sources::default();
    let lines = apache::read(&mut sources, &folder.join("httpd.conf")).ok().unwrap();
    let said = apache::translate(&sources, &lines);
    fs::remove_dir_all(&folder).unwrap();
    let text = write(&said.lines).replace(&root, "/here");
    let inner = text.lines().map(str::trim).filter(|line| !line.is_empty()).skip_while(|line| !line.starts_with("listen")).skip(1);
    let steps: Vec<_> = inner.take_while(|line| !line.starts_with("files ")).collect();
    let notes: Vec<_> = said.notes.into_iter().map(|note| note.text).collect();
    (steps.join(" "), if checked.is_fine() { String::new() } else { report }, notes.join("\n"))
}

/// The steps for a file in the folder of the site.
fn steps(name: &str, rules: &str) -> String {
    let (steps, wrong, _) = translated(name, "", &[("www/.htaccess", &format!("RewriteEngine On\n{rules}\n"))]);
    assert_eq!(wrong, "", "{rules}");
    steps
}

#[test]
fn each_flag_and_each_condition() {
    let mut wrong = Vec::new();
    for (rules, expected) in [
        ("RewriteRule ^a$ b [L]", "if {path} ~ ^/a$ { rewrite ^ /b go-on }"),
        ("RewriteRule ^a(.*)$ /b$1", "rewrite ^/a(.*)$ /b{1} go-on"),
        ("RewriteBase /shop/\nRewriteRule ^a$ b [END]", "if {path} ~ ^/a$ { rewrite ^ /shop/b go-on }"),
        ("RewriteRule ^a$ /b [R=301,L,NE]", "if {path} ~ ^/a$ { rewrite ^ /b 301 }"),
        ("RewriteRule ^a$ https://shop.example/b", "if {path} ~ ^/a$ { rewrite ^ https://shop.example/b 302 }"),
        ("RewriteRule ^A$ - [F,NC]", "if {path} ~* ^/A$ { respond 403 }"),
        ("RewriteRule ^a$ - [G]", "if {path} ~ ^/a$ { respond 410 }"),
        ("RewriteRule ^a$ - [R=404,L]", "if {path} ~ ^/a$ { respond 404 }"),
        ("RewriteRule ^a$ /b?x=1 [L]", "if {path} ~ ^/a$ { rewrite ^ /b?x=1? go-on }"),
        ("RewriteRule ^a$ /b?x=1 [QSA,L]", "if {path} ~ ^/a$ { rewrite ^ /b?x=1 go-on }"),
        ("RewriteRule ^a$ /b [QSD,L]", "if {path} ~ ^/a$ { rewrite ^ /b? go-on }"),
        ("RewriteRule ^a$ /b? [L]", "if {path} ~ ^/a$ { rewrite ^ /b? go-on }"),
        // What ends the rules is one chain, and the rest stands behind the others.
        (
            "RewriteRule ^a - [L]\nRewriteRule ^b c\nRewriteRule ^d - [F]",
            "if {path} ~ ^/a {} else { rewrite ^/b /c go-on if {path} ~ ^/d { respond 403 } }",
        ),
        // A pattern without a beginning, and one with alternatives.
        ("RewriteRule \\.bak$ - [F]", "if {path} ~ \\.bak$ { respond 403 }"),
        ("RewriteRule ^a|/b - [F]", "set {here} \"\" if {path} ~ ^/(.*)$ { set {here} {1} } if {here} ~ ^a|/b { respond 403 }"),
        ("RewriteRule !^a - [F]", "if not {path} ~ ^/a { respond 403 }"),
        // Conditions.
        (
            "RewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteCond %{REQUEST_FILENAME} !-l\nRewriteRule ^ index.php [L]",
            "if not file {file} and not folder {file} { rewrite ^ /index.php go-on }",
        ),
        ("RewriteCond %{HTTPS} !=on\nRewriteRule ^ - [F]", "if {scheme} is http { respond 403 }"),
        ("RewriteCond %{HTTPS} ^on$\nRewriteRule ^ - [F]", "if {scheme} is https { respond 403 }"),
        ("RewriteCond %{REMOTE_ADDR} !=192.0.2.7\nRewriteRule ^x - [F]", "if {path} ~ ^/x and {client} is not 192.0.2.7 { respond 403 }"),
        ("RewriteCond %{HTTP:X-Test} ^$\nRewriteRule ^ - [F]", "if not {header.x-test} { respond 403 }"),
        (
            "RewriteCond %{HTTP_USER_AGENT} ^a [NC,OR]\nRewriteCond %{HTTP_USER_AGENT} b [NC]\nRewriteRule ^ - [F]",
            "if {header.user-agent} ~* ^a|b { respond 403 }",
        ),
        (
            "RewriteCond %{QUERY_STRING} a [OR]\nRewriteCond %{REQUEST_METHOD} =POST\nRewriteCond %{HTTP_HOST} ^c\nRewriteRule ^ - [F]",
            "if {query} ~ a and {header.host} ~ ^c or {method} is POST and {header.host} ~ ^c { respond 403 }",
        ),
        ("RewriteCond %{ENV:REDIRECT_STATUS} 200\nRewriteRule ^ - [L]\nRewriteRule ^a - [F]", "if {path} ~ ^/a { respond 403 }"),
        (
            "RewriteCond /here/cache/$1.html -f\nRewriteRule ^(.*)$ /c/$1 [L]",
            "if {path} ~ ^/(.*)$ and file /here/cache/{1}.html { rewrite ^/(.*)$ /c/{1} go-on }",
        ),
        // Values of its own.
        (
            "RewriteCond %{HTTP:Authorization} .\nRewriteRule ^ - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]\nRewriteRule ^a - [F]",
            "if {path} ~ ^/a { respond 403 }",
        ),
        (
            "RewriteCond %{REQUEST_URI}::$0 ^(/.+)/(.*)::\\2$\nRewriteRule .* - [E=BASE:%1]\nRewriteRule ^a$ %{ENV:BASE}/b [L]",
            "if {path} ~ ^/a$ { rewrite ^ /b go-on }",
        ),
        (
            "RewriteRule ^a - [E=KIND:one]\nRewriteCond %{ENV:KIND} =one\nRewriteRule ^ - [F]",
            "set {env-kind} \"\" if {path} ~ ^/a { set {env-kind} one } if {env-kind} is one { respond 403 }",
        ),
        // The second round of Apache closes what the first one made.
        (
            "RewriteRule ^a$ b/c [L]\nRewriteRule ^b/ - [F]",
            "if {path} ~ ^/a$ { rewrite ^ /b/c go-on if {path} ~ ^/b/ { respond 403 } } else if {path} ~ ^/b/ { respond 403 }",
        ),
    ] {
        let said = steps("rewrite-one", rules);
        if said != expected {
            wrong.push(format!("{rules}\n  is      {said}\n  and not {expected}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_deeper_folder_has_rules_of_its_own() {
    let on = |rules: &str| format!("RewriteEngine On\n{rules}\n");
    let (outer, inner) = (on("RewriteRule ^(.*)$ blog/$1 [L]"), on("RewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ index.php [L]"));
    let files = [
        ("www/.htaccess", &*outer),
        ("www/blog/.htaccess", &*inner),
        ("away/.htaccess", &*inner),
        ("www/off/.htaccess", "RewriteEngine Off\n"),
    ];
    let (steps, wrong, _) = translated("rewrite-deep", "Alias /away/ /here/away/", &files);
    assert_eq!(wrong, "");
    let expected = "if not {path} ~ ^(/away/|/blog/|/off/) { if {path} ~ ^/(.*)$ { rewrite ^/(.*)$ /blog/{1} go-on } } \
        if {path} ~ ^/blog/ { if not file {file} { rewrite ^ /blog/index.php go-on } } \
        if {path} ~ ^/away/ { set {here} \"\" if {path} ~ ^/away/(.*)$ { set {here} {1} } \
        if not file /here/away/{here} { rewrite ^ /away/index.php go-on } }";
    assert_eq!(steps, expected);
}

#[test]
fn rules_of_a_server_see_the_whole_path() {
    let rules = "RewriteEngine On\nRewriteRule ^/a/(.*)$ /b/$1 [L]\nRewriteCond %{REQUEST_URI} ^/x\nRewriteRule . - [F]";
    let (steps, wrong, _) = translated("rewrite-server", rules, &[]);
    assert_eq!((&*steps, &*wrong), ("if {path} ~ ^/a/(.*)$ { rewrite ^/a/(.*)$ /b/{1} go-on } else if {path} ~ ^/x { respond 403 }", ""));
}

#[test]
fn a_virtual_host_does_not_take_over_the_rules_of_the_main_server() {
    let host = "RewriteEngine On\nRewriteRule ^/main - [F]\n<VirtualHost *:8080>\nServerName two.example\nDocumentRoot /here/www\n\
        RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} =/x\nRewriteRule ^/a$ b [L]\n</VirtualHost>";
    let (steps, wrong, _) = translated("rewrite-host", host, &[("www/.htaccess", "RewriteEngine On\nRewriteRule ^b$ c [L]\n")]);
    let expected = "if {path} ~ ^/a$ and {path} is /x { rewrite ^ /b go-on } if {path} ~ ^/b$ { rewrite ^ /c go-on }";
    assert_eq!((&*steps, &*wrong), (expected, ""));
}

#[test]
fn what_cannot_be_said_is_a_mistake() {
    for (rules, text) in [
        ("RewriteRule ^a http://127.0.0.1:3000/ [P]", "hands requests to another server"),
        ("RewriteRule ^a - [S=1]", "skips the rules behind it"),
        ("RewriteRule ^a - [C]", "is tied to the rule behind it"),
        ("RewriteRule ^a b [N]", "starts all rules again"),
        ("RewriteRule ^a - [CO=a:b:c]", "sets a cookie"),
        ("RewriteRule ^a - [H=x]", "chooses the program that answers"),
        ("RewriteRule ^a - [T=text/plain]", "sets the type of an answer"),
        ("RewriteRule ^a - [X]", "has a flag that does not exist"),
        ("RewriteRule ^a - [R=99]", "answers with a number that does not exist"),
        ("RewriteRule ^a b [R, L]", "has flags that cannot be read"),
        ("RewriteRule ^a", "needs a pattern and an address"),
        ("RewriteRule ^(a b", "has a pattern that cannot be read"),
        ("RewriteRule ^(a - [F]", "has a pattern that cannot be read"),
        ("RewriteRule ^a ${list:b}", "goes by a list of RewriteMap"),
        ("RewriteRule ^(a)\\1$ /b$0", "of a pattern that looks back at its own parts"),
        ("RewriteOptions Inherit", "takes over the rules of another place"),
        ("RewriteCond %{HTTPS}\nRewriteRule ^ - [F]", "needs two parts"),
        ("RewriteCond %{TIME_HOUR} >12\nRewriteRule ^ - [F]", "asks for %{TIME_HOUR}, and jetgate has no such value here"),
        ("RewriteCond %{ENV:HTTPS} on\nRewriteRule ^ - [F]", "asks for %{ENV:HTTPS}, and jetgate has no such value here"),
        ("RewriteCond %{REQUEST_URI} -U\nRewriteRule ^ - [F]", "which jetgate has no condition for"),
        ("RewriteCond %{PATH_INFO} ^/admin\nRewriteRule ^ - [F]", "looks at a part of the path"),
        ("RewriteCond %{HTTP_HOST} !^www\nRewriteRule ^ http://%1/ [R]", "needs parts of a pattern that does not always fit"),
        ("RewriteRule ^a$ b [L]\nRewriteRule ^b$ c [L]", "jetgate goes through the rules once"),
    ] {
        let (_, wrong, _) = translated("rewrite-wrong", "", &[("www/.htaccess", &format!("RewriteEngine On\n{rules}\n"))]);
        assert!(wrong.contains(text), "{rules}: {wrong}");
    }
    let many = "RewriteCond %{QUERY_STRING} a [OR]\nRewriteCond %{REQUEST_URI} b [OR]\nRewriteCond %{HTTP_HOST} c\n".repeat(2);
    let (_, wrong, _) = translated("rewrite-many", "", &[("www/.htaccess", &format!("RewriteEngine On\n{many}RewriteRule ^ - [F]\n"))]);
    assert!(wrong.contains("has more alternatives with [OR]"), "{wrong}");
}

#[test]
fn a_section_for_an_address_still_decides_who_gets_in() {
    let front = "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ index.php [L]\n";
    let closed = "<Location /admin>\nRequire ip 192.0.2.7\n</Location>";
    let (_, wrong, _) = translated("rewrite-closed", closed, &[("www/.htaccess", front)]);
    assert!(wrong.contains("decides who may see these addresses"), "{wrong}");
    let apart = front.replace("RewriteRule", "RewriteCond %{REQUEST_URI} !^/admin\nRewriteRule");
    assert_eq!(translated("rewrite-apart", closed, &[("www/.htaccess", &apart)]).1, "");
    // A folder with a password keeps its files, and there is a word about all else.
    let inner = ("www/admin/.htaccess", "Require ip 192.0.2.7\n");
    let (_, wrong, notes) = translated("rewrite-folder", "", &[("www/.htaccess", front), inner]);
    assert_eq!(wrong, "");
    assert!(notes.contains("protects the files of its folder"), "{notes}");
    let (_, wrong, _) = translated("rewrite-in", "<Location /x>\nRewriteEngine On\nRewriteRule ^ - [F]\n</Location>", &[]);
    assert!(wrong.contains("stands in a section"), "{wrong}");
    // The rules of the outer folder come first, so an inner one must not lead back to what they keep closed.
    let outer = "RewriteEngine On\nRewriteRule ^secret/ - [F]\n";
    for (inner, is_wrong) in [("RewriteRule ^x$ /secret/a [L]", true), ("RewriteRule ^x$ /open/a [L]", false)] {
        let files = [("www/.htaccess", outer), ("www/blog/.htaccess", &*format!("RewriteEngine On\n{inner}\n"))];
        let (_, wrong, _) = translated("rewrite-back", "", &files);
        assert_eq!(wrong.contains("leads out of its folder"), is_wrong, "{wrong}");
    }
}
