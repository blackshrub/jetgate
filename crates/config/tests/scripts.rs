//! PHP in files of Apache.
mod common;

use common::{place, there_and_back};
use config::report::check;
use std::fs;

const FPM: &str = "<FilesMatch \"\\.php$\">\nSetHandler \"proxy:unix:/run/php/php-fpm.sock|fcgi://localhost\"\n</FilesMatch>\n";

/// The inside of the site behind the line `files`, and what is said about it. The files of the site are in `/here/www`, and paths begin with `/here`.
fn translated(name: &str, lines: &str, files: &[(&str, &str)]) -> (String, String) {
    let folder = place(name);
    let root = folder.to_str().unwrap().to_owned();
    let lines = lines.replace("/here", &root);
    let lines = format!(
        "Listen 127.0.0.1:8080\nServerName shop.example\nDocumentRoot {root}/www\n<Directory {root}>\nAllowOverride All\n\
         Require all granted\n</Directory>\n{lines}\n"
    );
    for (path, text) in files.iter().copied().chain([("httpd.conf", &*lines)]) {
        let path = folder.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let checked = check(&folder);
    let report = checked.report(&folder, true).to_string().replace(&root, "/here");
    if checked.is_fine() {
        there_and_back(&checked, &folder);
    }
    let mut sources = config::tree::Sources::default();
    let lines = config::apache::read(&mut sources, &folder.join("httpd.conf")).ok().unwrap();
    let text = config::tree::write(&config::apache::translate(&sources, &lines).lines).replace(&root, "/here");
    let inside = text.split_once("files /here/www").map_or("", |(_, rest)| rest.trim_end().trim_end_matches('}'));
    (inside.lines().map(str::trim).filter(|line| !line.is_empty()).collect::<Vec<_>>().join("\n"), report)
}

const SHUT: &str = "~ (?i)\\.(php|phtml|phar)(/|$) {\nrespond 403\n}";

fn becomes(name: &str, lines: &str, expected: &str) {
    let (text, report) = translated(name, lines, &[]);
    assert_eq!(text, expected, "{name}: {report}");
    assert!(!report.contains("mistake"), "{name}: {report}");
}

#[test]
fn scripts_go_to_php_fpm() {
    becomes("scripts-plain", FPM, "php /run/php/php-fpm.sock\ntry {path} {path}/ 404");
    let debian = "SetEnvIfNoCase ^Authorization$ \"(.+)\" HTTP_AUTHORIZATION=$1\n<FilesMatch \".+\\.ph(?:ar|p|tml)$\">\n\
                  <If \"-f %{REQUEST_FILENAME}\">\nSetHandler \"proxy:unix:/run/php/php8.3-fpm.sock|fcgi://localhost\"\n</If>\n</FilesMatch>\n\
                  <Proxy \"fcgi://localhost\">\nProxySet timeout=300 enablereuse=on\n</Proxy>\n";
    becomes(
        "scripts-debian",
        debian,
        "timeout answer 300s\nphp /run/php/php8.3-fpm.sock\ntry {path} {path}/ 404\n~ \\.(phar|phtml)$ {\nphp /run/php/php8.3-fpm.sock\n}",
    );
    // The scripts of all other folders are closed.
    becomes(
        "scripts-port",
        "<Directory /here/www/app>\n<Files *.php>\nSetHandler \"proxy:fcgi://127.0.0.1:9000\"\n</Files>\n</Directory>",
        &format!("/app/* {{\nphp 127.0.0.1:9000\ntry {{path}} {{path}}/ 404\n}}\n{SHUT}"),
    );
    // An application answers for all addresses.
    let (text, report) = translated("scripts-app", &format!("{FPM}ProxyPass / http://127.0.0.1:3000/"), &[]);
    assert!(text.is_empty() && !report.contains("mistake"), "{text}\n{report}");
}

#[test]
fn a_pattern_leads_to_php_fpm() {
    becomes(
        "scripts-match",
        "ProxyPassMatch ^/(.*\\.php(/.*)?)$ fcgi://127.0.0.1:9000/app/$1 timeout=90\nAlias /o /here/other",
        "timeout answer 90s\nphp 127.0.0.1:9000 {\nroot /app\n}\ntry {path} {path}/ 404\n/o {\nredirect /o/{?query}\n}\n/o/* {\n\
         files /here/other\nphp 127.0.0.1:9000 {\nroot /app/o\n}\n}",
    );
    becomes(
        "scripts-match-same",
        "ProxyPassMatch ^/(.*\\.php)$ unix:/run/php.sock|fcgi://localhost/here/www/",
        "php /run/php.sock\ntry {path} {path}/ 404",
    );
}

#[test]
fn values_for_php_go_with_each_request() {
    becomes(
        "scripts-values",
        &format!(
            "{FPM}php_value upload_max_filesize 64M\nphp_flag display_errors off\nphp_admin_value open_basedir \"/a b\"\n\
             <Directory /here/www/big>\nphp_value upload_max_filesize 1G\n</Directory>"
        ),
        "php /run/php/php-fpm.sock {\nparam PHP_VALUE \"upload_max_filesize=64M\ndisplay_errors=off\"\n\
         param PHP_ADMIN_VALUE \"open_basedir=\\\"/a b\\\"\"\n}\ntry {path} {path}/ 404\n/big/* {\nphp /run/php/php-fpm.sock {\n\
         param PHP_VALUE \"display_errors=off\nupload_max_filesize=1G\"\nparam PHP_ADMIN_VALUE \"open_basedir=\\\"/a b\\\"\"\n}\n}",
    );
}

#[test]
fn one_page_answers_what_is_no_file() {
    becomes(
        "scripts-fallback",
        &format!("{FPM}FallbackResource /index.php\n<Directory /here/www/raw>\nFallbackResource disabled\n</Directory>"),
        "try {path} {path}/ /index.php{?query}\nphp /run/php/php-fpm.sock\n/raw/* {\ntry {path} {path}/ 404\n}",
    );
}

#[test]
fn closed_scripts_never_go_out_as_text() {
    for (number, lines) in ["php_flag engine off", "SetHandler none", "RemoveHandler .php .phtml"].iter().enumerate() {
        let lines = format!("{FPM}<Directory /here/www/up>\n{lines}\n</Directory>");
        let expected = format!("php /run/php/php-fpm.sock\ntry {{path}} {{path}}/ 404\n/up/* {{\n{SHUT}\n}}");
        becomes(&format!("scripts-shut-{number}"), &lines, &expected);
    }
    // Nothing runs PHP here at all.
    let lines = "DirectoryIndex index.php\n<Directory /here/www/a>\nOptions +Indexes\n</Directory>";
    becomes("scripts-none", lines, &format!("/a/* {{\nlist on\n{SHUT}\n}}\n{SHUT}"));
}

#[test]
fn what_cannot_be_translated_says_what_to_write() {
    let handler = |to: &str| format!("<Files *.php>\nSetHandler \"{to}\"\n</Files>");
    for (number, (lines, expected)) in [
        (
            "AddHandler application/x-httpd-php .php\nphp_value a b".to_owned(),
            "this is for PHP inside of Apache, and jetgate hands scripts to PHP-FPM",
        ),
        ("php_value memory_limit 1G".to_owned(), "Install PHP-FPM, and write into <FilesMatch \"\\.php$\">: SetHandler \"proxy:unix:"),
        (handler("proxy:fcgi://127.0.0.1:9000/app"), "Apache writes \"/app\" in front of the whole path of each script"),
        (handler("proxy:balancer://php"), "names no address of PHP-FPM"),
        ("SetHandler \"proxy:fcgi://127.0.0.1:9000\"".to_owned(), "is not about all scripts of a folder or a site"),
        ("ProxyPassMatch ^/(ping)$ fcgi://127.0.0.1:9000/$1".to_owned(), "is not about all scripts of a folder or a site"),
        (format!("{FPM}php_value a {{b}}"), "has a sign that cannot go to PHP-FPM with a request"),
        ("FallbackResource index.php".to_owned(), "needs an address of this site that begins with a slash"),
    ]
    .into_iter()
    .enumerate()
    {
        let (_, report) = translated(&format!("scripts-wrong-{number}"), &lines, &[]);
        assert!(report.contains(expected) && report.contains("1 mistake in"), "{lines}\n{report}");
    }
}
