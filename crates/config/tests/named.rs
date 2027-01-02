//! Checks who has named a file: what stands in the folders of a site is never looked at as if the server had named it. This program has no
//! other tests, because all of them would see what this one notes.
mod common;

use common::place;
use config::report::check;
use plain::named::{self, From};
use std::{fs, os::unix::fs::symlink};

#[test]
fn what_a_site_names_is_never_a_name_of_the_server() {
    let folder = place("who-names-it");
    let _ = fs::remove_dir_all(&folder);
    let at = |path: &str| {
        let path = folder.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        path
    };
    let here = folder.display();
    let main = format!(
        "ServerRoot {here}\nListen 80\nServerName example.com\nDocumentRoot {here}/www\nInclude sites/*.conf\n\
         <Directory {here}/www>\nAllowOverride All\nRequire all granted\n</Directory>\n"
    );
    let login = "AuthType Basic\nAuthName Staff\nAuthUserFile HERE/logins/users\nAuthGroupFile HERE/logins/groups\nRequire group staff\n"
        .replace("HERE", &here.to_string());
    for (path, text) in [
        ("httpd.conf", &*main),
        ("sites/one.conf", "AddType text/plain .one\n"),
        ("logins/users", "one:{SHA}ZmFsc2U=\n"),
        ("logins/groups", "staff: one\n"),
        ("www/login/.htaccess", &*login),
        ("www/options/.htaccess", "Options -FollowSymLinks\n<Files index.php>\nRequire all denied\n</Files>\n"),
        ("www/options/index.php", "<?php"),
        ("shared", "Header set X-One one\n"),
        ("closed/.htaccess", "Require all denied\n"),
    ] {
        fs::write(at(path), text).unwrap();
    }
    symlink("../../shared", at("www/linked/.htaccess")).unwrap();
    symlink("../closed", at("www/elsewhere")).unwrap();
    named::note();
    let checked = check(&folder);
    let noted = named::noted();
    let all = checked.report(&folder, true);
    let by = |who: From| noted.iter().filter(move |(_, from, _)| *from == who).map(|(path, ..)| path.as_path());
    for path in [at("logins/users"), at("logins/groups"), at("www/linked/.htaccess"), at("www/elsewhere"), at("www/login/.htaccess")] {
        assert!(by(From::Site).any(|found| found == path), "{} was not looked at: {all}", path.display());
    }
    for path in by(From::Server) {
        let is_of_site = path.starts_with(at("www/x").parent().unwrap()) && path != at("www/x").parent().unwrap();
        assert!(
            !is_of_site && !path.starts_with(at("logins/x").parent().unwrap()) && !path.starts_with(at("closed/x").parent().unwrap()),
            "{}",
            path.display()
        );
    }
    for path in ["httpd.conf", "sites", "sites/one.conf"] {
        assert!(by(From::Server).any(|found| found == at(path)), "{path} is missing");
    }
    fs::remove_dir_all(&folder).unwrap();
}
