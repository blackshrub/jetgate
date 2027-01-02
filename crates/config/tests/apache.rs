//! Configurations of Apache, and what they become.
mod common;

use common::{place, there_and_back};
use config::{
    apache,
    load::load,
    report::{Checked, Kind, check, check_with},
    tree::{Line, Sources, write},
};
use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// Writes files into a folder of their own, and reads the first one.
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
    (folder, checked)
}

/// A file of somebody else, such as `.htaccess`, can have many lines, and a mistake in each of them.
#[test]
fn the_time_grows_with_the_number_of_lines_only() {
    let start = Instant::now();
    for line in
        ["}", "Unknown x", "SetEnv a b", "UnsetEnv a", "AddOutputFilter INCLUDES .shtml", "AddOutputFilterByType INCLUDES text/html"]
    {
        let mut sources = Sources::default();
        let text = format!("DocumentRoot /srv\nServerName a.org\n{}", format!("{line}\n").repeat(20_000));
        let file = sources.add("httpd.conf".as_ref(), text);
        // Each of these mistakes looks up its line to be shown.
        if let Ok(lines) = apache::parse(&sources, file) {
            let said = apache::translate(&sources, &lines);
            assert!(said.problems.iter().all(|problem| sources.show(problem).to_string().contains("httpd.conf:")), "{line}");
        }
        assert!(start.elapsed() < Duration::from_secs(20), "{line}: {:?}", start.elapsed());
    }
}

fn names(text: &str) -> Vec<String> {
    let mut sources = Sources::default();
    let file = sources.add("httpd.conf".as_ref(), text.to_owned());
    let lines = apache::parse(&sources, file).unwrap();
    lines.iter().map(|line| line.words.iter().map(|word| &*word.text).collect::<Vec<_>>().join("|")).collect()
}

#[test]
fn lines_are_split_like_apache_does() {
    assert_eq!(names("Header SET A \"b \\\"c\\\"; \\\n  d\" # e"), ["header|SET|A|b \"c\";   d|#|e"]);
    assert_eq!(names("# all \\\n of this\n<Files \"a b\">\nRequire all denied\n</FILES>"), ["files|a b"]);
}

#[test]
fn an_include_reads_folders_and_subfolders_in_order() {
    let host =
        |name: &str| format!("<VirtualHost *:80>\nServerName {name}.example.org\nProxyPass / http://127.0.0.1:3000/\n</VirtualHost>\n");
    for (n, path) in ["sites", "sites/*", "sites/*/*.conf"].iter().enumerate() {
        let (_, result) = folder(
            &format!("include-folders-{n}"),
            &[
                ("apache2.conf", &format!("Listen 80\nInclude {path}\n")),
                ("sites/b/store.conf", &host("shop")),
                ("sites/a/news.conf", &host("news")),
            ],
        );
        assert!(result.kind == Kind::Apache && result.problems.is_empty(), "{:?}", result.problems);
        let text = write(&result.lines);
        assert!(text.find("news.example.org").unwrap() < text.find("shop.example.org").unwrap(), "{text}");
    }
}

#[test]
fn a_site_on_one_line_beside_an_include_is_a_jetgate_site() {
    for name in ["httpd.conf", "apache2.conf"] {
        for (form, site) in [("block", "shop.example.org { files shop }"), ("short", "shop.example.org files shop")] {
            let (_, result) = folder(
                &format!("compact-{form}-{name}"),
                &[(name, &format!("include news.conf\n{site}\n")), ("news.conf", "news.example.org { files news }\n")],
            );
            assert_eq!(result.kind, Kind::Own, "{form}");
            assert!(result.problems.is_empty(), "{:?}", result.problems);
            let sites = write(&result.lines);
            assert!(sites.contains("news.example.org") && sites.contains("shop.example.org"));
        }
    }
}

#[test]
fn a_site_in_a_continued_apache_comment_does_not_count() {
    let (_, result) = folder(
        "continued-brace",
        &[
            ("apache2.conf", "# Example site \\\n  shop.example.org { files shop }\nListen 80\nInclude news.conf\n"),
            ("news.conf", "<VirtualHost *:80>\nServerName news.example.org\nDocumentRoot /var/www/news\n</VirtualHost>\n"),
        ],
    );
    assert_eq!(result.kind, Kind::Apache);
    assert!(result.problems.is_empty(), "{:?}", result.problems);
    assert!(write(&result.lines).contains("news.example.org"));
}

#[test]
fn a_health_check_expression_does_not_start_a_site() {
    let (_, result) = folder(
        "health-expression",
        &[
            ("httpd.conf", "Listen 80\nProxyHCExpr ok { %{REQUEST_STATUS} =~ /^[24]/ }\nInclude news.conf\n"),
            ("news.conf", "<VirtualHost *:80>\nServerName news.example.org\nDocumentRoot /var/www/news\n</VirtualHost>\n"),
        ],
    );
    assert_eq!(result.kind, Kind::Apache);
    assert!(result.config.is_some());
}

#[test]
fn a_backslash_at_the_end_of_a_jetgate_comment_does_not_hide_the_site_below() {
    let (_, result) = folder(
        "old-path",
        &[
            ("httpd.conf", "include news.conf\n# Previous root C:\\\nshop.example.org {\n files shop\n}\n"),
            ("news.conf", "news.example.org { files news }\n"),
        ],
    );
    assert_eq!(result.kind, Kind::Own);
    assert_eq!(result.config.unwrap().sites.len(), 2);
}

#[test]
fn a_site_missing_its_end_is_still_a_site() {
    for main in ["httpd.conf", "apache2.conf"] {
        let child = "sites/news.conf";
        let files = |news| [(main, "include sites/*.conf\n"), (child, news)];
        let (path, checked) = folder(&format!("unfinished-{main}"), &files("news.example.org { files news\n"));
        assert_eq!(checked.kind, Kind::Own);
        let report = checked.report(&path, true);
        assert!(report.contains("sites/news.conf:1:1: this block has no end"), "{report}");
        let (_, checked) = folder(&format!("quoted-{main}"), &files("Include \"Extra sites { archive/*.conf\"\n"));
        assert_eq!(checked.kind, Kind::Apache);
        assert!(checked.problems.iter().any(|p| p.text.contains("Extra sites")), "{:?}", checked.problems);
    }
}

#[test]
fn the_included_site_can_tell_the_two_languages_apart() {
    for (case, main, sites) in [
        ("one", "include sites/news.conf\n", 1),
        ("all", "include sites/*.conf\n", 1),
        ("continued", "include sites/news.conf\n# Previous root C:\\\nshop.example.org { files shop }\n", 2),
    ] {
        for (kind, news, expected) in [
            (Kind::Own, "news.example.org { files news }\n", sites),
            (Kind::Apache, "<VirtualHost *:80>\nServerName news.example.org\nDocumentRoot /var/www/news\n</VirtualHost>\n", 1),
        ] {
            let (_, result) = folder(&format!("alone-{case}-{kind:?}"), &[("httpd.conf", main), ("sites/news.conf", news)]);
            assert_eq!(result.kind, kind, "{case}");
            assert!(result.problems.is_empty(), "{:?}", result.problems);
            assert_eq!(result.config.unwrap().sites.len(), expected, "{case}");
        }
    }
}

#[test]
fn an_included_filename_can_have_a_brace() {
    let (_, result) = folder(
        "quoted-brace",
        &[
            ("httpd.conf", "Listen 80\nInclude \"sites { archive/news.conf\"\n# notes { for later }\n"),
            ("sites { archive/news.conf", "<VirtualHost *:80>\nServerName news.example.org\nDocumentRoot /var/www/news\n</VirtualHost>\n"),
        ],
    );
    assert_eq!(result.kind, Kind::Apache);
    assert!(result.problems.is_empty(), "{:?}", result.problems);
    assert!(write(&result.lines).contains("news.example.org"));
}

#[test]
fn several_paths_on_one_include_are_a_jetgate_line() {
    for name in ["httpd.conf", "apache2.conf"] {
        let (_, result) = folder(
            &format!("own-{name}"),
            &[
                (name, "include news.conf shop.conf\n"),
                ("news.conf", "news.example.org { files news }\n"),
                ("shop.conf", "shop.example.org { files shop }\n"),
            ],
        );
        assert_eq!(result.kind, Kind::Own);
        assert!(result.problems.is_empty(), "{:?}", result.problems);
        let sites = write(&result.lines);
        assert!(sites.contains("news.example.org") && sites.contains("shop.example.org"));
    }
}

#[test]
fn an_optional_path_with_spaces_stays_one_path() {
    let path = r#"Include "Extra Sites/*.conf""#;
    let main = format!(
        "ServerName one.example.org\nListen 80\n{path}\n<VirtualHost *:80>\nServerName catalog.example.com\nDocumentRoot /var/www\n</VirtualHost>\n"
    );
    let (_, checked) = folder("pattern-with-spaces", &[("httpd.conf", &main)]);
    let config::tree::Fix::Do(fix) = &checked.problems[0].fix else { panic!("missing correction") };
    let corrected = r#"IncludeOptional "Extra Sites/*.conf""#;
    assert!(fix.contains(corrected), "{fix}");
    let (_, checked) = folder("quoted-optional", &[("httpd.conf", &main.replace(path, corrected))]);
    assert!(checked.problems.is_empty(), "{:?}", checked.problems);
}

#[test]
fn a_pattern_without_a_match_has_to_be_optional() {
    let main = |line: &str| format!("ServerName default.example.org\nListen 80\n{line}\n");
    let (_, required) = folder("required-include", &[("httpd.conf", &main("Include sites/*.conf"))]);
    let problem = &required.problems[0];
    assert_eq!((problem.at.line, &*problem.text), (3, "no file or folder matches sites/*.conf"));
    let (_, optional) = folder("optional-include", &[("httpd.conf", &main("IncludeOptional sites/*.conf"))]);
    assert!(!optional.problems.iter().any(|p| p.at.line == 3), "{:?}", optional.problems);
}

const DEBIAN: &[(&str, &str)] = &[
    (
        "apache2.conf",
        "PidFile ${APACHE_PID_FILE}\nTimeout 300\nUser ${APACHE_RUN_USER}\nErrorLog ${APACHE_LOG_DIR}/error.log\n\
         IncludeOptional mods-enabled/*.load\nInclude ports.conf\n\
         <Directory />\n\tOptions FollowSymLinks\n\tAllowOverride None\n\tRequire all denied\n</Directory>\n\
         <Directory /var/www/>\n\tOptions Indexes FollowSymLinks\n\tAllowOverride None\n\tRequire all granted\n</Directory>\n\
         AccessFileName .htaccess\n<FilesMatch \"^\\.ht\">\n\tRequire all denied\n</FilesMatch>\n\
         LogFormat \"%h %l %u %t \\\"%r\\\" %>s %O \\\"%{Referer}i\\\" \\\"%{User-Agent}i\\\"\" combined\n\
         IncludeOptional sites-enabled/*.conf\n",
    ),
    (
        "envvars",
        "unset HOME\nif [ x ]; then\n\tSUFFIX=\nfi\nexport APACHE_RUN_USER=www-data\nexport APACHE_LOG_DIR=/var/log/apache2$SUFFIX\n\
         export APACHE_PID_FILE=/run/apache2/apache2$SUFFIX.pid\n",
    ),
    ("ports.conf", "Listen 80\n<IfModule ssl_module>\n\tListen 443\n</IfModule>\n<IfModule !mod_php8.c>\n\tDefine FPM\n</IfModule>\n"),
    (
        "sites-enabled/shop.conf",
        "<VirtualHost *:80>\n\tServerName shop.example.com\n\tDocumentRoot /var/www/shop\n\
         \tCustomLog ${APACHE_LOG_DIR}/shop.log combined\n\t<IfDefine FPM>\n\t\t<FilesMatch \\.php$>\n\
         \t\t\tSetHandler \"proxy:unix:/run/php/php-fpm.sock|fcgi://localhost\"\n\t\t</FilesMatch>\n\t</IfDefine>\n</VirtualHost>\n",
    ),
];

#[test]
fn a_debian_folder_is_read_as_a_whole() {
    let (_, checked) = folder("debian", DEBIAN);
    assert_eq!(checked.kind, Kind::Apache);
    let read: Vec<_> = checked.sources.paths().map(|path| path.file_name().unwrap().to_string_lossy().into_owned()).collect();
    assert_eq!(read, ["apache2.conf", "ports.conf", "shop.conf"]);
    assert!(checked.is_fine(), "what Debian writes about PHP is translated");
}

#[test]
fn mistakes_name_the_line_and_what_to_write() {
    let cases = [
        (
            "<VirtualHost *:80>\n    <Directory /var/www/example>\n        Require all granted\n</VirtualHost>\n",
            "4:2: the section that begins in line 2 has no end before this\n  4 | </VirtualHost>\n    |  ^^^^^^^^^^^^\n  \
             Add this before line 4:\n    | </Directory>\n",
        ),
        (
            "<VirtualHost *:80>\n    ServerName example.com\n",
            "1:2: this section has no end\n  1 | <VirtualHost *:80>\n    |  ^^^^^^^^^^^\n  \
             Add this after its last line:\n    | </VirtualHost>\n",
        ),
        (
            "ServerName example.com\nErrorLog ${LOGS}/error.log\n",
            "2:10: nothing says what ${LOGS} is\n  2 | ErrorLog ${LOGS}/error.log\n    |          ^^^^^^^^^^^^^^^^^\n  \
             Write \"Define LOGS VALUE\" above this line, or the value itself in its place.\n",
        ),
    ];
    for (number, (text, said)) in cases.into_iter().enumerate() {
        let (folder, checked) = folder(&format!("mistake-{number}"), &[("httpd.conf", text)]);
        let shown = checked.report(&folder, true);
        assert!(shown.starts_with(&format!("{}/httpd.conf:{said}", folder.display())), "{shown}");
    }
}

/// What a configuration says in our language, and what there is to know about it.
fn said(name: &str, text: &str) -> (String, Vec<String>) {
    said_with(name, &[("httpd.conf", text)])
}

/// Every configuration of Apache begins with these lines: the firewall refuses nothing until somebody says so.
const WATCH: &str = "# Apache did not check requests here. Now everything is checked, and what looks like an attack is\n\
                     # written to the log but still let through. When the log is clean, take this line out.\nrules watch\n\n";

/// The folder of these files is called /etc/apache2 in the answer.
fn said_with(name: &str, files: &[(&str, &str)]) -> (String, Vec<String>) {
    let (folder, checked) = folder(name, files);
    assert!(checked.is_fine(), "{}", checked.report(&folder, true));
    // The folder was only there for the check.
    fs::create_dir_all(&folder).unwrap();
    for (path, text) in files {
        fs::create_dir_all(folder.join(path).parent().unwrap()).unwrap();
        fs::write(folder.join(path), text).unwrap();
    }
    let mut sources = Sources::default();
    let lines = apache::read(&mut sources, &folder.join("httpd.conf")).ok().unwrap();
    let said = apache::translate(&sources, &lines);
    fs::remove_dir_all(&folder).unwrap();
    let text = write(&said.lines);
    assert!(text.matches(WATCH).count() == 1 || files.iter().any(|(_, text)| text.contains("SecRuleEngine")), "{text}");
    (text.replace(WATCH, "").replace(folder.to_str().unwrap(), "/etc/apache2"), said.notes.into_iter().map(|note| note.text).collect())
}

#[test]
fn two_sites_share_a_port_and_the_first_takes_what_is_left() {
    let (lines, notes) = said(
        "names",
        "ServerRoot \"/etc/httpd\"\nListen 80\nStartServers 5\nKeepAlive On\n<VirtualHost *:80>\n    ServerName example.com\n    \
         ServerAlias www.example.com *.shop.example.com\n    DocumentRoot /var/www/example\n</VirtualHost>\n<VirtualHost *:80>\n    \
         ServerName example.org\n    DocumentRoot htdocs/org\n</VirtualHost>\n",
    );
    assert_eq!(
        lines,
        "http://example.com, http://www.example.com, http://*.shop.example.com, http://* {\n    files /var/www/example\n}\n\n\
         http://example.org {\n    files /etc/httpd/htdocs/org\n}\n"
    );
    assert_eq!(notes, ["jetgate does this by itself or has no use for it: KeepAlive, StartServers"]);
}

#[test]
fn a_certificate_stays_and_a_port_of_this_machine_stays_closed_to_others() {
    let (lines, notes) = said(
        "certificate",
        "Listen 443 https\nListen 127.0.0.1:8080\n<VirtualHost *:443>\n    ServerName https://example.com:443\n    \
         DocumentRoot /var/www/example\n    SSLEngine on\n    SSLProtocol all -SSLv3\n    SSLCertificateFile /etc/ssl/example.pem\n    \
         SSLCertificateKeyFile /etc/ssl/example.key\n</VirtualHost>\n<VirtualHost *:8080>\n    DocumentRoot /var/www/status\n    \
         # jetgate: skip\n    ProxyPass /api http://127.0.0.1:3000/\n</VirtualHost>\n",
    );
    assert_eq!(
        lines,
        "example.com, https://* {\n    certificate /etc/ssl/example.pem /etc/ssl/example.key\n    files /var/www/example\n}\n\n\
         * {\n    listen 127.0.0.1:8080 default\n    files /var/www/status\n}\n"
    );
    assert_eq!(notes, ["TLS is safe here without these lines: SSLProtocol"]);
}

#[test]
fn a_login_that_is_left_out_is_named_each_time() {
    let text = "Listen 80\n<VirtualHost *:80>\n    ServerName example.com\n    DocumentRoot /var/www\n    <Location /staff>\n        \
                # jetgate: skip\n        AuthLDAPURL ldap://a.test/ou=staff\n    </Location>\n    # jetgate: skip\n    LayoutIgnoreURI on\n\
                </VirtualHost>\n";
    let (_, checked) = folder("gate", &[("httpd.conf", text)]);
    assert!(checked.is_fine());
    let said = checked.notes.iter().find(|note| note.text.contains("is left out")).unwrap();
    assert_eq!(said.at.line, 7);
    let text = "\"AuthLDAPURL\" is left out, so it keeps nobody out any more. If this is not for everybody, use AuthType Basic, or Require with \
                addresses, users or groups";
    assert_eq!(said.text, text);
    assert_eq!(checked.notes.iter().filter(|note| note.text.contains("is left out")).count(), 1);
}

#[test]
fn what_stays_out_is_said_once_for_each_name() {
    let cases = [
        (
            "Foo bar",
            "4:5: jetgate does not know \"Foo bar\", so what it does would be missing\n  4 |     Foo bar\n    |     ^^^\n  \
             Take the line out if it is a slip. If you can do without it, write \"# jetgate: skip\" above it.\n\n1 mistake in 1 file",
        ),
        (
            "ProxyPassMatch /api http://127.0.0.1:3000/\n    ProxyPassMatch /shop http://127.0.0.1:4000/",
            "4:5: this version cannot translate \"ProxyPassMatch /api http://127.0.0.1:3000/\" yet\n  \
             4 |     ProxyPassMatch /api http://127.0.0.1:3000/\n    |     ^^^^^^^^^^^^^^\n  \
             It decides who answers, so nothing goes on without it. Write the sites in our own language for now. \
             See all words with: jetgate words\n\n1 mistake in 1 file",
        ),
        (
            "Redirect permanent /old",
            "4:5: \"Redirect permanent /old\" does not say where people go\n  4 |     Redirect permanent /old\n    |     ^^^^^^^^\n  \
             Write the address after it, such as Redirect permanent /old https://example.com/new\n\n1 mistake in 1 file",
        ),
        (
            "SSLEngine on\n    SSLCertificateFile /etc/ssl/example.pem\n    SSLCertificateChainFile /etc/ssl/chain.pem",
            "6:29: jetgate reads a certificate and its chain from one file, and here the chain is in /etc/ssl/chain.pem\n  \
             6 |     SSLCertificateChainFile /etc/ssl/chain.pem\n    |                             ^^^^^^^^^^^^^^^^^^\n  \
             Put both into one file: cat /etc/ssl/example.pem /etc/ssl/chain.pem > /etc/ssl/example.pem.full. \
             Write that file as SSLCertificateFile, and take out this line.\n\n1 mistake in 1 file",
        ),
        (
            "CustomLog /var/log/httpd/example.log combined expr=%{TIME}",
            "4:51: \"expr=%{TIME}\" picks the requests for this log, and this version cannot do that yet, so all of them would be in it\n  4 |     CustomLog /var/log/httpd/example.log combined expr=%{TIME}\n    |                                                   ^^^^^^^^^^^^\n  Take out expr=%{TIME} if the log may have every request.\n\n1 mistake in 1 file",
        ),
        (
            "CustomLog /var/log/httpd/example.log \"%h %{TRACE}e\"",
            "4:46: jetgate has nothing that it could write for %{TRACE}e in a log\n  4 |     CustomLog /var/log/httpd/example.log \"%h %{TRACE}e\"\n    |                                              ^^^^^^^^^\n  Take %{TRACE}e out of the format, or write - in its place so that the others keep theirs.\n\n1 mistake in 1 file",
        ),
        (
            "CustomLog /var/log/httpd/example.log comon",
            "4:42: no LogFormat has the name \"comon\", so every line of this log would only say \"comon\"\n  4 |     CustomLog /var/log/httpd/example.log comon\n    |                                          ^^^^^\n  Write one of these names: CLF, combined, common, vhost_combined\n\n1 mistake in 1 file",
        ),
        (
            "CustomLog \"|/usr/bin/logger -t httpd\" combined",
            "4:15: jetgate writes logs only into files, so nothing would get to \"/usr/bin/logger -t httpd\"\n  4 |     CustomLog \"|/usr/bin/logger -t httpd\" combined\n    |               ^^^^^^^^^^^^^^^^^^^^^^^^^^^\n  Write a file here, such as /var/log/apache2/access.log, and let the program read that file.\n\n1 mistake in 1 file",
        ),
    ];
    for (number, (line, said)) in cases.into_iter().enumerate() {
        let text =
            format!("<VirtualHost *:443>\n    ServerName example.com\n    DocumentRoot /var/www/example\n    {line}\n</VirtualHost>\n");
        let (folder, checked) = folder(&format!("out-{number}"), &[("httpd.conf", &text)]);
        let shown = checked.report(&folder, true);
        assert!(shown.starts_with(&format!("{}/httpd.conf:{said}", folder.display())), "{shown}");
    }
}

/// Everybody who installs Apache with a package has these lines, on Debian and on Red Hat.
#[test]
fn what_every_system_brings_does_not_stop_a_site() {
    let usual = "IndexOptions FancyIndexing VersionSort HTMLTable NameWidth=* Charset=UTF-8\nAddIconByType (TXT,/icons/text.gif) text/*\n\
        AddIcon /icons/back.gif ..\nDefaultIcon /icons/unknown.gif\nReadmeName README.html\nHeaderName HEADER.html\n\
        IndexIgnore .??* *~ *# HEADER* README* RCS CVS *,v *,t\nAddLanguage pt-BR .pt-br\nLanguagePriority en ca\n\
        ForceLanguagePriority Prefer Fallback\nAddCharset us-ascii .ascii .us-ascii\nRemoveType es\nAddHandler type-map var\n\
        ScriptAlias /cgi-bin/ /nowhere/cgi-bin/\nProxyStatus On\n\
        <Location /server-status>\n    SetHandler server-status\n    Require host .example.com\n</Location>\n\
        <Directory /home/*/public_html>\n    AllowOverride None\n    Require method GET POST OPTIONS\n</Directory>\n";
    let site = "<VirtualHost *:80>\n    ServerName example.com\n    DocumentRoot /var/www/example\n    \
        <FilesMatch \"\\.(cgi|shtml|phtml|php)$\">\n        SSLOptions +StdEnvVars\n    </FilesMatch>\n</VirtualHost>\n";
    let (text, notes) = said("usual", &format!("{usual}{site}"));
    assert!(notes.len() > 8 && notes.iter().any(|note| note.contains("icons and columns")), "{notes:?}");
    assert!(text.contains("/server-status {\n        deny all"), "{text}");
    // What does more than usual is still said.
    for (line, wanted) in [
        ("IndexIgnore *~ secret*", "would show what this line hides: secret*"),
        ("AddCharset ISO-8859-1 .html", "does not know \"AddCharset"),
        ("SSLOptions +StdEnvVars +FakeBasicAuth", "cannot translate \"SSLOptions"),
        ("AddHandler cgi-script .cgi", "cannot translate \"AddHandler"),
        ("ScriptAlias /cgi-bin/ /etc/", "cannot translate \"ScriptAlias"),
    ] {
        let (folder, checked) = folder("unusual", &[("httpd.conf", &format!("{line}\n{site}"))]);
        let shown = checked.report(&folder, true);
        assert!(shown.contains(wanted), "{shown}");
    }
}

#[test]
fn redirects_aliases_and_pages_keep_the_order_of_apache() {
    let (lines, notes) = said(
        "paths",
        r#"Listen 80
DirectoryIndex index.html index.php
ErrorDocument 500 "Back in a minute"
Alias /icons/ "/usr/share/apache2/icons/"
Redirect /help https://help.example.com/
<VirtualHost *:80>
    ServerName example.com
    DocumentRoot /var/www/example
    DirectoryIndex start.html
    ErrorDocument 404 /missing.html
    ErrorDocument 403 https://example.com/login
    Redirect permanent /old.html /new.html
    Redirect /shop/ https://shop.example.com/
    Redirect /find https://find.example.com/?from=old
    Redirect 303 /shop/cart https://cart.example.com/
    RedirectPermanent /blog https://blog.example.com
    Redirect gone /2009
    RedirectMatch 404 /\.git
    RedirectMatch 301 ^/post/([0-9]+)$ https://blog.example.com/p/$1
    AliasMatch ^/docs/(.*)\.pdf$ /var/files/pdf/$1.pdf
    Alias /docs /usr/share/docs/
    Alias /docs/old /var/files/old
    Alias /favicon.ico /var/files/icons/favicon.ico
    AliasMatch ^/media/(.*)$ /var/files/media/$1
</VirtualHost>
<VirtualHost *:80>
    ServerName example.org
    DocumentRoot /var/www/org
    Redirect gone /2009
    Redirect / https://example.com
</VirtualHost>
"#,
    );
    let wanted = r#"index index.html index.php
errors 500 "Back in a minute"

http://example.com, http://* {
    index start.html
    errors 404 /missing.html
    errors 403 https://example.com/login
    rewrite ^/old\.html(/.*)?$ /new.html{1} 301
    rewrite ^/shop/(.*)$ https://shop.example.com/{1} 302
    rewrite ^/find(/.*)?$ https://find.example.com/?from=old{1}? 302
    rewrite ^/blog(/.*)?$ https://blog.example.com{1} 301

    if {path} ~ ^/2009(/|$) {
        respond 410
    }

    if {path} ~ /\.git {
        respond 404
    }

    rewrite ^/post/([0-9]+)$ https://blog.example.com/p/{1} 301
    rewrite ^/help(/.*)?$ https://help.example.com/{1} 302
    files /var/www/example

    /docs {
        redirect /docs/{?query}
    }

    /docs/* {
        ~ ^/docs/(.*)\.pdf$ {
            file /var/files/pdf/{1}.pdf
        }

        files /usr/share/docs
    }

    /favicon.ico {
        file /var/files/icons/favicon.ico
    }

    /media/* {
        files /var/files/media
    }
}

http://example.org {
    if {path} ~ ^/2009(/|$) {
        respond 410
    }

    redirect 302 https://example.com{uri}
}
"#;
    assert_eq!(lines, wanted);
    let wanted = [
        "\"Redirect 303 /shop/cart https://cart.example.com/\" never runs: \"Redirect /shop/ https://shop.example.com/\" comes first and \
         takes its addresses",
        "\"Alias /docs/old /var/files/old\" never runs: \"Alias /docs /usr/share/docs/\" comes first and takes its addresses",
        "the pictures in /icons/ are for the lists of Apache, and jetgate draws its own",
        "Apache sends /page to https://example.compage here, because the address has no / at the end. jetgate sends it to \
         https://example.com/page",
    ];
    for (note, wanted) in notes.iter().zip(wanted) {
        assert_eq!(note, wanted);
    }
    assert_eq!(notes.len(), wanted.len());
}

/// A site of port 80 with these lines, and the same names with HTTPS.
fn with_https(names: &str, lines: &str) -> String {
    let secure = "SSLEngine on\nSSLCertificateFile /etc/letsencrypt/live/example.com/fullchain.pem\nSSLCertificateKeyFile \
         /etc/letsencrypt/live/example.com/privkey.pem\nDocumentRoot /var/www/example";
    format!(
        "Listen 80\nListen 443\n<VirtualHost *:80>\n{names}\nServerAdmin webmaster@example.com\nDocumentRoot /var/www/example\n{lines}\n\
         </VirtualHost>\n<VirtualHost *:443>\n{names}\n{secure}\n</VirtualHost>\n"
    )
}

#[test]
fn visitors_need_a_certificate_if_the_whole_site_says_so() {
    let site = |lines: &str| {
        let own = "SSLEngine on\nSSLCertificateFile /etc/ssl/own.pem\nDocumentRoot /var/www/example";
        format!("Listen 443\nSSLVerifyDepth 2\n<VirtualHost *:443>\nServerName example.com\n{own}\n{lines}</VirtualHost>\n")
    };
    let (ca, lost) = ("SSLCACertificateFile /etc/ssl/ca.pem\n", "SSLCARevocationFile /etc/ssl/lost.pem\n");
    for (lines, expected) in [
        (format!("SSLVerifyClient require\n{ca}"), "    client-certificates /etc/ssl/ca.pem\n"),
        // Apache does not look at the lists until another line says so.
        (format!("SSLVerifyClient optional\n{ca}{lost}"), "    client-certificates /etc/ssl/ca.pem optional\n"),
        (
            format!("SSLVerifyClient require\n{ca}{lost}SSLCARevocationCheck chain\n"),
            "    client-certificates /etc/ssl/ca.pem revoked /etc/ssl/lost.pem\n",
        ),
    ] {
        let (new, _) = said("visitors", &site(&lines));
        assert!(new.contains(expected), "{lines}{new}");
    }
    for (lines, problem) in [
        ("SSLVerifyClient require\n".to_owned(), "Put them into one file, and write SSLCACertificateFile with its path"),
        (format!("SSLVerifyClient optional_no_ca\n{ca}"), "with a certificate that it could not check"),
        (format!("SSLVerifyClient require\n{ca}SSLCARevocationCheck chain\n"), "Write SSLCARevocationFile with its path"),
        (format!("SSLVerifyClient require\n{ca}{lost}SSLCARevocationCheck leaf\n"), "Write SSLCARevocationCheck chain"),
        (
            format!("SSLVerifyClient require\n{ca}SSLCARevocationPath /etc/ssl/lost\nSSLCARevocationCheck chain\n"),
            "Put the lists into one file",
        ),
        (format!("<Location /admin>\nSSLVerifyClient require\n{ca}</Location>\n"), "stands in a section"),
    ] {
        let (folder, checked) = folder("visitors-wrong", &[("httpd.conf", &site(&lines))]);
        let said = checked.report(&folder, true);
        assert!(!checked.is_fine() && said.contains(problem), "{lines}{said}");
    }
}

#[test]
fn temporary_redirects_survive_a_matching_https_site() {
    let one = "ServerName example.com";
    for (name, rule) in [
        ("temporary", "Redirect temp / https://example.com/"),
        ("implicit", "Redirect / https://example.com/"),
        ("match", "RedirectMatch ^/(.*)$ https://example.com/$1"),
        ("rewritten", "RewriteEngine On\nRewriteRule ^/?(.*)$ https://%{HTTP_HOST}/$1 [R=302,L]"),
    ] {
        let (lines, notes) = said(name, &with_https(one, rule));
        assert!(lines.contains("http://example.com") && lines.contains("302"), "{name}: {lines} {notes:?}");
    }
}

#[test]
fn a_site_that_only_sends_people_to_https_stays_out() {
    let certbot = "RewriteEngine on\nRewriteCond %{SERVER_NAME} =www.example.com [OR]\nRewriteCond %{SERVER_NAME} =example.com\n\
         RewriteRule ^ https://%{SERVER_NAME}%{REQUEST_URI} [END,NE,R=permanent]";
    let by_hand = "RewriteEngine On\nRewriteCond %{HTTPS} !=on\nRewriteRule ^/?(.*)$ https://%{HTTP_HOST}/$1 [R=301,L]";
    let one = "ServerName example.com";
    let two = "ServerName example.com\nServerAlias www.example.com";
    for (name, names, lines) in [
        ("way-plain", one, "Redirect permanent / https://example.com/"),
        ("way-match", one, "RedirectMatch permanent ^/(.*)$ https://example.com/$1"),
        ("way-certbot", two, certbot),
        ("way-by-hand", two, by_hand),
    ] {
        let (lines, notes) = said(name, &with_https(names, lines));
        let heads = if names == one { "example.com" } else { "example.com, www.example.com" };
        assert_eq!(lines, format!("{heads}, https://* {{\n    files /var/www/example\n}}\n"), "{name}");
        let needless = notes.iter().filter(|note| note.contains("not needed")).collect::<Vec<_>>();
        assert_eq!(needless, ["\"<VirtualHost *:80>\" is not needed: visitors of port 80 are sent to HTTPS without it"], "{name}");
    }
}

#[test]
fn a_site_that_does_more_than_send_people_to_https_stays() {
    let one = "ServerName example.com";
    let more = "Redirect permanent /blog https://blog.example.com\nRedirect permanent / https://example.com/";
    let (lines, notes) = said("way-more", &with_https(one, more));
    assert_eq!(
        lines,
        "http://example.com, http://* {\n    rewrite ^/blog(/.*)?$ https://blog.example.com{1} 301\n    \
         redirect https://example.com{uri}\n}\n\nhttps://example.com, https://* {\n    files /var/www/example\n}\n"
    );
    assert!(!notes.iter().any(|note| note.contains("not needed")), "{notes:?}");
    // Who asks for www still ends at the bare name.
    let two = "ServerName example.com\nServerAlias www.example.com";
    let (lines, notes) = said("way-www", &with_https(two, "Redirect permanent / https://example.com/"));
    assert_eq!(
        lines,
        "http://www.example.com, http://* {\n    redirect https://example.com{uri}\n}\n\n\
         example.com, https://www.example.com, https://* {\n    files /var/www/example\n}\n"
    );
    assert_eq!(notes[0], "\"http://example.com\" is not needed: visitors of port 80 are sent to HTTPS without it");
    // A part that stays on port 80 is not lost: the rule has to be written by hand.
    let part = "RewriteEngine on\nRewriteCond %{REQUEST_URI} !^/api/\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R,L]";
    let (folder, checked) = folder("way-part", &[("httpd.conf", &with_https(one, part))]);
    assert!(checked.is_fine(), "{}", checked.report(&folder, true));
}

#[test]
fn a_site_with_its_own_logs_leaves_those_above_it() {
    let (lines, notes) = said(
        "logs",
        "ServerRoot /etc/httpd\nListen 80\nErrorLog logs/error_log\nLogLevel warn\n\
         LogFormat \"%h %l %u %t \\\"%r\\\" %>s %O \\\"%{Referer}i\\\" \\\"%{User-Agent}i\\\"\" combined\n\
         LogFormat \"%h %l %u %t \\\"%r\\\" %>s %b\" common\nLogFormat \"%{Referer}i -> %U\" referer\n\
         LogFormat \"{ \\\"at\\\": \\\"%{%Y-%m-%d}t %{%T}t\\\", \\\"by\\\": \\\"%{X-Forwarded-For}i\\\", \\\"took\\\": %D, \\\"%%\\\": \\\"%v:%p%q\\\" }\" json\n\
         CustomLog logs/access_log common\n\
         <VirtualHost *:80>\n    ServerName example.com\n    DocumentRoot /var/www/example\n    \
         CustomLog /var/log/httpd/example.log combined\n    CustomLog /var/log/httpd/example.json JSON\n    \
         CustomLog /var/log/httpd/tls.log \"%t %a %{SSL_PROTOCOL}x %{SSL_CIPHER}x \\\"%m %U %H\\\" %{sid}C %{Content-Type}o\"\n</VirtualHost>\n\
         <VirtualHost *:80>\n    ServerName example.org\n    DocumentRoot /var/www/org\n</VirtualHost>\n\
         <VirtualHost *:80>\n    ServerName example.net\n    DocumentRoot /var/www/net\n    LogFormat \"%V %>s\" common\n    \
         CustomLog \"|/usr/bin/rotatelogs -l -n 5 /var/log/httpd/net.%Y-%m-%d.log 86400\" common\n    \
         CustomLog \"|/usr/sbin/cronolog /var/log/httpd/%Y/%m/all.log\" combined\n    TransferLog logs/net_log\n</VirtualHost>\n\
         <VirtualHost *:80>\n    ServerName quiet.example.net\n    DocumentRoot /var/www/net\n    CustomLog /dev/null common\n</VirtualHost>\n",
    );
    assert_eq!(
        lines,
        "log-format common \"{client} - {user} [{time}] \\\"{request}\\\" {status} {sent.body}\"\n\
         log-format json \"\\{ \\\"at\\\": \\\"{time.iso}\\\", \\\"by\\\": \\\"{header.x-forwarded-for}\\\", \\\"took\\\": {seconds}, \
         \\\"%\\\": \\\"{site}:{port}{?query}\\\" }\"\n\
         log-format custom_1 \"[{time}] {client} {tls} {tls.cipher} \\\"{method} {path} {protocol}\\\" {cookie.sid} {answer.content-type}\"\n\
         log-format common_2 \"{host} {status}\"\nlog /etc/httpd/logs/access_log common\n\n\
         http://example.com, http://* {\n    log off\n    log /var/log/httpd/example.log\n    log /var/log/httpd/example.json json\n    \
         log /var/log/httpd/tls.log custom_1\n    files /var/www/example\n}\n\n\
         http://example.org {\n    files /var/www/org\n}\n\n\
         http://example.net {\n    log off\n    log /var/log/httpd/net.log common_2\n    log /var/log/httpd/all.log\n    \
         log /etc/httpd/logs/net_log common\n    files /var/www/net\n}\n\n\
         http://quiet.example.net {\n    log off\n    files /var/www/net\n}\n"
    );
    assert_eq!(
        notes,
        [
            "%{%Y-%m-%d}t becomes {time.iso}, which looks like 2026-12-31T23:59:59+00:00",
            "%D is in seconds here, and Apache writes microseconds",
            "this log goes straight into /var/log/httpd/net.log, without /usr/bin/rotatelogs. A later version of jetgate keeps logs short by itself",
            "this log goes straight into /var/log/httpd/all.log, without /usr/sbin/cronolog. A later version of jetgate keeps logs short by itself",
            "jetgate writes its messages where the system collects them: ErrorLog, LogLevel",
        ]
    );
}

#[test]
fn headers_expiry_types_and_limits_become_our_lines() {
    let (lines, notes) = said(
        "headers",
        "Listen 80\nListen 443\nTimeout 300\nKeepAliveTimeout 5\nExpiresActive On\nExpiresByType text/css \"access plus 1 week\"\n\
         Header set X-Content-Type-Options: \"nosniff\"\nRequestHeader unset Proxy early\n\
         <VirtualHost *:443>\n    ServerName example.com\n    DocumentRoot /var/www/example\n    SSLEngine on\n    \
         SSLCertificateFile /etc/letsencrypt/live/example.com/fullchain.pem\n    \
         SSLCertificateKeyFile /etc/letsencrypt/live/example.com/privkey.pem\n    \
         Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\" env=HTTPS\n    \
         Header set X-Frame-Options SAMEORIGIN\n    Header always set X-Frame-Options SAMEORIGIN\n    \
         Header set Referrer-Policy no-referrer\n    Header onsuccess set Referrer-Policy same-origin\n    \
         Header unset X-Powered-By\n    Header always unset X-Powered-By\n    Header append Vary User-Agent\n    \
         Header set X-Note \"100%% {fine} from %{Host}i\"\n    Header set Connection keep-alive\n    \
         RequestHeader set X-Forwarded-Proto \"https\"\n    RequestHeader set X-Forwarded-Ssl \"%{HTTPS}s\"\n    \
         RequestHeader setifempty X-Real-IP expr=%{REMOTE_ADDR}\n    \
         ExpiresDefault \"access plus 1 month\"\n    ExpiresByType image/* A31536000\n    ExpiresByType image/x-icon \"access plus 1 week\"\n    \
         ExpiresByType image/svg+xml \"now plus 30 days\"\n    ExpiresByType application/x-own \"access plus 1 day 12 hours\"\n    \
         LimitRequestBody 52428800\n    AddType application/x-own .own .OWN2\n    AddDefaultCharset UTF-8\n</VirtualHost>\n\
         <VirtualHost *:80>\n    ServerName example.org\n    DocumentRoot /var/www/org\n    ExpiresActive Off\n    LimitRequestBody 0\n    \
         KeepAliveTimeout 500ms\n    AddDefaultCharset On\n</VirtualHost>\n",
    );
    assert_eq!(
        lines,
        "app-header -Proxy\nheader X-Content-Type-Options nosniff ok\ntimeout body 5m\ntimeout send 5m\ntimeout app-send 5m\n\
         timeout answer 5m\ntimeout idle 5s\n\nexample.com, https://* {\n    app-header X-Forwarded-Ssl on\n    \
         app-header X-Real-IP {client}\n    type application/x-own own own2\n    \
         header Strict-Transport-Security \"max-age=31536000; includeSubDomains\"\n    header X-Frame-Options SAMEORIGIN\n    \
         header Referrer-Policy same-origin ok\n    header -X-Powered-By\n    header +Vary User-Agent ok\n    \
         header X-Note \"100% \\{fine} from {host}\" ok\n    charset utf-8\n    upload 50MB\n    files /var/www/example\n    \
         expires 30d\n\n    *.gif *.jpg *.jpeg *.png *.webp *.avif *.bmp *.tif *.tiff {\n        expires 365d\n    }\n\n    \
         *.css *.ico {\n        expires 7d\n    }\n\n    *.own *.own2 {\n        expires 36h\n    }\n}\n\n\
         http://example.org, http://* {\n    charset iso-8859-1\n    upload unlimited\n    timeout idle 500ms\n    \
         files /var/www/org\n}\n"
    );
    assert_eq!(
        notes,
        [
            "jetgate gets and renews this certificate by itself, so nothing else has to do it any more",
            "jetgate sends Vary as a line of its own, and Apache adds it to the one that is there. It means the same",
            "jetgate takes care of Connection by itself",
            "jetgate takes care of X-Forwarded-Proto by itself",
            "jetgate always sets X-Real-IP, and Apache only if the visitor did not send it",
            "how long browsers keep a type goes by the ending of the file here, so answers of an application are left as they are",
        ]
    );
}

#[test]
fn headers_that_cannot_be_translated_say_what_to_write() {
    let (folder, checked) = folder(
        "headers-wrong",
        &[(
            "httpd.conf",
            "Listen 80\n<VirtualHost *:80>\n    ServerName example.com\n    DocumentRoot /var/www/example\n    \
             Header always edit Set-Cookie ^(.*)$ $1;Secure\n    Header set X-Robots-Tag noindex env=REDIRECT_PRIVATE\n    \
             Header set X-Took \"%D us\"\n    ExpiresActive On\n    ExpiresByType text/html \"modification plus 1 hour\"\n    \
             ExpiresByType application/x-thing A60\n    AddType application/x-httpd-php .php\n</VirtualHost>\n",
        )],
    );
    assert_eq!(
        checked.report(&folder, false).replace(&format!("{}/", folder.display()), "").replace(&*folder.to_string_lossy(), "FOLDER"),
        "httpd.conf:5:5: \"Header always edit Set-Cookie ^(.*)$ $1;Secure\" changes a part of Set-Cookie, and jetgate only sets or removes a whole header\n  \
         5 |     Header always edit Set-Cookie ^(.*)$ $1;Secure\n    |     ^^^^^^\n  \
         Write the whole value with \"set\", or let the application send Set-Cookie the way you want it.\n\n\
         httpd.conf:6:5: jetgate cannot say when \"env=REDIRECT_PRIVATE\" holds, so X-Robots-Tag would always be there\n  \
         6 |     Header set X-Robots-Tag noindex env=REDIRECT_PRIVATE\n    |     ^^^^^^\n  \
         To have it always, write: Header set X-Robots-Tag noindex. If not, take the line out.\n\n\
         httpd.conf:7:5: jetgate has no value for %D, so X-Took would be wrong\n  \
         7 |     Header set X-Took \"%D us\"\n    |     ^^^^^^\n  \
         Write a fixed text, or take the line out. Our own language has {host}, {client}, {tls}, {time} and {header.x-y}.\n\n\
         httpd.conf:9:5: \"ExpiresByType text/html modification plus 1 hour\" counts from the last change of a file, and jetgate only from the visit\n  \
         9 |     ExpiresByType text/html \"modification plus 1 hour\"\n    |     ^^^^^^^^^^^^^\n  \
         Write \"access plus 1 hour\". Browsers ask again after that, and get a short answer if nothing changed.\n\n\
         httpd.conf:10:5: jetgate goes by the ending of a file here, and it does not know one for application/x-thing\n  \
         10 |     ExpiresByType application/x-thing A60\n     |     ^^^^^^^^^^^^^\n  \
         Say which one it is in a line of its own, such as: AddType application/x-thing .thing\n\n\
         httpd.conf:11:5: \"AddType application/x-httpd-php .php\" makes programs of these files, and jetgate hands scripts to PHP-FPM\n  \
         11 |     AddType application/x-httpd-php .php\n     |     ^^^^^^^\n  \
         Install PHP-FPM, and write into <FilesMatch \"\\.php$\">: SetHandler \"proxy:unix:/run/php/php-fpm.sock|fcgi://localhost\"\n\n\
         6 mistakes in 1 file. jetgate does not start like this. If it is running, it goes on as before.\n\
         Change the lines above, then look again with: jetgate check FOLDER\n"
    );
}

/// Apache has no "-g", so what stands behind it is in our language, and a mistake there is answered in it.
#[test]
fn lines_of_the_command_line_beside_a_file_of_apache_are_ours() {
    let path = place("given.conf");
    fs::write(&path, site("")).unwrap();
    let (good, wrong) = (check_with(&path, "workers 2"), check_with(&path, "worker 2"));
    fs::remove_file(&path).unwrap();
    assert!(good.is_fine() && write(&good.lines).starts_with("workers 2\n"), "{}", good.report(&path, false));
    let said = wrong.report(&path, false);
    assert!(said.starts_with("-g:1:1: ") && said.contains("workers 2") && !said.contains("Does Apache"), "{said}");
}

/// A site in /var/www with these lines.
fn site(lines: &str) -> String {
    format!("Listen 80\n<VirtualHost *:80>\nServerName example.com\nDocumentRoot /var/www\n{lines}\n</VirtualHost>\n")
}

/// Files in the same block as an answer would go out before it, also the source of an application.
fn sends_files_first(lines: &[Line]) -> bool {
    let has = |names: &[&str]| lines.iter().any(|line| names.contains(&line.name()));
    has(&["files", "file"]) && has(&["app", "fastcgi", "redirect", "respond"])
        || lines.iter().filter_map(|line| line.block.as_ref()).any(|block| sends_files_first(block))
}

#[test]
fn a_folder_beside_an_answer_is_never_sent() {
    let everybody =
        ["Redirect / https://example.org/", "Redirect gone /", "Alias /shop /var/files/shop\nRedirect permanent / https://example.org/"];
    let some = [
        "Alias /shop /var/files/shop\nRedirect /shop https://example.org/shop",
        "Alias /shop/ /var/files/shop/\nRedirectMatch 403 \\.inc$\n<Directory /var/files/shop>\nRequire ip 10.0.0.0/8\n</Directory>",
    ];
    for lines in everybody.iter().chain(&some) {
        let (folder, checked) = folder("answers", &[("httpd.conf", &site(lines))]);
        assert!(checked.is_fine(), "{}", checked.report(&folder, false));
        assert!(!sends_files_first(&checked.lines), "{}", write(&checked.lines));
        let config = checked.config.unwrap();
        for path in ["/", "/index.php", "/shop/config.inc"].iter().filter(|_| everybody.contains(lines)) {
            let area = config.sites[0].find(path.as_bytes());
            assert!(format!("{:?}", area.answer).starts_with("Respond") && area.settings.tries.is_none(), "{lines}: {path}");
        }
    }
}

/// The rules for visitors that hold for an address, as the server reads them.
fn rules(text: &str, path: &str) -> String {
    at(text, path, |settings| format!("{:?}", settings.access.iter().map(|(allow, net, _)| (allow, net)).collect::<Vec<_>>()))
}

/// What the server gets for an address.
fn at<T>(text: &str, path: &str, look: impl Fn(&config::model::Settings) -> T) -> T {
    let mut sources = Sources::default();
    let file = sources.add("jetgate.conf".as_ref(), text.to_owned());
    let (config, _) = load(&config::tree::parse(&sources, file).ok().unwrap(), std::path::Path::new("")).ok().unwrap();
    look(&config.sites[0].find(path.as_bytes()).settings)
}

const CLOSED: &str = "[(false, None)]";

#[test]
fn the_usual_sections_of_debian_become_blocks() {
    let text = "ServerRoot /etc/apache2\nListen 80\n\
        <Directory />\nOptions FollowSymLinks\nAllowOverride None\nRequire all denied\n</Directory>\n\
        <Directory /var/www/>\nOptions Indexes FollowSymLinks\nAllowOverride None\nRequire all granted\n</Directory>\n\
        <FilesMatch \"^\\.ht\">\nRequire all denied\n</FilesMatch>\n\
        <VirtualHost *:80>\nServerName example.com\nDocumentRoot /var/www/html\nAlias /manual /usr/share/manual\n</VirtualHost>\n";
    let (text, notes) = said("sections", text);
    // Nothing opens the folder of the alias, so Apache closes it.
    let expected = "http://example.com, http://* {\n    files /var/www/html\n    list on\n\n    \
        /manual {\n        redirect /manual/{?query}\n    }\n\n    \
        /manual/* {\n        files /usr/share/manual\n        deny all\n        list off\n\n        \
        ~ /\\.ht[^/]*$ {\n            deny all\n        }\n    }\n\n    \
        ~ /\\.ht[^/]*$ {\n        deny all\n    }\n}\n";
    assert_eq!(text, expected);
    assert_eq!(notes, [""; 0]);
}

#[test]
fn no_file_gets_past_a_rule_because_another_block_won() {
    let closed = "<Files \"*.bak\">\nRequire all denied\n</Files>\n<Files \"a+b.txt\">\nRequire all denied\n</Files>\n";
    let (text, _) = said("escape", &site(&format!("{closed}<Location /docs>\nHeader set X-Part docs\n</Location>")));
    for path in ["/docs/a.bak", "/docs/deep/a.bak", "/a.bak", "/docs/a+b.txt"] {
        assert_eq!(rules(&text, path), CLOSED, "{path} in\n{text}");
    }
    assert_eq!(rules(&text, "/docs/a.html"), "[]");
    // The section for one address is about files too.
    let (text, _) = said("escape-one", &site(&format!("{closed}<Location /old.bak>\nHeader set X-Part old\n</Location>")));
    assert_eq!(rules(&text, "/old.bak"), CLOSED, "{text}");
    // An address has the last word over a folder, also if the folder is deeper.
    let both = "<Directory /var/www/docs>\nRequire all granted\n</Directory>\n<Location />\nRequire all denied\n</Location>";
    let (text, _) = said("escape-order", &site(both));
    assert_eq!(rules(&text, "/docs/a.html"), CLOSED, "{text}");
    // Only what the section names is opened, not the same ending in large letters.
    let open = "<Directory /var/www>\nRequire all denied\n</Directory>\n<Files \"*.txt\">\nRequire all granted\n</Files>";
    let (text, _) = said("escape-case", &site(open));
    assert_ne!(rules(&text, "/a.txt"), CLOSED, "{text}");
    assert_eq!(rules(&text, "/A.TXT"), CLOSED, "{text}");
}

#[test]
fn a_folder_is_only_for_some_addresses() {
    let text = site(
        "<Directory /var/www/office>\nRequire ip 10.1 192.0.2.0/255.255.255.0\n</Directory>\n\
         <Directory /var/www/old>\nOrder deny,allow\nDeny from all\nAllow from 192.0.2.7\n</Directory>\n\
         <Location /shop>\n<RequireAll>\nRequire all granted\nRequire not ip 198.51.100.7\n</RequireAll>\n</Location>",
    );
    let (text, _) = said("addresses", &text);
    let expected = "http://example.com, http://* {\n    files /var/www\n\n    \
        /office {\n        allow 10.1.0.0/16 192.0.2.0/24\n    }\n\n    /office/* {\n        allow 10.1.0.0/16 192.0.2.0/24\n    }\n\n    \
         /old {\n        allow 192.0.2.7\n    }\n\n    /old/* {\n        allow 192.0.2.7\n    }\n\n    \
        /shop {\n        deny 198.51.100.7\n    }\n\n    /shop/* {\n        deny 198.51.100.7\n    }\n}\n";
    assert_eq!(text, expected);
}

#[test]
fn a_rule_that_goes_by_a_variable_is_an_if() {
    let lines = "BrowserMatch BadBot bad\nSetEnvIf X-Key ^open$ good\n\
                 <Location /club>\nRequire ip 10.0.0.0/8\nRequire env good\n</Location>\n\
                 <Location /shop>\n<RequireAll>\nRequire ip 10.0.0.0/8\nRequire not env bad\n</RequireAll>\n</Location>\n\
                 <Location /old>\nOrder deny,allow\nDeny from 10.0.0.0/8\nAllow from 10.0.0.5\n</Location>\n\
                 <Location /bots>\nOrder Allow,Deny\nAllow from all\nDeny from env=bad\n</Location>\n\
                 <Location /team>\nOrder deny,allow\nDeny from all\nAllow from 10.0.0.0/8 env=good\n</Location>";
    let (text, notes) = said("apache-rules-env", &site(lines));
    assert!(notes.is_empty(), "{notes:?}");
    let two = |first: &str, second: &str| {
        format!("        if {first} {{\n            if {second} {{\n                respond 403\n            }}\n        }}\n")
    };
    for (path, inside) in [
        ("/club", two("not {listed}", "not {good}")),
        ("/shop", "        allow 10.0.0.0/8\n\n        if {bad} {\n            respond 403\n        }\n".to_owned()),
        ("/old", two("not {listed-2}", "{listed}")),
        ("/bots", "        if {bad} {\n            respond 403\n        }\n".to_owned()),
        ("/team", two("not {listed}", "not {good}")),
    ] {
        for path in [path.to_owned(), format!("{path}/*")] {
            let block = format!("    {path} {{\n{inside}    }}\n");
            assert!(text.contains(&block), "{block}\n{text}");
        }
    }
    for (name, net) in [("listed", "10.0.0.0/8"), ("listed-2", "10.0.0.5")] {
        let map = format!("map {{{name}}} from {{client}} by address {{\n    {net} 1\n}}\n");
        assert!(text.contains(&map), "{map}\n{text}");
    }
}

/// Outside of sections Apache has not decoded and tidied the address yet. Only a pattern about that goes by the address as it was
/// typed: for the usual ones the tidy address keeps out more.
#[test]
fn a_pattern_about_the_typing_goes_by_the_address_as_it_was_typed() {
    let door = "Order allow,deny\nAllow from all\nDeny from env=bad\n</Location>";
    let lines = format!("SetEnvIfNoCase Request_URI %2E bad\nSetEnvIf Request_URI ^/private bad\n<Location /x>\n{door}");
    let (text, notes) = said("apache-typed", &site(&lines));
    assert!(notes.is_empty(), "{notes:?}");
    for part in [
        "map {typed} from {uri} {\n    ~ ^/*(/[^?]*) {1}\n}\n",
        "map {bad-2} from {typed} {\n    ~* %2E 1\n}\n",
        "map {bad} from {asked} {\n    ~ ^/private 1\n    else {bad-2}\n}\n",
        "    set {asked} {path}\n",
    ] {
        assert!(text.contains(part), "{part}\n{text}");
    }
    // In a section Apache looks at the tidy one, and this pattern can fit that as well.
    let (text, _) = said("apache-typed-inside", &site(&format!("<Location /x>\nSetEnvIf Request_URI [\\w.-]+ bad\n{door}")));
    assert!(text.contains("map {bad} from {asked} {\n    ~ [\\w.-]+ 1\n}\n") && !text.contains("{typed}"), "{text}");
}

#[test]
fn rules_that_would_leave_a_folder_open_are_refused() {
    let cases = [
        (
            "<Location /x>\nSetEnvIf Request_URI %2e bad\nOrder allow,deny\nAllow from all\nDeny from env=bad\n</Location>",
            ":6:1: \"SetEnvIf Request_URI %2e bad\" goes by how an address was typed, and in a section the address is already decoded and tidied, so this line never fits and keeps out nobody\n  \
             6 | SetEnvIf Request_URI %2e bad\n    | ^^^^^^^^\n  \
             Write it outside of all sections, where the address counts as it was typed: SetEnvIf Request_URI %2e bad\n",
        ),
        (
            "SetEnv bad 1\n<Location /x>\n<RequireAll>\nRequire all granted\nRequire not env bad\n</RequireAll>\n</Location>",
            ":9:1: \"Require not env bad\" should keep somebody out, but Apache fills in SetEnv only after it has decided who gets in, so it keeps out nobody\n  \
             9 | Require not env bad\n    | ^^^^^^^\n  \
             Write the line that sets it, such as: SetEnvIf User-Agent BadBot bad\n",
        ),
        (
            "<Location /x>\n<RequireAll>\nRequire all granted\n<RequireNone>\nRequire env bad\n</RequireNone>\n</RequireAll>\n</Location>",
            ":9:1: \"Require env bad\" should keep somebody out, but no line sets bad, so it keeps out nobody\n  \
             9 | Require env bad\n    | ^^^^^^^\n  \
             Write the line that sets it, such as: SetEnvIf User-Agent BadBot bad\n",
        ),
        (
            "SetEnv bad 1\n<Location /x>\nOrder allow,deny\nAllow from all\nDeny from env=bad\n</Location>",
            ":9:1: \"Deny from env=bad\" should keep somebody out, but Apache fills in SetEnv only after it has decided who gets in, so it keeps out nobody\n  \
             9 | Deny from env=bad\n    | ^^^^\n  \
             Write the line that sets it, such as: SetEnvIf User-Agent BadBot bad\n",
        ),
        (
            "<Location /x>\nOrder allow,deny\nAllow from env=!bad\n</Location>",
            ":7:1: \"Allow from env=!bad\" should keep somebody out, but no line sets bad, so it keeps out nobody\n  \
             7 | Allow from env=!bad\n    | ^^^^^\n  \
             Write the line that sets it, such as: SetEnvIf User-Agent BadBot bad\n",
        ),
        (
            "<Location /x>\nRequire env GEOIP_CITY\n</Location>",
            ":6:1: \"Require env GEOIP_CITY\" goes by a variable that a module of Apache fills in, and jetgate has no value for it\n  \
             6 | Require env GEOIP_CITY\n    | ^^^^^^^\n  \
             Write who may come in with \"Require ip\"\n",
        ),
        (
            "<Location /x>\nRequire env !bad\n</Location>",
            ":6:1: \"Require env !bad\" does not name a variable\n  \
             6 | Require env !bad\n    | ^^^^^^^\n  \
             Write it like: Require env good_bot, or in <RequireAll>: Require not env bad_bot\n",
        ),
        (
            "BrowserMatch Bad bad\n<Directory /var/www>\n<RequireAll>\nRequire all granted\nRequire not env bad\n</RequireAll>\n</Directory>\n<Directory /var/www/open>\nRequire all granted\n</Directory>",
            ":12:2: <Directory /var/www/open> lets in whom the rules around it keep out by a variable, and a block inside cannot do that\n  \
             12 | <Directory /var/www/open>\n     |  ^^^^^^^^^\n  \
             Take the rule out of this section, and let the variable go by the address, such as: SetEnvIf Request_URI ^/public/ !bad_bot\n",
        ),
        (
            "<Directory /var/www/team>\nRequire valid-user\n</Directory>",
            ":6:1: somebody has to log in here, but no line AuthType says how, and then Apache lets in nobody\n  \
             6 | Require valid-user\n    | ^^^^^^^\n  \
             Write beside it: AuthType Basic, AuthName \"Staff\" and AuthUserFile /etc/apache2/users\n",
        ),
        (
            "<Location /status>\nRequire host example.org\n</Location>",
            ":6:1: \"Require host example.org\" goes by a name, and jetgate only goes by addresses\n  \
             6 | Require host example.org\n    | ^^^^^^^\n  Write the addresses, such as Require ip 192.0.2.7\n",
        ),
        (
            "<DirectoryMatch \"/private$\">\nRequire all denied\n</DirectoryMatch>",
            ":5:2: this version cannot tell which addresses <DirectoryMatch /private$> is about, and its rules would be missing\n  \
             5 | <DirectoryMatch \"/private$\">\n    |  ^^^^^^^^^^^^^^\n  \
             Write one section for each folder, or <LocationMatch> with a pattern for the address\n",
        ),
    ];
    for (number, (lines, expected)) in cases.into_iter().enumerate() {
        let (folder, checked) = folder(&format!("refused-{number}"), &[("httpd.conf", &site(lines))]);
        let report = checked.report(&folder, true);
        let start = format!("{}/httpd.conf{expected}\n1 mistake in 1 file.", folder.display());
        assert!(report.starts_with(&start), "{report}");
    }
}

/// Apache asks for two things: a line that fills in the parts of a page, and one that allows it in that folder.
#[test]
fn pages_with_parts_stay_what_they_are() {
    let (written, notes) = said(
        "parts",
        "Listen 80\n\
         AddType text/html .shtml\n\
         AddOutputFilter INCLUDES .shtml\n\
         <VirtualHost *:80>\n\
         ServerName example.com\n\
         DocumentRoot /var/www\n\
         DirectoryIndex index.shtml index.html\n\
         <Directory /var/www>\n\
         Options +Includes\n\
         </Directory>\n\
         <Directory /var/www/upload>\n\
         Options -Includes\n\
         </Directory>\n\
         ProxyPass /app/ http://127.0.0.1:3000/\n\
         <Location /app/>\n\
         SetOutputFilter INCLUDES\n\
         Options +IncludesNoExec\n\
         </Location>\n\
         </VirtualHost>\n\
         <VirtualHost *:80>\n\
         ServerName old.example.com\n\
         DocumentRoot /var/old\n\
         <Directory /var/old/pages>\n\
         Options Includes\n\
         AddHandler server-parsed .html .htm\n\
         XBitHack off\n\
         </Directory>\n\
         </VirtualHost>\n\
         ",
    );
    assert_eq!(
        written,
        "type text/html shtml\n\nhttp://example.com, http://* {\n    index index.shtml index.html\n    files /var/www\n\n    \
         /app/* {\n        app http://127.0.0.1:3000/\n        app-header Host 127.0.0.1:3000\n        includes responses on\n    }\n\n    \
         /app {\n        includes responses on\n    }\n\n    \
         /upload/* {\n        includes off\n    }\n\n    \
         ~* (?:\\.shtml|/)$ {\n        includes on\n    }\n}\n\n\
         http://old.example.com {\n    files /var/old\n\n    \
         /pages/* {\n        links off from /var/old/pages\n\n        ~* (?:\\.(?:html|htm)|/)$ {\n            includes on\n        }\n\n        \
         ~* \\.shtml$ {\n            includes on\n        }\n    }\n}\n"
    );
    assert_eq!(notes, [""; 0]);
}

/// The lines for WebDAV. Whoever has no line that keeps people out hears about it.
#[test]
fn folders_that_can_be_written_open_as_drives() {
    let file = |lines: &str| {
        format!(
            "Listen 80\nDavLockDB /var/lock/DavLock\n<VirtualHost *:80>\nServerName example.com\nDocumentRoot /var/www\n\
             <Directory /var/www/files>\nDav On\nDavMinTimeout 600\n{lines}\n</Directory>\n</VirtualHost>\n"
        )
    };
    let (written, notes) = said("drive", &file("Require ip 10.0.0.0/8"));
    assert!(written.contains("    /files/* {\n        allow 10.0.0.0/8\n        webdav on\n"), "{written}");
    assert_eq!(notes, ["jetgate does this by itself or has no use for it: DavLockDB, DavMinTimeout"]);
}

/// Texts get smaller without a line for it, so only what differs from that becomes one.
#[test]
fn compression_becomes_a_line_only_where_it_differs() {
    let (written, notes) = said(
        "smaller",
        "Listen 80\n\
         AddType model/stl .stl\n\
         AddOutputFilterByType DEFLATE text/html application/json model/obj\n\
         DeflateCompressionLevel 9\n\
         BrotliCompressionQuality 5\n\
         AddOutputFilter INCLUDES .shtml\n\
         <VirtualHost *:80>\n\
         ServerName example.com\n\
         DocumentRoot /var/www\n\
         AddOutputFilter deflate html .stl\n\
         <Location /raw>\n\
         SetOutputFilter NONE\n\
         </Location>\n\
         <Location /raw/data>\n\
         SetOutputFilter BROTLI_COMPRESS;DEFLATE\n\
         </Location>\n\
         <Files *.obj>\n\
         SetOutputFilter NONE\n\
         </Files>\n\
         </VirtualHost>\n\
         <VirtualHost *:80>\n\
         ServerName example.org\n\
         SetOutputFilter DEFLATE\n\
         </VirtualHost>\n\
         ",
    );
    assert_eq!(
        written,
        "type model/stl stl\n\
         compress types model/obj\n\
         \n\
         http://example.com, http://* {\n    \
         compress types model/obj model/stl\n    \
         files /var/www\n\
         \n    \
         /raw {\n        \
         compress off\n    \
         }\n\
         \n    \
         /raw/* {\n        \
         compress off\n\
         \n        \
         /raw/data {\n            \
         compress types model/obj model/stl\n        \
         }\n\
         \n        \
         /raw/data/* {\n            \
         compress types model/obj model/stl\n        \
         }\n    \
         }\n\
         \n    \
         *.obj {\n        \
         compress off\n    \
         }\n\
         }\n\
         \n\
         http://example.org {}\n\
         "
    );
    assert_eq!(
        notes,
        [
            "\"AddOutputFilter INCLUDES .shtml\" does nothing, because no line allows it with \"Options Includes\"",
            "\"SetOutputFilter BROTLI_COMPRESS;DEFLATE\" is about all answers. Pictures, films and archives stay as they are here: they do not get smaller",
            "\"SetOutputFilter DEFLATE\" is about all answers. Pictures, films and archives stay as they are here: they do not get smaller",
            "jetgate makes texts smaller without a line for it, for each browser in the best way it knows",
            "jetgate does this by itself or has no use for it: BrotliCompressionQuality, DeflateCompressionLevel"
        ]
    );
}

#[test]
fn filters_that_do_something_else_say_what_to_write() {
    let (folder, checked) = folder(
        "smaller-wrong",
        &[(
            "httpd.conf",
            "Listen 80\n\
         <VirtualHost *:80>\n\
         ServerName example.com\n\
         DocumentRoot /var/www\n\
         AddOutputFilterByType SUBSTITUTE;DEFLATE text/html\n\
         AddOutputFilter DEFLATE .xyzzy\n\
         AddOutputFilterByType DEFLATE\n\
         SetOutputFilter RATE_LIMIT\n\
         AddOutputFilterByType INCLUDES text/html\n\
         SetOutputFilter proxy-html\n\
         <Location />\n\
         Options +Includes\n\
         </Location>\n\
         </VirtualHost>\n\
         ",
        )],
    );
    let report = checked.report(&folder, false).replace(&format!("{}/", folder.display()), "");
    assert_eq!(
        report.replace(&*folder.to_string_lossy(), "FOLDER"),
        "httpd.conf:5:1: \"AddOutputFilterByType SUBSTITUTE;DEFLATE text/html\" sends answers through \"SUBSTITUTE\", which jetgate does not have\n  \
         5 | AddOutputFilterByType SUBSTITUTE;DEFLATE text/html\n    \
         | ^^^^^^^^^^^^^^^^^^^^^\n  \
         Write it into the site in our own language: replace \"old\" \"new\"\n\
         \n\
         httpd.conf:6:25: nobody says which type the files with the ending .xyzzy have, and jetgate goes by types\n  \
         6 | AddOutputFilter DEFLATE .xyzzy\n    \
         |                         ^^^^^^\n  \
         Write their type above this line, like: AddType text/plain .xyzzy\n\
         \n\
         httpd.conf:7:1: \"AddOutputFilterByType DEFLATE\" is not whole\n  \
         7 | AddOutputFilterByType DEFLATE\n    \
         | ^^^^^^^^^^^^^^^^^^^^^\n  \
         Write it like: AddOutputFilterByType DEFLATE text/html\n\
         \n\
         httpd.conf:8:1: \"SetOutputFilter RATE_LIMIT\" sends answers through \"RATE_LIMIT\", which jetgate does not have\n  \
         8 | SetOutputFilter RATE_LIMIT\n    \
         | ^^^^^^^^^^^^^^^\n  \
         Write it into the site in our own language: speed 400KB\n\
         \n\
         httpd.conf:9:1: \"AddOutputFilterByType INCLUDES text/html\" sends answers through \"INCLUDES\", which jetgate does not have\n  \
         9 | AddOutputFilterByType INCLUDES text/html\n    \
         | ^^^^^^^^^^^^^^^^^^^^^\n  \
         Write it into the site in our own language: includes responses on\n\
         \n\
         httpd.conf:10:1: \"SetOutputFilter proxy-html\" sends answers through \"proxy-html\", which jetgate does not have\n  \
         10 | SetOutputFilter proxy-html\n     \
         | ^^^^^^^^^^^^^^^\n  \
         Take the line out if you can do without it.\n\
         \n\
         6 mistakes in 1 file. jetgate does not start like this. If it is running, it goes on as before.\n\
         Change the lines above, then look again with: jetgate check FOLDER\n\
         "
    );
}

/// A map says what a variable is, and the last line that fits counts.
#[test]
fn a_log_goes_by_what_other_lines_say_about_a_request() {
    let (lines, notes) = said(
        "marks-logs",
        "Listen 80\n\
         SetEnvIf Request_URI \"^/health$\" dontlog\n\
         CustomLog /var/log/httpd/access.log common env=!dontlog\n\
         CustomLog /var/log/httpd/shop.log combined env=shop\n\
         <VirtualHost *:80>\n\
         ServerName example.com\n\
         DocumentRoot /var/www\n\
         SetEnvIfNoCase User-Agent \"uptime check\" DontLog=yes\n\
         SetEnvIf User-Agent ^curl/ dontlog\n\
         SetEnvIf Remote_Addr ^10\\. !dontlog\n\
         SetEnvIf X-Forwarded-For . forwarded\n\
         CustomLog /var/log/httpd/direct.log combined env=!forwarded\n\
         CustomLog /var/log/httpd/proxy.log \"%{X-Forwarded-For}i %U\" env=forwarded\n\
         CustomLog /var/log/httpd/people.log combined env=!dontlog\n\
         CustomLog /var/log/httpd/debug.log combined env=debug\n\
         CustomLog /var/log/httpd/all.log combined env=!debug\n\
         CustomLog /var/log/httpd/plain.log combined env=!HTTPS\n\
         </VirtualHost>\n\
         <VirtualHost *:80>\n\
         ServerName example.org\n\
         DocumentRoot /var/www\n\
         SetEnv dontlog\n\
         </VirtualHost>\n\
         <VirtualHost *:80>\n\
         ServerName example.net\n\
         DocumentRoot /var/www\n\
         <Location /server-status>\n\
         SetEnv dontlog 1\n\
         </Location>\n\
         <Location /ping/>\n\
         SetEnv dontlog 1\n\
         </Location>\n\
         <LocationMatch \"^/img/\">\n\
         SetEnvIf Request_Method GET dontlog\n\
         </LocationMatch>\n\
         </VirtualHost>\n\
         <VirtualHost *:80>\n\
         ServerName example.info\n\
         DocumentRoot /var/www\n\
         SetEnvIf Remote_Addr ^127\\. path=local\n\
         SetEnvIf path ^local$ quiet\n\
         CustomLog /var/log/httpd/info.log combined env=!quiet\n\
         </VirtualHost>\n\
         <VirtualHost *:80>\n\
         ServerName example.biz\n\
         DocumentRoot /var/www\n\
         SetEnv SHOP\n\
         </VirtualHost>\n\
         ",
    );
    assert_eq!(
        lines,
        "map {dontlog} from {asked} {\n    \
         ~ ^/health$ 1\n\
         }\n\
         \n\
         map {not-dontlog} from {dontlog} {\n    \
         \"\" 1\n\
         }\n\
         \n\
         map {forwarded} from {header.x-forwarded-for} {\n    \
         ~ . 1\n\
         }\n\
         \n\
         map {not-forwarded} from {forwarded} {\n    \
         \"\" 1\n\
         }\n\
         \n\
         map {dontlog-2} from {header.user-agent} {\n    \
         ~ ^curl/ 1\n    \
         ~* \"uptime check\" 1\n    \
         else {dontlog}\n\
         }\n\
         \n\
         map {dontlog-3} from {client} {\n    \
         ~ ^10\\. \"\"\n    \
         else {dontlog-2}\n\
         }\n\
         \n\
         map {not-dontlog-3} from {dontlog-3} {\n    \
         \"\" 1\n\
         }\n\
         \n\
         map {not-https} from {https} {\n    \
         \"\" 1\n\
         }\n\
         \n\
         map {dontlog-4} from {method} {\n    \
         ~ GET 1\n    \
         else {dontlog}\n\
         }\n\
         \n\
         map {dontlog-5} from {asked} {\n    \
         ~ ^/img/ {dontlog-4}\n    \
         else {dontlog}\n\
         }\n\
         \n\
         map {dontlog-6} from {asked} {\n    \
         ~ ^/ping/ 1\n    \
         ~ ^/server-status(/|$) 1\n    \
         else {dontlog-5}\n\
         }\n\
         \n\
         map {not-dontlog-6} from {dontlog-6} {\n    \
         \"\" 1\n\
         }\n\
         \n\
         map {env-path} from {client} {\n    \
         ~ ^127\\. local\n\
         }\n\
         \n\
         map {env-path-2} from {header.path} {\n    \
         \"\" {env-path}\n    else {header.path}\n}\n\n\
         map {quiet} from {env-path-2} {\n    \
         ~ ^local$ 1\n\
         }\n\
         \n\
         map {not-quiet} from {quiet} {\n    \
         \"\" 1\n\
         }\n\
         \n\
         log-format common \"{client} - {user} [{time}] \\\"{request}\\\" {status} {sent.body}\"\n\
         log-format custom_1 \"{header.x-forwarded-for} {path}\"\n\
         log /var/log/httpd/access.log common if {not-dontlog}\n\
         \n\
         http://example.com, http://* {\n    \
         set {asked} {path}\n    \
         log off\n    \
         log /var/log/httpd/direct.log if {not-forwarded}\n    \
         log /var/log/httpd/proxy.log custom_1 if {forwarded}\n    \
         log /var/log/httpd/people.log if {not-dontlog-3}\n    \
         log /var/log/httpd/all.log\n    \
         log /var/log/httpd/plain.log if {not-https}\n    \
         files /var/www\n\
         }\n\
         \n\
         http://example.org {\n    \
         set {asked} {path}\n    \
         log off\n    \
         files /var/www\n\
         }\n\
         \n\
         http://example.net {\n    \
         set {asked} {path}\n    \
         log off\n    \
         log /var/log/httpd/access.log common if {not-dontlog-6}\n    \
         files /var/www\n\
         }\n\
         \n\
         http://example.info {\n    \
         set {asked} {path}\n    \
         log off\n    \
         log /var/log/httpd/info.log if {not-quiet}\n    \
         files /var/www\n\
         }\n\
         \n\
         http://example.biz {\n    \
         set {asked} {path}\n    \
         log off\n    \
         log /var/log/httpd/access.log common if {not-dontlog}\n    \
         log /var/log/httpd/shop.log\n    \
         files /var/www\n\
         }\n\
         "
    );
    assert_eq!(
        notes,
        [
            "no line sets debug for example.com, so nothing gets into this log, and it stays out",
            "every request for example.org has dontlog, so none of them gets into this log",
        ]
    );
}

/// Debian and Red Hat have such lines in every configuration.
#[test]
fn variables_for_old_browsers_are_one_note() {
    let (lines, notes) = said(
        "marks-browsers",
        "Listen 80\n\
         <IfModule mod_setenvif.c>\n\
         BrowserMatch \"Mozilla/2\" nokeepalive\n\
         BrowserMatch \"MSIE 4\\.0b2;\" nokeepalive downgrade-1.0 force-response-1.0\n\
         BrowserMatch \"RealPlayer 4\\.0\" force-response-1.0\n\
         BrowserMatch \"Microsoft Data Access Internet Publishing Provider\" redirect-carefully\n\
         BrowserMatch \" Konqueror/4\" redirect-carefully\n\
         BrowserMatchNoCase \\bMSIE !no-gzip !gzip-only-text/html\n\
         </IfModule>\n\
         <VirtualHost *:80>\n\
         ServerName example.com\n\
         DocumentRoot /var/www\n\
         SetEnvIf User-Agent \".*MSIE.*\" nokeepalive ssl-unclean-shutdown downgrade-1.0 force-response-1.0\n\
         UnsetEnv LD_LIBRARY_PATH\n\
         </VirtualHost>\n\
         ",
    );
    assert_eq!(
        lines,
        "http://example.com, http://* {\n    \
         files /var/www\n\
         }\n\
         "
    );
    assert_eq!(
        notes,
        [
            "jetgate does this by itself or has no use for it: UnsetEnv",
            "only browsers from before 2010 need this: !gzip-only-text/html, !no-gzip, downgrade-1.0, force-response-1.0, nokeepalive, redirect-carefully, ssl-unclean-shutdown",
        ]
    );
}

/// `no-gzip` counts more than every filter.
#[test]
fn what_shall_not_get_smaller_stays_as_it_is() {
    let (lines, notes) = said(
        "marks-smaller",
        "Listen 80\n\
         <VirtualHost *:80>\n\
         ServerName example.com\n\
         DocumentRoot /var/www\n\
         <Location />\n\
         SetOutputFilter DEFLATE\n\
         SetEnvIfNoCase Request_URI \\.(?:gif|jpe?g|png)$ no-gzip dont-vary\n\
         </Location>\n\
         <Location /events>\n\
         SetEnv no-gzip 1\n\
         </Location>\n\
         </VirtualHost>\n\
         <VirtualHost *:80>\n\
         ServerName example.org\n\
         DocumentRoot /var/www\n\
         SetEnv no-gzip\n\
         AddOutputFilterByType DEFLATE text/html\n\
         <Location /texts>\n\
         UnsetEnv no-gzip\n\
         </Location>\n\
         </VirtualHost>\n\
         ",
    );
    assert_eq!(
        lines,
        "http://example.com, http://* {\n    \
         files /var/www\n\
         \n    \
         /events {\n        \
         compress off\n    \
         }\n\
         \n    \
         /events/* {\n        \
         compress off\n    \
         }\n\
         }\n\
         \n\
         http://example.org {\n    \
         compress off\n    \
         files /var/www\n\
         \n    \
         /texts {\n        \
         compress on\n    \
         }\n\
         \n    \
         /texts/* {\n        \
         compress on\n    \
         }\n\
         }\n\
         "
    );
    assert_eq!(
        notes,
        [
            "\"SetOutputFilter DEFLATE\" is about all answers. Pictures, films and archives stay as they are here: they do not get smaller",
            "\"SetEnvIfNoCase Request_URI \\.(?:gif|jpe?g|png)$ no-gzip dont-vary\" is not needed, because jetgate leaves these files as they are",
            "jetgate makes texts smaller without a line for it, for each browser in the best way it knows",
        ]
    );
}

/// Whoever cannot be followed is a mistake, and so is a rule that would keep out nobody.
#[test]
fn variables_that_cannot_be_followed_say_what_to_write() {
    let (folder, checked) = folder(
        "marks-wrong",
        &[(
            "httpd.conf",
            "Listen 80\n\
             <VirtualHost *:80>\n\
             ServerName example.com\n\
             DocumentRoot /var/www\n\
             SetEnv APP_ENV production\n\
             PassEnv HOME LANG\n\
             SetEnvIf Authorization \"(.*)\" HTTP_AUTHORIZATION=$1\n\
             SetEnvIf X-Forwarded-Proto https HTTPS=on\n\
             Header set X-Tls yes env=HTTPS\n\
             SetEnvIf Request_URI\n\
             SetEnvIf Request_URI \\.(js|png)$ no-gzip\n\
             SetEnvIf Referer example no-gzip\n\
             SetEnvIf Remote_Host example\\.net$ friend\n\
             CustomLog /var/log/httpd/a.log combined env=friend\n\
             SetEnvIf ^X-Bot.* 1 bot\n\
             CustomLog /var/log/httpd/b.log combined env=!bot\n\
             SetEnvIf X-Way (.*) way=$1\n\
             SetEnvIf way ^/out out\n\
             CustomLog /var/log/httpd/c.log combined env=out\n\
             CustomLog /var/log/httpd/d.log combined env=SSL_CLIENT_VERIFY\n\
             <Directory /var/www/health>\n\
             SetEnv dontlog\n\
             </Directory>\n\
             CustomLog /var/log/httpd/e.log combined env=!dontlog\n\
             BrowserMatchNoCase badbot bad\n\
             Header set X-Robots-Tag noindex env=bad\n\
             <Location /shop>\n\
             Order allow,deny\n\
             Allow from all\n\
             Deny from env=gone\n\
             </Location>\n\
             <Location /cart>\n\
             <RequireAll>\n\
             Require all granted\n\
             Require not env gone\n\
             </RequireAll>\n\
             </Location>\n\
             <Location /raw>\n\
             SetEnv no-gzip 1\n\
             </Location>\n\
             <Location /raw/data>\n\
             AddOutputFilterByType DEFLATE model/obj\n\
             </Location>\n\
             Header set X-Id \"%{UNIQUE_ID}e\"\n\
             </VirtualHost>\n\
             ",
        )],
    );
    let report = checked.report(&folder, true).replace(&format!("{}/", folder.display()), "");
    assert_eq!(
        report.replace(&*folder.to_string_lossy(), "FOLDER"),
        "httpd.conf:5:8: APP_ENV is for PHP or an application, and this version cannot hand it on yet\n  \
         5 | SetEnv APP_ENV production\n    \
         |        ^^^^^^^\n  \
         If nothing needs it, write \"# jetgate: skip\" above this line. Otherwise write the site in our own language for now, with: php /run/php/php-fpm.sock { param APP_ENV \"...\" }\n\
         \n\
         httpd.conf:6:9: HOME is for PHP or an application, and this version cannot hand it on yet\n  \
         6 | PassEnv HOME LANG\n    \
         |         ^^^^\n  \
         If nothing needs it, write \"# jetgate: skip\" above this line. Otherwise write the site in our own language for now, with: php /run/php/php-fpm.sock { param HOME \"...\" }\n\
         \n\
         httpd.conf:6:14: LANG is for PHP or an application, and this version cannot hand it on yet\n  \
         6 | PassEnv HOME LANG\n    \
         |              ^^^^\n  \
         If nothing needs it, write \"# jetgate: skip\" above this line. Otherwise write the site in our own language for now, with: php /run/php/php-fpm.sock { param LANG \"...\" }\n\
         \n\
         httpd.conf:8:34: HTTPS is for PHP or an application, and this version cannot hand it on yet\n  \
         8 | SetEnvIf X-Forwarded-Proto https HTTPS=on\n    \
         |                                  ^^^^^^^^\n  \
         If nothing needs it, write \"# jetgate: skip\" above this line. Otherwise write the site in our own language for now, with: php /run/php/php-fpm.sock { param HTTPS \"...\" }\n\
         \n\
         httpd.conf:10:1: \"SetEnvIf Request_URI\" is not whole\n  \
         10 | SetEnvIf Request_URI\n     \
         | ^^^^^^^^\n  \
         Write it like: SetEnvIf Request_URI ^/health dontlog\n\
         \n\
         httpd.conf:11:1: \"SetEnvIf Request_URI \\.(js|png)$ no-gzip\" is also about files that jetgate makes smaller, and this version cannot leave them out yet\n  \
         11 | SetEnvIf Request_URI \\.(js|png)$ no-gzip\n     \
         | ^^^^^^^^\n  \
         Write it into the site in our own language: ~ \\.(js|png)$ { compress off }\n\
         \n\
         httpd.conf:12:1: \"SetEnvIf Referer example no-gzip\" keeps some answers from getting smaller, and this version cannot pick them out\n  \
         12 | SetEnvIf Referer example no-gzip\n     \
         | ^^^^^^^^\n  \
         Take no-gzip out if they may get smaller. If not, write it for all answers: SetEnv no-gzip 1\n\
         \n\
         httpd.conf:13:1: \"SetEnvIf Remote_Host example\\.net$ friend\" goes by a name, and jetgate only goes by addresses\n  \
         13 | SetEnvIf Remote_Host example\\.net$ friend\n     \
         | ^^^^^^^^\n  \
         Write the address, such as: SetEnvIf Remote_Addr ^192\\.0\\.2\\.7$ dontlog\n\
         \n\
         httpd.conf:15:1: \"SetEnvIf ^X-Bot.* 1 bot\" looks at every header that fits \"^X-Bot.*\", and jetgate looks at one\n  \
         15 | SetEnvIf ^X-Bot.* 1 bot\n     \
         | ^^^^^^^^\n  \
         Write one line for each header, with its whole name.\n\
         \n\
         httpd.conf:20:41: \"env=SSL_CLIENT_VERIFY\" picks the requests for this log, and this version cannot do that yet, so all of them would be in it\n  \
         20 | CustomLog /var/log/httpd/d.log combined env=SSL_CLIENT_VERIFY\n     \
         |                                         ^^^^^^^^^^^^^^^^^^^^^\n  \
         Take out env=SSL_CLIENT_VERIFY if the log may have every request.\n\
         \n\
         httpd.conf:22:1: \"SetEnv dontlog\" decides what gets into a log, and this version cannot follow it here\n  \
         22 | SetEnv dontlog\n     \
         | ^^^^^^\n  \
         Write it outside of all sections, by the address: SetEnvIf Request_URI ^/health dontlog\n\
         \n\
         httpd.conf:30:1: \"Deny from env=gone\" should keep somebody out, but no line sets gone, so it keeps out nobody\n  \
         30 | Deny from env=gone\n     \
         | ^^^^\n  \
         Write the line that sets it, such as: SetEnvIf User-Agent BadBot gone\n\
         \n\
         httpd.conf:35:1: \"Require not env gone\" should keep somebody out, but no line sets gone, so it keeps out nobody\n  \
         35 | Require not env gone\n     \
         | ^^^^^^^\n  \
         Write the line that sets it, such as: SetEnvIf User-Agent BadBot gone\n\
         \n\
         httpd.conf:42:1: \"AddOutputFilterByType DEFLATE model/obj\" and \"SetEnv no-gzip\" stand in different sections, and this version cannot tell which of them counts\n  \
         42 | AddOutputFilterByType DEFLATE model/obj\n     \
         | ^^^^^^^^^^^^^^^^^^^^^\n  \
         Write one of them outside of all sections, or take it out.\n\
         \n\
         httpd.conf:44:1: jetgate has no value for %{UNIQUE_ID}e, so X-Id would be wrong\n  \
         44 | Header set X-Id \"%{UNIQUE_ID}e\"\n     \
         | ^^^^^^\n  \
         Write a fixed text, or take the line out. Our own language has {host}, {client}, {tls}, {time} and {header.x-y}.\n\
         \n\
         15 mistakes in 1 file. jetgate does not start like this. If it is running, it goes on as before.\n\
         Change the lines above, then look again with: jetgate check FOLDER\n\
         \n\
         Notes:\n  \
         httpd.conf:9: env=HTTPS never holds in this site, so X-Tls is left out\n  \
         httpd.conf:7: jetgate does this by itself or has no use for it: SetEnvIf\n\
         "
    );
}

#[test]
fn a_header_goes_by_what_other_lines_say_about_a_request() {
    let lines = r##"SetEnvIf Request_URI ^/private PRIVATE
SetEnvIf Origin ^https://shop\.example\.com$ SHOP
Header always set X-Robots-Tag noindex env=PRIVATE
Header set Access-Control-Allow-Origin https://shop.example.com env=SHOP
Header append X-Kind open env=!PRIVATE
Header unset X-Powered-By env=!PRIVATE
Header set X-Cache long
Header set X-Cache none env=PRIVATE
Header set X-Never 1 env=NOBODY
Header set X-Ever 1 env=!NOBODY
Header append Vary User-Agent env=!dont-vary
RequestHeader set X-Area private env=PRIVATE
RequestHeader unset X-Debug env=!PRIVATE
<FilesMatch "\.(woff2?|ttf)$">
SetEnvIf Origin ^https://(www|shop)\.example\.com$ FONTS
Header set Timing-Allow-Origin * env=FONTS
</FilesMatch>
<FilesMatch "\.(png|jpg)$">
SetEnvIf Origin ^https://(www|shop)\.example\.com$ FONTS
Header set Timing-Allow-Origin * env=FONTS
</FilesMatch>"##;
    let (lines, notes) = said("marks-headers", &site(lines));
    assert_eq!(
        lines,
        r##"map {private} from {asked} {
    ~ ^/private 1
}

map {x-robots-tag-if-private} from {private} {
    "" {app.header.x-robots-tag}
    else noindex
}

map {shop} from {header.origin} {
    ~ ^https://shop\.example\.com$ 1
}

map {access-control-allow-origin-if-shop} from {shop} {
    "" {app.header.access-control-allow-origin}
    else https://shop.example.com
}

map {x-kind-if-not-private} from {private} {
    "" open
}

map {x-powered-by-if-not-private} from {private} {
    "" ""
    else {app.header.x-powered-by}
}

map {x-cache-if-private} from {private} {
    "" long
    else none
}

map {x-area-if-private} from {private} {
    "" {header.x-area}
    else private
}

map {x-debug-if-not-private} from {private} {
    "" ""
    else {header.x-debug}
}

map {fonts} from {header.origin} {
    ~ ^https://(www|shop)\.example\.com$ 1
}

map {timing-allow-origin-if-fonts} from {fonts} {
    "" {app.header.timing-allow-origin}
    else *
}

http://example.com, http://* {
    set {asked} {path}
    app-header X-Area {x-area-if-private}
    app-header X-Debug {x-debug-if-not-private}
    header X-Robots-Tag {x-robots-tag-if-private}
    header Access-Control-Allow-Origin {access-control-allow-origin-if-shop} ok
    header +X-Kind {x-kind-if-not-private} ok
    header X-Powered-By {x-powered-by-if-not-private} ok
    header X-Cache {x-cache-if-private} ok
    header X-Ever 1 ok
    files /var/www

    ~ /[^/]*\.(png|jpg)$ {
        header Timing-Allow-Origin {timing-allow-origin-if-fonts} ok
    }

    ~ /[^/]*\.(woff2?|ttf)$ {
        header Timing-Allow-Origin {timing-allow-origin-if-fonts} ok
    }
}
"##
    );
    assert_eq!(
        notes,
        [
            "jetgate sends X-Kind as a line of its own, and Apache adds it to the one that is there. It means the same",
            "env=NOBODY never holds in this site, so X-Never is left out",
            "jetgate compresses for every browser that asks for it, so this Vary has no use here",
        ]
    );
}

#[test]
fn a_header_has_what_a_line_found_in_the_request() {
    let lines = r##"SetEnvIf Origin "^https://(a|b)\.example\.com$" ORIGIN=$0
Header set Access-Control-Allow-Origin "%{ORIGIN}e" env=ORIGIN
SetEnvIf User-Agent "Version/([0-9]+)\.([0-9]+)" version=$1-$2
SetEnvIf version ^1 OLD
RequestHeader set X-Version "v%{version}e"
Header set X-Old "version %{VERSION}e" env=OLD
SetEnv PLACE "a {b} $1"
Header set X-Place %{PLACE}e
<FilesMatch "\.(woff2?|ttf)$">
SetEnvIf Origin "^https://(a|b)\.example\.com$" ORIGIN=$0
SetEnvIf Origin "^https://(a|b)\.example\.com$" NAME=$1
Header set Access-Control-Allow-Origin "%{ORIGIN}e" env=ORIGIN
Header set X-Font "%{NAME}e" env=NAME
</FilesMatch>"##;
    let (lines, notes) = said("marks-values", &site(lines));
    assert_eq!(
        lines,
        r##"map {origin} from {header.origin} {
    ~ ^https://(a|b)\.example\.com$ 1
}

map {origin-2} from {header.origin} {
    ~ ^https://(a|b)\.example\.com$ {0}
}

map {access-control-allow-origin-if-origin} from {origin} {
    "" {app.header.access-control-allow-origin}
    else {origin-2}
}

map {env-version} from {header.user-agent} {
    ~ Version/([0-9]+)\.([0-9]+) {1}-{2}
}

map {env-version-2} from {header.version} {
    "" {env-version}
    else {header.version}
}

map {old} from {env-version-2} {
    ~ ^1 1
}

map {x-old-if-old} from {old} {
    "" {app.header.x-old}
    else "version {env-version}"
}

map {name} from {header.origin} {
    ~ ^https://(a|b)\.example\.com$ {1}
}

map {x-font-if-origin} from {origin} {
    "" {app.header.x-font}
    else {name}
}

http://example.com, http://* {
    app-header X-Version v{env-version}
    header Access-Control-Allow-Origin {access-control-allow-origin-if-origin} ok
    header X-Old {x-old-if-old} ok
    header X-Place "a \{b} $1" ok
    files /var/www

    ~ /[^/]*\.(woff2?|ttf)$ {
        header Access-Control-Allow-Origin {access-control-allow-origin-if-origin} ok
        header X-Font {x-font-if-origin} ok
    }
}
"##
    );
    assert_eq!(
        notes,
        [
            "where no line sets version, Apache writes (null) into X-Version, and jetgate writes nothing there",
            "where no line sets VERSION, Apache writes (null) into X-Old, and jetgate writes nothing there",
        ]
    );
}

#[test]
fn a_header_whose_other_side_would_be_lost_says_what_to_write() {
    let text = r##"Listen 80
Header set X-All 1 env=SHOP
<VirtualHost *:80>
ServerName example.com
DocumentRoot /var/www
SetEnvIf Origin shop SHOP
Header set ETag 1 env=SHOP
Header unset Set-Cookie env=SHOP
RequestHeader set X-Forwarded-For 1 env=SHOP
Header set X-Two 1
Header always set X-Two 2 env=SHOP
Header add X-Three 1
Header set X-Three 2 env=SHOP
Header set X-Four 1
Header set X-Five 1 "expr=%{REQUEST_URI} =~ /x/"
Header set X-Six 1 env=REDIRECT_STATUS
<Files "*.txt">
Header set X-Four 2 env=SHOP
SetEnvIf Origin a TEXT
Header set X-Seven 1 env=TEXT
</Files>
<Files "a.*">
SetEnvIf Origin b TEXT
</Files>
</VirtualHost>
"##;
    let (folder, checked) = folder("marks-headers-lost", &[("httpd.conf", text)]);
    let said = checked.report(&folder, true).replace(&format!("{}/", folder.display()), "");
    let (said, _) = said.split_once("\n\n10 mistakes in 1 file.").unwrap();
    assert_eq!(
        said,
        r##"httpd.conf:2:20: this line stands above the sites, and one of them sets SHOP by itself
  2 | Header set X-All 1 env=SHOP
    |                    ^^^^^^^^
  Write this line into each <VirtualHost> that needs it.

httpd.conf:7:1: jetgate writes ETag by itself, and would lose it where "env=SHOP" does not hold
  7 | Header set ETag 1 env=SHOP
    | ^^^^^^
  Write the line without the condition if it may always hold. If not, take it out.

httpd.conf:8:1: an answer may have more than one Set-Cookie, and jetgate would keep one of them where "env=SHOP" does not hold
  8 | Header unset Set-Cookie env=SHOP
    | ^^^^^^
  Write the line without the condition if it may always hold. If not, take it out.

httpd.conf:9:1: jetgate writes X-Forwarded-For by itself, and would lose it where "env=SHOP" does not hold
  9 | RequestHeader set X-Forwarded-For 1 env=SHOP
    | ^^^^^^^^^^^^^
  Write the line without the condition if it may always hold. If not, take it out.

httpd.conf:11:1: "Header set X-Two 1" is about X-Two too, and would be lost where "env=SHOP" does not hold
  11 | Header always set X-Two 2 env=SHOP
     | ^^^^^^
  Write both lines for X-Two next to each other, with the same first words.

httpd.conf:13:1: a line before adds to X-Three, and that would be lost where "env=SHOP" does not hold
  13 | Header set X-Three 2 env=SHOP
     | ^^^^^^
  Write the line that sets it first, and after it the one that adds to it.

httpd.conf:15:1: jetgate cannot say when "expr=%{REQUEST_URI} =~ /x/" holds, so X-Five would always be there
  15 | Header set X-Five 1 "expr=%{REQUEST_URI} =~ /x/"
     | ^^^^^^
  To have it always, write: Header set X-Five 1. If not, take the line out.

httpd.conf:16:1: jetgate cannot say when "env=REDIRECT_STATUS" holds, so X-Six would always be there
  16 | Header set X-Six 1 env=REDIRECT_STATUS
     | ^^^^^^
  To have it always, write: Header set X-Six 1. If not, take the line out.

httpd.conf:18:1: "Header set X-Four 1" is about X-Four too, and would be lost where "env=SHOP" does not hold
  18 | Header set X-Four 2 env=SHOP
     | ^^^^^^
  Write both lines for X-Four next to each other, with the same first words.

httpd.conf:23:1: "SetEnvIf Origin b TEXT" decides about a header, and this version cannot follow it here
  23 | SetEnvIf Origin b TEXT
     | ^^^^^^^^
  Give the variable another name in one of these sections, so that each goes by its own."##
    );
}

const USERS: (&str, &str) = ("users", "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n");
const GROUPS: (&str, &str) = ("groups", "# who does what\nadmins: alice bob\nguests: carol\nadmins: dave alice\n");
/// A site whose `ServerRoot` is the folder with this name.
fn rooted(name: &str, lines: &str) -> String {
    format!("ServerRoot {}\n{}", place(name).display(), site(lines))
}

const STAFF: &str = "AuthType Basic\nAuthName \"Staff only\"\nAuthUserFile users";

#[test]
fn a_login_is_inherited_line_by_line() {
    let lines = format!(
        "<Directory /var/www/staff>\n{STAFF}\nAuthGroupFile groups\nRequire valid-user\n</Directory>\n\
         <Directory /var/www/staff/admin>\nAuthName Admins\nRequire user erin\nRequire group admins\n</Directory>\n\
         <Directory /var/www/staff/open>\nRequire all granted\n</Directory>"
    );
    let name = "inherited-login";
    let (text, notes) = said_with(name, &[("httpd.conf", &rooted(name, &lines)), USERS, GROUPS]);
    let expected = r#"http://example.com, http://* {
    files /var/www

    /staff {
        login /etc/apache2/users "Staff only"
    }

    /staff/* {
        login /etc/apache2/users "Staff only"

        /staff/admin {
            login /etc/apache2/users Admins for erin alice bob dave
        }

        /staff/admin/* {
            login /etc/apache2/users Admins for erin alice bob dave
        }

        /staff/open {
            login off
        }

        /staff/open/* {
            login off
        }
    }
}
"#;
    assert_eq!((&*text, &notes[..]), (expected, &[][..]));
    let names = |path| at(&text, path, |settings| settings.login.as_ref().map(|login| login.names.join(" ")));
    assert_eq!(["/", "/staff/a", "/staff/open/a"].map(names), [None, Some(String::new()), None]);
    assert_eq!(names("/staff/admin/a").unwrap(), "erin alice bob dave");
}

#[test]
fn an_address_and_a_login_are_both_needed_or_one_is_enough() {
    let old = "Order deny,allow\nDeny from all\nAllow from 10.0.0.0/8\n";
    let (all, any) = ("allow 10.0.0.0/8; LOGIN", "allow 10.0.0.0/8; LOGIN for alice; need any");
    let open = "one of the lines here lets in everybody, so nobody is asked for a password, as in Apache";
    let mut wrong = String::new();
    for (number, (lines, expected, note)) in [
        ("<RequireAll>\nRequire ip 10.0.0.0/8\nRequire valid-user\n</RequireAll>".to_owned(), all, None),
        (format!("{old}Require valid-user"), all, None),
        (format!("{old}Require valid-user\nSatisfy All"), all, None),
        ("Require ip 10.0.0.0/8\nRequire user alice".to_owned(), any, None),
        ("<RequireAny>\nRequire user alice\nRequire ip 10.0.0.0/8\n</RequireAny>".to_owned(), any, None),
        (format!("{old}Require user alice\nSatisfy Any"), any, None),
        (
            "Order allow,deny\nAllow from all\nDeny from 192.0.2.7\nRequire user alice\nSatisfy Any".to_owned(),
            "deny 192.0.2.7; allow all; LOGIN for alice; need any",
            None,
        ),
        ("<RequireAll>\nRequire valid-user\nRequire user alice bob\n</RequireAll>".to_owned(), "LOGIN for alice bob", None),
        ("Require valid-user\nRequire user alice".to_owned(), "LOGIN", None),
        ("Require all denied\nRequire valid-user".to_owned(), "LOGIN", None),
        ("<RequireAll>\nRequire all denied\nRequire valid-user\n</RequireAll>".to_owned(), "deny all", None),
        ("Allow from all\nRequire valid-user\nSatisfy Any".to_owned(), "", None),
        ("Require all granted\nRequire valid-user".to_owned(), "", Some(open)),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("both-{number}");
        let text = rooted(&name, &format!("<Directory /var/www/staff>\n{STAFF}\n{lines}\n</Directory>"));
        let (text, notes) = said_with(&name, &[("httpd.conf", &text), USERS]);
        let inner = text.split_once("/staff/* {\n").map_or("", |(_, rest)| rest.split('}').next().unwrap());
        let inner = inner.lines().map(str::trim).filter(|line| !line.is_empty()).collect::<Vec<_>>().join("; ");
        let expected = expected.replace("LOGIN", "login /etc/apache2/users \"Staff only\"");
        if inner != expected || notes != Vec::from_iter(note.map(str::to_owned)) {
            wrong += &format!("{lines}\n=> {inner}\n{notes:?}\n\n");
        }
        assert_eq!(at(&text, "/staff/a", |settings| settings.any), expected.ends_with("need any"), "{text}");
    }
    assert!(wrong.is_empty(), "{wrong}");
}

#[test]
fn a_login_that_cannot_be_checked_says_what_to_write() {
    let mut wrong = String::new();
    let mixed =
        "Put the addresses and the login into one <RequireAll> if both have to be right, or into one <RequireAny> if one of them is enough";
    for (number, (lines, source, text, fix)) in [
        (
            "AuthType Digest\nAuthUserFile users\nRequire valid-user",
            "AuthType Digest",
            "\"AuthType Digest\" is another way to log in, and jetgate only asks with Basic",
            "Write AuthType Basic, and make a new file for it with: htpasswd -c /etc/apache2/users alice",
        ),
        (
            "AuthType Basic\nAuthBasicProvider ldap\nRequire valid-user",
            "AuthBasicProvider ldap",
            "\"AuthBasicProvider ldap\" does not take the passwords from a file, and jetgate only does that",
            "Write AuthBasicProvider file, and make the file with: htpasswd -c /etc/apache2/users alice",
        ),
        (
            "AuthType Basic\nRequire user alice",
            "Require user alice",
            "somebody has to log in here, but no line AuthUserFile names the file with the passwords",
            "Write it beside AuthType, such as: AuthUserFile /etc/apache2/users",
        ),
        (
            "AuthType Basic\nAuthUserFile users\nRequire group admins",
            "Require group admins",
            "no line AuthGroupFile names the file that says who is in the group admins",
            "Write it beside AuthUserFile, such as: AuthGroupFile /etc/apache2/groups",
        ),
        (
            "AuthType Basic\nAuthUserFile users\nAuthGroupFile teams\nRequire group admins",
            "AuthGroupFile teams",
            "/etc/apache2/teams cannot be read: No such file or directory (os error 2)",
            "Write a line into it for each group, such as: admins: alice bob",
        ),
        (
            "AuthType Basic\nAuthUserFile users\nAuthGroupFile groups\nRequire group cooks",
            "Require group cooks",
            "/etc/apache2/groups has no names for the group cooks that can be read",
            "Write a line into it such as: cooks: alice bob",
        ),
        (
            "AuthType Basic\nAuthUserFile users\n<RequireAll>\nRequire valid-user\nRequire not user bob\n</RequireAll>",
            "Require not user bob",
            "\"Require not user bob\" keeps out some of those who log in, and jetgate only has a list of those who get in",
            "Write who gets in instead, such as: Require user alice bob",
        ),
        (
            "AuthType Basic\nAuthUserFile users\nRequire ip 192.0.2.7\n<RequireAll>\nRequire ip 10.0.0.0/8\nRequire valid-user\n</RequireAll>",
            "<RequireAll>",
            "\"RequireAll\" mixes logins with addresses or variables in a way that this version cannot write",
            mixed,
        ),
        (
            "AuthType Basic\nAuthUserFile users\nRequire valid-user\nSatisfy Any",
            "Satisfy Any",
            "\"Satisfy Any\" lets in everybody, because no line like \"Deny from all\" goes with it",
            "Write \"Allow from all\" beside it if that is right, or take it out",
        ),
        (
            "</Directory>\nAuthType Basic\n<Directory /var/www/other>",
            "AuthType Basic",
            "\"AuthType Basic\" stands outside of a section, where Apache does not know it",
            "Write it into the <Directory> or <Location> that it is about",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("no-login-{number}");
        let all = rooted(&name, &format!("<Directory /var/www/staff>\n{lines}\n</Directory>"));
        let (folder, checked) = folder(&name, &[("httpd.conf", &all), USERS, GROUPS]);
        let report = checked.report(&folder, true).replace(folder.to_str().unwrap(), "/etc/apache2");
        let line = all.lines().position(|line| line == source).unwrap() + 1;
        let before = usize::from(source.starts_with('<'));
        let name = source.split(' ').next().unwrap().trim_matches(['<', '>']);
        let (gap, space, marks) = (" ".repeat(line.to_string().len()), " ".repeat(before), "^".repeat(name.len()));
        let expected = format!(":{line}:{}: {text}\n  {line} | {source}\n  {gap} | {space}{marks}\n  {fix}\n", before + 1);
        if checked.is_fine() || !report.contains(&expected) {
            wrong += &format!("--- expected {expected}--- got\n{report}\n");
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
}

#[test]
fn a_login_can_be_for_some_names_only() {
    for (line, title, names) in [
        ("login ./users", "Login", &[][..]),
        ("login ./users Staff", "Staff", &[]),
        ("login ./users for alice bob", "Login", &["alice", "bob"]),
        ("login ./users \"Staff only\" for alice", "Staff only", &["alice"]),
    ] {
        let text = format!("http://example.com {{\n    {line}\n    respond 200 fine\n}}\n");
        let login = at(&text, "/", |settings| settings.login.clone()).unwrap();
        assert_eq!(
            (login.realm.as_fixed(), &login.names[..]),
            (Some(title), &names.iter().map(|name| (*name).to_owned()).collect::<Vec<_>>()[..])
        );
    }
}

/// A site in the folder `www` beside the main file, with these lines for the folder.
fn in_www(name: &str, lines: &str) -> String {
    let root = place(name).join("www");
    let root = root.display();
    format!(
        "Listen 80\n<Directory {root}>\nRequire all granted\n{lines}\n</Directory>\n\
         <VirtualHost *:80>\nServerName example.com\nDocumentRoot {root}\n</VirtualHost>\n"
    )
}

fn put(folder: &Path, files: &[(&str, &[u8])]) {
    for (path, text) in files {
        let path = folder.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
}

/// The file with the passwords may lie in the folder of a site. Without it every login stays as it was, and nobody passes it.
#[test]
fn a_missing_file_with_passwords_changes_no_rule() {
    let name = "no-passwords";
    let folder = place(name);
    let (root, users) = (folder.join("www").display().to_string(), folder.join("users").display().to_string());
    let login = format!("AuthType Basic\nAuthName a\nAuthUserFile {users}\nAuthGroupFile {users}-groups\n");
    let rules = [
        "Require valid-user",
        "Require group cooks",
        "Require user alice\nRequire group cooks",
        "<RequireAll>\nRequire ip 127.0.0.1\nRequire group cooks\n</RequireAll>",
        "<RequireAny>\nRequire ip 10.0.0.0/8\nRequire valid-user\n</RequireAny>",
        "<Limit GET>\nRequire valid-user\n</Limit>",
    ];
    for rule in rules {
        let places = [
            format!("<Directory {root}/a>\n{login}{rule}\n</Directory>\n"),
            format!("<Location /a>\n{login}{rule}\n</Location>\n"),
            format!("<Files x>\n{login}{rule}\n</Files>\n"),
            format!("<Directory {root}/a>\nRequire all denied\n</Directory>\n<Directory {root}/a/b>\n{login}{rule}\n</Directory>\n"),
        ];
        for lines in places {
            let main = in_www(name, "") + &lines;
            put(
                &folder,
                &[("httpd.conf", main.as_bytes()), ("www/a/b/x", b"a"), ("users", b"alice:{PLAIN}a\n"), ("users-groups", b"cooks: bob")],
            );
            let whole = check(&folder);
            assert!(whole.is_fine() && whole.sources.closed().is_empty(), "{}", whole.report(&folder, true));
            fs::remove_file(&users).unwrap();
            let without = check(&folder);
            assert!(without.is_fine(), "{}", without.report(&folder, true));
            let (text, closed) = (write(&without.lines), without.sources.closed());
            assert!(text.contains("login "), "{text}");
            assert_eq!(text, write(&whole.lines), "{lines}");
            assert!(closed.len() == 1 && closed[0].contains(&format!("there is no file {users}, so nobody can log in here")), "{closed:?}");
            fs::remove_dir_all(&folder).unwrap();
        }
    }
}

/// Lines of a file `.htaccess` go by the rules for such files.
#[test]
fn a_missing_file_with_passwords_is_named_for_a_file_htaccess() {
    let name = "no-passwords-htaccess";
    let folder = place(name);
    let lines = format!("AuthType Basic\nAuthName a\nAuthUserFile {}\nRequire valid-user\n", folder.join("none").display());
    put(&folder, &[("httpd.conf", in_www(name, "AllowOverride All").as_bytes()), ("www/a/.htaccess", lines.as_bytes())]);
    let checked = check(&folder);
    let report = checked.report(&folder, true);
    assert!(!checked.is_fine() && checked.sources.closed().is_empty() && report.contains("there is no file "), "{report}");
    fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn a_file_htaccess_is_a_section_of_its_folder() {
    let main = in_www("htaccess", "AllowOverride AuthConfig Limit FileInfo Options=Indexes");
    let club = "Order deny,allow\nDeny from all\nAllow from 10.0.0.0/8\n<Files open.txt>\nOrder allow,deny\nAllow from all\n</Files>\n";
    let (text, notes) = said_with(
        "htaccess",
        &[("httpd.conf", &main), ("www/.htaccess", "Header set X-Site main\nOptions +Indexes\n"), ("www/club/.htaccess", club)],
    );
    for part in ["X-Site", "list on", "/club/* {", "allow 10.0.0.0/8", "open\\.txt", "\\.ht"] {
        assert!(text.contains(part), "{part} is missing:\n{text}");
    }
    assert_eq!(notes.iter().filter(|note| note.contains("counts from the next reload on")).count(), 1, "{notes:?}");
}

#[test]
fn a_file_htaccess_counts_only_where_the_site_allows_it() {
    let files = [("www/old/.htaccess", "Require all denied\n"), ("www/old/deep/.htaccess", "Require all denied\n")];
    let mut said = Vec::new();
    for (name, lines, deep) in
        [("htaccess-none", "", ""), ("htaccess-less", "AllowOverride All", "None"), ("htaccess-deep", "", "AuthConfig")]
    {
        let inner = place(name).join("www/old/deep");
        let old = if name == "htaccess-deep" { inner.as_path() } else { inner.parent().unwrap() };
        let own =
            if deep.is_empty() { String::new() } else { format!("<Directory {}>\nAllowOverride {deep}\n</Directory>\n", old.display()) };
        let main = in_www(name, lines) + &own;
        said.push(said_with(name, &[("httpd.conf", &main), files[0], files[1]]).0);
    }
    assert!(!said[0].contains("deny all") && !said[1].contains("deny all"), "{}\n{}", said[0], said[1]);
    assert!(said[2].contains("/old/deep/* {") && !said[2].contains("/old/* {"), "{}", said[2]);
}

#[test]
fn a_line_that_may_not_stand_in_a_file_htaccess_is_named() {
    let cases = [
        ("AllowOverride AuthConfig", "Header set X-A b", "\"Header set X-A b\" needs \"AllowOverride FileInfo\" to count here"),
        ("AllowOverride All", "DocumentRoot /srv", "\"DocumentRoot /srv\" may not stand in a file like this"),
        ("AllowOverride All", "Include more.conf", "\"Include more.conf\" may not stand in a file like this"),
        ("AllowOverride Options=Indexes", "Options +ExecCGI", "\"Options +ExecCGI\" needs \"AllowOverride Options\""),
        ("AllowOverrideList Require", "<Files a>\nRequire all denied\n</Files>", "\"Files a\" needs \"AllowOverride All\""),
        ("AllowOverride All", "Redirect /a /b", "\"Redirect /a /b\" stands in a file .htaccess"),
        ("AllowOverride All", "RewriteEngine On\nRewriteRule ^old$ http://127.0.0.1:3000/ [P]", "hands requests to another server"),
    ];
    for (number, (allow, lines, said)) in cases.into_iter().enumerate() {
        let name = format!("htaccess-refused-{number}");
        let (folder, checked) = folder(&name, &[("httpd.conf", &in_www(&name, allow)), ("www/a/.htaccess", lines)]);
        let report = checked.report(&folder, true);
        assert!(!checked.is_fine() && report.contains(".htaccess:") && report.contains(said), "{report}");
    }
    let main = in_www("htaccess-lenient", "AllowOverride AuthConfig Nonfatal=Override");
    let (text, _) = said_with("htaccess-lenient", &[("httpd.conf", &main), ("www/a/.htaccess", "Header set X-A b\nRequire all denied\n")]);
    assert!(!text.contains("X-A") && text.contains("/a/* {"), "{text}");
}

/// A site with links, each with where it leads and where it is. A report comes only with a problem.
fn with_links(name: &str, main: &str, files: &[(&str, &str)], links: &[(&str, &str)]) -> (String, Option<String>) {
    let folder = place(name);
    let place = |path: &str| {
        let path = folder.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        path
    };
    [("httpd.conf", main)].iter().chain(files).for_each(|(path, text)| fs::write(place(path), text).unwrap());
    links.iter().for_each(|(to, link)| std::os::unix::fs::symlink(to, place(link)).unwrap());
    let mut sources = Sources::default();
    let lines = apache::read(&mut sources, &folder.join("httpd.conf")).ok().unwrap();
    let text = write(&apache::translate(&sources, &lines).lines);
    let checked = check(&folder);
    fs::remove_dir_all(&folder).unwrap();
    (text, (!checked.is_fine()).then(|| checked.report(&folder, true)))
}

#[test]
fn the_search_for_files_htaccess_follows_links() {
    let main = in_www("htaccess-links", "AllowOverride All");
    let files = [("www/a/.htaccess", "Require ip 10.0.0.0/8\n"), ("other/.htaccess", "Require all denied\n")];
    let (text, report) = with_links("htaccess-links", &main, &files, &[("a", "www/also"), ("../other", "www/out"), ("out", "www/twice")]);
    assert_eq!(report, None);
    for part in ["/a/* {", "/also/* {", "/out/* {", "/twice/* {"] {
        assert!(text.contains(part), "{part} is missing:\n{text}");
    }
}

#[test]
fn a_link_back_is_named_when_rules_are_behind_it() {
    let name = "htaccess-back";
    let main = in_www(name, "AllowOverride All");
    let again = format!("{}/www/again", place(name).display());
    let none = format!("{main}<Directory {again}>\nAllowOverride None\n</Directory>\n");
    let (inside, outside) = (("www/a/.htaccess", "Require all denied\n"), ("beside/.htaccess", "Require all denied\n"));
    for (main, file, link, is_fine) in [
        (&main, inside, ".", false),
        (&main, ("www/.htaccess", "Require all granted\n"), ".", true),
        (&main, outside, "..", false),
        (&none, inside, ".", true),
    ] {
        let (_, report) = with_links(name, main, &[file], &[(link, "www/again")]);
        let is_named = report.as_ref().is_some_and(|report| report.contains("again leads back to a folder around it, and rules"));
        assert_eq!((report.is_none(), is_named), (is_fine, !is_fine), "{link} {report:?}");
    }
}

#[test]
fn too_many_folders_for_the_search_are_a_problem() {
    let name = "htaccess-many";
    let main = in_www(name, "AllowOverride All");
    let (files, links): (Vec<_>, Vec<_>) = (0..150).map(|one| (format!("www/many/{one}/a.txt"), format!("www/links/{one}"))).unzip();
    let files: Vec<_> = files.iter().map(|path| (&**path, "")).collect();
    let links: Vec<_> = links.iter().map(|path| ("../many", &**path)).collect();
    let report = with_links(name, &main, &files, &links).1.unwrap();
    assert!(
        report.contains("ended after 20000 folders, at ") && report.contains("Write \"AllowOverride None\" in a <Directory>"),
        "{report}"
    );
    let main = format!("{main}<Directory {}/www/links>\nAllowOverride None\n</Directory>\n", place(name).display());
    assert_eq!(with_links(name, &main, &files, &links).1, None);
}

#[test]
fn a_pattern_for_folders_becomes_one_for_addresses() {
    let site = |sections: &str| {
        format!(
            "Listen 80\n<Directory /var/www>\nRequire all granted\n</Directory>\n{sections}\n\
             <VirtualHost *:80>\nServerName example.com\nDocumentRoot /var/www/html\nAlias /old /var/www/old\n</VirtualHost>\n"
        )
    };
    let section = |pattern: &str, lines: &str| format!("<DirectoryMatch \"{pattern}\">\n{lines}\n</DirectoryMatch>\n");
    let closed = "Require all denied";
    let git = section(r"/\.git", "Deny from all") + "<FilesMatch \"a$\">\nRequire all granted\n</FilesMatch>";
    for (number, (sections, parts)) in [
        (section(r"/\.git", closed), &[r"/\.git"][..]),
        (format!("<Directory ~ \"^/var/www/.*/private/\">\n{closed}\n</Directory>"), &["/private/"]),
        (section("^/var/www/old/x/", closed), &["^/old/x/"]),
        (section("^/var/www/html", closed) + &section("/open", "Require all granted"), &["deny all", "/open.*/"]),
        (git, &[r"/\.git", "allow all"]),
    ]
    .into_iter()
    .enumerate()
    {
        let (text, _) = said(&format!("folders-{number}"), &site(&sections));
        let mut rest = &*text;
        for part in parts {
            rest = rest.split_once(part).unwrap_or_else(|| panic!("{part} is missing:\n{text}")).1;
        }
    }
}

/// A site that shows `/var/www/html`, with these lines.
fn in_html(lines: &str) -> String {
    format!(
        "ServerRoot /etc/apache2\nListen 80\n<Directory /var/www/html>\nRequire all granted\n</Directory>\n\
         <VirtualHost *:80>\nServerName example.com\nDocumentRoot /var/www/html\n{lines}\n</VirtualHost>\n"
    )
}

#[test]
fn a_folder_with_signs_for_other_names_keeps_its_rules() {
    for (number, (name, pattern)) in [
        ("*", "^/[^/]*/"),
        ("adm*", "^/adm[^/]*/"),
        ("*min", "^/[^/]*min/"),
        ("?dmin", "^/[^/]dmin/"),
        ("[a]dmin", "^/[a]dmin/"),
        ("[!b-z]dmin", "^/[^b-z/]dmin/"),
        ("*/sub", "^/[^/]*/sub/"),
        ("admin/*", "^/admin/[^/]*/"),
        ("*/*", "^/[^/]*/[^/]*/"),
        ("./adm*/", "^/adm[^/]*/"),
    ]
    .into_iter()
    .enumerate()
    {
        for (kind, rule) in ["Require all denied", "Order deny,allow\nDeny from all"].into_iter().enumerate() {
            let section = format!("<Directory \"/var/www/html/{name}\">\n{rule}\n</Directory>");
            for (place, text) in [in_html(&section), format!("{section}\n{}", in_html(""))].into_iter().enumerate() {
                let (text, notes) = said(&format!("wild-{number}-{kind}-{place}"), &text);
                // Apache compares such a name with files too.
                let pattern = format!("{}(?:/|$)", pattern.trim_end_matches('/'));
                let inside = text.split_once(&pattern).unwrap_or_else(|| panic!("{pattern} is missing:\n{text}")).1;
                assert!(inside.split_once('}').unwrap().0.contains("deny all"), "{text}");
                assert!(!notes.iter().any(|note| note.contains("no address")), "{notes:?}");
            }
        }
    }
    // What opens the things in a folder does not open the folder itself.
    let text = in_html(
        "<Directory /var/www/html/a>\nRequire all denied\n</Directory>\n<Directory /var/www/html/a/*>\nRequire all granted\n</Directory>",
    );
    assert!(said("wild-open", &text).0.contains("^/a/[^/]+(?:/|$)"));
    // Apache goes by the depth of the folder, and not by which section comes last.
    let text = in_html(
        "<Directory /var/www/html/a/sub>\nRequire all denied\n</Directory>\n<Directory /var/www/html/*>\nRequire all granted\n</Directory>",
    );
    let (text, _) = said("wild-depth", &text);
    assert!(text.split_once("/a/sub/* {").unwrap().1.trim_start().starts_with("deny all"), "{text}");
}

#[test]
fn a_folder_is_the_same_however_its_path_is_written() {
    let closed = |path: &str| in_html(&format!("<Directory \"{path}\">\nRequire all denied\n</Directory>"));
    let (expected, _) = said("path-plain", &closed("/var/www/html/admin"));
    assert!(expected.contains("/admin/* {\n        deny all"), "{expected}");
    for (number, path) in [
        "/var/www/html//admin",
        "/var/www/html/./admin",
        "/var/www/html/x/../admin",
        "/var/www/html/admin/.",
        "/var/www/html/admin//",
        "//var/www/html/admin",
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(said(&format!("path-{number}"), &closed(path)).0, expected, "{path}");
    }
    let alias = in_html("Alias /al /var/www/html/../outside\n<Directory /var/www/outside/admin>\nRequire all denied\n</Directory>");
    let (text, _) = said("path-alias", &alias);
    assert!(text.contains("/admin/* {") && text.contains("deny all"), "{text}");
}

#[test]
fn a_folder_needs_a_whole_path() {
    for (number, name) in ["www/admin", "www/adm*"].into_iter().enumerate() {
        let section = format!("<Directory {name}>\nRequire all denied\n</Directory>");
        let (folder, checked) = folder(&format!("folder-without-slash-{number}"), &[("httpd.conf", &in_html(&section))]);
        let (report, part) = (checked.report(&folder, true), format!("Write the whole path, such as <Directory \"/etc/apache2/{name}\">"));
        assert!(!checked.is_fine() && report.contains(&part), "{report}");
    }
}

/// Apache does not apply these rules either, so they are no reason to stop the start.
#[test]
fn a_folder_that_no_site_shows_is_named() {
    let names = ["/var/www/old", "/home/*/private", "/usr/share"];
    for (number, name) in names.into_iter().enumerate() {
        let section = format!("<Directory {name}>\nRequire all denied\n</Directory>");
        let (_, notes) = said(&format!("folder-nowhere-{number}"), &in_html(&section));
        assert!(notes.iter().any(|note| note.contains(&format!("no address leads to <Directory {name}>"))), "{notes:?}");
    }
}

#[test]
fn a_section_for_a_folder_can_name_a_file() {
    let (name, file) = ("folder-file", place("folder-file").join("www/open.html"));
    let section = format!("AllowOverride None\n</Directory>\n<Directory {}>\nRequire all denied", file.display());
    let (text, _) = said_with(name, &[("httpd.conf", &in_www(name, &section)), ("www/open.html", "hello")]);
    assert!(text.contains("open\\.html(?:/|$)") && text.contains("deny all"), "{text}");
}

#[test]
fn allowoverride_counts_in_folders_with_signs_for_other_names() {
    let rule =
        |name: &str, what: &str| format!("<Directory \"{}/www/./adm*\">\nAllowOverride {what}\n</Directory>\n", place(name).display());
    for (name, outside, inside, is_read) in [("wild-none", "All", "None", false), ("wild-all", "None", "All", true)] {
        let main = in_www(name, &format!("AllowOverride {outside}")) + &rule(name, inside);
        let files = [("httpd.conf", &*main), ("www/admin/.htaccess", "Require ip 10.0.0.0/8\n")];
        assert_eq!(said_with(name, &files).0.contains("10.0.0.0/8"), is_read, "{name}");
    }
}

#[test]
fn the_lines_of_wordpress_become_one_line() {
    let lines = "# BEGIN WordPress\n<IfModule mod_rewrite.c>\nRewriteEngine On\n\
        RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]\nRewriteBase /blog/\nRewriteRule ^index\\.php$ - [L]\n\
        RewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule . /blog/index.php [L]\n</IfModule>\n# END WordPress\n";
    let main = in_www("htaccess-wordpress", "AllowOverride All");
    let (text, _) = said_with("htaccess-wordpress", &[("httpd.conf", &main), ("www/blog/.htaccess", lines)]);
    assert!(text.contains("/blog/* {") && text.contains("try {path} {path}/ /blog/index.php{?query}\n"), "{text}");
}

#[test]
fn a_file_htaccess_asks_for_a_password() {
    let name = "htaccess-login";
    let login = format!("AuthType Basic\nAuthName Staff\nAuthUserFile {}/users\nRequire valid-user\n", place(name).display());
    let main = in_www(name, "AllowOverride AuthConfig");
    let (text, _) = said_with(
        name,
        &[("httpd.conf", &main), ("www/staff/.htaccess", &login), ("users", "anna:$apr1$jetgate1$piw/zx7Fdix8Jjwl2D217/\n")],
    );
    let (_, staff) = text.split_once("/staff/* {").unwrap();
    assert!(staff.contains("login /etc/apache2/users Staff"), "{text}");
}

#[test]
fn the_firewall_does_what_the_lines_of_modsecurity_say() {
    let site = |more: &str| format!("Listen 80\n<VirtualHost *:80>\nServerName example.com\nDocumentRoot /srv\n{more}</VirtualHost>\n");
    let after = |top: &str| format!("{top}http://example.com, http://* {{\n    files /srv\n}}\n");
    let (text, notes) = said("rules-on", &format!("SecRuleEngine On\nSecDataDir /var/cache/modsecurity\n{}", site("")));
    assert_eq!(text, after("rules on\n\n"));
    assert!(notes.iter().any(|note| note.contains("by itself")), "{notes:?}");
    assert_eq!(said("rules-watch", &format!("SecRuleEngine DetectionOnly\n{}", site(""))).0, after("rules watch\n\n"));
    let (text, _) = said("rules-off", &format!("SecRuleEngine On\n{}", site("SecRuleEngine Off\n")));
    assert_eq!(text, "rules on\n\nhttp://example.com, http://* {\n    rules off\n    files /srv\n}\n");

    // Debian keeps the settings in one folder, and the OWASP rules in another one with a file that names them.
    let debian = |engine: &str, more: &str| {
        let main = "<IfModule security2_module>\nSecDataDir /var/cache/modsecurity\nIncludeOptional modsecurity/*.conf\nIncludeOptional crs/*.load\n</IfModule>\n";
        vec![
            ("httpd.conf", format!("{main}{}", site(more))),
            (
                "modsecurity/modsecurity.conf",
                format!("# -- Rule engine\nSecRuleEngine {engine}\nSecRule ARGS \"@rx a b\" \\\n  \"id:1,deny\"\n"),
            ),
            ("crs/owasp.load", "# The rules\nInclude crs/setup.conf\nInclude crs/rules/*.conf\n".to_owned()),
            ("crs/setup.conf", "SecDefaultAction \"phase:1,log,pass\"\n".to_owned()),
            ("crs/rules/901.conf", "SecComponentSignature \"OWASP_CRS\"\n".to_owned()),
            ("crs/rules/949.conf", "SecMarker \"END\"\n".to_owned()),
        ]
    };
    let with = |name: &str, engine: &str, more: &str| {
        let files = debian(engine, more);
        said_with(name, &files.iter().map(|(path, text)| (*path, &**text)).collect::<Vec<_>>()).0
    };
    let files = "/etc/apache2/modsecurity/modsecurity.conf /etc/apache2/crs/setup.conf /etc/apache2/crs/rules/901.conf /etc/apache2/crs/rules/949.conf";
    assert_eq!(with("rules-files", "On", ""), after(&format!("rules {files}\n\n")));
    assert_eq!(with("rules-seen", "DetectionOnly", ""), after(&format!("rules watch {files}\n\n")));
    let text = with("rules-one", "On", "SecRuleEngine DetectionOnly\n");
    assert!(text.ends_with(&format!("{{\n    rules watch {files}\n    files /srv\n}}\n")), "{text}");

    // What would check less than before stays a mistake.
    for (name, text, part) in [
        (
            "rules-line",
            format!("SecRule ARGS \"@rx a\" \"id:1,deny\"\nSecAction \"id:2,pass\"\n{}", site("")),
            "only from files of their own",
        ),
        ("rules-place", format!("SecRuleEngine On\n{}", site("<Location /a>\nSecRuleEngine Off\n</Location>\n")), "SecRuleEngine Off"),
    ] {
        let (folder, checked) = folder(name, &[("httpd.conf", &text)]);
        let said = checked.report(&folder, true);
        assert!(!checked.is_fine() && said.contains(part) && said.matches("httpd.conf:").count() == 1, "{said}");
    }
    let files = debian("DetectionOnly", "SecRuleEngine On\n");
    let (folder, checked) = folder("rules-differ", &files.iter().map(|(path, text)| (*path, &**text)).collect::<Vec<_>>());
    assert!(checked.report(&folder, true).contains("they do not say \"SecRuleEngine On\""), "{}", checked.report(&folder, true));
}

/// A site of port 80 with these lines.
fn one_site(lines: &str) -> String {
    format!("Listen 80\n<VirtualHost *:80>\nServerName example.com\n{lines}</VirtualHost>\n")
}

#[test]
fn applications_get_what_proxypass_sends_them() {
    let mut wrong = String::new();
    for (name, lines, expected, note) in [
        (
            "proxy-source",
            "ProxySourceAddress 10.0.0.9\nProxyPreserveHost On\nProxyPass /api/ http://10.0.0.5:8080/ timeout=60\n",
            "    /api/* {\n        app http://10.0.0.5:8080/\n        app-from 10.0.0.9\n    }\n",
            "",
        ),
        (
            "proxy-programs",
            "ProxyPass /shop/ uwsgi://127.0.0.1:3031/ timeout=300\nProxyPass /old scgi://localhost\n\
             ProxyPass / \"unix:/run/site.sock|uwsgi://site/\"\n",
            "    /shop/* {
        uwsgi 127.0.0.1:3031 {
            split ^(/shop)(/.*)?$
        }
        timeout answer 300s
    }
    /old {
        scgi localhost:4000 {
            split ^(/old)(/.*)?$
        }
    }
    /old/* {
        scgi localhost:4000 {
            split ^(/old)(/.*)?$
        }
    }
    /* {
        uwsgi unix:/run/site.sock
    }
",
            "",
        ),
        (
            "proxy-all",
            "ProxyRequests Off\nProxyPreserveHost On\nProxyPass / http://10.0.0.5:8080/ retry=0 timeout=300 connectiontimeout=500ms\n\
             ProxyPassReverse / http://10.0.0.5:8080/\n<Proxy *>\nOrder deny,allow\nAllow from all\n</Proxy>\n",
            "    app http://10.0.0.5:8080\n    timeout connect 500ms\n    timeout answer 300s\n",
            "by itself: retry",
        ),
        (
            "proxy-paths",
            "DocumentRoot /srv\nProxyPass /api/old/ http://10.0.0.6:80/\nProxyPass /api http://10.0.0.5:8080/v1 timeout=120\n",
            "    files /srv
    /api {
        app http://10.0.0.5:8080/v1
        app-header Host 10.0.0.5:8080
        timeout answer 120s
    }
    /api/* {
        app http://10.0.0.5:8080/v1/
        app-header Host 10.0.0.5:8080
        timeout answer 120s
        /api/old/* {
            app http://10.0.0.6:80/
            app-header Host 10.0.0.6
            timeout answer 60s
        }
    }
",
            "",
        ),
        (
            "proxy-files",
            "DocumentRoot /var/www\nAlias /media /var/media\nProxyPass /static !\nProxyPass /media/ !\nProxyPass /favicon.ico !\n\
             ProxyPass / http://10.0.0.5:8080/\nRedirect /old /new\n",
            "    app http://10.0.0.5:8080
    app-header Host 10.0.0.5:8080
    /static {
        redirect /static/{?query}
    }
    /static/* {
        files /var/www/static
    }
    /media/* {
        files /var/media
    }
    /favicon.ico {
        file /var/www/favicon.ico
    }
",
            "\"Redirect /old /new\" never runs",
        ),
        (
            "proxy-location",
            "DocumentRoot /srv\n<Location /api>\nProxyPass http://10.0.0.5:8080/api\nProxyPassReverse http://10.0.0.5:8080/api\n\
             Require ip 10.0.0.0/8\n</Location>\n<Location /api/open>\nRequire all granted\n</Location>\n",
            "    files /srv
    /api {
        app http://10.0.0.5:8080
        app-header Host 10.0.0.5:8080
        allow 10.0.0.0/8
    }
    /api/* {
        app http://10.0.0.5:8080
        app-header Host 10.0.0.5:8080
        allow 10.0.0.0/8
        /api/open {
            allow all
        }
        /api/open/* {
            allow all
        }
    }
",
            "",
        ),
        (
            "proxy-https",
            "SSLProxyEngine on\nProxyPass / https://10.0.0.5:8443/\n",
            "    app https://10.0.0.5:8443
    app-header Host 10.0.0.5:8443
    # Apache does not check the certificate of this application, so somebody in between could read everything.
    # Write checked, or the file with the certificate of its authority, and jetgate checks it.
    app-certificate any
",
            "",
        ),
        (
            "proxy-checked",
            "SSLProxyEngine on\nSSLProxyVerify require\nProxyPreserveHost On\nProxyPass / https://shop.internal/\n",
            "    app https://shop.internal\n    app-certificate checked as example.com\n",
            "",
        ),
        (
            "proxy-revoked",
            "SSLProxyEngine on\nSSLProxyVerify require\nProxyPreserveHost On\nSSLProxyCACertificateFile /etc/ssl/ca.pem\n\
             SSLProxyCARevocationCheck chain\nSSLProxyCARevocationFile /etc/ssl/lost.pem\nProxyPass / https://shop.internal/\n",
            "    app https://shop.internal\n    app-certificate /etc/ssl/ca.pem as example.com revoked /etc/ssl/lost.pem\n",
            "",
        ),
        (
            "proxy-unchecked",
            "SSLProxyEngine on\nProxyPreserveHost On\nProxyPass / https://shop.internal/\n",
            "    app https://shop.internal
    # Apache does not check the certificate of this application, so somebody in between could read everything.
    # Write checked, or the file with the certificate of its authority, and jetgate checks it.
    app-certificate any as example.com
",
            "",
        ),
        (
            "proxy-cookies",
            "ProxyPreserveHost On\nProxyPassReverseCookieDomain shop.internal shop.example.com\nProxyPass /old http://10.0.0.7/old\n\
             <Location /shop>\nProxyPass http://10.0.0.5/web.app\nProxyPassReverseCookiePath /web.app /shop\n</Location>\n\
             <Location /shop/api>\nProxyPass http://10.0.0.6/v1\nProxyPassReverseCookiePath /v1 /shop/api\n</Location>\n",
            "    /shop {
        app http://10.0.0.5/web.app
        app-cookie domain shop.internal shop.example.com
        app-cookie path ~ ^/web\\.app /shop
    }
    /shop/* {
        app http://10.0.0.5/web.app/
        app-cookie domain shop.internal shop.example.com
        app-cookie path ~ ^/web\\.app /shop
        /shop/api {
            app http://10.0.0.6/v1
            app-cookie domain shop.internal shop.example.com
            app-cookie path ~ ^/web\\.app /shop
            app-cookie path ~ ^/v1 /shop/api
        }
        /shop/api/* {
            app http://10.0.0.6/v1/
            app-cookie domain shop.internal shop.example.com
            app-cookie path ~ ^/web\\.app /shop
            app-cookie path ~ ^/v1 /shop/api
        }
    }
    /old {
        app http://10.0.0.7
        app-cookie domain shop.internal shop.example.com
    }
    /old/* {
        app http://10.0.0.7
        app-cookie domain shop.internal shop.example.com
    }
",
            "",
        ),
        (
            "proxy-socket",
            "ProxyPreserveHost On\nProxyPass /live ws://10.0.0.5:8080/live\nProxyPass /shop unix:/run/shop.sock|http://localhost/\n\
             ProxyPass / unix:/run/site.sock|http://localhost/\nProxyPassReverse / http://localhost:3000/\n",
            "    app unix:/run/site.sock
    app-redirect http://localhost:3000/ /
    /live {
        app http://10.0.0.5:8080
    }
    /live/* {
        app http://10.0.0.5:8080
    }
    /shop {
        app unix:/run/shop.sock:/
    }
    /shop/* {
        app unix:/run/shop.sock:/
    }
",
            "one too many or too few",
        ),
    ] {
        let (text, notes) = said(name, &one_site(lines));
        // Empty lines are the matter of the writer.
        let text = text.replace("\n\n", "\n");
        if text != format!("http://example.com, http://* {{\n{expected}}}\n") || !notes.join("\n").contains(note) {
            wrong += &format!("{name}:\n{text}{notes:?}\n");
        }
    }
    assert!(wrong.is_empty(), "{wrong}");

    // Rules for files are not about what an application answers.
    let lines = "DocumentRoot /srv\nProxyPass /static !\nProxyPass / http://10.0.0.5/\n<FilesMatch \"^\\.ht\">\nRequire all denied\n\
        </FilesMatch>\n<Directory /srv>\nRequire ip 10.0.0.0/8\n</Directory>\n";
    let (text, _) = said("proxy-rules", &one_site(lines));
    let (before, files) = text.split_once("/static/* {").unwrap();
    assert!(!before.contains("deny") && !before.contains("allow"), "{text}");
    assert!(files.contains("deny all") && files.contains("allow 10.0.0.0/8"), "{text}");
}

#[test]
fn what_proxypass_cannot_say_here_is_a_mistake() {
    let app = "ProxyPass / http://10.0.0.5/\n";
    let mut wrong = String::new();
    for (name, lines, part) in [
        ("proxy-late", format!("DocumentRoot /srv\n{app}ProxyPass /static !\n"), "is never reached"),
        ("proxy-later", "ProxyPass /a http://10.0.0.5/a\nProxyPass /a/b http://10.0.0.6/b\n".to_owned(), "is never reached"),
        (
            "proxy-section",
            "<Location /a/b>\nProxyPass http://10.0.0.6/\n</Location>\n<Location /a>\nProxyPass http://10.0.0.5/a\n</Location>\n"
                .to_owned(),
            "the last section that fits wins",
        ),
        ("proxy-key", "ProxyPass / http://10.0.0.5/ nocanon\n".to_owned(), "nothing like \"nocanon\""),
        ("proxy-balancer", "ProxyPass / balancer://shop/\n".to_owned(), "that nobody defines"),
        ("proxy-ajp", "ProxyPass / ajp://10.0.0.5:8009/\n".to_owned(), "speak HTTP as well"),
        ("proxy-slash", "ProxyPass /a/ http://10.0.0.5/b\n".to_owned(), "End both addresses with a slash"),
        ("proxy-tls", "ProxyPass / https://10.0.0.5/\n".to_owned(), "SSLProxyEngine on"),
        (
            "proxy-revoked-leaf",
            "SSLProxyEngine on\nSSLProxyVerify require\nSSLProxyCARevocationCheck leaf\nProxyPass / https://shop.internal/\n".to_owned(),
            "Write SSLProxyCARevocationCheck chain, and put a list of each authority into the file",
        ),
        ("proxy-open", "DocumentRoot /srv\nProxyRequests On\n".to_owned(), "through this one"),
        ("proxy-errors", format!("{app}ProxyErrorOverride On\n"), "error pages of an application"),
        ("proxy-redirect", "ProxyPass /a http://10.0.0.5/a\nRedirect / https://example.org/\n".to_owned(), "also fits addresses of"),
        ("proxy-nowhere", format!("ProxyPass /static !\n{app}"), "nothing says where their files are"),
        ("proxy-part", format!("{app}<Location /a>\nProxyPreserveHost On\n</Location>\n"), "only a part"),
    ] {
        let (folder, checked) = folder(name, &[("httpd.conf", &one_site(&lines))]);
        let said = checked.report(&folder, true);
        if checked.is_fine() || !said.contains(part) || said.matches("httpd.conf:").count() != 1 {
            wrong += &format!("{name}:\n{said}\n");
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
}

#[test]
fn a_balancer_becomes_a_group() {
    let mut wrong = String::new();
    for (name, above, lines, expected, note) in [
        (
            "balancer",
            "",
            "ProxyPreserveHost On\n<Proxy balancer://Shop>\nBalancerMember http://10.0.0.5:8080 loadfactor=2 retry=10 timeout=300\n\
             BalancerMember http://10.0.0.6 status=+H max=20 timeout=300\nBalancerMember http://10.0.0.7:8080 status=D timeout=300\n\
             ProxySet lbmethod=bybusyness\nRequire all granted\n</Proxy>\nProxyPass / balancer://shop/\n",
            "group shop {
    10.0.0.5:8080 weight 2
    10.0.0.6:80 backup pause 60s
    10.0.0.7:8080 down
    pick least-busy
}
http://example.com, http://* {
    app http://shop
    timeout answer 300s
}
",
            "by itself: max",
        ),
        (
            "balancer-sticky",
            "<Proxy \"balancer://mycluster/\">\nBalancerMember \"http://10.0.0.5:8080/app\" route=1\n\
             BalancerMember \"http://10.0.0.6:8080/app\" route=2 retry=0\n</Proxy>\n",
            "DocumentRoot /var/www\nProxyPreserveHost On\n\
             Header add Set-Cookie \"ROUTEID=.%{BALANCER_WORKER_ROUTE}e; path=/; max-age=3600\" env=BALANCER_ROUTE_CHANGED\n\
             ProxyPass /shop balancer://mycluster stickysession=ROUTEID nofailover=On\nProxyPassReverse /shop balancer://mycluster\n",
            "group mycluster {
    10.0.0.5:8080 pause 60s
    10.0.0.6:8080 pause 0s
    sticky ROUTEID 3600s
}
http://example.com, http://* {
    files /var/www
    /shop {
        app http://mycluster/app
    }
    /shop/* {
        app http://mycluster/app/
    }
}
",
            "sets the cookie that keeps a visitor on one server by itself",
        ),
        (
            "balancer-outside",
            "BalancerMember balancer://one http://10.0.0.5:8080\nProxySet balancer://one lbmethod=bytraffic\n",
            "ProxyPass / balancer://one/\nProxyPassReverse / balancer://one/\nProxyPassReverse /new balancer://one/old\n",
            "group one {
    10.0.0.5:8080 pause 60s
}
http://example.com, http://* {
    app http://one
    app-header Host 10.0.0.5:8080
    app-redirect http://10.0.0.5:8080/old/ /new/
}
",
            "counts bytes",
        ),
        (
            "balancer-tls",
            "",
            "SSLProxyEngine on\nSSLProxyVerify require\n<Proxy balancer://safe>\nBalancerMember https://localhost:8443\n</Proxy>\n\
             ProxyPass / balancer://safe/ timeout=5 maxattempts=2 failonstatus=503\n",
            "group safe {
    localhost:8443 pause 60s
}
http://example.com, http://* {
    app https://safe
    app-header Host localhost:8443
    app-certificate checked as localhost
}
",
            "retry failure timeout 503",
        ),
    ] {
        let (text, notes) = said(name, &one_site(lines).replace("Listen 80\n", &format!("Listen 80\n{above}")));
        let text = text.replace("\n\n", "\n");
        if text != expected || !notes.join("\n").contains(note) {
            wrong += &format!("{name}:\n{text}{notes:?}\n");
        }
    }
    assert!(wrong.is_empty(), "{wrong}");

    // Two sites can have different servers under the same name.
    let site = |name: &str, server: &str| {
        let group = format!("<Proxy balancer://shop>\nBalancerMember http://{server}:8080\n</Proxy>\n");
        format!("<VirtualHost *:80>\nServerName {name}\nProxyPreserveHost On\n{group}ProxyPass / balancer://shop/\n</VirtualHost>\n")
    };
    let sites = [site("a.example.com", "10.0.0.5"), site("b.example.com", "10.0.0.6"), site("c.example.com", "10.0.0.5")];
    let (text, _) = said("balancer-names", &format!("Listen 80\n{}", sites.concat()));
    for (part, count) in [("group shop {", 1), ("group shop-2 {", 1), ("app http://shop\n", 2), ("app http://shop-2\n", 1)] {
        assert_eq!(text.matches(part).count(), count, "{part}\n{text}");
    }
}

#[test]
fn a_balancer_that_a_group_cannot_replace_is_refused() {
    let shop = |behind: &str, more: &str| {
        let servers = format!("BalancerMember http://10.0.0.5:8080 {behind}\nBalancerMember http://10.0.0.6:8080\n");
        format!("ProxyPreserveHost On\n<Proxy balancer://shop>\n{servers}{more}</Proxy>\nProxyPass / balancer://shop/\n")
    };
    let mut wrong = String::new();
    for (name, lines, part) in [
        ("balancer-share", shop("loadfactor=1.5", ""), "whole numbers in the same proportion"),
        ("balancer-status", shop("status=+S", ""), "status=+D for one that gets no requests"),
        ("balancer-path", shop("", "BalancerMember http://10.0.0.7:8080/app\n"), "the same scheme and path"),
        ("balancer-scheme", shop("", "BalancerMember ajp://10.0.0.7:8009\n"), "speak HTTP as well"),
        ("balancer-times", shop("timeout=300", ""), "behind every BalancerMember"),
        ("balancer-key", shop("ping=5", ""), "nothing like \"ping=5\""),
        ("balancer-method", shop("", "ProxySet lbmethod=heartbeat\n"), "lbmethod=bybusyness"),
        ("balancer-cookie", shop("", "ProxySet stickysession=JSESSIONID|jsessionid\n"), "pick by {cookie.JSESSIONID}"),
        ("balancer-host", shop("", "").replace("ProxyPreserveHost On\n", ""), "Write ProxyPreserveHost On"),
        (
            "balancer-manager",
            "DocumentRoot /var/www\n<Location \"/balancer-manager\">\nSetHandler balancer-manager\n</Location>\n".to_owned(),
            "the line \"metrics\"",
        ),
    ] {
        let (folder, checked) = folder(name, &[("httpd.conf", &one_site(&lines))]);
        let said = checked.report(&folder, true);
        if checked.is_fine() || !said.contains(part) || said.matches("httpd.conf:").count() != 1 {
            wrong += &format!("{name}:\n{said}\n");
        }
    }
    assert!(wrong.is_empty(), "{wrong}");

    // No certificate has the name of a group, so the site has to have one.
    let servers = "BalancerMember https://10.0.0.5\nBalancerMember https://10.0.0.6\n";
    let site = one_site(&format!(
        "SSLProxyEngine on\nSSLProxyVerify require\nProxyPreserveHost On\n\
         <Proxy balancer://safe>\n{servers}</Proxy>\nProxyPass / balancer://safe/\n"
    ));
    assert!(said("balancer-named", &site).0.contains("app-certificate checked as example.com\n"));
    let (folder, checked) = folder("balancer-nameless", &[("httpd.conf", &site.replace("ServerName example.com\n", ""))]);
    let said = checked.report(&folder, true);
    assert!(!checked.is_fine() && said.contains("ServerName shop.example.com"), "{said}");
}

#[test]
fn applications_with_http2_are_asked_over_it() {
    for (theirs, own) in [("http", "h2c"), ("https", "h2")] {
        let read = |scheme: &str| {
            let servers = format!("BalancerMember {scheme}://10.0.0.6:8081\nBalancerMember {scheme}://10.0.0.7:8081\n");
            let site = one_site(&format!(
                "SSLProxyEngine on\nProxyPreserveHost On\n<Proxy balancer://both>\n{servers}</Proxy>\nProxyPass /shop/ {scheme}://10.0.0.5:8443/shop/\n\
                 ProxyPassReverse /shop/ {theirs}://10.0.0.5:8443/shop/\nProxyPass / balancer://both/\n"
            ));
            said(&format!("http2-{scheme}"), &site).0
        };
        let new = read(own);
        assert_eq!(new, read(theirs).replace(&format!("app {theirs}://"), &format!("app {own}://")));
        assert_eq!(new.matches(&format!("app {own}://")).count(), 2, "{new}");
    }
    let socket = said("http2-socket", &one_site("ProxyPass / unix:/run/app.sock|h2c://localhost/\n")).0;
    assert!(socket.contains("app h2c://unix:/run/app.sock\n"), "{socket}");
}

#[test]
fn rules_for_some_methods_become_conditions() {
    let (granted, denied) = ("Require all granted", "Require all denied");
    let write = "if {method} is not GET HEAD POST {; deny all; }";
    let allow = "<Limit GET POST>\nOrder allow,deny\nAllow from all\n</Limit>\n";
    let deny = "<LimitExcept GET POST>\nOrder deny,allow\nDeny from all\n</LimitExcept>\n";
    let idle = "<LimitExcept GET POST> keeps nobody out, because a line beside it lets in everybody, and one line \"Require\" is \
                enough. To keep them out, delete that line, or write: AllowMethods GET POST";
    let mut wrong = String::new();
    for (number, (lines, expected, note)) in [
        (allow.to_owned(), "", None),
        (deny.to_owned(), write, None),
        (format!("{allow}{deny}"), write, None),
        (format!("<LimitExcept GET POST>\n{denied}\n</LimitExcept>"), write, None),
        (format!("{granted}\n<LimitExcept GET POST>\n{denied}\n</LimitExcept>"), "", Some(idle)),
        (format!("<Limit POST>\n{denied}\n</Limit>"), "if {method} is POST {; deny all; }", None),
        (
            format!("<LimitExcept GET>\n{denied}\n</LimitExcept>\n<Limit GET>\n{granted}\n</Limit>"),
            "if {method} is not GET HEAD {; deny all; }",
            None,
        ),
        (
            "<LimitExcept HEAD>\nRequire ip 10.0.0.0/8\n</LimitExcept>".to_owned(),
            "if {method} is not GET HEAD {; if not {listed} {; deny all; }; }",
            None,
        ),
        ("<Limit GET POST>\nRequire valid-user\n</Limit>".to_owned(), "if {method} is GET HEAD POST {; LOGIN; }", None),
        ("<LimitExcept GET>\nRequire valid-user\n</LimitExcept>".to_owned(), "if {method} is not GET HEAD {; LOGIN; }", None),
        (format!("Require valid-user\n<Limit GET>\n{granted}\n</Limit>"), "if {method} is not GET HEAD {; LOGIN; }", None),
        (format!("Require valid-user\n{deny}"), "LOGIN; if {method} is not GET HEAD POST {; deny all; }", None),
        ("AllowMethods GET\nAllowMethods POST".to_owned(), "if {method} is not GET HEAD POST {; respond 405; }", None),
        ("AllowMethods GET\nAllowMethods reset".to_owned(), "", None),
        ("SSLRequireSSL".to_owned(), "if {scheme} is http {; deny all; }", None),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("methods-{number}");
        let text = rooted(&name, &format!("<Directory /var/www/staff>\n{STAFF}\n{lines}\n</Directory>"));
        let (text, mut notes) = said_with(&name, &[("httpd.conf", &text), USERS]);
        notes.retain(|note| !note.contains("asks nobody for a password by itself") && !note.contains("nobody is asked for a password"));
        let inner = text.split_once("/staff/* {\n").map_or("", |(_, rest)| rest.split("\n    }\n").next().unwrap());
        let inner = inner.lines().map(str::trim).filter(|line| !line.is_empty()).collect::<Vec<_>>().join("; ");
        if inner != expected.replace("LOGIN", "login /etc/apache2/users \"Staff only\"") || notes != Vec::from_iter(note.map(str::to_owned))
        {
            wrong += &format!("{lines}\n=> {inner}\n{notes:?}\n{}\n\n", if number < 2 { &text } else { "" });
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
}

/// Whom Apache keeps out never gets in: what cannot be said is a mistake.
#[test]
fn rules_for_some_methods_that_cannot_be_said_are_mistakes() {
    let limit = "<LimitExcept GET>\nRequire all denied\n</LimitExcept>";
    let login = "<LimitExcept GET>\nRequire valid-user\n</LimitExcept>";
    let mut wrong = String::new();
    for (number, (lines, inner, expected)) in [
        ("<Limit get>\nRequire all denied\n</Limit>", "", "needs the names of methods in capital letters"),
        ("<Limit GET>\nOptions None\n</Limit>", "", "only reads Require, Order, Allow and Deny there"),
        ("<Limit GET>\nRequire valid-user\n</Limit>\n<Limit POST>\nRequire user alice\n</Limit>", "", "asks for another login"),
        (limit, "Require all granted", "lets in whom the rules around it keep out by the method"),
        (login, "Require all granted", "changes a login that the rules around it ask for with some methods only"),
        (login, "Require user alice", "changes a login that the rules around it ask for with some methods only"),
        ("AllowMethods GET", "AllowMethods GET POST", "allows methods that the section around it does not allow"),
        ("AllowMethods GET", "AllowMethods reset", "allows methods that the section around it does not allow"),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("no-methods-{number}");
        let lines =
            format!("<Directory /var/www/staff>\n{STAFF}\n{lines}\n</Directory>\n<Directory /var/www/staff/in>\n{inner}\n</Directory>");
        let (folder, checked) = folder(&name, &[("httpd.conf", &rooted(&name, &lines)), USERS]);
        let report = checked.report(&folder, true);
        if checked.is_fine() || !report.contains(expected) {
            wrong += &format!("{lines}\n=> {report}\n\n");
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
}

/// A newer Apache may know more words behind a line. They are not left out without a word about it.
#[test]
fn a_word_that_is_new_behind_a_line_is_said() {
    let problems = |lines: &str| -> Vec<String> {
        let text =
            format!("Listen 80\n<VirtualHost *:80>\nServerName example.com\nRedirect / https://example.com/\n{lines}\n</VirtualHost>\n");
        folder("new-behind", &[("httpd.conf", &text)]).1.problems.into_iter().map(|problem| problem.text).collect()
    };
    for (line, text) in [
        ("Options -Indexes +LinksOfTomorrow", "jetgate does not know \"+LinksOfTomorrow\" behind \"Options\""),
        ("ProxyPreserveHost Sometimes", "jetgate does not know \"Sometimes\" behind \"ProxyPreserveHost\""),
        ("ProxyTimeout 60 soft", "jetgate does not know \"soft\" behind \"ProxyTimeout\""),
    ] {
        assert_eq!(problems(line).iter().map(|text| text.to_ascii_lowercase()).collect::<Vec<_>>(), [text.to_ascii_lowercase()]);
    }
    assert_eq!(problems("Options -Indexes +FollowSymLinks\nProxyPreserveHost On\nProxyTimeout 60"), Vec::<String>::new());
}

/// The lines of the site, without the site itself, and what was said about them.
fn inside_one(name: &str, lines: &str) -> (String, Vec<String>) {
    let (text, notes) = said(name, &one_site(lines));
    let start = text.find("{\n").map_or(text.len(), |start| start + 2);
    (text[start..].trim_end_matches("}\n").replace("    ", ""), notes)
}

#[test]
fn servers_in_front_say_who_the_visitor_is() {
    let own =
        "RemoteIPHeader CF-Connecting-IP\nRemoteIPTrustedProxy 173.245.48.0/20 10.1 2400:cb00::/32\nRemoteIPInternalProxy localhost\n";
    let (lines, notes) = inside_one("fronts", own);
    assert_eq!(lines, "trust 173.245.48.0/20 10.1.0.0/16 2400:cb00::/32 from CF-Connecting-IP public except 127.0.0.1 ::1\n");
    assert_eq!(notes, [""; 0]);

    // A site takes from above what it does not say itself.
    let above = format!("RemoteIPInternalProxy 10.0.0.5\nRemoteIPHeader X-Real-IP\n{}", one_site("RemoteIPHeader X-Forwarded-For\n"));
    let (lines, _) = said("fronts-above", &above);
    assert!(lines.contains("trust 10.0.0.5 from X-Real-IP\n"), "{lines}");
    assert!(lines.contains("    trust 10.0.0.5 from X-Forwarded-For\n"), "{lines}");

    // Apache believes everybody then. We believe nobody, and say so.
    let (lines, notes) = inside_one("fronts-all", "RemoteIPHeader X-Forwarded-For\n");
    assert_eq!(lines, "");
    assert!(notes[0].contains("believes none of them"), "{notes:?}");
    let (lines, notes) = inside_one("fronts-none", "RemoteIPTrustedProxy 10.0.0.5\n");
    assert_eq!(lines, "");
    assert!(notes[0].contains("does nothing, because no line RemoteIPHeader"), "{notes:?}");

    let site = one_site("RemoteIPHeader X-Forwarded-For\nRemoteIPTrustedProxyList conf/proxies.txt\n");
    let text = format!("ServerRoot /etc/apache2\n{site}");
    let (folder, checked) =
        folder("fronts-list", &[("httpd.conf", &text), ("conf/proxies.txt", "10.0.0.5 # one\n# none\n10.0.0.6 10.0.0.7\n")]);
    // The folder of the test is not /etc/apache2, so the file is not there.
    assert!(checked.report(&folder, true).contains("/etc/apache2/conf/proxies.txt cannot be read"), "{}", checked.report(&folder, true));
}

/// What is said about a file that has to be refused. Nothing if it is not.
fn refusal(name: &str, text: &str) -> String {
    let (folder, checked) = folder(name, &[("httpd.conf", text)]);
    if checked.is_fine() { String::new() } else { checked.report(&folder, true) }
}

#[test]
fn rules_by_address_need_to_know_the_servers_in_front() {
    let header = "RemoteIPHeader X-Forwarded-For\n";
    let within = |rule: &str| format!("DocumentRoot /var/www\n<Directory /var/www/admin>\n{rule}</Directory>\n");
    let rewrite = |condition: &str| format!("RewriteEngine on\nRewriteCond {condition}\nRewriteRule ^/admin - [F]\n");
    let rules = [
        within("Require local\n"),
        within("Require ip 10.0.0.0/8\n"),
        within("Require ip 203.0.113.0/24 2001:db8::/32\n"),
        within("Require ip 172.0.0.0/8\n"),
        within("Require ip fd00::/8\n"),
        within("<RequireAll>\nRequire all granted\nRequire not ip 192.0.2.9\n</RequireAll>\n"),
        within("Order deny,allow\nDeny from all\nAllow from 192.168\n"),
        within("Order deny,allow\nDeny from all\nAllow from 203.0.113\n"),
        rewrite("%{REMOTE_ADDR} !^10\\."),
        rewrite("%{REMOTE_ADDR} !^1"),
        rewrite("%{REMOTE_ADDR} !^(203\\.0\\.113\\.7|10\\.)"),
        rewrite("%{REMOTE_ADDR} !^203\\.0\\.113\\.7$"),
        rewrite("%{REMOTE_ADDR} !=203.0.113.7"),
        format!("SetEnvIf Remote_Addr ^127\\. near\n{}", within("Require env near\n")),
    ];
    for (number, rule) in rules.iter().enumerate() {
        let report = refusal(&format!("fronts-rule-{number}"), &one_site(&format!("{header}{rule}")));
        assert!(report.contains("RemoteIPInternalProxy 10.0.0.5"), "{rule}: {report}");
        // The header above the sites, and the rule in one of them.
        let report = refusal(&format!("fronts-above-{number}"), &format!("{header}{}", one_site(rule)));
        assert!(report.contains("RemoteIPInternalProxy 10.0.0.5"), "{rule}: {report}");

        // Apache takes a private address from an internal proxy only.
        let (text, _) = said(&format!("fronts-trusted-{number}"), &one_site(&format!("{header}RemoteIPTrustedProxy 10.0.0.5\n{rule}")));
        assert!(text.contains("trust 10.0.0.5 from X-Forwarded-For public\n"), "{text}");

        // What the message offers loads.
        let (text, _) = said(&format!("fronts-internal-{number}"), &one_site(&format!("{header}RemoteIPInternalProxy 10.0.0.5\n{rule}")));
        assert!(text.contains("trust 10.0.0.5 from X-Forwarded-For\n"), "{text}");
    }

    // A site with servers of its own does not need those above the sites. One without them does.
    let own = one_site(&format!("RemoteIPInternalProxy 10.0.0.5\n{}", rules[0]));
    assert_eq!(refusal("fronts-own", &format!("{header}{own}")), "");
    assert_eq!(refusal("fronts-own-trusted", &format!("{header}RemoteIPTrustedProxy 10.0.0.6\n{own}")), "");
    // Nothing goes by the address here.
    for (name, lines) in [
        ("all", within("Require all granted\n")),
        ("old", within("Order allow,deny\nAllow from all\n")),
        ("header", "ProxyPass / http://10.0.0.5/\nRequestHeader set X-Real-IP \"expr=%{REMOTE_ADDR}\"\n".to_owned()),
    ] {
        let (_, notes) = inside_one(&format!("fronts-no-rule-{name}"), &format!("{header}{lines}"));
        assert!(notes.iter().any(|note| note.contains("believes none of them")), "{name}: {notes:?}");
    }
}

#[test]
fn private_addresses_count_only_from_internal_servers_in_front() {
    let header = "RemoteIPHeader X-Forwarded-For\n";
    for (name, servers, expected) in [
        ("trusted", "RemoteIPTrustedProxy 203.0.113.0/24\n", "203.0.113.0/24 from X-Forwarded-For public"),
        ("internal", "RemoteIPInternalProxy 10.0.0.5\n", "10.0.0.5 from X-Forwarded-For"),
        (
            "both",
            "RemoteIPInternalProxy 10.0.0.5\nRemoteIPTrustedProxy 203.0.113.0/24\n",
            "203.0.113.0/24 from X-Forwarded-For public except 10.0.0.5",
        ),
        // In Apache the first line that holds a server decides about it.
        ("covered", "RemoteIPTrustedProxy 10.0.0.0/8\nRemoteIPInternalProxy 10.0.0.5\n", "10.0.0.0/8 from X-Forwarded-For public"),
        ("covered-internal", "RemoteIPInternalProxy 10.0.0.0/8\nRemoteIPTrustedProxy 10.0.0.5\n", "10.0.0.0/8 from X-Forwarded-For"),
        (
            "smaller",
            "RemoteIPTrustedProxy 10.0.0.5\nRemoteIPInternalProxy 10.0.0.0/8\n",
            "10.0.0.5 from X-Forwarded-For public except 10.0.0.0/8",
        ),
    ] {
        let (lines, notes) = inside_one(&format!("fronts-order-{name}"), &format!("{header}{servers}"));
        assert_eq!((&*lines, &*notes), (&*format!("trust {expected}\n"), &[][..]), "{name}");
    }

    // The files that Debian installs: conf-enabled/remoteip.conf and mods-enabled/status.conf.
    let status = "<IfModule mod_status.c>\n<Location /server-status>\nSetHandler server-status\nRequire local\n</Location>\n\
        ExtendedStatus On\n<IfModule mod_proxy.c>\nProxyStatus On\n</IfModule>\n</IfModule>\n";
    for (name, servers, line) in [
        ("trusted", "RemoteIPTrustedProxy 203.0.113.0/24\n", "trust 203.0.113.0/24 from X-Forwarded-For public\n"),
        (
            "both",
            "RemoteIPTrustedProxy 203.0.113.0/24\nRemoteIPInternalProxy 10.0.0.5\n",
            "trust 203.0.113.0/24 from X-Forwarded-For public except 10.0.0.5\n",
        ),
    ] {
        let text = format!("{status}{header}{servers}{}", one_site("DocumentRoot /var/www\n"));
        let (lines, _) = said(&format!("fronts-debian-{name}"), &text);
        assert!(lines.contains(line) && lines.contains("/server-status"), "{lines}");
    }
}

#[test]
fn proxy_with_only_an_order_keeps_everybody_out() {
    let way = "ProxyPreserveHost On\nProxyPass / http://10.0.0.5/\n";
    for (name, about) in [("all", "*"), ("one", "http://10.0.0.5/*")] {
        let section = |lines: &str| format!("<Proxy \"{about}\">\n{lines}</Proxy>\n");
        let closed = section("Order allow,deny\n");
        let (lines, _) = inside_one(&format!("proxy-order-{name}"), &format!("{closed}{way}"));
        assert_eq!(lines, "app http://10.0.0.5\ndeny all\n", "{about}");
        let (lines, _) = said(&format!("proxy-order-above-{name}"), &format!("{closed}{}", one_site(way)));
        assert!(lines.contains("deny all\n"), "{about}: {lines}");
        for (number, open) in ["Order allow,deny\nAllow from all\n", "Order deny,allow\n"].iter().enumerate() {
            let (lines, _) = inside_one(&format!("proxy-open-{name}-{number}"), &format!("{}{way}", section(open)));
            assert_eq!(lines, "app http://10.0.0.5\n", "{about}: {open}");
        }
    }
    let group = |more: &str| {
        one_site(&format!(
            "ProxyPreserveHost On\n<Proxy balancer://shop>\nBalancerMember http://10.0.0.5:8080\n{more}</Proxy>\nProxyPass / balancer://shop/\n"
        ))
    };
    let (lines, _) = said("proxy-order-balancer", &group("Order allow,deny\n"));
    assert!(lines.contains("deny all\n"), "{lines}");
    let (lines, _) = said("proxy-open-balancer", &group("Order allow,deny\nAllow from all\n"));
    assert!(!lines.contains("deny"), "{lines}");
}

#[test]
fn a_port_with_the_proxy_protocol_has_it_for_all_its_sites() {
    let sites = "Listen 8080\nListen 80\n<VirtualHost *:8080>\nServerName a.example.com\nRemoteIPProxyProtocol On\n</VirtualHost>\n\
        <VirtualHost *:8080>\nServerName b.example.com\n</VirtualHost>\n<VirtualHost *:80>\nServerName c.example.com\n</VirtualHost>\n";
    let (lines, _) = said("fronts-protocol", sites);
    let expected = "a.example.com {\n    listen 8080 proxy default\n}\n\nb.example.com {\n    listen 8080 proxy\n}\n\n\
        http://c.example.com, http://* {}\n";
    assert_eq!(lines, expected);
    let (lines, _) = said("fronts-protocol-usual", &one_site("RemoteIPProxyProtocol On\n"));
    assert_eq!(lines, "example.com {\n    listen 80 proxy default\n}\n");
}

#[test]
fn a_site_can_enable_early_hints() {
    let (lines, notes) = said("hints-override", &format!("H2EarlyHints Off\n{}", one_site("H2EarlyHints On\n")));
    assert!(at(&lines, "/", |settings| settings.early_hints), "{lines}");
    assert!(notes.is_empty(), "{notes:?}");
    let (lines, _) = said("hints-inherit", &format!("H2EarlyHints Off\n{}", one_site("")));
    assert!(!at(&lines, "/", |settings| settings.early_hints), "{lines}");
}

#[test]
fn lines_about_the_server_itself() {
    let text = format!(
        "GracefulShutdownTimeout 90\nH2Push on\nH2ModernTLSOnly off\nThreadStackSize 1\n{}",
        one_site("H2EarlyHints off\nServerPath /a\nStrictHostCheck ON\n")
    );
    let (lines, notes) = said("server-itself", &text);
    assert_eq!(lines, "finish-within 90s\n\nhttp://example.com {\n    early-hints off\n}\n");
    let done = "jetgate does this by itself or has no use for it: H2ModernTLSOnly, H2Push, ThreadStackSize";
    assert_eq!(notes, [done, "only browsers from before 2010 need this: ServerPath"]);
    for (name, line, expected) in [
        ("error", "Error \"Copy the example first\"\n", "the file says itself that something is not right: Copy the example first"),
        ("hints", "H2EarlyHints Later\n", "expected On or Off"),
        ("hints-earlier", "H2EarlyHints Later\nH2EarlyHints On\n", "expected On or Off"),
        ("windows", "ISAPIFakeAsync on\n", "Apache does not know \"ISAPIFakeAsync on\" on Linux either"),
        ("name-in-front", "RemoteIPHeader A\nRemoteIPTrustedProxy proxy.internal\n", "\"proxy.internal\" is not an address"),
        ("told", "RemoteIPHeader A\nRemoteIPTrustedProxy 10.0.0.1\nRemoteIPProxiesHeader B\n", "which servers the request came through"),
        ("exceptions", "RemoteIPProxyProtocol On\nRemoteIPProxyProtocolExceptions 10.0.0.1\n", "a port of their own"),
    ] {
        let (folder, checked) = folder(&format!("server-{name}"), &[("httpd.conf", &one_site(line))]);
        let report = checked.report(&folder, true);
        assert!(!checked.is_fine() && report.contains(expected), "{name}: {report}");
    }
}

#[test]
fn who_answers_can_be_said_in_the_rarer_ways() {
    let keeps = "ProxyPreserveHost On\n";
    let mut wrong = String::new();
    for (name, lines, expected, note) in [
        (
            "way-pattern",
            "ProxyPassMatch ^/(app|api)/(.*)$ http://10.0.0.5:8080/$1/$2 timeout=20\n",
            "/app/* {\napp http://10.0.0.5:8080\ntimeout answer 20s\n}\n/api/* {\napp http://10.0.0.5:8080\ntimeout answer 20s\n}\n",
            "",
        ),
        (
            "way-section",
            "<LocationMatch \"^/api/(.*)$\">\nProxyPassMatch http://10.0.0.5:8080/v2/$1\n</LocationMatch>\n",
            "/api/* {\napp http://10.0.0.5:8080/v2/\n}\n",
            "",
        ),
        (
            "way-set",
            "ProxyPass / http://10.0.0.5:8080/ timeout=9\nProxySet http://10.0.0.5:8080 timeout=300\n\
             <Proxy http://10.0.0.5:8080>\nProxySet connectiontimeout=3\nRequire ip 10.0.0.0/8\n</Proxy>\n",
            "app http://10.0.0.5:8080\ntimeout connect 3s\ntimeout answer 300s\nallow 10.0.0.0/8\n",
            "",
        ),
        (
            "way-above",
            "<Proxy http://10.0.0.5:8080>\nProxySet timeout=7\n</Proxy>\nProxyPass / http://10.0.0.5:8080/a/ timeout=9\n",
            "app http://10.0.0.5:8080/a/\ntimeout answer 7s\n",
            "Apache leaves \"timeout=9\" out here, because line 5 says before",
        ),
        ("way-nobody", "ProxySet http://10.0.0.9 timeout=7\nProxyPass / http://10.0.0.5/\n", "app http://10.0.0.5\n", "does nothing"),
        (
            "way-part",
            "<Proxy \"http://10.0.0.5/admin/*\">\nRequire ip 10.0.0.0/8\n</Proxy>\nProxyPass / http://10.0.0.5/\n",
            "app http://10.0.0.5\n/admin/* {\nallow 10.0.0.0/8\n}\n",
            "",
        ),
        (
            "way-balancer",
            "<Proxy balancer://shop>\nBalancerMember http://10.0.0.5:8080\nRequire ip 10.0.0.0/8\n</Proxy>\nProxyPass / balancer://shop/\n",
            "10.0.0.5:8080 pause 60s\n}\nhttp://example.com, http://* {\napp http://shop\nallow 10.0.0.0/8\n",
            "",
        ),
        // What `<Location>` says comes later and counts.
        (
            "way-later",
            "<Location />\nRequire ip 192.168.0.0/16\n</Location>\nProxyPass / http://10.0.0.5/\n\
             <ProxyMatch \"^http://10\\.0\\.0\\.5/.*\">\nRequire ip 10.0.0.0/8\n</ProxyMatch>\n",
            "app http://10.0.0.5\nallow 192.168.0.0/16\n",
            "",
        ),
        (
            "way-status",
            "DocumentRoot /var/www\nRemoveHandler .cgi\n<Location /server-status>\nSetHandler server-status\nRequire ip 10.0.0.0/8\n</Location>\n",
            "files /var/www\n/server-status {\nallow 10.0.0.0/8\nmetrics\n}\n/server-status/* {\nallow 10.0.0.0/8\nmetrics\n}\n",
            "the numbers of jetgate",
        ),
        // The application answers for this address too.
        (
            "way-no-status",
            "ProxyPass / http://10.0.0.5/\n<Location /server-status>\nSetHandler server-status\n</Location>\n",
            "app http://10.0.0.5\n",
            "the numbers of jetgate",
        ),
        (
            "way-kept-status",
            "ProxyPass /server-status !\nProxyPass / http://10.0.0.5/\n<Location /server-status>\nSetHandler server-status\n</Location>\n",
            "app http://10.0.0.5\n/server-status {\nmetrics\n}\n/server-status/* {\nmetrics\n}\n",
            "the numbers of jetgate",
        ),
    ] {
        let (text, notes) = inside_one(name, &format!("{keeps}{lines}"));
        let is_said = if note.is_empty() { notes.is_empty() } else { notes.iter().any(|one| one.contains(note)) };
        if text.replace("\n\n", "\n") != expected.trim_end_matches("}\n") || !is_said {
            wrong += &format!("{name}:\n{text}{notes:?}\n");
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
}

#[test]
fn servers_of_a_balancer_are_asked_how_they_are() {
    let server =
        |keys: &str| format!("BalancerMember http://10.0.0.5:8080 retry=10 {keys}\nBalancerMember http://10.0.0.6:8080 retry=10 {keys}\n");
    let site = |above: &str, members: &str| {
        format!("ProxyPreserveHost On\n{above}<Proxy balancer://shop>\n{members}</Proxy>\nProxyPass / balancer://shop/\n")
    };
    let mut wrong = String::new();
    for (name, above, keys, expected) in [
        ("health", "", "hcmethod=GET hcuri=/health", "check /health every 30s fails 1 passes 1\n"),
        ("health-tcp", "", "hcmethod=TCP hcinterval=5 hcpasses=2 hcfails=3", "check every 5s fails 3 passes 2\n"),
        (
            "health-template",
            "ProxyHCExpr ok {%{REQUEST_STATUS} =~ /^[24]/}\nProxyHCTemplate usual hcmethod=GET hcuri=/up hcexpr=ok hcinterval=10\n",
            "hctemplate=usual hcinterval=2",
            "check /up every 2s fails 1 passes 1 status 200-299 400-499\n",
        ),
        ("health-none", "", "hcmethod=None", ""),
    ] {
        let (text, notes) = said(name, &one_site(&site(above, &server(keys))));
        if !text.contains(expected) || !notes.is_empty() || expected.is_empty() && text.contains("check") {
            wrong += &format!("{name}:\n{text}{notes:?}\n");
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
}

#[test]
fn what_a_proxy_section_cannot_say_here_is_a_mistake() {
    let mut wrong = String::new();
    for (name, lines, part) in [
        (
            "way-below",
            "DocumentRoot /srv\n<Proxy *>\nRequire ip 10.0.0.0/8\n</Proxy>\nProxyPass /a !\nProxyPass / http://10.0.0.5/\n",
            "but not for all",
        ),
        (
            "way-letters",
            "<Proxy http://10.0.0.5/ad>\nRequire ip 10.0.0.0/8\n</Proxy>\nProxyPass / http://10.0.0.5/\n",
            "a part of the addresses",
        ),
        ("way-names", "ProxyPassMatch ^/(.*\\.gif)$ http://10.0.0.5/$1\n", "cannot translate"),
        ("way-unnamed", "ProxyPass / http://10.0.0.5/\nProxySet timeout=5\n", "does not name the application"),
        (
            "way-checks",
            "<Proxy balancer://a>\nBalancerMember http://10.0.0.5 hcmethod=TCP\nBalancerMember http://10.0.0.6\n</Proxy>\nProxyPass / balancer://a/\n",
            "checked in another way",
        ),
        (
            "way-body",
            "ProxyHCExpr up {hc('body') =~ /up/}\n<Proxy balancer://a>\nBalancerMember http://10.0.0.5 hcmethod=GET hcexpr=up\n</Proxy>\nProxyPass / balancer://a/\n",
            "goes by the status",
        ),
    ] {
        let (folder, checked) = folder(name, &[("httpd.conf", &one_site(&format!("ProxyPreserveHost On\n{lines}")))]);
        let said = checked.report(&folder, true);
        if checked.is_fine() || !said.contains(part) {
            wrong += &format!("{name}:\n{said}\n");
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
}

/// The lines `links` of a site, each with the block that it stands in.
fn links_of(text: &str) -> Vec<(String, String)> {
    let (mut blocks, mut found) = (Vec::new(), Vec::new());
    for line in text.lines().map(str::trim) {
        if let Some(head) = line.strip_suffix(" {") {
            blocks.push(head.to_owned());
        } else if line == "}" {
            blocks.pop();
        } else if line.starts_with("links ") {
            found.push((blocks[1..].join(" "), line.to_owned()));
        }
    }
    found
}

#[test]
fn options_say_which_links_count() {
    let folder = |path: &str, lines: &str| format!("<Directory {path}>\n{lines}\n</Directory>\n");
    let html = |lines: &str| folder("/var/www/html", lines);
    let up = |lines: &str| folder("/var/www/html/up", lines);
    let cases = [
        (html("Options None"), vec![("", "links off")]),
        (html("Options Indexes"), vec![("", "links off")]),
        (html("Options -FollowSymLinks"), vec![("", "links off")]),
        (html("Options -All"), vec![("", "links off")]),
        (html("Options All"), vec![]),
        (html("Options FollowSymLinks"), vec![]),
        // Both together ask for the same user.
        (html("Options +SymLinksIfOwnerMatch"), vec![("", "links same-owner")]),
        (html("Options FollowSymLinks SymLinksIfOwnerMatch"), vec![("", "links same-owner")]),
        (html("Options -FollowSymLinks +SymLinksIfOwnerMatch"), vec![("", "links same-owner")]),
        // What counts in a folder begins there, and not at the folder of the site.
        (up("Options -FollowSymLinks"), vec![("/up/*", "links off from /var/www/html/up")]),
        (html("Options None") + &up("Options +FollowSymLinks"), vec![("", "links off"), ("/up/*", "links on")]),
        (html("Options None") + &up("Options Indexes"), vec![("", "links off")]),
        (html("Options None") + &up("Options SymLinksIfOwnerMatch"), vec![("", "links off"), ("/up/*", "links same-owner")]),
        (folder("/", "Options None"), vec![("", "links off from /")]),
        (folder("/", "Options None") + &html("Options FollowSymLinks"), vec![]),
        (folder("/var/*/html", "Options SymLinksIfOwnerMatch"), vec![("", "links same-owner")]),
        (html("Options None") + "Alias /doc /usr/share/doc", vec![("", "links off"), ("/doc/*", "links on")]),
        (html("Options None") + "Alias /doc /usr/share/doc\n" + &folder("/usr/share/doc", "Options Indexes"), vec![("", "links off")]),
        (
            folder("/usr/share/doc/a", "Options None") + "Alias /doc /usr/share/doc",
            vec![("/doc/* /doc/a/*", "links off from /usr/share/doc/a")],
        ),
    ];
    for (number, (lines, expected)) in cases.into_iter().enumerate() {
        let (text, _) = said(&format!("links-{number}"), &in_html(&lines));
        let mut found = links_of(&text);
        // A folder that is not there yet may become a file, so its address has the same line.
        found.retain(|(block, _)| block.is_empty() || block.ends_with("/*"));
        let expected: Vec<_> = expected.into_iter().map(|(block, line)| (block.to_owned(), line.to_owned())).collect();
        assert_eq!(found, expected, "{lines}\n{text}");
    }
    let (_, notes) = said("links-nowhere", &in_html("<Location /a>\nOptions -FollowSymLinks\n</Location>"));
    assert!(notes.iter().any(|note| note.contains("says nothing about links here")), "{notes:?}");
}

/// Apache asks about a link before it reads what is said about the folder behind it.
#[test]
fn a_folder_behind_a_link_does_not_open_the_link() {
    let folder = place("links-behind");
    let www = folder.join("www").display().to_string();
    let about = |path: &str, lines: &str| format!("<Directory {www}{path}>\n{lines}\n</Directory>\n");
    let html = about("", "Options None\nAllowOverride All\nRequire all granted");
    let cases = [
        (about("/link", "Options FollowSymLinks"), vec!["links off"]),
        (about("/link/deep", "Options FollowSymLinks"), vec!["links off"]),
        (about("/plain", "Options FollowSymLinks"), vec!["links off", "links on"]),
        (about("/l*", "Options FollowSymLinks"), vec!["links off"]),
        ("<DirectoryMatch /www/plain>\nOptions FollowSymLinks\n</DirectoryMatch>\n".to_owned(), vec!["links off"]),
        (format!("Alias /al {www}/link\n{}", about("/link", "Options FollowSymLinks")), vec!["links off", "links off from TOP/www"]),
    ];
    for (lines, expected) in cases {
        let main = format!("Listen 80\n<VirtualHost *:80>\nServerName a.test\nDocumentRoot {www}\n{html}{lines}</VirtualHost>\n");
        let files = [("www/plain/a.txt", ""), ("out/deep/a.txt", ""), ("out/.htaccess", "Options +FollowSymLinks")];
        let (text, _) = with_links("links-behind", &main, &files, &[("../out", "www/link")]);
        let mut found: Vec<_> = links_of(&text).into_iter().map(|(_, line)| line.replace(folder.to_str().unwrap(), "TOP")).collect();
        found.dedup();
        assert_eq!(found, expected, "{lines}\n{text}");
    }
}

#[test]
fn links_behind_a_star_stay_closed_and_a_note_says_so() {
    let folder = |path: &str, lines: &str| format!("<Directory /var/www/html{path}>\n{lines}\n</Directory>\n");
    let hint = |notes: &[String]| notes.iter().any(|note| note.contains("links in <Directory /var/www/html/l*> are not followed here"));
    let (text, notes) = said("links-star", &in_html(&(folder("", "Options None") + &folder("/l*", "Options FollowSymLinks"))));
    assert!(!text.contains("links on") && hint(&notes), "{text}\n{notes:?}");
    let (text, notes) = said("links-star-open", &in_html(&folder("/l*", "Options FollowSymLinks")));
    assert!(!text.contains("links ") && !hint(&notes), "{text}\n{notes:?}");
}

#[test]
fn a_file_that_comes_later_is_closed_too() {
    let (text, _) = said("file-later", &in_html("<Directory /var/www/html/open.html>\nRequire all denied\n</Directory>"));
    assert!(text.contains("/open.html {\n        deny all") && text.contains("/open.html/* {\n        deny all"), "{text}");
}

#[test]
fn a_name_that_an_earlier_site_takes_is_taken_from_the_later_one() {
    let site = |port: &str, names: &str| {
        let (first, others) = names.split_once(' ').unwrap_or((names, ""));
        let others = if others.is_empty() { String::new() } else { format!("ServerAlias {others}\n") };
        format!("<VirtualHost *:{port}>\nServerName {first}\n{others}DocumentRoot /var/www/{}\n</VirtualHost>\n", &first[..1])
    };
    let start = "Listen 80\nListen 8080\n<Directory /var/www>\nRequire all granted\n</Directory>\n";
    let text = |name: &str, sites: &[String]| said(name, &format!("{start}{}", sites.concat()));
    let (ours, notes) = text("names-taken", &[site("80", "a.test *.test"), site("80", "b.test b.example")]);
    assert!(!ours.contains("http://b.test") && ours.contains("http://b.example"), "{ours}");
    assert!(notes.iter().any(|note| note.contains("Apache gives b.test to the site above that has the name *.test")), "{notes:?}");
    for (name, sites) in [
        ("names-before", [site("80", "b.test"), site("80", "a.test *.test")]),
        ("names-port", [site("8080", "a.test *.test"), site("80", "b.test")]),
        ("names-other", [site("80", "a.test *.example"), site("80", "b.test")]),
    ] {
        let (ours, notes) = text(name, &sites);
        assert!(ours.contains("b.test") && !notes.iter().any(|note| note.contains("Apache gives")), "{name}: {ours}\n{notes:?}");
    }
    // `www.*` is a pattern here, and a name such as `*.test` would be asked before it.
    for (number, (first, later)) in [("www.*", "*.test"), ("?.test", "*.test"), ("b.*", "*.b.test *.test")].into_iter().enumerate() {
        let (ours, _) =
            text(&format!("names-both-{number}"), &[site("80", &format!("a.test {first}")), site("80", &format!("c.example {later}"))]);
        assert!(ours.contains("http://c.example, http://~^.*\\.") && !ours.contains("//*."), "{first} {later}: {ours}");
    }
    let (ours, _) = text("names-wild", &[site("80", "a.test *.test"), site("80", "b.example www.*")]);
    assert!(ours.contains("*.test") && ours.contains("~^www\\..*$"), "{ours}");
}

#[test]
fn a_condition_about_the_request_sees_every_slash() {
    let rule = "RewriteEngine On\nRewriteCond %{THE_REQUEST} /admin\nRewriteRule .* - [F]\n";
    let slashes = "if {path.raw} ~* %2f {";
    for (number, (lines, is_there)) in [
        (rule.to_owned(), true),
        (format!("AllowEncodedSlashes Off\n{rule}"), true),
        (format!("AllowEncodedSlashes NoDecode\n{rule}"), true),
        (format!("AllowEncodedSlashes On\n{rule}"), false),
        (format!("AllowEncodedSlashes NoDecode\nProxyPass / http://127.0.0.1:3000/\n{rule}"), false),
        (rule.replace("THE_REQUEST", "REQUEST_URI"), false),
    ]
    .into_iter()
    .enumerate()
    {
        let (text, _) = said(&format!("slashes-{number}"), &in_html(&lines));
        assert_eq!(text.contains(slashes), is_there, "{lines}\n{text}");
    }
    // The application gets such an address, and the files beside it do not.
    let (text, _) =
        said("slashes-beside", &in_html(&format!("AllowEncodedSlashes NoDecode\nProxyPass /a.b/ http://127.0.0.1:3000/\n{rule}")));
    assert!(text.contains("if {path.raw} ~* %2f and {path} !~ ^(?:/a\\.b/) {\n        respond 404"), "{text}");
}

#[test]
fn a_group_without_a_rule_stops_the_start() {
    for group in ["RequireAll", "RequireAny", "RequireNone"] {
        let lines = format!("<Location /a>\n<{group}>\n</{group}>\n</Location>");
        let report = refusal(&format!("empty-{group}"), &in_html(&lines));
        assert!(report.contains("does not say who gets in"), "{group}: {report}");
    }
    for lines in ["Require not ip 192.0.2.7", "<RequireNone>\nRequire ip 192.0.2.7\n</RequireNone>\nRequire not ip 192.0.2.8"] {
        let lines = format!("<Location /a>\n<RequireAll>\n{lines}\n</RequireAll>\n</Location>");
        let report = refusal("only-not", &in_html(&lines));
        assert!(report.contains("only says who stays out"), "{report}");
    }
}
