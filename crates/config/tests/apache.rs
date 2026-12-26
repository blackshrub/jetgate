//! Configurations of Apache, and what they become.
use config::{
    apache,
    report::{Checked, Kind, check},
    tree::{Sources, write},
};
use std::{env, fs, path::PathBuf};

/// Writes files into a folder of their own, and reads the first one.
fn folder(name: &str, files: &[(&str, &str)]) -> (PathBuf, Checked) {
    let folder = env::temp_dir().join(format!("jetgate-apache-{name}-{}", std::process::id()));
    for (path, text) in files {
        let path = folder.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let checked = check(&folder);
    fs::remove_dir_all(&folder).unwrap();
    (folder, checked)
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
    assert!(!checked.is_fine(), "nobody may believe that the sites work already");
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
    let (folder, checked) = folder(name, &[("httpd.conf", text)]);
    assert!(checked.is_fine(), "{}", checked.report(&folder, true));
    // The folder was only there for the check.
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("httpd.conf"), text).unwrap();
    let mut sources = Sources::default();
    let lines = apache::read(&mut sources, &folder.join("httpd.conf")).ok().unwrap();
    fs::remove_dir_all(&folder).unwrap();
    let said = apache::translate(&sources, &lines);
    (write(&said.lines), said.notes.into_iter().map(|note| note.text).collect())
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
fn what_stays_out_is_said_once_for_each_name() {
    let cases = [
        (
            "Foo bar",
            "4:5: jetgate does not know \"Foo bar\", so what it does would be missing\n  4 |     Foo bar\n    |     ^^^\n  \
             Take the line out if it is a slip. If you can do without it, write \"# jetgate: skip\" above it.\n\n1 mistake in 1 file",
        ),
        (
            "ProxyPass /api http://127.0.0.1:3000/\n    ProxyPass /shop http://127.0.0.1:4000/",
            "4:5: this version cannot translate \"ProxyPass /api http://127.0.0.1:3000/\" yet\n  \
             4 |     ProxyPass /api http://127.0.0.1:3000/\n    |     ^^^^^^^^^\n  \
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
            "CustomLog /var/log/httpd/example.log combined env=!dontlog",
            "4:51: \"env=!dontlog\" picks the requests for this log, and this version cannot do that yet, so all of them would be in it\n  4 |     CustomLog /var/log/httpd/example.log combined env=!dontlog\n    |                                                   ^^^^^^^^^^^^\n  Take out env=!dontlog if the log may have every request.\n\n1 mistake in 1 file",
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
fn a_site_that_only_sends_people_to_https_stays_out() {
    let certbot = "RewriteEngine on\nRewriteCond %{SERVER_NAME} =www.example.com [OR]\nRewriteCond %{SERVER_NAME} =example.com\n\
         RewriteRule ^ https://%{SERVER_NAME}%{REQUEST_URI} [END,NE,R=permanent]";
    let by_hand = "RewriteEngine On\nRewriteCond %{HTTPS} !=on\nRewriteRule ^/?(.*)$ https://%{HTTP_HOST}/$1 [R=301,L]";
    let one = "ServerName example.com";
    let two = "ServerName example.com\nServerAlias www.example.com";
    for (name, names, lines) in [
        ("way-plain", one, "Redirect permanent / https://example.com/"),
        ("way-match", one, "RedirectMatch ^/(.*)$ https://example.com/$1"),
        ("way-certbot", two, certbot),
        ("way-by-hand", two, by_hand),
    ] {
        let (lines, notes) = said(name, &with_https(names, lines));
        let heads = if names == one { "example.com" } else { "example.com, www.example.com" };
        assert_eq!(lines, format!("{heads}, https://* {{\n    files /var/www/example\n}}\n"), "{name}");
        let needless = notes.iter().filter(|note| note.contains("not needed")).collect::<Vec<_>>();
        assert_eq!(needless, ["\"<VirtualHost *:80>\" is not needed: visitors of port 80 are sent to HTTPS anyway"], "{name}");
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
    assert_eq!(notes[0], "\"http://example.com\" is not needed: visitors of port 80 are sent to HTTPS anyway");
    // A part that stays on port 80 is not lost: the rule has to be written by hand.
    let part = "RewriteEngine on\nRewriteCond %{REQUEST_URI} !^/api/\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R,L]";
    let (folder, checked) = folder("way-part", &[("httpd.conf", &with_https(one, part))]);
    assert!(checked.report(&folder, true).contains("cannot translate \"RewriteCond %{REQUEST_URI} !^/api/\" yet"));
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
