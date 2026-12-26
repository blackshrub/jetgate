//! Configurations of Apache, and what they become.
use config::{
    apache,
    report::{Checked, Kind, check},
    tree::Sources,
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
