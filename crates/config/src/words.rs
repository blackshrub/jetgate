//! Every line that the language knows, with an example. Messages and the manual are made from this.

/// Where a line may stand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// Only above the sites.
    Top,
    /// Only in a site.
    Site,
    /// In a site or in a block for a path. Above the sites it holds for all of them.
    Anywhere,
}

use Place::{Anywhere, Site, Top};

/// The name of a line, where it may stand, an example, and what it does.
pub const LINES: &[(&str, Place, &str, &str)] = &[
    // Who answers.
    ("files", Anywhere, "files /var/www", "Answers with the files of a folder."),
    ("file", Anywhere, "file /var/www/{1}.png", "Answers with one file."),
    ("app", Anywhere, "app 10.0.0.5:8080, 10.0.0.6:8080", "Passes requests on to an application. Several addresses share the work."),
    ("php", Anywhere, "php /run/php/php-fpm.sock", "Runs the PHP scripts of the folder."),
    ("fastcgi", Anywhere, "fastcgi 127.0.0.1:9000", "Passes requests on over FastCGI."),
    ("redirect", Anywhere, "redirect https://example.com{uri}", "Sends visitors to another address, with 301 or the number before it."),
    ("respond", Anywhere, "respond 404 \"Nothing here\"", "Answers with a number, and a text if there is one."),
    ("metrics", Anywhere, "metrics", "Answers with the numbers of the server."),
    // Files.
    ("index", Anywhere, "index index.html", "The file that stands for a folder."),
    (
        "try",
        Anywhere,
        "try {path} {path}/ /index.html",
        "Looks for the first of these. The last one is what is done otherwise: a path, a number or an @block.",
    ),
    ("list", Anywhere, "list on", "Shows what is in a folder without an index."),
    ("type", Anywhere, "type application/wasm wasm", "The type of files with these endings."),
    ("default-type", Anywhere, "default-type text/plain", "The type of all other files."),
    ("charset", Anywhere, "charset utf-8", "Written behind the type of texts."),
    // What visitors get.
    ("header", Anywhere, "header X-Frame-Options DENY", "Sets a header. With + it is added, with - it is removed."),
    ("errors", Anywhere, "errors 500 502 503 504 /50x.html", "Shows a page for these numbers."),
    ("errors-from-app", Anywhere, "errors-from-app on", "Uses these pages for errors of the application too."),
    ("expires", Anywhere, "expires 30d", "How long browsers keep it."),
    ("compress", Anywhere, "compress gzip brotli zstd over 1KB", "How texts are made smaller."),
    ("ready-made", Anywhere, "ready-made on", "Uses files like style.css.br that lie there already."),
    ("speed", Anywhere, "speed 1MB", "How many bytes an answer gets in a second."),
    // Who may do what.
    ("allow", Anywhere, "allow 10.0.0.0/8", "Lets these addresses in, and nobody else."),
    ("deny", Anywhere, "deny 203.0.113.7", "Keeps these addresses out."),
    ("login", Anywhere, "login /etc/jetgate/users", "Asks for a name and a password."),
    (
        "ask",
        Anywhere,
        "ask /check { set {who} {app.header.x-user} }",
        "Asks this path whether a request may pass, and keeps something of the answer.",
    ),
    ("need", Anywhere, "need any", "One of allow, login and ask is enough. Otherwise all of them have to agree."),
    ("except", Anywhere, "except GET { deny all }", "Rules for all other methods."),
    ("internal", Anywhere, "internal", "Only the server itself may come here."),
    ("limit", Anywhere, "limit 20/s per client", "How many requests or connections one visitor may have."),
    ("limit-status", Anywhere, "limit-status 429", "The number for those over a limit."),
    ("upload", Anywhere, "upload 50MB", "How large the body of a request may be."),
    ("rules", Anywhere, "rules on /etc/jetgate/own.conf", "The rules that every request has to pass: on, watch, off, or files."),
    ("trust", Anywhere, "trust 10.0.0.0/8 from X-Forwarded-For", "Believes these addresses when they say who the visitor is."),
    // The application.
    (
        "app-header",
        Anywhere,
        "app-header X-Real-IP {client}",
        "Sets a header that the application gets. With - it is removed. Host and X-Forwarded-For are always there.",
    ),
    ("hide", Anywhere, "hide X-Powered-By", "Leaves out a header of the application."),
    ("app-redirect", Anywhere, "app-redirect http://localhost:3000/ /", "Rewrites the start of the application's redirects."),
    (
        "app-certificate",
        Anywhere,
        "app-certificate checked",
        "How the certificate of an application with https:// is checked: any, checked, or a file.",
    ),
    ("retry", Anywhere, "retry failure timeout 502 503", "When a request is sent to another address of the application."),
    ("timeout", Anywhere, "timeout answer 60s", "How long something may take: head, body, idle, send, connect, app-send or answer."),
    // The cache.
    ("cache", Anywhere, "cache 10m", "Keeps answers this long if they do not say it themselves."),
    ("cache-key", Anywhere, "cache-key {host}{uri}", "What makes two requests the same."),
    ("cache-skip", Anywhere, "cache-skip {cookie.session}", "Asks the application if one of these is there."),
    ("cache-leave-out", Anywhere, "cache-leave-out {cookie.session}", "Does not keep the answer if one of these is there."),
    ("cache-stale", Anywhere, "cache-stale failure updating", "When an old answer is good enough."),
    ("cache-together", Anywhere, "cache-together 5s", "Lets those who want the same wait for one of them."),
    ("cache-ignore", Anywhere, "cache-ignore Set-Cookie", "Headers of the application that the cache does not listen to."),
    ("cache-uses", Anywhere, "cache-uses 2", "Keeps an answer only once it was asked for so often."),
    ("log", Anywhere, "log /var/log/jetgate/access.log", "Writes a line for every request."),
    // Steps.
    ("set", Anywhere, "set {name} {header.x-name}", "Gives a name to a value."),
    ("rewrite", Anywhere, "rewrite ^/old/(.*)$ /new/{1}", "Changes the path."),
    ("if", Anywhere, "if {method} is POST { respond 405 }", "Does this only for some requests."),
    ("break", Anywhere, "break", "Leaves out the steps that follow."),
    // A site.
    ("listen", Site, "listen 8080", "The addresses and ports of this site."),
    (
        "certificate",
        Site,
        "certificate /etc/ssl/chain.pem /etc/ssl/key.pem",
        "The certificate and its key. Without this line, jetgate gets one by itself.",
    ),
    ("tls", Site, "tls 1.2 1.3", "The versions of TLS."),
    ("tls-ciphers", Site, "tls-ciphers TLS_AES_128_GCM_SHA256", "The ciphers, the best first."),
    ("client-certificates", Site, "client-certificates /etc/ssl/ca.pem", "Lets in only those with a certificate from this authority."),
    ("match", Site, "match like nginx", "Chooses among the blocks as nginx does."),
    // The server.
    ("workers", Top, "workers 8", "How many cores to use."),
    ("user", Top, "user www-data", "Who the server becomes once it has opened its ports."),
    ("include", Top, "include sites/*.conf", "Reads other files here."),
    ("certificates", Anywhere, "certificates letsencrypt me@example.com", "Who gives the certificates, and whom to write to."),
    ("dns", Top, "dns 1.1.1.1", "Where names are looked up."),
    ("group", Top, "group shop { 10.0.0.5:8080 }", "Gives a name to the addresses of an application."),
    ("map", Top, "map {mobile} from {header.user-agent} { ~*phone 1 }", "Gives a value for a value."),
    ("log-format", Top, "log-format short \"{client} {request} {status}\"", "What a line of a log looks like."),
    ("cache-store", Top, "cache-store pictures 1GB", "Makes a cache of its own."),
];

pub fn example(name: &str) -> &'static str {
    LINES.iter().find(|(known, ..)| *known == name).map_or("", |(_, _, example, _)| example)
}

/// What people write who come from another server, and what it is here.
pub const ELSEWHERE: &[(&str, &str)] = &[
    ("root", "files"),
    ("alias", "files"),
    ("proxy_pass", "app"),
    ("reverse_proxy", "app"),
    ("proxy", "app"),
    ("backend", "app"),
    ("upstream", "group"),
    ("server_name", "the names before the block"),
    ("server", "the names before the block"),
    ("location", "the path before the block"),
    ("return", "redirect or respond"),
    ("add_header", "header"),
    ("proxy_set_header", "app-header"),
    ("header_up", "app-header"),
    ("client_max_body_size", "upload"),
    ("limit_req", "limit"),
    ("limit_conn", "limit"),
    ("auth_basic", "login"),
    ("basic_auth", "login"),
    ("basicauth", "login"),
    ("auth_request", "ask"),
    ("try_files", "try"),
    ("error_page", "errors"),
    ("autoindex", "list"),
    ("file_server", "files"),
    ("php_fastcgi", "php"),
    ("fastcgi_pass", "php or fastcgi"),
    ("gzip", "compress"),
    ("encode", "compress"),
    ("brotli", "compress"),
    ("ssl_certificate", "certificate"),
    ("access_log", "log"),
    ("proxy_cache", "cache"),
    ("redir", "redirect"),
    ("rewrite_rule", "rewrite"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_line_is_there_once_and_begins_its_example() {
        for (at, (name, _, example, about)) in LINES.iter().enumerate() {
            assert!(LINES[..at].iter().all(|(other, ..)| other != name), "{name}");
            assert!(example.split(' ').next() == Some(name) && about.ends_with('.'), "{name}");
        }
    }
}
