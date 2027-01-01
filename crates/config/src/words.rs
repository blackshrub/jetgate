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
    /// In a site or in a block for a path. Above the sites nobody would know which one it is for.
    Inside,
    /// Only in a site with `tcp://` or `tls://`.
    Stream,
}

use Place::{Anywhere, Inside, Site, Stream, Top};

macro_rules! lines {
    ($(($name:literal, $place:ident, $example:literal, $about:literal $(,)?),)*) => {
        /// Where a line with this name may stand, if there is one.
        pub fn place(name: &str) -> Option<Place> {
            Some(match name {
                $($name => $place,)*
                _ => return None,
            })
        }

        /// Lines that are right, the usual one first.
        pub fn examples(name: &str) -> &'static str {
            match name {
                $($name => $example,)*
                _ => "",
            }
        }

        /// All of it in one text, which costs no memory in a running server.
        const LINES: &str = concat!($($name, "\0", $example, "\0", $about, "\0",)*);
    };
}

// The name of a line, where it may stand, an example, and what it does.
lines! {
    // Who answers.
    ("files", Inside, "files /var/www", "Answers with the files of a folder."),
    ("file", Inside, "file /var/www/{1}.png", "Answers with one file."),
    (
        "app",
        Inside,
        "app 127.0.0.1:3000\napp 10.0.0.5:8080, 10.0.0.6:8080\napp unix:/run/app.sock\napp https://api.example.com\napp h2c://10.0.0.1:8080\napp grpc://127.0.0.1:50051",
        "Passes requests on to an application. Several addresses share the work.",
    ),
    (
        "php",
        Inside,
        "php /run/php/php-fpm.sock\nphp 127.0.0.1:9000, 127.0.0.1:9001\nphp 127.0.0.1:9000 { root /var/www/html; param APP_ENV production }",
        "Runs the PHP scripts of the folder. In a block stands what is not as usual: root, index, split, param, keep.",
    ),
    (
        "fastcgi",
        Inside,
        "fastcgi 127.0.0.1:9000\nfastcgi 127.0.0.1:9000 { param SCRIPT_FILENAME /app/run.py; keep }",
        "Passes requests on over FastCGI.",
    ),
    (
        "uwsgi",
        Inside,
        "uwsgi 127.0.0.1:3031\nuwsgi unix:/run/app.sock { param UWSGI_SCHEME https }",
        "Passes requests on over uwsgi, the protocol of uWSGI.",
    ),
    ("scgi", Inside, "scgi 127.0.0.1:4000\nscgi unix:/run/app.sock { param APP_ENV production }", "Passes requests on over SCGI."),
    (
        "memcached",
        Inside,
        "memcached 127.0.0.1:11211 page:{uri}\nmemcached 127.0.0.1:11211 page:{uri} gzip 2",
        "Sends finished pages directly from memcached.",
    ),
    (
        "redirect",
        Inside,
        "redirect https://example.com{uri}\nredirect 302 /new",
        "Sends visitors to another address, with 301 or the number before it.",
    ),
    ("respond", Inside, "respond 404 \"Nothing here\"\nrespond 204", "Answers with a number, and a text if there is one."),
    (
        "metrics",
        Inside,
        "metrics\nmetrics short",
        "Answers with the numbers of the server for Prometheus, or with the few that nginx has. Only this machine may read them, unless \
         \"allow\" or a login says who else.",
    ),
    (
        "purge",
        Inside,
        "purge default {header.x-key}\npurge default {scheme}://{host}/{1} or 404",
        "Takes the page with this key out of a cache-store, or with * at its end all whose keys begin so.",
    ),
    // Files.
    ("index", Anywhere, "index index.html\nindex index.html index.htm", "The file that stands for a folder."),
    (
        "try",
        Anywhere,
        "try {path} {path}/ /index.html\ntry {path} 404\ntry exact {path} {path}.html 404",
        "Looks for the first of these. The last one is what is done otherwise: a path, a number or an @block. A folder counts if there is \
         something to show for it. With exact it counts if a slash ends the path, and a path without one is only a file.",
    ),
    ("list", Anywhere, "list on", "Shows what is in a folder without an index."),
    (
        "guard-files",
        Anywhere,
        "guard-files off",
        "Also sends backups, keys, copies of databases and the source of PHP scripts, and runs scripts that lie in a folder for uploads.",
    ),
    (
        "links",
        Anywhere,
        "links off\nlinks same-owner\nlinks off from /var/www",
        "Whether files may be links. Counts below the folder of the site, or below the one after from. With same-owner, a link and its file \
         have to belong to the same user.",
    ),
    ("type", Anywhere, "type application/wasm wasm", "The type of files with these endings."),
    ("default-type", Anywhere, "default-type text/plain", "The type of all other files."),
    (
        "charset",
        Anywhere,
        "charset utf-8",
        "Written behind the type of texts, if the application does not say it. With from and the encoding that they are in, they leave as UTF-8.",
    ),
    // What visitors get.
    (
        "header",
        Anywhere,
        "header X-Frame-Options DENY\nheader +Link \"</style.css>; rel=preload\"\nheader -Server\nheader Cache-Control no-cache ok",
        "Sets a header. With + it stands beside those of the application, with - it is removed. With ok at the end, errors do not get it.",
    ),
    (
        "errors",
        Anywhere,
        "errors 404 /404.html\nerrors 500 502 503 504 /50x.html\nerrors 404 as 200 /index.html",
        "Shows a page for these numbers.",
    ),
    ("errors-from-app", Anywhere, "errors-from-app on", "Uses these pages for errors of the application too."),
    ("expires", Anywhere, "expires 30d\nexpires at 03:00\nexpires never\nexpires always\nexpires off", "How long browsers keep it."),
    ("compress", Anywhere, "compress gzip brotli zstd over 1KB\ncompress on\ncompress off", "How texts are made smaller."),
    (
        "compress-learn",
        Anywhere,
        "compress-learn off",
        "Finds out what the answers of a site have in common, and compresses only what is new in each of them.",
    ),
    ("ready-made", Anywhere, "ready-made on", "Uses files like style.css.br that lie there already."),
    (
        "speed",
        Anywhere,
        "speed 1MB\nspeed 1MB after 10MB",
        "How many bytes an answer gets in a second, and how many leave at full speed before that.",
    ),
    (
        "replace",
        Anywhere,
        "replace \"</head>\" \"<script src=/extra.js></script></head>\" once\nreplace http://localhost:3000 https://example.com in text/html text/css",
        "Changes a text in answers, in all places or only once. Without in and types: in pages, which are text/html.",
    ),
    (
        "includes",
        Anywhere,
        "includes on\nincludes responses on\nincludes on in text/html text/xml\nincludes off",
        "Fills in what pages ask for in comments, such as <!--#include virtual=\"/menu.html\" -->: in files, and with the word responses in \
         the answers of applications too. Without in and types: in pages, which are text/html.",
    ),
    (
        "webdav",
        Anywhere,
        "webdav on\nwebdav on mode 660\nwebdav on keep 1\nwebdav PUT DELETE MKCOL parents\nwebdav off",
        "The folder opens as a drive: whoever is let in here can change its files over WebDAV, with all methods or only with these. mode: the \
         rights of new files. parents: folders on the way to a new file are made. keep 1: what lies directly in the folder cannot be deleted \
         or moved away, only what lies deeper.",
    ),
    // Who may do what.
    ("allow", Anywhere, "allow 10.0.0.0/8\nallow private\nallow all", "Lets these addresses in, and nobody else."),
    (
        "deny",
        Anywhere,
        "deny 203.0.113.7\ndeny all\ndeny none",
        "Keeps these addresses out. none: this list keeps out nobody whom it does not name, not even if \"allow\" lets some in.",
    ),
    (
        "login",
        Anywhere,
        "login /etc/jetgate/users\nlogin /etc/jetgate/users \"Members only\"\nlogin /etc/jetgate/users for alice bob\nlogin \"Members only\" { user alice $2y$10$5/hQQKJsL3Gkz1BfJ8lH6eJqzB1o2dW3k9uT7cXvY0aZrE4sNmPiW }\nlogin with https://accounts.example.com { client my-shop; secret file /etc/jetgate/shop.secret; for groups staff admin }\nlogin off",
        "Asks for a name and a password, from a file or from its own block. After \"for\" stand the only names that get in. Or lets a provider ask, over OpenID Connect. Its block has client, secret, scope, for, keep, back and key.",
    ),
    (
        "token",
        Anywhere,
        "token keys.json\ntoken https://accounts.example.com\ntoken keys.json { issuer https://accounts.example.com; audience shop-api; need role admin editor }\ntoken off",
        "Lets in only those with a good JSON Web Token. In a block stands what it has to say: issuer, audience, need. Also there: from, leeway, title, without-end.",
    ),
    (
        "ask",
        Anywhere,
        "ask 127.0.0.1:9091/verify { pass Remote-User Remote-Groups }\nask /check { set {who} {app.header.x-user} }\nask off",
        "Asks an application, or a path of the site, whether a request may pass, and passes on headers of its answer.",
    ),
    ("need", Anywhere, "need any\nneed all", "One of allow, login, token and ask is enough. Otherwise all of them have to agree."),
    (
        "signed",
        Anywhere,
        "signed {query.s} until {query.until} of \"{query.until}{path} my-secret\"\nsigned {query.md5},{query.expires} of \"{query.expires}{path} my-secret\" md5\nsigned off",
        "Lets in only those whose link carries the right signature: the SHA-256 or MD5 of this text, in base64 or hexadecimal digits. The time is in seconds since 1970.",
    ),
    ("except", Anywhere, "except GET { deny all }", "Rules for all other methods."),
    ("internal", Anywhere, "internal", "Only the server itself may come here."),
    (
        "limit",
        Anywhere,
        "limit 20/s per client\nlimit 20/s per client burst 40 wait 10\nlimit 5/m per client for 401 403\nlimit 10 connections per client\nlimit none",
        "How many requests or connections one visitor may have. With \"for\", only requests that end with these numbers count.",
    ),
    ("limit-status", Anywhere, "limit-status 429", "The number for those over a limit."),
    ("upload", Anywhere, "upload 50MB\nupload unlimited", "How large the body of a request may be."),
    (
        "rules",
        Anywhere,
        "rules on\nrules owasp\nrules on /etc/jetgate/own.conf\nrules watch\nrules off\nrules log /var/log/jetgate/firewall.log\nrules responses on\nrules websocket on\nrules websocket on binary\nrules update off",
        "The rules that every request has to pass: on for the engine of jetgate, owasp for the OWASP rules in its place, off, or \
         files. With watch, they only write into the log. With log, a file gets a record of what they find, with \
         responses on they read the answers too, and with websocket on the messages of WebSocket connections. With update off, above the \
         sites, the OWASP rules stay as they are.",
    ),
    (
        "profile",
        Anywhere,
        "profile wordpress\nprofile off",
        "Exceptions of the firewall for common actions in an application. Write one line for each application.",
    ),
    (
        "trust",
        Anywhere,
        "trust 10.0.0.0/8 from X-Forwarded-For\ntrust 10.0.0.0/8 from X-Forwarded-For last\ntrust 192.0.2.0/24 from X-Forwarded-For public\ntrust 10.0.0.0/8 from proxy\ntrust none from proxy",
        "Believes these addresses when they say who the visitor is, in a header or with the PROXY protocol. With last, only the last address \
         of the header counts. With public, a private address in it does not count, except from the servers behind except. With none, nobody \
         is believed.",
    ),
    // The application.
    (
        "copy",
        Anywhere,
        "copy 127.0.0.1:4000\ncopy 127.0.0.1:4000 without body\ncopy /second\ncopy off",
        "Sends a copy of each request to a second application, or to a path of the site. Nobody waits for it or gets its answer.",
    ),
    (
        "early-hints",
        Anywhere,
        "early-hints off",
        "Whether browsers hear which files a page needs before they have the page. On without this line.",
    ),
    ("app-finishes", Anywhere, "app-finishes on", "Lets the application finish its work when the visitor has left. Otherwise it is told."),
    (
        "buffer",
        Anywhere,
        "buffer requests 10MB\nbuffer answers 1GB\nbuffer answers off",
        "Keeps slow visitors away from the application: it gets a request once all of it is here, and need not wait until its answer has \
         left. What is larger is passed on as it comes.",
    ),
    (
        "app-from",
        Anywhere,
        "app-from 10.0.0.9\napp-from {server.address}\napp-from off",
        "The address of this machine that connections to applications come from. Without this line, the system chooses it.",
    ),
    (
        "app-proxy",
        Anywhere,
        "app-proxy v2\napp-proxy v1\napp-proxy off",
        "Tells the application who the visitor is with the PROXY protocol, before anything else. With HTTP, each request then has a \
         connection of its own.",
    ),
    (
        "app-underscore",
        Anywhere,
        "app-underscore on",
        "Applications also get the headers of a request whose names have an underscore, which are left out otherwise.",
    ),
    (
        "app-header",
        Anywhere,
        "app-header X-Real-IP {client}\napp-header -Accept-Encoding",
        "Sets a header that the application gets. With - it is removed. Host and X-Forwarded-For are always there.",
    ),
    (
        "hide",
        Anywhere,
        "hide X-Cache-Status\nhide -Server",
        "Leaves out headers of the application. Those that say what it runs on, like Server and X-Powered-By, are left out without a line, \
         unless a - stands before the name.",
    ),
    (
        "app-redirect",
        Anywhere,
        "app-redirect http://localhost:3000/ /\napp-redirect ~ ^http://node[0-9]+(/.*) {1}\napp-redirect off",
        "Rewrites the start of the application's redirects, or all of an address that a pattern fits.",
    ),
    (
        "app-cookie",
        Anywhere,
        "app-cookie domain shop.internal shop.example.com\napp-cookie path /app/ /\napp-cookie flags session secure http-only same-site lax\n\
         app-cookie flags * secure\napp-cookie path ~ ^/v[0-9]+/(.*) /{1}\napp-cookie off",
        "Changes the domain, the start of the path, or the flags of the application's cookies. The first line that fits counts.",
    ),
    (
        "app-certificate",
        Anywhere,
        "app-certificate checked\napp-certificate any\napp-certificate /etc/ssl/own-ca.pem as shop.internal\n\
         app-certificate /etc/ssl/own-ca.pem revoked /etc/ssl/revoked.pem",
        "How the certificate of an application with https:// is checked: any, checked, or a file.",
    ),
    (
        "app-client-certificate",
        Anywhere,
        "app-client-certificate /etc/ssl/jetgate.pem /etc/ssl/jetgate.key\napp-client-certificate /etc/ssl/jetgate.pem /etc/ssl/jetgate.key password /etc/ssl/jetgate.password\napp-client-certificate off",
        "The certificate that jetgate itself shows to an application with https:// that asks for one, and its key. \
         If the key is locked, name the file with its password after password.",
    ),
    (
        "retry",
        Anywhere,
        "retry failure timeout 502 503\nretry failure tries 2 within 10s\nretry off",
        "When a request is sent to another address of the application.",
    ),
    (
        "timeout",
        Anywhere,
        "timeout answer 60s\ntimeout connect 5s\ntimeout idle 75s\ntimeout websocket 1h\ntimeout half-closed 5s",
        "How long something may take: head, body, idle, send, connect, app-send, answer, websocket or half-closed.",
    ),
    // The cache.
    ("cache", Anywhere, "cache 10m\ncache 200 301 10m any 1m\ncache off", "Keeps answers this long if they do not say it themselves."),
    ("cache-key", Anywhere, "cache-key {host}{uri}", "What makes two requests the same."),
    (
        "cache-private",
        Anywhere,
        "cache-private {cookie.session}",
        "Visitors with one of these get answers of their own that nobody else sees.",
    ),
    ("cache-skip", Anywhere, "cache-skip {query.fresh}", "Asks the application if one of these is there, and keeps its answer for all."),
    (
        "cache-leave-out",
        Anywhere,
        "cache-leave-out {cookie.session}",
        "Does not keep the answer if one of these is there. What is kept already is still sent.",
    ),
    ("cache-stale", Anywhere, "cache-stale failure updating\ncache-stale off", "When an old answer is good enough."),
    ("cache-together", Anywhere, "cache-together 5s", "Lets those who want the same wait for one of them."),
    ("cache-ignore", Anywhere, "cache-ignore Set-Cookie", "Headers of the application that the cache does not listen to."),
    ("cache-uses", Anywhere, "cache-uses 2", "Keeps an answer only once it was asked for so often."),
    ("cache-parts", Anywhere, "cache-parts 1MB", "Fetches the first part for the file size and version, then each part as needed."),
    (
        "cache-purge",
        Anywhere,
        "cache-purge\ncache-purge from private 203.0.113.7\ncache-purge off",
        "Lets these addresses take pages out of the cache with the method PURGE. Without an address, only this machine may.",
    ),
    (
        "log",
        Anywhere,
        "log /var/log/jetgate/access.log\nlog access.log \"{client} {request} {status}\"\nlog lost.log if {status} ~ ^[45]\nlog off",
        "Writes a line for every request, or with \"if\" for those that meet a condition.",
    ),
    // Steps.
    ("set", Inside, "set {name} {header.x-name}", "Gives a name to a value."),
    ("rewrite", Inside, "rewrite ^/old/(.*)$ /new/{1}", "Changes the path."),
    (
        "if",
        Inside,
        "if {method} is POST { respond 405 }\nif {host} is a.example.com and {scheme} is http { header X-Old 1 }\n\
         if {path} ~ ^/staff/ and {client} is not 10.0.0.0/8 private { respond 403 }",
        "Does this only for some requests.",
    ),
    (
        "else",
        Inside,
        "else { respond 405 }\nelse if {cookie.beta} is 1 { app 127.0.0.1:3001 }",
        "Does this if the condition of the \"if\" before it was not met.",
    ),
    ("break", Inside, "break", "Leaves out the steps that follow."),
    // A site.
    (
        "listen",
        Site,
        "listen 8080\nlisten 127.0.0.1:8080\nlisten 8443 tls\nlisten 10.0.0.5:8443 tls proxy",
        "The addresses and ports of this site. With proxy, a server in front says who comes.",
    ),
    (
        "certificate",
        Site,
        "certificate /etc/ssl/chain.pem /etc/ssl/key.pem\ncertificate /etc/ssl/shop.pem /etc/ssl/shop.key password /etc/ssl/shop.password\ncertificate /etc/letsencrypt/live/example.com/fullchain.pem /etc/letsencrypt/live/example.com/privkey.pem renew",
        "The certificate and its key. Without this line, jetgate gets one by itself. With renew, it uses this one now and gets the next one. \
         Without renew, put a new one into the same files, and it is in use within a minute. \
         If the key is locked, name the file with its password after password.",
    ),
    (
        "tls",
        Site,
        "tls 1.2 1.3\ntls quantum-safe",
        "The versions of TLS. All visitors who can get a key exchange that is safe from quantum computers, and with quantum-safe \
         nobody gets in without one.",
    ),
    (
        "http3",
        Site,
        "http3 off",
        "HTTP/3 comes with TLS, over UDP at the same port. Browsers are told so, and what the application says about it (Alt-Svc) is left \
         out. With this line, visitors of the site get HTTP/2 and HTTP/1.1 only.",
    ),
    ("tls-ciphers", Site, "tls-ciphers TLS_AES_128_GCM_SHA256", "The ciphers, the best first."),
    (
        "client-certificates",
        Site,
        "client-certificates /etc/ssl/ca.pem\nclient-certificates /etc/ssl/ca.pem optional\n\
         client-certificates /etc/ssl/ca.pem revoked /etc/ssl/revoked.pem",
        "Lets in only those with a certificate from this authority.",
    ),
    ("match", Site, "match like nginx", "Chooses among the blocks as nginx does."),
    // The server.
    ("workers", Top, "workers 8\nworkers auto", "How many cores to use."),
    ("memory", Top, "memory 2G", "The most memory for visitors. When most of it is used, those who accept nothing of their response have to go."),
    (
        "cluster",
        Top,
        "cluster 10.0.0.1 10.0.0.2 { key /etc/jetgate/cluster.key }\ncluster 10.0.0.1 10.0.0.2 10.0.0.3 { key /etc/jetgate/cluster.key; port 7443 }",
        "The addresses of several servers that share their limits and purges, with the same line on each of them. In its block, key names the \
         file that only they have (\"jetgate cluster-key\" prints a new key), and port says where they hear each other over UDP: 7443 without it.",
    ),
    ("user", Top, "user www-data", "Who the server becomes once it has opened its ports."),
    ("pid-file", Top, "pid-file /run/jetgate.pid", "Where scripts find the number of the process."),
    ("finish-within", Top, "finish-within 1h", "How long the last answers may take when the server ends or starts again."),
    (
        "messages",
        Top,
        "messages json",
        "Writes each message of the server as one line of JSON, with its time, its level and what it is about.",
    ),
    ("temporary-files", Top, "temporary-files /var/tmp", "The folder for what is too large for memory. The files have no names there."),
    ("include", Top, "include sites/*.conf", "Reads other files here."),
    (
        "certificates",
        Anywhere,
        "certificates letsencrypt me@example.com\ncertificates zerossl me@example.com\n\
         certificates letsencrypt me@example.com dns run /usr/local/bin/my-dns\n\
         certificates letsencrypt me@example.com dns cloudflare /etc/jetgate/cloudflare.token\n\
         certificates letsencrypt me@example.com dns route53 /etc/jetgate/route53.key\n\
         certificates letsencrypt me@example.com dns rfc2136 192.0.2.53 /etc/jetgate/update.key",
        "Who gives the certificates, whom to write to, and who proves names in the DNS: a program, Cloudflare, Hetzner or DigitalOcean with a token, Route 53 or a DNS server of your own (rfc2136) with a key.",
    ),
    ("dns", Top, "dns 1.1.1.1", "Where names are looked up."),
    // Connections that are sent on without looking into them.
    ("answers", Stream, "answers 1", "After so many answers to one datagram, its way back is over. Only for sites with udp://."),
    ("idle", Stream, "idle 1h", "Closes a silent connection, even if one side has finished writing. With udp://, forgets the way back to the visitor."),
    (
        "group",
        Top,
        "group shop { 10.0.0.5:8080 }\ngroup shop { 10.0.0.5:8080 weight 2; 10.0.0.6:8080 backup; pick least-busy; keep 64 60s; check /health every 2s }\ngroup shop { 10.0.0.5:8080 limit 100; 10.0.0.6:8080 limit 100; queue 50 10s }\ngroup shop { 10.0.0.5:8080; 10.0.0.6:8080; sticky shop-server 1h }",
        "Gives a name to the addresses of an application. In its block, pick says who gets a request (turns, least-busy, fastest, random, or by with a value), keep how many connections stay open, \
         and check how to find out who is well. limit is how many requests one of them gets at a time, and queue how many wait when all \
         are at their limit, and how long. sticky names a cookie, with which a visitor stays with the one that answered first. slow-start 30s behind an address gives it \
         few requests at first when it is back.",
    ),
    ("map", Top, "map {mobile} from {header.user-agent} { ~*phone 1 }", "Gives a value for a value."),
    ("log-format", Top, "log-format short \"{client} {request} {status}\"", "What a line of a log looks like. Write escape=json after the text for a JSON string or array."),
    (
        "cache-store",
        Top,
        "cache-store pictures 1GB\ncache-store pictures 1GB disk /var/cache/jetgate 50GB idle 7d",
        "Makes a cache of its own. With disk, its pages also stay in this folder: as many as fit into this size, and also after a restart. \
         A page that nobody asks for leaves the memory after the time behind idle.",
    ),
    (
        "docker",
        Top,
        "docker\ndocker /run/podman/podman.sock\ndocker tcp://socket-proxy:2375",
        "Containers get sites through their labels: jetgate.site has the names of the site, jetgate.port the port inside of the container if \
         there are several, and jetgate.profile the name of the application for the firewall. Sites come and go with the containers, without \
         a reload. The names of your own sites come first.",
    ),
    (
        "countries",
        Top,
        "countries /var/lib/countries/country.mmdb\ncountries /var/lib/countries/city.mmdb /var/lib/countries/networks.mmdb",
        "Files that say where an address is, in the format .mmdb. They fill {client.country}, {client.city}, {client.network-owner} and the \
         other values of this kind. A new file counts within a minute.",
    ),
}

/// The name of every line, its examples, and what it does.
pub fn all() -> impl Iterator<Item = (&'static str, &'static str, &'static str)> {
    static PROFILE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let mut parts = LINES.split_terminator('\0');
    std::iter::from_fn(move || {
        let (name, example, mut about) = (parts.next()?, parts.next()?, parts.next()?);
        if name == "profile" {
            about = PROFILE.get_or_init(|| {
                let names = firewall::profiles::names().collect::<Vec<_>>().join(", ");
                format!("{about} Choose from {names}.")
            });
        }
        Some((name, example, about))
    })
}

/// The names of all lines.
pub fn names() -> impl Iterator<Item = &'static str> {
    all().map(|(name, ..)| name)
}

/// How many words may follow this one at most.
pub fn most(name: &str, first: &str) -> usize {
    match name {
        "charset" => 4,
        "internal" | "break" => 0,
        "header" | "app-header" if first.starts_with('-') => 1,
        "header" | "app-header" | "set" | "redirect" | "respond" | "hide" | "compress" | "rules" | "trust" => usize::MAX,
        "links" => 3,
        "app-redirect" if matches!(first, "~" | "~*") => 3,
        _ if matches!(first, "off" | "none" | "unlimited") => 1,
        "expires" if first == "at" => 2,
        "files" | "file" | "metrics" | "list" | "guard-files" | "default-type" | "errors-from-app" | "app-underscore" | "expires"
        | "ready-made" | "compress-learn" | "need" | "limit-status" | "upload" | "cache-together" | "cache-uses" | "cache-parts"
        | "workers" | "memory" | "http3" | "pid-file" | "temporary-files" | "finish-within" | "messages" | "app-finishes"
        | "early-hints" | "app-proxy" | "app-from" | "idle" | "answers" | "docker" => 1,
        "login" | "app-redirect" | "timeout" | "client-certificates" | "user" | "match" | "tls" | "buffer" | "app-client-certificate" => 2,
        "certificate" | "speed" | "log-format" => 3,
        "cache-store" => 7,
        "app-certificate" => 5,
        _ => usize::MAX,
    }
}

/// What people write who come from another server, and what it is here.
pub const ELSEWHERE: &str = "
root files
alias files
proxy_pass app
grpc_pass app
reverse_proxy app
proxy app
backend app
upstream group
server_name the names before the block
server the names before the block
location the path before the block
return redirect or respond
add_header header
proxy_set_header app-header
grpc_set_header app-header
proxy_cookie_domain app-cookie domain
proxy_cookie_flags app-cookie flags
proxy_cookie_path app-cookie path
header_up app-header
client_max_body_size upload
proxy_buffering buffer
proxy_request_buffering buffer
request_buffers buffer
response_buffers buffer
proxy_temp_path temporary-files
limit_req limit
limit_conn limit
auth_basic login
basic_auth login
basicauth login
auth_request ask
auth_jwt token
jwt token
secure_link signed
disable_symlinks links
ssi includes
dav_methods webdav
dav webdav
sub_filter replace
forward_auth ask
mirror copy
try_files try
error_page errors
autoindex list
file_server files
php_fastcgi php
fastcgi_pass php or fastcgi
gzip compress
encode compress
brotli compress
ssl_certificate certificate
access_log log
proxy_cache cache
redir redirect
rewrite_rule rewrite
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_line_is_there_once_and_begins_its_example() {
        for (at, (name, example, about)) in all().enumerate() {
            assert!(names().take(at).all(|other| other != name) && place(name).is_some() && examples(name) == example, "{name}");
            assert!(example.lines().all(|line| line.split(' ').next() == Some(name)) && about.ends_with('.'), "{name}");
        }
    }

    /// What is told about this text as a configuration.
    fn told(text: &str) -> String {
        let folder = std::env::temp_dir().join(format!("jetgate-places-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("jetgate.conf");
        std::fs::write(&file, text).unwrap();
        let told = crate::report::check(&file).report(&file, false);
        std::fs::remove_dir_all(&folder).unwrap();
        told
    }

    #[test]
    fn every_line_may_stand_where_its_place_says() {
        let mut wrong = Vec::new();
        for (name, examples, _) in all() {
            let place = place(name).unwrap();
            for example in examples.lines() {
                let told = told(&format!("{example}\nexample.com {{\n    files /var/www\n}}\n"));
                let is_refused = told.contains("nobody knows which site") || told.contains("says something about one site");
                let is_unknown = told.contains("there is no line") || told.contains("is a line of nginx");
                if is_unknown || is_refused != matches!(place, Inside | Site | Stream) {
                    wrong.push(format!("{name} has the place {place:?}\n{told}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn the_manual_names_the_same_places() {
        let manual = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/configuration.md")).unwrap();
        let named = |place: &str| {
            let row = manual.lines().find_map(|line| line.strip_prefix(&format!("| {place} | "))).unwrap();
            let mut names: Vec<&str> = row.split('`').skip(1).step_by(2).filter(|name| !name.contains("://")).collect();
            names.sort_unstable();
            names
        };
        let placed = |places: &[Place]| {
            // "match" is for configurations that come from nginx, so another page has it.
            let lines = super::names().filter(|name| places.contains(&place(name).unwrap()) && *name != "match");
            let mut names: Vec<&str> = lines.collect();
            names.sort_unstable();
            names
        };
        assert_eq!(named("Only outside of sites"), placed(&[Top]));
        assert_eq!(named("Only in a site"), placed(&[Site, Stream]));
        assert_eq!(named("In a site or in a block"), placed(&[Inside]));
    }
}
