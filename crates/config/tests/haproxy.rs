//! Configurations of HAProxy, and what they become.
use config::{
    haproxy::{self, is_haproxy},
    report::{Kind, check},
    tree::{Problem, Sources, write},
};
use std::{env, fs};

/// What became of a file: our lines, the problems and the notes, each with the number of its line.
struct Said {
    lines: String,
    problems: Vec<String>,
    notes: Vec<String>,
}

/// Writes files into a folder of their own, and reads them. FOLDER stands for its path.
fn folder(name: &str, files: &[(&str, &str)]) -> Said {
    let folder = env::temp_dir().join(format!("jetgate-haproxy-{name}-{}", std::process::id()));
    let path = folder.to_str().unwrap();
    for (name, text) in files {
        let file = folder.join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, text.replace("FOLDER", path)).unwrap();
    }
    let checked = check(&folder);
    fs::remove_dir_all(&folder).unwrap();
    assert_eq!(checked.kind, Kind::Haproxy);
    let texts =
        |problems: &[Problem]| problems.iter().map(|one| format!("{}: {}", one.at.line, one.text.replace(path, "FOLDER"))).collect();
    let lines = write(&checked.lines).replace(path, "FOLDER");
    // Every file begins with the same lines about the firewall and about uploads.
    let lines = lines.split_once("upload unlimited\n").map_or(&*lines, |(_, rest)| rest).trim_start().to_owned();
    Said { lines, problems: texts(&checked.problems), notes: texts(&checked.notes) }
}

fn file(name: &str, text: &str) -> Said {
    folder(name, &[("haproxy.cfg", text)])
}

fn words(text: &str) -> Result<Vec<String>, String> {
    let mut sources = Sources::default();
    let number = sources.add("haproxy.cfg".as_ref(), format!("global\nsetenv SHOP 10.0.0.5\nbackend shop\n{text}"));
    let parts = haproxy::parse(&sources, number).map_err(|problem| problem.text)?;
    let lines = parts[1].block.iter().flatten();
    Ok(lines.map(|line| line.words.iter().map(|word| &*word.text).collect::<Vec<_>>().join("|")).collect())
}

#[test]
fn lines_are_split_like_haproxy_does() {
    let text = "server a\\ b \"$SHOP:${NOBODY_HAS_THIS-80}\" '$SHOP' $SHOP # more";
    assert_eq!(words(text).unwrap(), ["server|a b|10.0.0.5:80|$SHOP|$SHOP"]);
    assert_eq!(words("acl a path_reg ^/\\#\\.x\"b 'c' \\\"\"#more\n\n\tcookie A").unwrap(), ["acl|a|path_reg|^/#\\.xb 'c' \"", "cookie|A"]);
    let mistakes = [
        ("server a \"10.0.0.5", "the text behind this quote has no end"),
        ("server a \"$NOBODY_HAS_THIS:80\"", "the variable \"NOBODY_HAS_THIS\" has no value here"),
        (".if defined(SHOP)\n.endif", "jetgate does not read conditions around the lines of HAProxy"),
    ];
    for (text, problem) in mistakes {
        assert_eq!(words(text).unwrap_err(), problem);
    }
}

#[test]
fn a_file_is_known_by_its_first_part() {
    let is = |text: &str| is_haproxy("any.conf".as_ref(), text);
    assert!(is("# ours\n\nglobal\n    daemon\n") && is("listen stats\n    bind :8404\n") && is("frontend web\n    bind :80\n"));
    assert!(is_haproxy("/etc/haproxy/haproxy.cfg".as_ref(), ""));
    assert!(
        !is("example.com {\n    listen 8080\n}\n") && !is("listen 8080\n") && !is("listen localhost;\n") && !is("upstream shop {\n}\n")
    );
}

#[test]
fn a_whole_file_becomes_a_site_and_a_group() {
    let said = file(
        "whole",
        "global\n\tlog /dev/log\tlocal0\n\tchroot /var/lib/haproxy\n\tstats socket /run/haproxy/admin.sock mode 660 level admin\n\
         \tuser haproxy\n\tdaemon\n\tca-base /etc/ssl/certs\n\tcrt-base /etc/ssl/private\n\tssl-default-bind-ciphers ECDHE-ECDSA-AES128-GCM-SHA256\n\
         \tssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets\n\n\
         defaults\n\tlog\tglobal\n\tmode\thttp\n\toption\thttplog\n\toption\tdontlognull\n\ttimeout connect 5000\n\ttimeout client  50000\n\
         \ttimeout server  50000\n\terrorfile 400 /etc/haproxy/errors/400.http\n\n\
         frontend web\n\tbind :80\n\tbind *:443,[::]:443 ssl crt shop.pem alpn h2,http/1.1\n\toption forwardfor except 127.0.0.0/8\n\
         \ttimeout http-request 10s\n\tdefault_backend shop.servers\n\n\
         backend shop.servers\n\tbalance leastconn\n\toption httpchk GET /health\n\thttp-check expect status 200-299,404\n\
         \tcookie SRV insert indirect nocache maxlife 8h\n\ttimeout check 1500\n\
         \tserver shop1 10.0.0.5:8080 check inter 3s fall 5 cookie a weight 2 maxconn 100\n\
         \tserver shop2 10.0.0.6:8080 check inter 3s fall 5 cookie b backup\n",
    );
    assert_eq!(said.problems, [""; 0]);
    assert_eq!(
        said.lines,
        "log /var/log/jetgate/access.log\n\ngroup shop-servers {\n    10.0.0.5:8080 weight 2 limit 100\n    10.0.0.6:8080 backup\n\
         \x20   pick least-busy\n    check /health status 200-299 404 every 3s within 1500ms fails 5 passes 2\n    sticky SRV 8h\n\
         \x20   queue 10000 5s\n}\n\n* {\n    listen 80\n    listen 443 tls\n    certificate /etc/ssl/private/shop.pem\n    app shop-servers\n\
         \x20   timeout connect 5s\n    timeout answer 50s\n    timeout head 10s\n    timeout body 50s\n    timeout send 50s\n\
         \x20   trust 127.0.0.0/8 from X-Forwarded-For\n}\n"
    );
    assert_eq!(
        said.notes,
        [
            "3: These lines are about the program of HAProxy itself: chroot, user, daemon",
            "4: \"jetgate apps\" and the metrics say how the servers are, in place of these lines: stats",
            "9: TLS is safe here without these lines: ssl-default-bind-ciphers, no-tls-tickets",
            "15: The lines of the log have a form of their own here, without these lines: option httplog, option dontlognull",
            "20: jetgate has error pages of its own, in place of these lines: errorfile",
            "24: HTTP/1.1, HTTP/2 and HTTP/3 are on without these lines: alpn",
        ]
    );
}

#[test]
fn defaults_with_a_name_count_where_they_are_named() {
    let said = file(
        "named",
        "defaults web\n\tmode http\n\ttimeout server 1m\n\tretries 0\ndefaults slow from web\n\ttimeout server 2h\n\
         listen api from web\n\tbind 10.0.0.1:8080 accept-proxy\n\
         \tdefault-server ssl verify required ca-file /etc/ssl/own-ca.pem sni str(api.internal)\n\tbalance hdr(X-User)\n\
         \tserver a 10.1.0.1:8443\n\tserver b [fd00::2]:8443 weight 0\n\
         listen export\n\tbind :8081\n\tretry-on conn-failure 503\n\tretries 2\n\tserver a unix@/run/export.sock\n",
    );
    assert_eq!(said.problems, [""; 0]);
    assert_eq!(
        said.lines,
        "group api {\n    10.1.0.1:8443\n    [fd00::2]:8443 down\n    pick by {header.x-user}\n}\n\n\
         group export {\n    unix:/run/export.sock\n}\n\n\
         * {\n    listen 10.0.0.1:8080 proxy\n    app https://api\n    app-certificate /etc/ssl/own-ca.pem as api.internal\n\
         \x20   timeout answer 1m\n    retry off\n}\n\n\
         * {\n    listen 8081\n    app export\n    timeout answer 2h\n    retry failure 503 tries 3\n}\n"
    );
}

#[test]
fn servers_are_chosen_as_before() {
    let cases = [
        ("roundrobin", ""),
        ("random(2)", "    pick random\n"),
        ("source", "    pick by {client}\n"),
        ("uri", "    pick by {path}\n"),
        ("uri whole", "    pick by {uri}\n"),
        ("url_param id", "    pick by {query.id}\n"),
        ("hdr(X-User)", "    pick by {header.x-user}\n"),
    ];
    for (how, line) in cases {
        let text = format!("defaults\nmode http\nlisten shop\nbind :80\nbalance {how}\nserver a 10.0.0.5:80\nserver b 10.0.0.6:80\n");
        let said = file("balance", &text);
        assert_eq!(said.problems, [""; 0], "{how}");
        let group = format!("group shop {{\n    10.0.0.5:80\n    10.0.0.6:80\n{line}}}\n");
        assert_eq!(said.lines.split_once("\n*").unwrap().0, group, "{how}");
    }
}

/// For www.example.com and *.shop.example.com.
const CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----\n\
    MIIBvjCCAWOgAwIBAgIUBX9JVV2SXIi9D8AEYzqOG0EbPukwCgYIKoZIzj0EAwIw\n\
    GjEYMBYGA1UEAwwPd3d3LmV4YW1wbGUuY29tMCAXDTI2MTIyODA0NTg1NFoYDzIx\n\
    MjYxMjA0MDQ1ODU0WjAaMRgwFgYDVQQDDA93d3cuZXhhbXBsZS5jb20wWTATBgcq\n\
    hkjOPQIBBggqhkjOPQMBBwNCAATHC4GLCe0EF0gBEeeKHGza3Ekmu80PJxuI7i6e\n\
    7Ae7rUHKMNTRpG9BBBRatqE880NXbq10qEBK0xjJJ+nKAspUo4GEMIGBMB0GA1Ud\n\
    DgQWBBQBKfj5NOCjOJ2Jhqcu6zuOXh9O4jAfBgNVHSMEGDAWgBQBKfj5NOCjOJ2J\n\
    hqcu6zuOXh9O4jAPBgNVHRMBAf8EBTADAQH/MC4GA1UdEQQnMCWCD3d3dy5leGFt\n\
    cGxlLmNvbYISKi5zaG9wLmV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0kAMEYCIQCZ\n\
    ux1My7pS6y0mYEQwFC8YouULt0Y35Qns1JnVAJ4owgIhAJyDQVEABGtu+F2pYeMH\n\
    Czkd+LsKOcATIXdNEJWcnYIx\n\
    -----END CERTIFICATE-----";

#[test]
fn each_certificate_is_for_its_own_names() {
    let shop = "default_backend shop\nbackend shop\nserver a 10.0.0.5:80\n";
    let text = format!("defaults\nmode http\nfrontend web\nbind :443 ssl crt FOLDER/certs\n{shop}");
    let files = [("haproxy.cfg", &*text), ("certs/a.pem", "nobody can read this"), ("certs/b.pem", CERTIFICATE), ("certs/b.pem.key", "")];
    let said = folder("certs", &files);
    assert_eq!(said.problems, [""; 0]);
    assert_eq!(
        said.lines.split_once("}\n\n").unwrap().1,
        "* {\n    listen 443 tls\n    certificate FOLDER/certs/a.pem\n    app shop\n}\n\n\
         www.example.com, *.shop.example.com {\n    listen 443 tls\n    certificate FOLDER/certs/b.pem FOLDER/certs/b.pem.key\n    app shop\n}\n"
    );
    let text = format!(
        "global\nssl-default-bind-options ssl-min-ver TLSv1.3\ndefaults\nmode http\nfrontend web\nbind :443 ssl crt-list FOLDER/list\n{shop}"
    );
    let list = "# all of them\n/etc/ssl/a.pem\n/etc/ssl/b.pem [alpn h2] API.example.com !old.example.com\n";
    let said = folder("list", &[("haproxy.cfg", &*text), ("list", list)]);
    assert_eq!(said.problems, [""; 0]);
    assert_eq!(
        said.lines.split_once("}\n\n").unwrap().1,
        "* {\n    listen 443 tls\n    certificate /etc/ssl/a.pem\n    tls 1.3\n    app shop\n}\n\n\
         api.example.com {\n    listen 443 tls\n    certificate /etc/ssl/b.pem\n    tls 1.3\n    app shop\n}\n"
    );
}

#[test]
fn what_would_change_something_is_a_problem_with_its_line() {
    let text = "defaults\nmode http\nfrontend web\nbind :80\nacl api path_beg /api\nuse_backend api if api\nhttp-request set-header X-A b\n\
                redirect scheme https if !{ ssl_fc }\ndefault_backend shop\n\
                backend shop\nserver a 10.0.0.5:80 check slowstart 30s send-proxy\nserver b 10.0.0.6 weight 2\nstick on src\n\
                frontend mail\nmode tcp\nbind :25\ndefault_backend shop\n\
                frontend old\nbind :81\ndefault_backend gone\nlisten stats\nbind :8404\nstats enable\nbackend api\nserver a 10.0.0.7:80\ntimeout tunnel 1h\n";
    let said = file("problems", text);
    let numbers: Vec<&str> = said.problems.iter().map(|problem| problem.split_once(':').unwrap().0).collect();
    assert_eq!(numbers, ["7", "8", "13", "26", "11", "11", "12", "15", "20"], "{:?}", said.problems);
    assert_eq!(
        said.problems[0],
        "7: jetgate does not read \"http-request\" of HAProxy yet, and visitors may get something else without it"
    );
    assert_eq!(said.notes, ["23: \"jetgate apps\" and the metrics say how the servers are, in place of these lines: stats"]);
    // Whoever knows better leaves a line or a whole part to HAProxy.
    let mut skipped = text.replace("mode tcp\n", "").replace("server b 10.0.0.6 weight 2\n", "").replace(" slowstart 30s send-proxy", "");
    for line in ["acl", "use_backend", "http-request", "redirect", "stick", "timeout", "frontend mail", "frontend old"] {
        skipped = skipped
            .replace(&format!("\n{line} "), &format!("\n# jetgate: skip\n{line} "))
            .replace(&format!("\n{line}\n"), &format!("\n# jetgate: skip\n{line}\n"));
    }
    assert_eq!(file("skipped", &skipped).problems, [""; 0]);
}

/// What a frontend with these lines says about its site, line by line. Our own reader must understand all of it.
fn front(name: &str, lines: &str) -> (Said, Vec<String>) {
    let backends = "backend shop\nserver a 10.0.0.5:80\nbackend api\nserver a 10.0.0.6:80\nbackend static\nserver a 10.0.0.7:80\n";
    let said = file(name, &format!("defaults\nmode http\nfrontend web\nbind :80\n{lines}{backends}"));
    let path = env::temp_dir().join(format!("jetgate-haproxy-{name}-{}.conf", std::process::id()));
    fs::write(&path, &said.lines).unwrap();
    let problems: Vec<String> = check(&path).problems.iter().map(|problem| problem.text.clone()).collect();
    fs::remove_file(&path).unwrap();
    assert_eq!((&problems[..], &said.problems[..]), (&[][..], &[][..]), "{}", said.lines);
    let site = said.lines.split_once("* {\n    listen 80\n").unwrap().1.strip_suffix("}\n").unwrap();
    let site = site.lines().map(|line| line.trim().to_owned()).filter(|line| !line.is_empty()).collect();
    (said, site)
}

const ORDER: &str = "# The last condition that holds decides. In HAProxy the first one did, so their order is reversed.";

#[test]
fn the_first_backend_that_fits_comes_last() {
    let text = "acl is_api path_beg /api /v2\nacl image path_end -i .png .jpg\nuse_backend api if is_api\nuse_backend static if image\n\
                default_backend shop\n";
    let said = front("order", text).0;
    assert_eq!(
        said.lines,
        format!(
            "group shop {{\n    10.0.0.5:80\n}}\n\ngroup api {{\n    10.0.0.6:80\n}}\n\ngroup static {{\n    10.0.0.7:80\n}}\n\n\
             * {{\n    listen 80\n    app shop\n\n    {ORDER}\n    if {{path}} ~* \\.png$|\\.jpg$ {{\n        app static\n    }}\n\n\
             \x20   if {{path}} ~ ^/api|^/v2 {{\n        app api\n    }}\n}}\n"
        )
    );
    assert_eq!(said.notes, [""; 0]);
}

#[test]
fn names_choose_a_backend() {
    let text = "acl static hdr(host) -i Static.example.com static.example.com:443\nacl static hdr_end(host) -i .static.example.com\n\
                use_backend api if { req.hdr(host) -i API.example.com api.example.org:80 }\nuse_backend static if static\ndefault_backend shop\n";
    let site = [
        "app shop",
        ORDER,
        r"if {host} ~ ^static\.example\.com$|\.static\.example\.com$ {",
        "app static",
        "}",
        "if {host} is api.example.com api.example.org {",
        "app api",
        "}",
    ];
    assert_eq!(front("names", text).1, site);
}

#[test]
fn unless_is_the_opposite() {
    let text = "acl shop path_dir shop\nuse_backend api unless shop { method GET }\nuse_backend static unless shop || !{ ssl_fc } or { cook(a) b }\n";
    let site = [
        "respond 503",
        "if {path} ~ (^|[/?])shop([/?]|$) {",
        "if {method} is GET {",
        "set {except-api} 1",
        "}",
        "}",
        ORDER,
        "if {path} !~ (^|[/?])shop([/?]|$) {",
        "if {scheme} is https {",
        "if {cookie.a} !~ ^b$ {",
        "app static",
        "}",
        "}",
        "}",
        "if not {except-api} {",
        "app api",
        "}",
    ];
    assert_eq!(front("unless", text).1, site);
}

#[test]
fn what_no_condition_can_say_gets_a_name() {
    let text = "acl is_api path_beg /api\nacl is_api hdr(Upgrade) -i websocket\nacl is-api path_reg ^/v[0-9]+/\nacl is-api urlp(v) -m found\n\
                use_backend api if is_api or { method PUT } { path_sub up }\nuse_backend static if !is_api is-api\nuse_backend shop if is_api\n\
                default_backend shop\n";
    let site = [
        "app shop",
        "if {path} ~ ^/api {",
        "set {is-api} 1",
        "}",
        r"if {header.upgrade} ~* (^|,)\s*websocket\s*(,|$) {",
        "set {is-api} 1",
        "}",
        "if {is-api} {",
        "set {to-api} 1",
        "}",
        "if {method} is PUT {",
        "if {path} ~ up {",
        "set {to-api} 1",
        "}",
        "}",
        "if {path} ~ ^/v[0-9]+/ {",
        "set {is-api-2} 1",
        "}",
        "if {query.v} ~ . {",
        "set {is-api-2} 1",
        "}",
        ORDER,
        "if {is-api} {",
        "app shop",
        "}",
        "if {path} !~ ^/api {",
        r"if {header.upgrade} !~* (^|,)\s*websocket\s*(,|$) {",
        "if {is-api-2} {",
        "app static",
        "}",
        "}",
        "}",
        "if {to-api} {",
        "app api",
        "}",
    ];
    assert_eq!(front("values", text).1, site);
}

#[test]
fn networks_get_a_map() {
    let text = "acl office src 10.0.0.0/8\nacl office src 192.0.2.7 2001:db8::/32\nuse_backend api if !{ src 10.0.0.0/8 192.0.2.7 2001:db8::/32 } METH_POST\n\
                use_backend static if office !LOCALHOST\ndefault_backend shop\n";
    let (said, site) = front("networks", text);
    let maps = "map {from-network} from {peer} by address {\n    10.0.0.0/8 1\n    192.0.2.7 1\n    2001:db8::/32 1\n}\n\n\
                map {from-localhost} from {peer} by address {\n    127.0.0.0/8 1\n    ::1 1\n}\n\n* {";
    assert!(said.lines.contains(maps), "{}", said.lines);
    let last = ["if not {from-network} {", "if {method} is POST {", "app api", "}", "}"];
    let first = ["app shop", ORDER, "if {from-network} {", "if not {from-localhost} {", "app static", "}", "}"];
    assert_eq!(site, [&first[..], &last].concat());
}

#[test]
fn a_line_without_a_condition_ends_the_list() {
    let text = "acl old path_beg /old\nacl no always_false\nuse_backend api if no or FALSE\nuse_backend api if TRUE { path /a.b }\n\
                use_backend static if HTTP\nuse_backend api if { path /c }\ndefault_backend shop\n";
    let (said, site) = front("end", text);
    assert_eq!(site, ["app static", r"if {path} ~ ^/a\.b$ {", "app api", "}"]);
    let notes = [
        "5: No line asks for these conditions: acl old",
        "7: No request comes as far as these lines: use_backend api, default_backend shop",
        "12: Nothing leads to these parts: backend shop",
    ];
    assert_eq!(said.notes, notes);
}

#[test]
fn each_backend_keeps_its_own_times() {
    let text = "defaults\nmode http\ntimeout connect 3s\ntimeout server 30s\ntimeout client 30s\nfrontend web\nbind :80\n\
                use_backend api if { hdr_reg(X-Role) ^admin$ }\nuse_backend static if { path_beg -f FOLDER/paths }\ndefault_backend shop\n\
                backend shop\nretries 0\nserver a 10.0.0.5:80\nbackend api\ntimeout server 5m\nserver a 10.0.0.6:80\n\
                backend static\nretries 0\nserver a 10.0.0.7:80\n";
    let said = folder("times", &[("haproxy.cfg", text), ("paths", "# Pictures\n\n/img/\n  /css/\n")]);
    assert_eq!(said.problems, [""; 0]);
    let site = said.lines.split_once("* {\n").unwrap().1;
    let lines: Vec<&str> = site.lines().map(str::trim).filter(|line| !line.is_empty()).collect();
    let first = ["listen 80", "app shop", "timeout connect 3s", "timeout answer 30s", "timeout body 30s", "timeout send 30s", "retry off"];
    let ifs = [
        ORDER,
        "if {path} ~ ^/img/|^/css/ {",
        "app static",
        "}",
        r"if {header.x-role} ~ (^|,)\s*admin\s*(,|$) {",
        "app api",
        "timeout answer 5m",
        "retry failure timeout",
        "}",
        "}",
    ];
    assert_eq!(lines, [&first[..], &ifs].concat());
}

#[test]
fn a_condition_that_cannot_be_read_is_a_problem() {
    let read = " of HAProxy yet, and visitors may get something else without it";
    let mistakes = [
        ("use_backend %[req.hdr(host),lower]", "the name of this backend is made anew for every request".to_owned()),
        ("use_backend api if { base_dom shop }", format!("jetgate does not read \"base_dom\"{read}")),
        ("use_backend api if { path,lower /a }", format!("jetgate does not read \"path,lower\"{read}")),
        ("use_backend api if { hdr(host),lower a.com }", format!("jetgate does not read \"hdr(host),lower\"{read}")),
        ("use_backend api if { hdr(X-Size) -m int 5 }", format!("jetgate does not read \"-m int\"{read}")),
        ("use_backend api if HTTP_1.1", format!("jetgate does not read \"HTTP_1.1\"{read}")),
        ("use_backend api if gone", "there is no acl \"gone\" in this part".to_owned()),
        ("use_backend gone if TRUE", "there is no part \"backend gone\"".to_owned()),
        ("use_backend api if { path_beg /a", "this condition has no end".to_owned()),
        ("use_backend api if { path_beg }", "\"path_beg\" needs a value".to_owned()),
        ("use_backend api if { path_beg /a%20b }", "signs such as %20 are read before a path is compared".to_owned()),
        ("use_backend api if { hdr(host) a.com:8080 }", "the name that is compared here has no port".to_owned()),
        ("use_backend api if { src office.example.com }", "\"office.example.com\" is no address and no network".to_owned()),
        ("use_backend api if { path_reg ^/(a }", "this pattern cannot be read".to_owned()),
        ("use_backend api if { path_beg -f /nobody/has/this }", "/nobody/has/this".to_owned()),
    ];
    for (number, (line, problem)) in mistakes.into_iter().enumerate() {
        let text = format!(
            "frontend web\nmode http\nbind :80\n{line}\ndefault_backend shop\nbackend shop\nmode http\nserver a 10.0.0.5:80\n\
                            backend api\nmode http\nserver a 10.0.0.6:80\n"
        );
        let said = file(&format!("mistake{number}"), &text);
        assert!(
            said.problems.len() == 1 && said.problems[0].starts_with("4: ") && said.problems[0].contains(&problem),
            "{line}: {:?}",
            said.problems
        );
    }
}
