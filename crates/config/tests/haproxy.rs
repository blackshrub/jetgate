//! Configurations of HAProxy, and what they become.
mod common;

use common::{place, there_and_back};
use config::{
    haproxy::{self, is_haproxy},
    pattern::Pattern,
    report::{Kind, check},
    tree::{Problem, Sources, write},
};
use std::fs;

/// What became of a file: our lines, the problems and the notes, each with the number of its line.
struct Said {
    lines: String,
    problems: Vec<String>,
    notes: Vec<String>,
}

/// Writes files into a folder of their own, and reads them. FOLDER stands for its path.
fn folder(name: &str, files: &[(&str, &str)]) -> Said {
    let folder = place(name);
    let path = folder.to_str().unwrap();
    for (name, text) in files {
        let file = folder.join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, text.replace("FOLDER", path)).unwrap();
    }
    let checked = check(&folder);
    there_and_back(&checked, &folder);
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
    let paths = r#"acl read path_beg "${NO_SUCH_SHOP_PATHS[*]-/api   /v2}" /news"#;
    assert_eq!(words(paths).unwrap(), ["acl|read|path_beg|/api|/v2|/news"]);
    assert_eq!(words(&paths.replace("[*]", "")).unwrap(), ["acl|read|path_beg|/api   /v2|/news"]);
    let blank = paths.replace("/api   /v2", "   ");
    assert_eq!(words(&blank).unwrap(), ["acl|read|path_beg|/news"]);
    assert_eq!(words(&blank.replace(" /news", "")).unwrap(), ["acl|read|path_beg"]);
    assert_eq!(words(&blank.replace('$', "a$").replace('}', "}b")).unwrap(), ["acl|read|path_beg|ab|/news"]);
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
    assert!(is("global#all") && is("defaults#common"));
    assert!(is_haproxy("/etc/haproxy/haproxy.cfg".as_ref(), ""));
    assert!(
        !is("example.com {\n    listen 8080\n}\n") && !is("listen 8080\n") && !is("listen localhost;\n") && !is("upstream shop {\n}\n")
    );
}

#[test]
fn a_list_of_paths_in_a_variable_keeps_each_prefix() {
    let empty = file("empty-env", "global\nsetenv SHOP_PATHS \"\"\n");
    assert!(empty.problems.iter().any(|p| p.contains("needs a value for SHOP_PATHS")));
    let text = r#"global
    setenv SHOP_PATHS "/api /v2"
defaults#common
    mode http
frontend web
    bind :80
    acl is_api path_beg "${SHOP_PATHS[*]}"
    use_backend api if is_api
    default_backend shop
backend shop
    server a 10.0.0.5:80
backend api
    server a 10.0.0.6:80
"#;
    let said = file("paths-from-variable", text);
    assert!(said.problems.is_empty(), "{:?}", said.problems);
    assert!(said.lines.contains("if {path.raw} ~ ^/api|^/v2 {"), "{}", said.lines);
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
    assert!(!said.notes.iter().any(|note| note.contains("retries")), "{:?}", said.notes);
}

#[test]
fn retries_count_attempts_after_the_first() {
    let source = |lines: &str| {
        format!(
            "defaults\n mode http\n retries 2\nfrontend shop\n bind :8000\n default_backend pages\nbackend pages\n{lines}\n server page 127.0.0.1:8081\n"
        )
    };
    for (index, (lines, want)) in [
        ("", "retry failure tries 3"),
        ("retry-on conn-failure 503", "retry failure 503 tries 3"),
        ("retries 1\nretry-on response-timeout", "retry timeout tries 2"),
        ("retry-on conn-failure 503\nretries 0", "retry off"),
        ("retry-on none", "retry off"),
    ]
    .iter()
    .enumerate()
    {
        let said = file(&format!("tries-{index}"), &source(lines));
        assert!(said.problems.is_empty(), "{:?}", said.problems);
        assert!(!said.notes.iter().any(|note| note.contains("retries")), "{:?}", said.notes);
        assert!(said.lines.contains(&format!("    {want}\n")), "{}", said.lines);
    }
    for (index, line) in ["retries", "retries many", "retries 2 3", "retries 4294967295"].iter().enumerate() {
        let said = file(&format!("bad-tries-{index}"), &source(line));
        assert!(said.problems.iter().any(|note| note.contains("retries") && note.contains("whole number")), "{:?}", said.problems);
    }
}

#[test]
fn each_retry_condition_has_to_make_sense_in_haproxy() {
    let source = |lines: &str| format!("defaults\n mode http\nlisten data\n bind :8080\n {lines}\n server a 127.0.0.1:9000\n");
    let said = file(
        "retry-order",
        "defaults\n mode http\n retries 2\n retry-on 502\nlisten data\n bind :8080\n retry-on 504\n retry-on 503\n server a 127.0.0.1:9000\n",
    );
    assert!(said.problems.is_empty(), "{:?}", said.problems);
    let retry: Vec<_> = said.lines.lines().map(str::trim).filter(|line| line.starts_with("retry ")).collect();
    assert_eq!(retry, ["retry 503 tries 3"]);
    for (index, (line, why)) in [
        ("retry-on", "needs at least one condition"),
        ("retry-on none 503", "must stand alone"),
        ("retry-on 411", "does not accept \"411\""),
        ("retry-on off\n retry-on 503", "does not accept \"off\""),
        ("retry-on bad\n retries 0", "does not accept \"bad\""),
    ]
    .iter()
    .enumerate()
    {
        let said = file(&format!("bad-reason-{index}"), &source(line));
        assert!(said.problems.iter().any(|text| text.starts_with("5: ") && text.contains(why)), "{:?}", said.problems);
    }
    for (index, (line, want)) in [
        ("conn-failure 503", "failure 503"),
        ("none", "off"),
        ("0rtt-rejected", "off"),
        ("0rtt-rejected response-timeout 504", "timeout 504"),
        ("empty-response conn-failure 503 503", "failure 503"),
        ("401 403 404 408 421 425 429 500 501 502 503 504", "401 403 404 408 421 425 429 500 501 502 503 504"),
    ]
    .iter()
    .enumerate()
    {
        let said = file(&format!("reason-{index}"), &source(&format!("retry-on {line}")));
        assert!(said.problems.is_empty(), "{:?}", said.problems);
        assert!(said.lines.contains(&format!("    retry {want}\n")), "{}", said.lines);
        assert_eq!(said.notes.iter().any(|text| text.contains("0rtt-rejected")), line.contains("0rtt-rejected"));
    }
}

#[test]
fn the_retry_count_of_a_tcp_service_does_not_go_unnoticed() {
    let said = file("tcp-tries", "defaults\n mode tcp\n retries 0\nlisten data\n bind :8500\n server s 127.0.0.1:11\n");
    assert!(said.problems.is_empty(), "{:?}", said.problems);
    assert!(said.notes.iter().any(|note| note.contains("For TCP") && note.ends_with("retries")), "{:?}", said.notes);
}

#[test]
fn a_timeout_without_a_limit_cannot_silently_become_a_finite_one() {
    for zero in ["0", "0ms", "0s"] {
        let text = format!(
            "defaults\nmode http\ntimeout server 1m\nlisten export\nbind :8081\ntimeout server {zero}\nserver a 127.0.0.1:3000\n\
             listen shop\nbind :8082\nserver b 127.0.0.1:3001\n"
        );
        let said = file("unlimited", &text);
        assert!(said.problems.iter().any(|line| line.starts_with("6: ") && line.contains("timeout server")), "{:?}", said.problems);
        let fixed = file("finite", &text.replace(&format!("timeout server {zero}"), "timeout server 10m"));
        assert!(fixed.problems.is_empty(), "{:?}", fixed.problems);
        assert!(fixed.lines.contains("timeout answer 10m") && fixed.lines.contains("timeout answer 1m"), "{}", fixed.lines);
    }
}

#[test]
fn from_can_be_a_name_and_unnamed_defaults_have_no_alias() {
    let base = "defaults web\nmode http\ntimeout server 13s\ndefaults slow\nmode http\ntimeout server 25s\n";
    for (i, head) in
        ["listen from from web", "defaults from web\nlisten api", "defaults from from web\nlisten api from from"].iter().enumerate()
    {
        let said = file(&format!("from-name-{i}"), &format!("{base}{head}\nbind :8080\nserver a 127.0.0.1:8081\n"));
        assert!(said.problems.is_empty(), "{:?}", said.problems);
        assert!(said.lines.contains("timeout answer 13s"), "{}", said.lines);
    }
}

#[test]
fn bad_defaults_never_silently_fall_back_to_another_section() {
    let cases = [
        "listen api from",
        "listen api form web",
        "listen api from web extra",
        "defaults from web\nlisten api from from",
        "defaults web\nmode http\nlisten api from web",
        "defaults slow from web\ndefaults web\nmode http\nlisten api",
    ];
    for (i, head) in cases.iter().enumerate() {
        let said = file(&format!("bad-from-{i}"), &format!("defaults web\nmode http\n{head}\nbind :8080\nserver a 127.0.0.1:8081\n"));
        assert!(said.problems.iter().any(|s| s.contains("defaults")), "{head}: {:?}", said.problems);
    }
}

#[test]
fn the_last_enabled_or_disabled_applies_to_each_listener() {
    let said = file(
        "enabled-again",
        "defaults paused\nmode http\ndisabled\nlisten first\nenabled\nbind :8080\nserver a 127.0.0.1:8081\n\
         listen second\nenabled\ndisabled\nbind :8082\nserver b 127.0.0.1:8083\n\
         defaults active from paused\nenabled\nlisten third\nbind :8084\nserver c 127.0.0.1:8085\n",
    );
    assert!(said.problems.is_empty(), "{:?}", said.problems);
    assert!(said.lines.contains("listen 8080") && said.lines.contains("listen 8084"), "{}", said.lines);
    assert!(!said.lines.contains("8082") && !said.lines.contains("8083"));
}

#[test]
fn a_route_must_not_start_a_disabled_backend() {
    for (i, mode) in ["http", "tcp"].iter().enumerate() {
        let said = file(
            &format!("disabled-backend-{i}"),
            &format!(
                "defaults\nmode {mode}\ndisabled\nfrontend front\nenabled\nbind :8080\ndefault_backend shop\n\
                      backend shop\nserver a 127.0.0.1:8081\n"
            ),
        );
        assert!(said.problems.iter().any(|s| s.starts_with("7:") && s.contains("disabled")), "{:?}", said.problems);
        assert!(!said.lines.contains("127.0.0.1:8081"));
    }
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
    let text = "defaults\nmode http\nfrontend web\nbind :80\nacl api path_beg /api\nuse_backend api if api\nhttp-request normalize-uri /b\n\
                redirect scheme https if !{ ssl_fc }\ndefault_backend shop\n\
                backend shop\nserver a 10.0.0.5:80 check slowstart 30s send-proxy-v2-ssl\nserver b 10.0.0.6 weight 2\nstick on src\n\
                frontend mail\nmode tcp\nbind :25\ndefault_backend shop\n\
                frontend old\nbind :81\ndefault_backend gone\nlisten stats\nbind :8404\nstats enable\nbackend api\nserver a 10.0.0.7:80\ntimeout tunnel 1h\n";
    let said = file("problems", text);
    let numbers: Vec<&str> = said.problems.iter().map(|problem| problem.split_once(':').unwrap().0).collect();
    assert_eq!(numbers, ["13", "7", "11", "12", "15", "20"], "{:?}", said.problems);
    assert_eq!(
        said.problems[1],
        "7: jetgate does not read \"http-request normalize-uri\" of HAProxy yet, and visitors may get something else without it"
    );
    assert_eq!(
        said.notes,
        ["23: The address of the statistics page answers 404 here. \"jetgate apps\" and the metrics say how the servers are: stats"]
    );
    // Whoever knows better leaves a line or a whole part to HAProxy.
    let mut skipped =
        text.replace("mode tcp\n", "").replace("server b 10.0.0.6 weight 2\n", "").replace(" slowstart 30s send-proxy-v2-ssl", "");
    for line in ["acl", "use_backend", "http-request", "redirect", "stick", "timeout", "frontend mail", "frontend old"] {
        skipped = skipped
            .replace(&format!("\n{line} "), &format!("\n# jetgate: skip\n{line} "))
            .replace(&format!("\n{line}\n"), &format!("\n# jetgate: skip\n{line}\n"));
    }
    assert_eq!(file("skipped", &skipped).problems, [""; 0]);
}

#[test]
fn a_refusal_that_is_left_out_is_named_each_time() {
    let start = "defaults\nmode http\nfrontend web\nbind :80\n";
    let end = "default_backend shop\nbackend shop\nserver a 10.0.0.5:80\n";
    let skip = "# jetgate: skip\n";
    let said =
        file("gate", &format!("{start}{skip}http-request deny if {{ path_beg /staff }}\n{skip}http-request set-header X-A 1\n{end}"));
    assert_eq!(said.problems, [""; 0]);
    let text = "6: \"http-request\" is left out, so it keeps nobody out any more. If this is not for everybody, use http-request deny or \
        http-request auth";
    assert_eq!(said.notes, [text]);
}

/// What a frontend with these lines says about its site, line by line. Our own reader must understand all of it.
fn front(name: &str, lines: &str) -> (Said, Vec<String>) {
    let backends = "backend shop\nserver a 10.0.0.5:80\nbackend api\nserver a 10.0.0.6:80\nbackend static\nserver a 10.0.0.7:80\n";
    let said = file(name, &format!("defaults\nmode http\nfrontend web\nbind :80\n{lines}{backends}"));
    let path = place(&format!("{name}.conf"));
    fs::write(&path, &said.lines).unwrap();
    let problems: Vec<String> = check(&path).problems.iter().map(|problem| problem.text.clone()).collect();
    fs::remove_file(&path).unwrap();
    assert_eq!((&problems[..], &said.problems[..]), (&[][..], &[][..]), "{}", said.lines);
    let site = said.lines.split_once("* {\n    listen 80\n").unwrap().1.strip_suffix("}\n").unwrap();
    let site = site.lines().map(|line| line.trim().to_owned()).filter(|line| !line.is_empty()).collect();
    (said, site)
}

fn unread(name: &str) -> String {
    format!("jetgate does not read \"{name}\" of HAProxy yet, and visitors may get something else without it")
}

#[test]
fn the_first_backend_that_fits_decides() {
    let text = "acl is_api path_beg /api /v2\nacl image path_end -i .png .jpg\nuse_backend api if is_api\nuse_backend static if image\n\
                default_backend shop\n";
    let said = front("order", text).0;
    assert_eq!(
        said.lines,
        "group shop {\n    10.0.0.5:80\n}\n\ngroup api {\n    10.0.0.6:80\n}\n\ngroup static {\n    10.0.0.7:80\n}\n\n\
         * {\n    listen 80\n    app shop\n\n    if {path.raw} ~ ^/api|^/v2 {\n        app api\n    \
         } else if {path.raw} ~* \\.png$|\\.jpg$ {\n        app static\n    }\n}\n"
    );
    assert_eq!(said.notes, [""; 0]);
}

#[test]
fn names_choose_a_backend() {
    let text = "acl static hdr(host) -i Static.example.com static.example.com:443\nacl static hdr_end(host) -i .static.example.com\n\
                use_backend api if { req.hdr(host) -i API.example.com api.example.org:80 }\nuse_backend static if static\ndefault_backend shop\n";
    let site = [
        "app shop",
        r"if {header.host} ~* ^API\.example\.com$|^api\.example\.org:80$ {",
        "app api",
        r"} else if {header.host} ~* ^Static\.example\.com$|^static\.example\.com:443$|\.static\.example\.com$ {",
        "app static",
        "}",
    ];
    assert_eq!(front("names", text).1, site);
}

#[test]
fn a_condition_can_require_an_explicit_port_and_an_escaped_path() {
    let text = "use_backend api if { path_beg /a%20b } { hdr(host) a.com:8080 }\ndefault_backend shop\n";
    let expected = ["app shop", r"if {path.raw} ~ ^/a%20b and {header.host} ~ ^a\.com:8080$ {", "app api", "}"];
    assert_eq!(front("port-path", text).1, expected);
}

#[test]
fn unless_is_the_opposite() {
    let text = "acl shop path_dir shop\nuse_backend api unless shop { method GET }\nuse_backend static unless shop || !{ ssl_fc } or { cook(a) b }\n";
    let site = [
        "respond 503",
        "if {path.raw} ~ (^|[/?])shop([/?]|$) and {method} is GET {",
        "set {except-api} 1",
        "}",
        "if not {except-api} {",
        "app api",
        "} else if {path.raw} !~ (^|[/?])shop([/?]|$) and {scheme} is https and {header.cookie} !~ (^|[;,])\\s*a\\s*=\\s*b\\s*([;,]|$) {",
        "app static",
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
        "if {path.raw} ~ ^/api {",
        "set {is-api} 1",
        "}",
        r"if {header.upgrade} ~* (^|,)\s*websocket\s*(,|$) {",
        "set {is-api} 1",
        "}",
        "if {is-api} {",
        "set {to-api} 1",
        "}",
        "if {method} is PUT and {path.raw} ~ up {",
        "set {to-api} 1",
        "}",
        "if {path.raw} ~ ^/v[0-9]+/ {",
        "set {is-api-2} 1",
        "}",
        "if {query} ~ (^|[&;?])v= {",
        "set {is-api-2} 1",
        "}",
        "if {to-api} {",
        "app api",
        r"} else if {path.raw} !~ ^/api and {header.upgrade} !~* (^|,)\s*websocket\s*(,|$) and {is-api-2} {",
        "app static",
        "} else if {is-api} {",
        "app shop",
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
    let first = ["app shop", "if not {from-network} and {method} is POST {", "app api"];
    let last = ["} else if {from-network} and not {from-localhost} {", "app static", "}"];
    assert_eq!(site, [first, last].concat());
}

#[test]
fn a_line_without_a_condition_ends_the_list() {
    let text = "acl old path_beg /old\nacl no always_false\nuse_backend api if no or FALSE\nuse_backend api if TRUE { path /a.b }\n\
                use_backend static if HTTP\nuse_backend api if { path /c }\ndefault_backend shop\n";
    let (said, site) = front("end", text);
    assert_eq!(site, ["app static", r"if {path.raw} ~ ^/a\.b$ {", "app api", "}"]);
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
        r"if {header.x-role} ~ (^|,)\s*admin\s*(,|$) {",
        "app api",
        "timeout answer 5m",
        "retry failure timeout",
        "} else if {path.raw} ~ ^/img/|^/css/ {",
        "app static",
        "}",
        "}",
    ];
    assert_eq!(lines, [&first[..], &ifs].concat());
}

#[test]
fn each_backend_keeps_its_own_websocket_timeout() {
    let text = "defaults\nmode http\ntimeout server 15m\nfrontend web\nbind :8080\n\
                use_backend reports if { path_beg /reports }\nuse_backend news if { path_beg /news }\n\
                use_backend chat if { path_beg /chat }\ndefault_backend shop\n\
                backend shop\ntimeout tunnel 1h\nserver a 127.0.0.1:8081\n\
                backend reports\nserver b 127.0.0.1:8082\n\
                backend news\ntimeout server 30s\nserver c 127.0.0.1:8083\n\
                backend chat\ntimeout tunnel 2m\nserver d 127.0.0.1:8084\n";
    let said = file("websocket-times", text);
    assert_eq!(said.problems, [""; 0], "{}", said.lines);
    let times: Vec<_> =
        said.lines.lines().map(str::trim).filter(|line| line.starts_with("app ") || line.starts_with("timeout websocket ")).collect();
    assert_eq!(
        times,
        [
            "app shop",
            "timeout websocket 1h",
            "app reports",
            "timeout websocket 15m",
            "app news",
            "timeout websocket 5m",
            "app chat",
            "timeout websocket 2m",
        ]
    );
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

#[test]
fn everybody_goes_to_https_before_a_backend_is_chosen() {
    let text = "use_backend api if { path_beg /api }\nuse_backend static if { path_beg /static }\ndefault_backend shop\n\
                http-request redirect scheme https unless { ssl_fc }\n";
    let site = [
        "app shop",
        "if {scheme} is not https {",
        "redirect 302 https://{header.host}{uri}",
        "}",
        "if {path.raw} ~ ^/api {",
        "app api",
        "} else if {path.raw} ~ ^/static {",
        "app static",
        "}",
    ];
    assert_eq!(front("to-https", text).1, site);
}

#[test]
fn a_redirect_has_its_address_in_our_language() {
    let cases = [
        ("redirect prefix https://www.example.com code 301", "redirect 301 https://www.example.com{uri}"),
        ("redirect prefix / drop-query code 303", "redirect 303 {path.raw}"),
        ("redirect scheme https drop-query", "redirect 302 https://{header.host}{path.raw}"),
        ("redirect code 307 location /new%20place", "redirect 307 /new%20place"),
        ("http-request redirect prefix https://%[req.hdr(Host)]/a{b", r"redirect 302 https://{header.host}/a\{b{uri}"),
        ("http-request redirect location https://a.com%[url] code 308", "redirect 308 https://a.com{uri}"),
        ("http-request redirect location https://a.com%[capture.req.uri]", "redirect 302 https://a.com{uri}"),
        (
            "http-request redirect location https://a.com%[path]?%[query]&from=%[src]&by=%[hdr(X-By)]&part=5%%",
            "redirect 302 https://a.com{path.raw}?{query}&from={peer}&by={header.x-by}&part=5%",
        ),
    ];
    for (number, (line, ours)) in cases.into_iter().enumerate() {
        let text = format!("{line} if {{ hdr(host) -i example.com }}\ndefault_backend shop\n");
        let site = ["app shop", r"if {header.host} ~* ^example\.com$ {", ours, "}"];
        assert_eq!(front(&format!("redirect-{number}"), &text).1, site, "{line}");
    }
}

#[test]
fn the_first_answer_that_fits_decides() {
    let text = "redirect location /b if { path_beg /a }\nredirect location /c if { path_beg /a/b }\nmonitor-uri /health\n\
                http-request deny if { path_end .env }\nhttp-request deny deny_status 429 if { hdr(host) -i busy.example.com }\n\
                use_backend api if { path_beg /api }\nuse_backend static if { path_beg /api/old }\ndefault_backend shop\n";
    let site = [
        "app shop",
        "if {uri} is /health {",
        "respond 200",
        "}",
        r"if {path.raw} ~ \.env$ {",
        "respond 403",
        "}",
        r"if {header.host} ~* ^busy\.example\.com$ {",
        "respond 429",
        "}",
        "if {path.raw} ~ ^/a {",
        "redirect 302 /b",
        "}",
        "if {path.raw} ~ ^/a/b {",
        "redirect 302 /c",
        "}",
        "if {path.raw} ~ ^/api {",
        "app api",
        "} else if {path.raw} ~ ^/api/old {",
        "app static",
        "}",
    ];
    assert_eq!(front("answers", text).1, site);
}

#[test]
fn an_answer_can_have_a_text() {
    let text = "http-request return status 503 content-type \"text/plain; charset=UTF-8\" string \"Back at {noon}.\" if { path_beg /shop }\n\
                default_backend shop\n";
    let site = ["app shop", "if {path.raw} ~ ^/shop {", r#"respond 503 "Back at \{noon}.""#, "}"];
    assert_eq!(front("text", text).1, site);
}

#[test]
fn an_answer_without_a_condition_is_what_the_site_says() {
    let text =
        "redirect scheme https code 301\nredirect location /a set-cookie A=1\nuse_backend api if { path_beg /api }\ndefault_backend shop\n";
    let (said, site) = front("always", text);
    assert_eq!(site, ["redirect 301 https://{header.host}{uri}"]);
    let notes = [
        "6: No request comes as far as these lines: redirect location /a set-cookie A=1, use_backend api, default_backend shop",
        "9: Nothing leads to these parts: backend shop, backend static",
    ];
    assert_eq!(said.notes, notes);
    // What stands above it still decides first.
    let text =
        "http-request deny if { path_end .env }\nhttp-request return content-type text/plain string ok\nhttp-request set-header X-A b\n";
    assert_eq!(front("always-ok", text).1, ["respond 200 ok", r"if {path.raw} ~ \.env$ {", "respond 403", "}"]);
}

#[test]
fn a_frontend_without_a_backend_has_a_site() {
    let text = "defaults\nmode http\ntimeout connect 5s\ntimeout client 30s\ntimeout server 40s\nfrontend web\nbind :80\n\
                redirect scheme https if !{ ssl_fc }\n";
    let said = file("nobody", text);
    assert_eq!(said.problems, [""; 0]);
    let site = "* {\n    listen 80\n    respond 503\n    timeout body 30s\n    timeout send 30s\n\n    if {scheme} is not https {\n        \
                redirect 302 https://{header.host}{uri}\n    }\n}\n";
    assert!(said.lines.ends_with(site), "{}", said.lines);
}

#[test]
fn answers_and_choices_share_their_values() {
    let text = "acl is_api path_beg /api\nacl is_api hdr(host) -i api.example.com\nhttp-request deny if is_api { method POST }\n\
                use_backend api if is_api\ndefault_backend shop\n";
    let site = front("shared", text).1;
    assert_eq!(site.iter().filter(|line| line.starts_with("set {is-api}")).count(), 2, "{site:?}");
    assert_eq!(site.iter().filter(|line| line.starts_with("set ")).count(), 2, "{site:?}");
}

#[test]
fn an_answer_that_cannot_be_the_same_is_a_problem() {
    let cases = [
        ("http-request normalize-uri /b", unread("http-request normalize-uri")),
        ("http-request redirect location /%[path,lower]", unread("%[path,lower]")),
        ("http-request redirect location /%HP?a", unread("%HP")),
        ("http-request return content-type text/plain file /a", unread("http-request return file")),
        ("http-request return content-type text/html string a", unread("http-request return content-type text/html")),
        ("http-request deny hdr X-A b", unread("http-request deny hdr")),
        ("http-request deny deny_status 302", "\"302\" is no status for this answer".to_owned()),
        ("redirect location /a set-cookie A=1", unread("redirect set-cookie")),
        ("redirect prefix / append-slash", unread("redirect append-slash")),
        ("redirect location /a code 300", "\"300\" is no code of a redirect".to_owned()),
        ("redirect code 301", "this redirect leads nowhere".to_owned()),
        (
            "redirect location /%[path]",
            "a line \"redirect\" has no values such as %[path], and HAProxy sends these signs as they stand".to_owned(),
        ),
        ("monitor-uri health", "\"monitor-uri\" needs a path, without a query".to_owned()),
        ("monitor fail if { path / }", unread("monitor")),
    ];
    for (line, problem) in cases {
        let text =
            format!("defaults\nmode http\nfrontend web\nbind :80\n{line}\ndefault_backend shop\nbackend shop\nserver a 10.0.0.5:80\n");
        assert_eq!(file("unread", &text).problems, [format!("5: {problem}")], "{line}");
    }
    // Those of a backend count once, and only when something leads there.
    let text = "defaults\nmode http\nfrontend web\nbind :80\nuse_backend shop if { path /a }\ndefault_backend shop\n\
                backend shop\nserver a 10.0.0.5:80\nhttp-request deny if { path /b }\nredirect location /c\n\
                backend old\nserver a 10.0.0.6:80\nmonitor-uri /d\n";
    let problems = [format!("9: {}", unread("http-request deny")), format!("10: {}", unread("redirect"))];
    assert_eq!(file("behind", text).problems, problems);
    // All frontends have the page of "defaults", but its other lines are for backends as well.
    let text = "defaults\nmode http\nmonitor-uri /up\nhttp-request deny\nfrontend web\nbind :80\ndefault_backend shop\n\
                backend shop\nserver a 10.0.0.5:80\n";
    let said = file("defaults", text);
    assert_eq!(said.problems, [format!("4: {}", unread("http-request deny"))]);
    assert!(said.lines.contains("    if {uri} is /up {\n        respond 200\n    }\n"), "{}", said.lines);
}

#[test]
fn headers_of_a_frontend_hold_for_every_backend() {
    let text = "http-request set-header X-Real-IP %[src]\nhttp-request del-header X-Debug\nhttp-request add-header X-Way \"port %[dst_port]\"\n\
                http-request del-header Proxy\nhttp-request set-header Connection close\n\
                use_backend api if { path_beg /api }\nuse_backend static if { path_beg /static }\ndefault_backend shop\n";
    let (said, site) = front("header-lines", text);
    let lines = [
        "app shop",
        "app-header X-Real-IP {peer}",
        "app-header -X-Debug",
        "app-header X-Way \"port {front.port}\"",
        "if {path.raw} ~ ^/api {",
        "app api",
        "} else if {path.raw} ~ ^/static {",
        "app static",
        "}",
    ];
    assert_eq!(site, lines);
    let notes = [
        "7: These lines add a header, and here the new value takes the place of an older one: http-request add-header X-Way port %[dst_port]",
        "9: jetgate looks after its connections without these lines: http-request set-header Connection close",
    ];
    assert_eq!(said.notes, notes);
}

#[test]
fn a_header_with_conditions_is_a_value() {
    let text = "http-request set-header X-Forwarded-Proto https if { ssl_fc }\ndefault_backend shop\n";
    let site = [
        "app shop",
        "app-header X-Forwarded-Proto {to-x-forwarded-proto}",
        "set {to-x-forwarded-proto} {header.x-forwarded-proto}",
        "if {scheme} is https {",
        "set {to-x-forwarded-proto} https",
        "}",
    ];
    assert_eq!(front("header-proto", text).1, site);
    // Only what stands behind a line without a condition can still change something.
    let text = "http-request set-header X-A old if { path /a }\nhttp-request set-header X-A a\n\
                http-request set-header x-a b if { method POST }\nhttp-request del-header X-A unless { ssl_fc }\ndefault_backend shop\n";
    let site = [
        "app shop",
        "app-header X-A {to-x-a}",
        "set {to-x-a} a",
        "if {method} is POST {",
        "set {to-x-a} b",
        "}",
        "if {scheme} is not https {",
        "set {to-x-a} \"\"",
        "}",
    ];
    assert_eq!(front("header-several", text).1, site);
}

#[test]
fn headers_of_a_backend_hold_only_there() {
    let text = "acl late path_end .js\nhttp-request set-header X-A front\nhttp-request set-header X-B b if { method POST }\n\
                use_backend own if { path_beg /own }\nuse_backend api if { path_beg /api }\ndefault_backend shop\n\
                backend own\nserver a 10.0.0.9:80\nacl late path_end .php\nhttp-request set-header X-A back\n\
                http-request del-header X-B if late\nhttp-request set-header Host own.example.com\n";
    let site = [
        "app shop",
        "app-header X-A front",
        "app-header X-B {to-x-b}",
        "set {to-x-b} {header.x-b}",
        "if {method} is POST {",
        "set {to-x-b} b",
        "}",
        "set {to-x-b-2} {header.x-b}",
        "if {method} is POST {",
        "set {to-x-b-2} b",
        "}",
        r"if {path.raw} ~ \.php$ {",
        "set {to-x-b-2} \"\"",
        "}",
        "if {path.raw} ~ ^/own {",
        "app own",
        "app-header X-A back",
        "app-header X-B {to-x-b-2}",
        "app-header Host own.example.com",
        "} else if {path.raw} ~ ^/api {",
        "app api",
        "}",
    ];
    assert_eq!(front("header-own", text).1, site);
    // What the site says holds in its blocks as well, unless they begin anew.
    let text = "use_backend api if { path_beg /api }\nuse_backend other if { path_beg /other }\ndefault_backend own\n\
                backend own\nserver a 10.0.0.9:80\nhttp-request set-header X-A back\n\
                backend other\nserver a 10.0.0.8:80\nhttp-request set-header X-B other\n";
    let site = [
        "app own",
        "app-header X-A back",
        "if {path.raw} ~ ^/api {",
        "app api",
        "app-header default",
        "} else if {path.raw} ~ ^/other {",
        "app other",
        "app-header default",
        "app-header X-B other",
        "}",
    ];
    assert_eq!(front("header-anew", text).1, site);
}

#[test]
fn the_address_of_a_visitor_comes_behind_all_changes() {
    let cases = [
        ("option forwardfor\nhttp-request del-header X-Forwarded-For\n", "app-header X-Forwarded-For {peer}"),
        ("option forwardfor\nhttp-request set-header X-Forwarded-For %[src]\n", "app-header X-Forwarded-For {peer}"),
        (
            "option forwardfor\nhttp-request set-header X-Forwarded-For %[req.hdr(X-A)]\n",
            "app-header X-Forwarded-For \"{header.x-a}, {peer}\"",
        ),
        ("option forwardfor header X-Client\nhttp-request del-header X-Client\n", "app-header X-Client {peer}"),
        ("http-request del-header X-Forwarded-For\n", "app-header -X-Forwarded-For"),
    ];
    for (lines, header) in cases {
        assert_eq!(front("header-forward", &format!("{lines}default_backend shop\n")).1, ["app shop", header], "{lines}");
    }
    let text = "option forwardfor\nhttp-request del-header X-Forwarded-For if { method POST }\ndefault_backend shop\n";
    let site = front("header-forward-if", text).1;
    assert_eq!(site[2..], ["set {to-x-forwarded-for} {forwarded-for}", "if {method} is POST {", "set {to-x-forwarded-for} {peer}", "}"]);
}

#[test]
fn a_header_can_have_the_values_of_haproxy() {
    let cases = [
        ("%ci:%cp", "{peer}:{client.port}"),
        ("%[dst]:%fp", "{front.address}:{front.port}"),
        ("\"%H %[method] %[url]\"", "\"{server.name} {method} {uri}\""),
        ("%[path]?%[query]", "{path.raw}?{query}"),
        ("%[ssl_fc_sni]", "{tls.name}"),
        ("%[req.hdr(Host)]", "{header.host}"),
        ("%[req.fhdr(User-Agent)]", "{header.user-agent}"),
        ("%[uuid()]", "{id}"),
        ("100%%", "100%"),
        ("{path}", r"\{path}"),
    ];
    for (theirs, ours) in cases {
        let text = format!("http-request set-header X-A {theirs}\ndefault_backend shop\n");
        assert_eq!(front("header-values", &text).1, ["app shop".to_owned(), format!("app-header X-A {ours}")], "{theirs}");
    }
}

#[test]
fn a_header_that_cannot_be_the_same_is_a_problem() {
    let late =
        |name: &str| format!("a line before this one changes the header \"{name}\", and jetgate asks here for what the visitor sent");
    let cases = [
        (5, "http-request del-header X- -m beg", unread("http-request del-header -m")),
        (5, "http-request set-header X-A %[ssl_fc]", unread("%[ssl_fc]")),
        (5, "http-request set-header X-A %[rand(5)]", unread("%[rand(5)]")),
        (5, "http-request set-header X-A %{+Q}[src]", unread("%{+Q}[src]")),
        (
            5,
            "http-request set-header X-A %[req.hdr(User-Agent)]",
            "HAProxy takes only what stands behind the last comma of \"User-Agent\" here".to_owned(),
        ),
        (5, "http-request del-header Host if { path /a }", "no application can do without the header \"Host\"".to_owned()),
        (5, "http-request set-header X-A", "this line has no value for the header".to_owned()),
        (5, "http-request set-header X:A b", "this line needs the name of a header".to_owned()),
        (6, "http-request set-header X-A b\nhttp-request deny if { req.hdr(x-a) b }", late("X-A")),
        (6, "http-request set-header X-A b\nhttp-request set-header X-B %[req.hdr(X-A)]", late("X-A")),
        (6, "http-request set-header X-A b\nredirect location /a if !{ hdr_beg(X-A) b }", late("X-A")),
        (7, "use_backend shop if !is_b\nacl is_b hdr(x-a) b\nhttp-request set-header X-A b if is_b", String::new()),
        (6, "http-request del-header Cookie\nuse_backend shop if { cook(a) b }", late("Cookie")),
        (
            6,
            "option forwardfor except 10.0.0.0/8\nhttp-request del-header X-Forwarded-For",
            "this line and \"option forwardfor\" with \"except\" change the same header".to_owned(),
        ),
    ];
    for (number, lines, problem) in cases {
        let text =
            format!("defaults\nmode http\nfrontend web\nbind :80\n{lines}\ndefault_backend shop\nbackend shop\nserver a 10.0.0.5:80\n");
        // HAProxy chooses a backend after all lines "http-request", wherever they stand.
        let problem = if problem.is_empty() { format!("5: {}", late("X-A")) } else { format!("{number}: {problem}") };
        assert_eq!(file("header-late", &text).problems, [problem], "{lines}");
    }
    // A backend is said once, however many lines lead there.
    let text = "defaults\nmode http\nfrontend web\nbind :80\nhttp-request set-header X-A b\nuse_backend shop if { path /a }\n\
                default_backend shop\nbackend shop\nserver a 10.0.0.5:80\nbalance hdr(X-A)\nhttp-request set-header X-B %[ssl_fc]\n";
    assert_eq!(file("header-once", text).problems, [format!("11: {}", unread("%[ssl_fc]")), format!("10: {}", late("X-A"))]);
}

#[test]
fn headers_of_a_part_that_is_both_count_once() {
    let text = "defaults\nmode http\nlisten web\nbind :80\nserver a 10.0.0.5:80\nhttp-request set-header X-A a\n\
                frontend more\nbind :81\nhttp-request set-header X-A b\ndefault_backend web\n";
    let said = file("header-listen", text);
    assert_eq!(said.problems, [""; 0]);
    assert_eq!(said.lines.matches("    app-header X-A a\n").count(), 2, "{}", said.lines);
    assert_eq!(said.lines.matches("X-A").count(), 2, "{}", said.lines);
}

#[test]
fn the_path_can_change_before_an_application_gets_it() {
    let cases = [
        ("set-path /new", "rewrite ^ /new go-on"),
        ("set-path /%[hdr(host)]%[path]", "rewrite ^ /{header.host}{path} go-on"),
        (r"replace-path /api(/)?(.*) /\2", "rewrite /api(/)?(.*) /{2} go-on"),
        (r"replace-path (.*) \1/%[method]", "rewrite (.*) {1}/{method} go-on"),
        (r"replace-path ^/a{2}/(.*)$ /b/\1", "rewrite ^/a{2}/(.*)$ /b/{1} go-on"),
        ("set-query %[query]&a=1", "rewrite ^ {path}?{query}&a=1? go-on"),
        ("set-pathq /new", "rewrite ^ /new? go-on"),
        ("set-uri /new", "rewrite ^ /new? go-on"),
        (r"replace-pathq ^/v1\.0/(.*)$ /\1", r"rewrite ^/v1\.0/(.*)$ /{1} go-on"),
        (r"replace-uri /api(/)?(.*) /\2", "rewrite /api(/)?(.*) /{2} go-on"),
    ];
    for (theirs, ours) in cases {
        let text = format!("http-request {theirs}\ndefault_backend shop\n");
        assert_eq!(front("path", &text).1, ["app shop", ours], "{theirs}");
    }
    let said = front("path-uri", "http-request replace-uri ^/api/(.*) /\\1\ndefault_backend shop\n").0;
    assert!(["HTTP/2", "%2F"].iter().all(|text| said.notes.iter().any(|note| note.contains(text))), "{:?}", said.notes);
}

/// What stands above a change of the path when these patterns were asked before.
fn guard(patterns: &[&str]) -> String {
    let each = patterns.iter().map(|one| {
        format!(
            "if {{path-sent}} !~ {one} and {{path.raw}} ~ {one} {{|respond 400|}}|if {{path-sent}} ~ {one} and {{path.raw}} !~ {one} {{|respond 400|}}|"
        )
    });
    format!("if {{path.raw}} ~ %|/[/.] {{|set {{path-sent}} {{path.raw}}|rewrite ^ {{path}} go-on|{}}}|", each.collect::<String>())
}

#[test]
fn a_frontend_changes_the_path_for_all_that_follows() {
    let text = "http-request deny if { path_beg /private }\nhttp-request set-header X-Old %[path]\n\
                http-request set-header X-A a if { path_beg /a }\n\
                http-request replace-path ^/old/(.*)$ /new/\\1 if { path_beg /old/ }\n\
                http-request deny deny_status 404 if { path /new/x }\nredirect location /b if { path /new/y }\n\
                use_backend api if { path_beg /api }\ndefault_backend shop\n";
    let site = "app shop|app-header X-Old {to-x-old}|app-header X-A {to-x-a}|set {to-x-old} {path.raw}|\
                if {path.raw} ~ ^/a {|set {is-x-a} 1|}|if {path.raw} ~ ^/private {|respond 403|}|\
                if {path.raw} ~ ^/old/ {|rewrite ^/old/(.*)$ /new/{1} go-on|}|if {path.raw} ~ ^/new/x$ {|respond 404|}|\
                if {path.raw} ~ ^/new/y$ {|redirect 302 /b|}|set {to-x-a} {header.x-a}|if {is-x-a} {|set {to-x-a} a|}|\
                if {path.raw} ~ ^/api {|app api|}";
    let site = site.replace("rewrite ^/old", &format!("{}rewrite ^/old", guard(&["^/private", "^/a"])));
    assert_eq!(front("path-front", text).1.join("|"), site);
    // A value that was made before the change says nothing about the new path.
    let text = "acl is_api path_beg /api\nacl is_api hdr(host) -i api.example.com\nhttp-request deny if is_api { method POST }\n\
                http-request set-path /v2 if is_api\nuse_backend api if is_api\ndefault_backend shop\n";
    let site = front("path-values", text).1;
    let count = |start: &str| site.iter().filter(|line| line.starts_with(start)).count();
    assert_eq!((count("set {is-api} "), count("set {is-api-2} "), count("if {is-api-2} {")), (2, 2, 1), "{site:?}");
    let text = "defaults\nmode http\nfrontend web\nbind :80\nhttp-request deny if { path /a }\nhttp-request set-path /b\n";
    let said = file("path-nobody", text);
    assert!(said.lines.contains("respond 503") && said.lines.contains("respond 403"), "{} {:?}", said.lines, said.problems);
}

#[test]
fn a_backend_changes_the_path_only_of_its_own_requests() {
    let strip = "backend strip\nserver a 10.0.0.8:80\nhttp-request replace-path /api(/)?(.*) /\\2\n";
    assert_eq!(front("path-alone", &format!("default_backend strip\n{strip}")).1, ["app strip", "rewrite /api(/)?(.*) /{2} go-on"]);
    let text = format!(
        "http-request deny if {{ path /api/x }}\nuse_backend strip if {{ path_beg /api }}\nuse_backend static if {{ path_beg /static }}\n\
         default_backend shop\n{strip}"
    );
    let site = "app shop|if {path.raw} ~ ^/api/x$ {|respond 403|}|if {path.raw} ~ ^/api {|app strip|rewrite /api(/)?(.*) /{2} go-on|\
                } else if {path.raw} ~ ^/static {|app static|}";
    let site = site.replace("rewrite", &format!("{}rewrite", guard(&["^/api/x$", "^/api", "^/static"])));
    assert_eq!(front("path-back", &text).1.join("|"), site);
    // Here it is only the one that gets what is left.
    let text = format!("use_backend static if {{ path_beg /static }}\ndefault_backend strip\n{strip}");
    let site = "app strip|if {path.raw} ~ ^/static {|app static|} else {|rewrite /api(/)?(.*) /{2} go-on|}";
    let site = site.replace("rewrite", &format!("{}rewrite", guard(&["^/static"])));
    assert_eq!(front("path-usual", &text).1.join("|"), site);
    // A header above the change has the path from before.
    let text = "default_backend own\nbackend own\nserver a 10.0.0.8:80\nhttp-request set-header X-Path %[path]\nhttp-request set-path /x\n";
    let site = ["app own", "app-header X-Path {to-x-path}", "set {to-x-path} {path.raw}", "rewrite ^ /x go-on"];
    assert_eq!(front("path-header", text).1, site);
    // Each line sees what the one above it has made.
    let text = "default_backend own\nbackend own\nserver a 10.0.0.8:80\nhttp-request replace-path ^/a/(.*)$ /b/\\1 if { path_beg /a/ }\n\
                http-request set-path /c if { path /b/x }\n";
    let site = "app own|if {path.raw} ~ ^/a/ {|rewrite ^/a/(.*)$ /b/{1} go-on|}|if {path.raw} ~ ^/b/x$ {|rewrite ^ /c go-on|}";
    assert_eq!(front("path-steps", text).1.join("|"), site);
}

#[test]
fn a_path_that_cannot_change_the_same_way_is_a_problem() {
    let late = "a line before this one changes the path, and jetgate asks here for what the visitor sent";
    let cases = [
        (5, "http-request set-path", "this line does not say what comes in place of the path"),
        (5, "http-request replace-path /a", "this line does not say what comes in place of the path"),
        (5, "http-request set-path new", "\"new\" is no path"),
        (5, "http-request set-path /a%%20b", "signs such as %20 are read before a path is changed"),
        (5, "http-request replace-path /a%20b /c", "signs such as %20 are read before a path is changed"),
        (5, "http-request set-path /a?b=1", "this text has a question mark in it, which begins a query"),
        (5, "http-request set-uri https://a.example.com/b", "jetgate does not change the host together with the path"),
        (5, "http-request set-pathq /a%[pathq]", "this text puts the query into the path"),
        (5, r"http-request replace-path /a /\x41", "this text has a sign behind a backslash that is no number"),
        (5, r"http-request replace-pathq ([^?]*)(\?(.*))? \1/a\2", "this pattern may find something in the query as well"),
        (5, "http-request replace-uri ^/a$ /b", "this pattern may find something in the query as well"),
        (6, "http-request set-path /b\nhttp-request redirect scheme https if !{ ssl_fc }", late),
        (6, "http-request set-path /b\nhttp-request set-header X-A %[url]", late),
        (
            10,
            "default_backend own\nbackend own\nserver a 10.0.0.5:80\nhttp-request set-path /b\nhttp-request set-header X-A a if { path /a }",
            late,
        ),
        (10, "default_backend own\nbackend own\nserver a 10.0.0.5:80\nhttp-request set-path /b\nhttp-request set-header X-A %[path]", late),
    ];
    for (number, lines, problem) in cases {
        let end = if number == 10 { "" } else { "default_backend shop\nbackend shop\nserver a 10.0.0.5:80\n" };
        let (text, number) = (format!("defaults\nmode http\nfrontend web\nbind :80\n{lines}\n{end}"), number.min(9));
        assert_eq!(file("path-problem", &text).problems, [format!("{number}: {problem}")], "{lines}");
    }
}

#[test]
fn headers_of_an_answer_come_from_the_backend_and_then_from_the_frontend() {
    let own = "backend own\nserver a 10.0.0.8:80\nhttp-response set-header X-A 0\nhttp-response set-header X-Own 1\n\
               http-response set-header X-Own 2 if { src 10.0.0.0/8 }\n";
    let lines = "http-response set-header X-A 'b; c'\nhttp-response add-header X-B %[src]\nhttp-response del-header Server\n\
                 http-response set-header alt-svc h3\nhttp-response set-header Connection close\n";
    let (said, site) = front("replies", &format!("{lines}default_backend own\n{own}"));
    let headers = ["header X-A \"b; c\"", "header X-Own {to-x-own}", "header +X-B {peer}", "header -Server"];
    let value = ["set {to-x-own} 1", "if {from-network} {", "set {to-x-own} 2", "}"];
    assert_eq!(site, [&["app own"][..], &headers, &value].concat());
    for note in ["8: jetgate tells browsers about HTTP/3 by itself", "9: jetgate looks after its connections"] {
        assert!(said.notes.iter().any(|said| said.starts_with(note)), "{note}: {:?}", said.notes);
    }
    // With a choice, the lines of a backend count only where it was chosen.
    let lines = "http-response add-header X-C 1 if { path_beg /c }\nhttp-response add-header X-D %[src] if { path_beg /c }\n\
                 http-response add-header X-E 1 unless { method POST }\nredirect location /new if { path /old }\n";
    let (said, site) = front("replies-choice", &format!("{lines}use_backend own if {{ path_beg /own }}\ndefault_backend shop\n{own}"));
    assert_eq!(
        site,
        [
            "app shop",
            "header +X-C {to-x-c}",
            "header +X-D {to-x-d}",
            "header +X-E {to-x-e}",
            "if {path.raw} ~ ^/c {",
            "set {to-x-c} 1",
            "}",
            "if {path.raw} ~ ^/c {",
            "set {to-x-d} {peer}",
            "}",
            "if {method} is not POST {",
            "set {to-x-e} 1",
            "}",
            "set {to-x-own} 1",
            "if {from-network} {",
            "set {to-x-own} 2",
            "}",
            "if {path.raw} ~ ^/old$ {",
            "redirect 302 /new",
            "}",
            "if {path.raw} ~ ^/own {",
            "app own",
            "header none",
            "header X-A 0",
            "header X-Own {to-x-own}",
            "header +X-C {to-x-c}",
            "header +X-D {to-x-d}",
            "header +X-E {to-x-e}",
            "}"
        ],
        "{:?}",
        said.notes
    );
}

#[test]
fn a_header_of_an_answer_that_cannot_be_the_same_is_a_problem() {
    let in_answer = |name: &str| format!("\"{name}\" asks for something in the answer, and a condition can only ask for the request here");
    let value = |name: &str| format!("\"{name}\" stands for something in the answer, and a value can only come from the request here");
    let lost = |name: &str| format!("a line before this one adds to the header \"{name}\", and here it would be lost in any case");
    let only = "the header \"X-A\" of the application can only change here for all requests, or for none".to_owned();
    let cases = [
        (5, "http-response set-header X-A b if { status 404 }", in_answer("status")),
        (6, "acl is_page res.hdr(Content-Type) text/html\nhttp-response del-header X-A unless is_page", in_answer("res.hdr(Content-Type)")),
        (5, "http-response set-header X-A %[res.hdr(X-B)]", value("%[res.hdr(X-B)]")),
        (5, "http-response set-header X-A %[hdr(X-B)]", value("%[hdr(X-B)]")),
        (5, "http-response set-header X-A", "this line has no value for the header".to_owned()),
        (5, "http-response del-header X- -m beg", unread("http-response del-header -m")),
        (6, "http-response add-header X-A 2\nhttp-response set-header X-A 1 if { src 10.0.0.1 }", lost("X-A")),
        (5, "http-response del-header X-A if { src 10.0.0.1 }", only.clone()),
        (5, "http-response set-header X-A 1 if { src 10.0.0.1 }", only),
        (5, "http-response deny if { status 500 }", unread("http-response deny")),
        (5, "http-response replace-header Location http: https:", unread("http-response replace-header")),
        (5, "http-response set-status 503", unread("http-response set-status")),
        (5, "http-after-response set-status 503", unread("http-after-response set-status")),
        (5, "rspadd X-A:\\ b", "HAProxy itself has not read \"rspadd\" since its version 2.1".to_owned()),
        (5, "reqidel ^X-A:", "HAProxy itself has not read \"reqidel\" since its version 2.1".to_owned()),
    ];
    for (number, lines, problem) in cases {
        let text =
            format!("defaults\nmode http\nfrontend web\nbind :80\n{lines}\ndefault_backend shop\nbackend shop\nserver a 10.0.0.5:80\n");
        assert_eq!(file("reply-problem", &text).problems, [format!("{number}: {problem}")], "{lines}");
    }
    let text = "defaults\nmode http\nhttp-response set-header X-A b\nfrontend web\nbind :80\ndefault_backend shop\nbackend shop\nserver a 10.0.0.5:80\n";
    assert_eq!(file("reply-defaults", text).problems, [format!("3: {}", unread("http-response set-header"))]);
}

#[test]
fn certificates_are_checked_with_the_lists_of_revoked_ones() {
    let site = |bind: &str, server: &str| {
        let lines = "global\nca-base /etc/ssl\ncrt-base /etc/ssl\ndefaults\nmode http\nfrontend web\nbind :443 ssl crt shop.pem";
        file("revoked", &format!("{lines} {bind}\ndefault_backend shop\nbackend shop\nserver a 10.0.0.5:443 ssl {server}\n"))
    };
    let (bind, server) = ("verify required ca-file ca.pem crl-file lost.pem", "verify none");
    let said = site(bind, server);
    assert_eq!(said.problems, [""; 0], "{}", said.lines);
    assert!(said.lines.contains("    client-certificates /etc/ssl/ca.pem revoked /etc/ssl/lost.pem\n"), "{}", said.lines);
    let said = site("ca-file /own/ca.pem verify optional", "verify required ca-file ca.pem crl-file /own/lost.pem verifyhost a.internal");
    assert_eq!(said.problems, [""; 0], "{}", said.lines);
    assert!(said.lines.contains("    client-certificates /own/ca.pem optional\n"), "{}", said.lines);
    assert!(said.lines.contains("    app-certificate /etc/ssl/ca.pem as a.internal revoked /own/lost.pem\n"), "{}", said.lines);
    // Without a check, nobody looks at the files.
    let said = site("verify none ca-file ca.pem crl-file lost.pem", "verify none ca-file ca.pem crl-file lost.pem");
    assert!(said.problems.is_empty() && !said.lines.contains("revoked") && !said.lines.contains("client-certificates"), "{}", said.lines);
    let problem = "7: nothing says whose certificates visitors may have";
    assert_eq!(site("verify required crl-file lost.pem", "verify none").problems, [problem]);
    let problem = "10: a list of revoked certificates needs the certificate of its authority";
    assert_eq!(site("", "verify required crl-file lost.pem verifyhost a.internal").problems, [problem]);
}

#[test]
fn servers_are_reached_as_before() {
    let text = "global\ncrt-base /etc/ssl\ndefaults\nmode http\ntimeout connect 5s\nfrontend web\nbind :80\nuse_backend calls if { path_beg /calls }\n\
                use_backend api if { path_beg /api }\ndefault_backend shop\n\
                backend shop\nserver a 10.0.0.5:443 ssl verify none crt shop.pem check slowstart 30000 maxconn 50\ntimeout tunnel 1h\n\
                backend api\nserver a 10.0.0.6:443 ssl verify none alpn h2\n\
                backend calls\nserver a 10.0.0.7:50051 proto h2 check\n";
    let said = file("reached", text);
    assert_eq!(said.problems, [""; 0], "{}", said.lines);
    for line in [
        "10.0.0.5:443 limit 50 slow-start 30s\n",
        "queue 10000 5s\n",
        "app https://shop\n    app-certificate any\n    app-client-certificate /etc/ssl/shop.pem\n",
        "timeout websocket 1h\n",
        "app h2://api\n",
        "app-client-certificate off\n",
        "app grpc://calls\n",
        "timeout websocket 5m\n",
    ] {
        assert!(said.lines.contains(line), "{line}{}", said.lines);
    }
    for (about, word) in [("for gRPC calls only", ": proto h2"), ("ask an application over HTTP/2", ": alpn h2")] {
        assert!(said.notes.iter().any(|note| note.contains(about) && note.ends_with(word)), "{:?}", said.notes);
    }
    let checked = text.replace("backend calls\n", "backend calls\noption httpchk GET /health\n");
    let problem = "17: a server for gRPC calls has no page that a check can ask for";
    assert_eq!(file("reached-check", &checked).problems, [problem]);
    let others =
        [(":50051", ":8080", "app h2c://calls\n"), ("server a 10.0.0.7:50051", "server grpc1 10.0.0.7:8080", "app grpc://calls\n")];
    for (number, (old, new, line)) in others.into_iter().chain([("alpn h2\n", "alpn h2,http/1.1\n", "app https://api\n")]).enumerate() {
        let said = file(&format!("reached-{number}"), &text.replace(old, new));
        assert!(said.problems.is_empty() && said.lines.contains(line), "{line}{}", said.lines);
    }
    assert_eq!(file("reached-h2c-check", &checked.replace(":50051", ":8080")).problems, [""; 0]);
    let off = text.replace("mode http\n", "mode http\noption httpchk GET /health\n");
    let off = off.replace("backend calls\n", "backend calls\nno option httpchk\n");
    assert_eq!(file("reached-off", &off).problems, [""; 0]);
    let mixed = text.replace("proto h2 check\n", "proto h2 check\nserver b 10.0.0.8:50051\n");
    assert!(file("reached-mixed", &mixed).problems[0].ends_with("this one has other words about that"));
}

#[test]
fn servers_learn_who_comes_and_from_where() {
    let head = "defaults\nmode http\nfrontend web\nbind :80\nuse_backend api if { path_beg /api }\ndefault_backend shop\n";
    let text = format!(
        "{head}backend shop\nsource 10.0.0.9\ndefault-server send-proxy-v2\nserver a 10.0.0.5:80 check check-send-proxy\nserver b 10.0.0.6:80\n\
         backend api\nsource 10.0.0.8:0\nserver a 10.0.0.7:80 source 0.0.0.0\n"
    );
    let said = file("told", &text);
    assert_eq!(said.problems, [""; 0], "{}", said.lines);
    for line in ["app shop\n    app-from 10.0.0.9\n    app-proxy v2\n", "app-from off\n", "app-proxy off\n"] {
        assert!(said.lines.contains(line), "{line}{}", said.lines);
    }
    let one = |name: &str, server: &str| {
        file(name, &format!("{head}backend shop\n{server}\nbackend api\nserver a 10.0.0.7:80\n")).problems.concat()
    };
    let cases = [
        ("told-port", "source 10.0.0.9:5000\nserver a 10.0.0.5:80", "8: with a port of its own, only one connection"),
        ("told-visitor", "source 0.0.0.0 usesrc clientip\nserver a 10.0.0.5:80", "8: jetgate goes out with an address of this machine"),
        ("told-card", "server a 10.0.0.5:80 source 10.0.0.9 interface eth1", "8: jetgate goes out with an address of this machine"),
        ("told-tls", "server a 10.0.0.5:80 send-proxy-v2-ssl-cn", "8: jetgate says with the PROXY protocol who the visitor is"),
        ("told-check", "server a 10.0.0.5:80 check check-send-proxy", "8: a check goes to a server in the same way as the requests"),
        (
            "told-mixed",
            "server a 10.0.0.5:80 send-proxy\nserver b 10.0.0.6:80",
            "9: the servers of a group are all reached in the same way",
        ),
    ];
    for (name, server, problem) in cases {
        let said = one(name, server);
        assert!(said.starts_with(problem), "{name}: {said}");
    }
}

#[test]
fn connections_are_sent_on_by_port_and_by_name() {
    let text = "global\nlog /dev/log local0\n\
                defaults\nmode tcp\nlog global\noption tcplog\noption dontlognull\ntimeout connect 5s\ntimeout client 50000\ntimeout server 1m\n\
                frontend db\nbind :3306\nbind *:3307\ntcp-request connection reject if !{ src 10.0.0.0/8 192.168.0.0/16 }\n\
                tcp-request connection reject if { src 10.0.0.9 }\ndefault_backend db\n\
                backend db\nbalance leastconn\noption mysql-check user haproxy\ntimeout tunnel 8h\nsource 10.0.0.2\n\
                default-server inter 5s fall 3 rise 2 send-proxy-v2\n\
                server a 10.0.0.5:3306 check weight 3\nserver b 10.0.0.6:3306 check backup\n\
                listen mail\nbind 10.0.0.1:25 accept-proxy\nno log\nbalance source\nserver a 10.0.0.7:25 maxconn 100 send-proxy\n\
                frontend names\nbind :443\nbind [::]:443 v6only\nacl is_shop req.ssl_sni -i shop.example.com www.example.com\n\
                acl is_shop req_ssl_sni -m end .shop.example.com\nacl tls req.ssl_hello_type 1\n\
                tcp-request inspect-delay 5s\ntcp-request content accept if { req_ssl_hello_type 1 }\n\
                use_backend shop if tls is_shop\nuse_backend turn if { req_ssl_sni -i turn.example.com } or { req.ssl_sni -m end .example.org }\n\
                use_backend shop if { req.ssl_sni a.example.org }\ndefault_backend rest\n\
                backend shop\nserver a 10.0.0.8:443\nbackend turn\nserver a 10.0.0.9:5349\nbackend rest\nserver a 10.0.0.10:443\n";
    let said = file("tcp", text);
    assert_eq!(said.problems, [""; 0], "{}", said.lines);
    assert_eq!(said.lines, include_str!("haproxy-tcp.conf"));
    assert_eq!(
        said.notes[1..],
        [
            "19: A check opens a connection to the server and closes it again, and asks for nothing in it: option mysql-check",
            "32: These lines are about the program of HAProxy itself: v6only",
            "40: No request comes as far as these lines: use_backend shop",
        ]
    );
    let path = place("tcp.conf");
    fs::write(&path, &said.lines).unwrap();
    let problems: Vec<String> = check(&path).problems.iter().map(|problem| problem.text.clone()).collect();
    fs::remove_file(&path).unwrap();
    assert_eq!(problems, [""; 0]);
}

#[test]
fn tls_ends_here_when_a_part_for_connections_says_so() {
    let text = "listen live\nbind :1936 ssl crt /etc/ssl/live.pem ssl-min-ver TLSv1.3\n\
                tcp-request content accept if { src 10.0.0.0/8 }\ntcp-request content accept if { src 192.0.2.7 }\n\
                tcp-request content reject\nserver a 127.0.0.1:1935\n";
    let said = file("tcp-tls", text);
    assert_eq!(said.problems, [""; 0]);
    let site = "group live {\n    127.0.0.1:1935\n}\n\ntls://:1936 {\n    certificate /etc/ssl/live.pem\n    tls 1.3\n    \
                app live\n    allow 10.0.0.0/8 192.0.2.7\n}\n";
    assert_eq!(said.lines, site);
}

/// The numbers and the first words of what is wrong with a part for connections on port 443.
fn wrong_in_tcp(name: &str, lines: &str, servers: &str) -> Vec<String> {
    let text = format!("frontend all\nmode tcp\nbind :443\n{lines}default_backend rest\nbackend rest\nmode tcp\n{servers}");
    file(name, &text).problems
}

#[test]
fn what_connections_cannot_do_is_said() {
    let server = "server a 10.0.0.5:443 check\n";
    let cases = [
        ("use_backend rest if { path_beg /a }\n", server, "4: jetgate cannot ask a connection for \"path_beg /a\""),
        ("use_backend rest if { req.ssl_sni -m reg ^a }\n", server, "4: jetgate cannot ask a connection for \"req.ssl_sni -m reg ^a\""),
        ("use_backend rest if { src 10.0.0.1 }\n", server, "4: jetgate cannot choose the servers of a connection by this condition"),
        ("use_backend rest if gone\n", server, "4: there is no condition \"gone\""),
        (
            "acl a src 10.0.0.1\nacl a req.ssl_sni -i a.org\ntcp-request content reject if a\n",
            server,
            "6: the lines \"acl a\" ask for different things",
        ),
        (
            "use_backend rest if { req.ssl_hello_type 1 }\n",
            server,
            "4: jetgate cannot send TLS to one server and everything else on this port to another",
        ),
        (
            "tcp-request content accept if { req.ssl_hello_type 1 }\ntcp-request content reject\n",
            server,
            "5: jetgate cannot say who gets in with this line and those above it",
        ),
        (
            "tcp-request content accept if { src 10.0.0.1 }\ntcp-request content reject if { src 10.0.0.0/8 }\n",
            server,
            "5: jetgate cannot say who gets in with this line and those above it",
        ),
        (
            "tcp-request connection track-sc0 src\n",
            server,
            "4: jetgate does not read \"tcp-request connection track-sc0\" of HAProxy yet, and visitors may get something else without it",
        ),
        (
            "",
            "option httpchk GET /primary\nserver a 10.0.0.5:5432 check\n",
            "7: a check of these servers cannot ask for a page, and one that says no there would still get visitors",
        ),
        ("", "server a 10.0.0.5:443 ssl verify none\n", "7: jetgate opens no TLS to a server when it sends connections on"),
        ("", "balance uri\nserver a 10.0.0.5:443\n", "7: nobody reads requests here, so \"uri\" cannot choose a server"),
    ];
    for (number, (lines, servers, problem)) in cases.into_iter().enumerate() {
        assert_eq!(wrong_in_tcp(&format!("tcp-wrong-{number}"), lines, servers), [problem], "{lines}{servers}");
    }
}

#[test]
fn a_website_behind_a_part_for_connections_stays_and_a_note_says_there_is_a_shorter_way() {
    let text = "frontend all\nmode tcp\nbind :443\nuse_backend turn if { req.ssl_sni -i turn.example.com }\ndefault_backend web\n\
                backend turn\nmode tcp\nserver a 10.0.0.9:5349\nbackend web\nmode tcp\nserver web 127.0.0.1:8443 send-proxy-v2\n\
                frontend web\nmode http\nbind 127.0.0.1:8443 ssl crt /etc/ssl/a.pem accept-proxy\ndefault_backend shop\n\
                backend shop\nmode http\nhttp-request set-path /x\nserver a 10.0.0.5:80\n";
    let said = file("tcp-shared", text);
    assert_eq!(said.problems, [""; 0]);
    assert!(said.lines.contains("tcp://:443 {\n    app web\n    app-proxy v2\n}"), "{}", said.lines);
    assert!(said.lines.contains("    listen 127.0.0.1:8443 tls proxy\n"), "{}", said.lines);
    assert!(said.notes.iter().any(|note| note.starts_with("11: Websites and other names can share a port here.")), "{:?}", said.notes);
}

#[test]
fn a_table_that_counts_visitors_becomes_a_limit() {
    let unused = |note: &String| note.ends_with("Nothing leads to these parts: backend api, backend static");
    let cases = [
        ("10s", "sc_http_req_rate(0) gt 100", "limit 10/s per client burst 99 as web"),
        ("10000", "sc0_http_req_rate ge 6", "limit 30/m per client burst 4 as web"),
        ("1h", "sc_http_req_rate(0,web) gt 20", "limit 20/h per client burst 19 as web"),
        ("7s", "sc0_http_req_rate(web) gt 1", "limit 12343/d per client burst 0 as web"),
    ];
    for (number, (time, test, limit)) in cases.into_iter().enumerate() {
        let lines = format!(
            "stick-table type ip size 100k expire 30s store http_req_rate({time})\nhttp-request track-sc0 src\n\
             http-request deny deny_status 429 if {{ {test} }}\ndefault_backend shop\n"
        );
        let (said, site) = front(&format!("counted-{number}"), &lines);
        assert_eq!(site, [limit, "app shop"]);
        assert!(said.notes.iter().all(unused), "{:?}", said.notes);
    }
    let lines = "http-request track-sc1 src table Abuse\nacl is_fast sc_http_req_rate(1,Abuse) gt 20\n\
                 http-request deny deny_status 503 if is_fast\nhttp-request deny deny_status 503 if { sc1_conn_cur gt 10 }\n\
                 default_backend shop\nbackend Abuse\nstick-table type ipv6 size 1m expire 1m store http_req_rate(10s),conn_cur\n";
    let (said, site) = front("counted-elsewhere", lines);
    let limits = ["limit 2/s per client burst 19 as Abuse", "limit-status 503", "limit 10 connections per client as Abuse-conn_cur"];
    assert_eq!(site[..3], limits);
    assert!(said.notes.iter().all(unused), "{:?}", said.notes);
}

#[test]
fn a_table_that_counts_something_else_is_a_problem() {
    let table = "stick-table type ip size 100k expire 30s store http_req_rate(10s)\n";
    let track = "http-request track-sc0 src\n";
    let deny = "http-request deny if { sc_http_req_rate(0) gt 100 }\n";
    let number = "who has more requests than a number";
    let cases = [
        ("stick-table type ip size 100k expire 30s store gpc0\n".to_owned(), "stick-table"),
        ("stick-table type string len 32 size 100k store http_req_rate(10s)\n".to_owned(), "stick-table"),
        (format!("{table}http-request track-sc0 hdr(X-Key)\n{deny}"), "the requests of each address"),
        (format!("{track}{deny}"), "the part \"web\" has no line \"stick-table\""),
        (format!("{table}{deny}{track}"), "no line above this one counts with \"track-sc0\""),
        (format!("{table}{track}http-request deny if {{ sc_http_req_rate(0) gt 100 }} {{ path /a }}\n"), number),
        (format!("{table}{track}http-request deny if {{ sc_http_err_rate(0) gt 100 }}\n"), number),
        (format!("{table}{track}http-request deny if {{ sc_conn_cur(0) gt 100 }}\n"), "does not store \"conn_cur\""),
        (format!("{table}{track}http-request deny deny_status 200 if {{ sc_http_req_rate(0) gt 100 }}\n"), "a status from 400 to 599"),
    ];
    for (number, (lines, text)) in cases.iter().enumerate() {
        let text_of =
            format!("defaults\nmode http\nfrontend web\nbind :80\n{lines}default_backend shop\nbackend shop\nserver a 10.0.0.5:80\n");
        let said = file(&format!("not-counted-{number}"), &text_of);
        assert!(matches!(&said.problems[..], [one] if one.contains(text)), "{lines}{:?}", said.problems);
    }
}

#[test]
fn a_frontend_for_requests_says_who_gets_in() {
    let unused = |note: &String| note.ends_with("Nothing leads to these parts: backend api, backend static");
    let lines = "tcp-request inspect-delay 5s\ntcp-request connection reject if { src 10.0.0.9 }\n\
                 tcp-request content reject if !{ src 10.0.0.0/8 }\ndefault_backend shop\n";
    let (said, site) = front("gates", lines);
    assert_eq!(site.join("; "), "allow 10.0.0.0/8; deny 10.0.0.9; app shop");
    assert!(said.notes.iter().all(unused), "{:?}", said.notes);
    let lines =
        "tcp-request connection reject if { src 10.0.0.9 }\nhttp-request redirect location /new if { path /old }\ndefault_backend shop\n";
    let (said, _) = front("gates-own", lines);
    assert!(said.notes.iter().all(unused), "{:?}", said.notes);
    // There the address is that of the server in front, and here that of the visitor.
    let text = "defaults\nmode http\nfrontend web\nbind :80\noption forwardfor except 10.0.0.0/8\n\
                tcp-request connection reject if !{ src 10.0.0.0/8 }\ndefault_backend shop\nbackend shop\nserver a 10.0.0.5:80\n";
    assert_eq!(file("gates-behind", text).problems.len(), 1);
}

#[test]
fn headers_after_the_response_stand_in_every_answer() {
    let lines = "http-after-response set-header X-A 2\nhttp-response set-header X-A 1\n\
                 http-response replace-header Set-Cookie ^(.*)$ \"\\1; Secure; SameSite=Lax\"\n\
                 http-request redirect location /new if { path /old }\n";
    let (_, site) = front("after", &format!("{lines}default_backend shop\n"));
    for line in ["header X-A 2", "app-cookie flags * secure same-site lax"] {
        assert!(site.contains(&line.to_owned()), "{site:?}");
    }
    let (said, site) = front("after-alone", "http-after-response set-header X-A 2\nhttp-request redirect scheme https\n");
    assert!(site.contains(&"header X-A 2".to_owned()) && said.notes.iter().all(|note| !note.contains("X-A")), "{site:?}");
}

/// A list of names, and a site in front of a group. FRONT and BACK are lines of these parts.
fn with_names(name: &str, front: &str, back: &str) -> Said {
    let text = format!(
        "defaults\nmode http\nuserlist team\ngroup boss users alice\ngroup staff\nuser alice password HASH\n\
         user bob insecure-password \"open sesame\" groups staff\nuserlist old\nuser eve password $y$j9T$abc$def\n\
         frontend web\nbind :80\n{front}\ndefault_backend shop\nbackend shop\n{back}\nserver a 10.0.0.5:80\n"
    );
    file(name, &text.replace("HASH", HASH))
}

const HASH: &str = "$6$h2cSalt9$uQqqzyuU92AmSuUt5HHAHabHyK2mje/IxG9hTwaYVJRhdD3YhL2sAAlbPY6M00fsCu592BHvLx7FHnwYxpSxH.";

#[test]
fn a_list_of_names_becomes_a_login() {
    let (alice, bob) = (format!("user alice {HASH}"), "user bob \"{PLAIN}open sesame\"");
    let cases = [
        ("http-request auth unless { http_auth(team) }", "", format!("login web {{ {alice} {bob} }}")),
        ("", "http-request auth if !{ http_auth(team) }", format!("login shop {{ {alice} {bob} }}")),
        (
            "acl known http_auth_group(team) boss\nhttp-request auth realm \"Members only\" if { path_beg /admin } !known",
            "",
            format!("if {{path.raw}} ~ ^/admin {{ login \"Members only\" {{ {alice} }} }}"),
        ),
        (
            "http-request auth realm Staff unless { path_beg /open } || { http_auth_group(team) staff }",
            "",
            format!("if {{path.raw}} !~ ^/open {{ login Staff {{ {bob} }} }}"),
        ),
        // What stands above it, and what is never asked for the same requests, can be there as well.
        (
            "http-request redirect scheme https if !{ ssl_fc }\nhttp-request auth if { path_beg /admin } !{ http_auth(team) }\n\
             http-request deny if { path_beg /hidden }",
            "",
            format!("if {{path.raw}} ~ ^/admin {{ login web {{ {alice} {bob} }} }} if {{path.raw}} ~ ^/hidden {{ respond 403 }}"),
        ),
        // Only what stands above a login for all requests goes to everybody.
        (
            "http-request return status 200 if { path /up }\nhttp-request auth unless { http_auth(team) }\n\
             http-request deny if { path /x }",
            "",
            "if {path.raw} ~ ^/up$ { respond 200 login off } if {path.raw} ~ ^/x$ { respond 403 }".to_owned(),
        ),
        (
            "http-request deny if { path /x }",
            "http-request auth unless { http_auth(team) }",
            "if {path.raw} ~ ^/x$ { respond 403 login off }".to_owned(),
        ),
    ];
    for (number, (front, back, lines)) in cases.iter().enumerate() {
        let said = with_names(&format!("names-{number}"), front, back);
        assert!(said.problems.is_empty(), "{front}{back}: {:?}", said.problems);
        let all = said.lines.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(all.contains(lines), "{lines}\n{}", said.lines);
        assert!(said.notes.iter().any(|note| note.ends_with("No line asks for the names in these lists: userlist old")));
        assert!(said.notes.iter().any(|note| note.contains("sees these passwords")), "{:?}", said.notes);
    }
}

#[test]
fn a_login_without_a_certain_place_is_a_problem() {
    let auth = "http-request auth unless { http_auth(team) }";
    let twice = "another line asks for a password for the same requests";
    let cases = [
        (format!("{auth}\n{auth}"), "", twice),
        (auth.to_owned(), auth, twice),
        ("http-request auth if { path_beg /admin }".to_owned(), "", "which names this line lets in"),
        ("http-request auth if { http_auth(team) }".to_owned(), "", "which names this line lets in"),
        ("http-request auth unless { http_auth(team) } { path_beg /a }".to_owned(), "", "which names this line lets in"),
        ("http-request auth unless { http_auth(others) }".to_owned(), "", "there is no userlist \"others\""),
        ("http-request auth unless { http_auth_group(team) chiefs }".to_owned(), "", "there is no group \"chiefs\""),
        ("http-request auth unless { http_auth(old) }".to_owned(), "", "does not know this kind of hash"),
        ("http-request deny if !{ http_auth(team) }".to_owned(), "", "\"http_auth\" stands only behind \"http-request auth\""),
        (String::new(), "http-request auth if { path_beg /admin } !{ http_auth(team) }", "for all requests or for none"),
        (
            "http-request replace-path ^/v1/(.*)$ /\\1\nhttp-request auth if { path_beg /admin } !{ http_auth(team) }".to_owned(),
            "",
            "a line before this one changes the path",
        ),
    ];
    for (number, (front, back, text)) in cases.iter().enumerate() {
        let said = with_names(&format!("no-names-{number}"), front, back);
        assert!(matches!(&said.problems[..], [one] if one.contains(text)), "{front} {back}: {:?}", said.problems);
    }
}

#[test]
fn a_table_of_addresses_keeps_visitors_with_one_server() {
    let text = |mode: &str, lines: &str| {
        format!(
            "defaults\nmode {mode}\nfrontend web\nbind :80\ndefault_backend shop\nbackend shop\nbalance roundrobin\n{lines}\n\
             server a 10.0.0.5:80\nserver b 10.0.0.6:80\n"
        )
    };
    for (mode, kind) in [("http", "ip"), ("tcp", "ipv6")] {
        let said = file(&format!("kept-{mode}"), &text(mode, &format!("stick-table type {kind} size 200k expire 30m\nstick on src")));
        assert!(said.problems.is_empty(), "{:?}", said.problems);
        assert!(said.lines.contains("pick by {client}"), "{}", said.lines);
        assert!(said.notes.iter().any(|note| note.ends_with("and not from a table: stick on src")), "{:?}", said.notes);
    }
    for (number, lines) in
        ["stick-table type string len 32 size 1m\nstick on src", "stick-table type ip size 1m\nstick on hdr(X-User)", "stick on src"]
            .iter()
            .enumerate()
    {
        let said = file(&format!("not-kept-{number}"), &text("http", lines));
        assert!(said.problems.iter().any(|one| one.contains("\"stick\"")), "{lines}: {:?}", said.problems);
    }
}

fn with_picks(name: &str, lines: &str, servers: &str) -> Said {
    let text = format!("defaults\nmode http\nfrontend web\nbind :80\ndefault_backend shop\nbackend shop\n{lines}\n{servers}\n");
    file(name, &text)
}

const TWO: &str = "server a 10.0.0.5:80\nserver b 10.0.0.6:80";

#[test]
fn enabling_a_server_keeps_its_zero_weight() {
    for options in ["disabled weight 0", "weight 0 disabled"] {
        let said = with_picks(
            "enable-zero",
            &format!("default-server {options}\nuse-server a if {{ path /a }}\nuse-server c if {{ path /c }}"),
            "server a 10.0.0.5:80 enabled\nserver b 10.0.0.6:80 weight 2 enabled\nserver c 10.0.0.7:80",
        );
        assert!(said.problems.is_empty(), "{:?}", said.problems);
        let flat = said.lines.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(flat.contains("group shop { 10.0.0.5:80 down 10.0.0.6:80 weight 2 10.0.0.7:80 down }"), "{flat}");
        assert!(flat.contains("group shop-a { 10.0.0.5:80 10.0.0.6:80 weight 2 backup 10.0.0.7:80 down }"), "{flat}");
        assert!(flat.contains("group shop-c { 10.0.0.7:80 down 10.0.0.5:80 down 10.0.0.6:80 weight 2 backup }"), "{flat}");
    }
}

#[test]
fn a_rule_for_a_server_leads_to_a_group_with_the_others_behind() {
    let of_a = "group shop-a { 10.0.0.5:80 10.0.0.6:80 backup }";
    let of_b = "group shop-b { 10.0.0.6:80 10.0.0.5:80 backup }";
    let cases = [
        ("use-server a if { path_beg /a }", TWO, vec![of_a, "app shop", "if {path.raw} ~ ^/a { app shop-a }"]),
        (
            "use-server a if { path_beg /a }\nuse-server b if { hdr(X-Server) b }\nuse-server a if { path /c }",
            TWO,
            vec![
                of_a,
                of_b,
                "if {path.raw} ~ ^/a { app shop-a } else if {header.x-server} ~ (^|,)\\s*b\\s*(,|$) { app shop-b } \
                 else if {path.raw} ~ ^/c$ { app shop-a }",
            ],
        ),
        ("use-server b unless { path_beg /a }", TWO, vec![of_b, "if {path.raw} !~ ^/a { app shop-b }"]),
        (
            "acl old path_beg /a\nacl old path_beg /b\nuse-server a if old { method POST }\nuse-server b unless old",
            TWO,
            vec!["if {path.raw} ~ ^/a|^/b and {method} is POST { app shop-a } else if {path.raw} !~ ^/a|^/b { app shop-b }"],
        ),
        (
            "balance source\nhttp-request set-path /new if { path /old }\nuse-server b if { path /new }",
            "server a 10.0.0.5:80 check\nserver b 10.0.0.6:80 check weight 0\nserver c 10.0.0.7:80 check disabled",
            vec![
                "group shop { 10.0.0.5:80 10.0.0.6:80 down 10.0.0.7:80 down pick by {client} check every 2s fails 3 passes 2 }",
                "group shop-b { 10.0.0.6:80 10.0.0.5:80 backup 10.0.0.7:80 down pick by {client} check every 2s fails 3 passes 2 }",
                "if {path.raw} ~ ^/old$ { rewrite ^ /new go-on } if {path.raw} ~ ^/new$ { app shop-b }",
            ],
        ),
    ];
    for (number, (lines, servers, parts)) in cases.into_iter().enumerate() {
        let said = with_picks(&format!("pick-{number}"), lines, servers);
        assert!(
            said.problems.is_empty() && said.notes.iter().all(|note| !note.contains("use-server")),
            "{:?} {:?}",
            said.problems,
            said.notes
        );
        let flat = said.lines.replace(';', " ").split_whitespace().collect::<Vec<_>>().join(" ");
        parts.iter().for_each(|part| assert!(flat.contains(part), "{part}\n{flat}"));
    }
    // A part that is both, and a backend behind a condition.
    let text = format!(
        "defaults\nmode http\nlisten web\nbind :80\nuse_backend shop if {{ path_beg /shop }}\nuse-server b if {{ path /b }}\n{TWO}\n\
         backend shop\nuse-server a if {{ path /shop/a }}\n{TWO}\n"
    );
    let said = file("pick-listen", &text);
    assert!(said.problems.is_empty(), "{:?}", said.problems);
    let flat = said.lines.replace(';', " ").split_whitespace().collect::<Vec<_>>().join(" ");
    let nested = "if {path.raw} ~ ^/shop { app shop if {path.raw} ~ ^/shop/a$ { app shop-a } } else { if {path.raw} ~ ^/b$ { app web-b } }";
    assert!(flat.contains(nested), "{flat}");
}

#[test]
fn a_rule_for_a_server_that_cannot_be_the_same_is_a_problem() {
    let rule = "use-server a if { path_beg /a }";
    let cases = [
        (format!("cookie SHOP insert indirect nocache\n{rule}"), TWO, "\"cookie\" keeps a visitor with one server"),
        (format!("stick-table type ip size 1m\nstick on src\n{rule}"), TWO, "\"stick\" keeps a visitor with one server"),
        ("use-server %[hdr(X-Server)] if { path_beg /a }".to_owned(), TWO, "is made anew for every request"),
        ("use-server c if { path_beg /a }".to_owned(), TWO, "this part has no server \"c\""),
        ("use-server a".to_owned(), TWO, "the same server for every request"),
        ("use-server".to_owned(), TWO, "names no server"),
        ("use-server a if { nbsrv(shop) gt 1 }".to_owned(), TWO, "nbsrv"),
        (format!("http-request set-header X-A 1\n{}", "use-server a if { hdr(x-a) 1 }"), TWO, "changes the header"),
        (rule.to_owned(), "server a 10.0.0.5:80 maxconn 9\nserver b 10.0.0.6:80", "as soon as its own server is full"),
        (rule.to_owned(), "server a 10.0.0.5:80\nserver b 10.0.0.6:80\nserver c 10.0.0.7:80 backup", "servers with \"backup\""),
    ];
    for (number, (lines, servers, text)) in cases.iter().enumerate() {
        let said = with_picks(&format!("no-pick-{number}"), lines, servers);
        assert!(said.problems.len() == 1 && said.problems[0].contains(text), "{lines}: {:?}", said.problems);
    }
    let said = wrong_in_tcp("no-pick-tcp", "", &format!("{TWO}\nuse-server a if {{ src 10.0.0.9 }}"));
    assert!(said.iter().any(|one| one.contains("use-server")), "{said:?}");
}

/// A newer HAProxy may know more words behind a line. They are not left out without a word about it.
#[test]
fn a_word_that_is_new_behind_a_line_is_said() {
    let problems = |lines: &str| {
        let text = "defaults\nmode http\nfrontend web\nbind :80\ndefault_backend shop\nbackend shop\nserver a 10.0.0.5:80 cookie a\n";
        file("new-behind", &format!("{text}{lines}\n")).problems
    };
    for (line, text) in [
        ("cookie SRV insert indirect partitioned", "8: jetgate does not know \"partitioned\" behind \"cookie\""),
        ("option forwardfor hashed", "8: jetgate does not know \"hashed\" behind \"option forwardfor\""),
        ("balance roundrobin sticky", "8: jetgate does not know \"sticky\" behind \"balance roundrobin\""),
    ] {
        assert_eq!(problems(line), [text]);
    }
    assert_eq!(problems("cookie SRV insert domain .example.com nocache\noption forwardfor except 10.0.0.0/8"), Vec::<String>::new());
}

/// The value and the pattern of the first condition that a frontend with this line has.
fn asked(name: &str, condition: &str) -> (String, Pattern) {
    let (said, site) = front(name, &format!("http-request deny if {{ {condition} }}\ndefault_backend shop\n"));
    let line = site.iter().find_map(|line| line.strip_prefix("if ")?.strip_suffix(" {"));
    let (value, pattern) =
        line.and_then(|line| line.split_once(" ~ ")).unwrap_or_else(|| panic!("{condition}: {site:?} {:?}", said.problems));
    (value.to_owned(), Pattern::new(pattern.trim_matches('"'), false).unwrap())
}

#[test]
fn a_parameter_is_asked_with_every_value_it_has() {
    let cases: &[(&str, &[&str], &[&str])] = &[
        (
            "url_param(r) guest",
            &["r=guest", "r=a&r=guest", "x;r=guest", "?r=guest", "r=guest;b"],
            &["r=guests", "R=guest", "xr=guest", "r=Guest", "a=r=guest", "r"],
        ),
        ("url_param(r) -i guest", &["r=GUEST", "a&r=Guest"], &["R=guest"]),
        ("url_param(a.b) 1", &["a.b=1"], &["aXb=1"]),
        ("url_param(r) -m found", &["r=", "a&r=", "r=0"], &["", "r", "ar=1", "a=1"]),
        ("url_param_beg(r) gu", &["a=1&r=guest"], &["r=a&gu", "r=agu"]),
        ("url_param_end(r) st", &["r=guest&a", "r=st"], &["r=a&st", "r=a&b=st"]),
        ("url_param_sub(r) ue", &["r=guest"], &["r=a&b=ue"]),
        ("url_param_dir(r) b", &["r=/a/b/c", "r=b"], &["r=ab", "r=a&x=/b"]),
        ("url_param_reg(r) ^g.*t$", &["r=guest", "r=a&r=gt"], &["r=g&a=t", "r=ag;t"]),
        ("url_param_reg(r) ue|^b[^x]+$", &["r=guest", "r=bcd"], &["r=a&ue", "r=bx", "r=b&c"]),
        ("url_param_reg(r) ^\\S{2,3}$", &["r=ab"], &["r=a&b", "r=abcd"]),
    ];
    for (condition, yes, no) in cases {
        let (value, pattern) = asked("every-param", condition);
        assert_eq!(value, "{query}", "{condition}");
        yes.iter().for_each(|query| assert!(pattern.is_match(query.as_bytes()), "{condition} {query} {}", pattern.text()));
        no.iter().for_each(|query| assert!(!pattern.is_match(query.as_bytes()), "{condition} {query} {}", pattern.text()));
    }
}

#[test]
fn a_cookie_is_asked_with_every_value_it_has() {
    let cases: &[(&str, &[&str], &[&str])] = &[
        (
            "cook(role) guest",
            &["role=guest", "role=a; role=guest", "a=b, role=guest", "role = guest ;b=c"],
            &["role=guests", "Role=guest", "xrole=guest"],
        ),
        ("cook_reg(role) ^[^-a]+$", &["role=7"], &["role=-", "role=a"]),
        ("cook(role) -m found", &["role=", "a=b; role=c"], &["", "a=role", "xrole=1"]),
        ("cook_reg(role) ^[a-z]{1,3}$", &["a=1; role=abc"], &["role=abcd", "role=a1"]),
    ];
    for (condition, yes, no) in cases {
        let (value, pattern) = asked("every-cookie", condition);
        assert_eq!(value, "{header.cookie}", "{condition}");
        yes.iter().for_each(|all| assert!(pattern.is_match(all.as_bytes()), "{condition} {all} {}", pattern.text()));
        no.iter().for_each(|all| assert!(!pattern.is_match(all.as_bytes()), "{condition} {all} {}", pattern.text()));
    }
}

#[test]
fn a_condition_that_goes_beyond_one_value_is_a_problem() {
    for condition in ["url_param(r) a&b", "url_param_reg(r) ^[!-~]+$", "url_param_reg(r) (^a|b)", "cook(role) a;b"] {
        let text =
            format!("defaults\nmode http\nfrontend web\nbind :80\nhttp-request deny unless {{ {condition} }}\ndefault_backend shop\n");
        let said = file("beyond", &format!("{text}backend shop\nserver a 10.0.0.5:80\n"));
        assert_eq!(said.problems.len(), 1, "{condition}: {:?}", said.problems);
        assert!(said.problems[0].contains("goes beyond one value"), "{:?}", said.problems);
    }
}

#[test]
fn an_empty_header_is_found_too() {
    let (said, here) = front("empty", "http-request deny if { hdr(X-Role) -m found }\ndefault_backend shop\n");
    assert!(here.join("|").contains("if {header-lines.x-role} {|respond 403|}"), "{here:?}");
    assert!(!said.notes.iter().any(|note| note.contains("empty")), "{:?}", said.notes);
}

#[test]
fn a_path_that_only_looks_different_does_not_pass_a_check_before_it_changes() {
    let deny = "http-request deny if { path_beg /app/admin }\n";
    let change = "http-request replace-path /app(/.*) \\1\n";
    let guard = format!("{}rewrite /app(/.*) {{1}} go-on", guard(&["^/app/admin"]));
    let here = front("clean-front", &format!("{deny}{change}default_backend shop\n")).1.join("|");
    assert!(here.contains(&format!("if {{path.raw}} ~ ^/app/admin {{|respond 403|}}|{guard}")), "{here}");
    let there = front("clean-back", &format!("{deny}default_backend own\nbackend own\nserver a 10.0.0.8:80\n{change}")).1.join("|");
    assert!(there.contains(&guard), "{there}");
    // A choice of a backend is a check as well, and a new path without a part of the old one needs none.
    let text = "use_backend api if { path_beg /app/admin }\ndefault_backend own\nbackend own\nserver a 10.0.0.8:80\n";
    let choice = front("clean-choice", &format!("{text}{change}")).1.join("|");
    assert!(choice.contains(&guard), "{choice}");
    let fixed = front("clean-fixed", &format!("{deny}http-request set-path /new\ndefault_backend shop\n")).1.join("|");
    assert!(!fixed.contains("{path-sent}"), "{fixed}");
}

#[test]
fn the_address_of_the_statistics_page_stays_closed() {
    let stats = "stats enable\nstats uri /stats\nstats auth ann:pw\n";
    let closed = "if {uri} ~ ^/stats {|respond 404|}";
    let (said, site) = front("stats-front", &format!("{stats}default_backend shop\n"));
    assert!(site.join("|").contains(closed), "{site:?}");
    assert!(said.notes.iter().any(|note| note.contains("answers 404")), "{:?}", said.notes);
    let site = front("stats-back", &format!("default_backend own\nbackend own\nserver a 10.0.0.8:80\n{stats}")).1.join("|");
    assert!(site.contains(closed), "{site}");
    let site = front("stats-usual", "stats enable\ndefault_backend shop\n").1.join("|");
    assert!(site.contains("if {uri} ~ ^/haproxy\\?stats {|respond 404|}"), "{site}");
}

#[test]
fn a_gate_in_a_backend_is_offered_with_its_own_condition() {
    let text = |gate: &str, back: &str| {
        format!("defaults\nmode http\nfrontend web\nbind :80\n{gate}default_backend shop\nbackend shop\n{back}server a 10.0.0.5:80\n")
    };
    for (theirs, ours) in [
        ("unless { src 10.9.0.7 }", "tcp-request connection reject if !{ src 10.9.0.7 }"),
        ("if { src 10.9.0.0/16 }", "tcp-request connection reject if { src 10.9.0.0/16 }"),
    ] {
        let folder = place("gate-back");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("haproxy.cfg"), text("", &format!("tcp-request content reject {theirs}\n"))).unwrap();
        let problems = check(&folder).problems;
        fs::remove_dir_all(&folder).unwrap();
        assert!(problems.len() == 1 && format!("{:?}", problems[0]).contains(ours), "{problems:?}");
        assert_eq!(file("gate-front", &text(&format!("{ours}\n"), "")).problems, [""; 0]);
    }
}
