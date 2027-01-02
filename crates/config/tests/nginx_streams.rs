//! Files of nginx with a `stream` block, whose connections are sent on.
use config::{
    model::{Address, Config, ProxyProtocol},
    report::{Checked, check},
};
use std::{net::IpAddr, path::Path, time::Duration};

fn read(name: &str, text: &str) -> Checked {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("stream-{name}.conf"));
    std::fs::write(&path, text).unwrap();
    check(&path)
}

#[test]
fn removing_a_condition_keeps_the_file_name_and_the_other_log_options() {
    let prefix = r#"stream { server { listen 25; access_log "/tmp/site one.log" "#;
    let last = "; proxy_pass 10.0.0.5:25; } }";
    for options in ["basic if=$x buffer=16k", "basic buffer=16k if=$x", "if=$a basic if=$b buffer=16k"] {
        let checked = read("conditional", &format!("{prefix}{options}{last}"));
        let [issue] = &checked.problems[..] else { panic!("{:?}", checked.problems) };
        let (_, advised) = checked.sources.advice(issue);
        assert_eq!(advised, format!("{prefix}basic buffer=16k{last}"));
        assert!(read("corrected", &advised).is_fine());
    }

    let input = r#"stream { server { listen 25; access_log "/tmp/$site.log" basic if=$ok buffer=16k"#;
    let checked = read("variable", &format!("{input}{last}"));
    let [issue] = &checked.problems[..] else { panic!("{:?}", checked.problems) };
    let (_, advised) = checked.sources.advice(issue);
    assert_eq!(advised, format!("stream {{ server {{ listen 25; access_log /var/log/nginx/stream.log basic buffer=16k{last}"));
    assert!(read("fixed", &advised).is_fine());
}

#[test]
fn a_whole_file_with_a_website_and_a_database() {
    let checked = read(
        "whole",
        "user www-data;
        worker_processes auto;
        events { worker_connections 1024; }
        http {
            server { listen 80; server_name www.example.com; root /var/www; }
        }
        stream {
            error_log /var/log/nginx/stream.log;
            server {
                listen 3306;
                proxy_pass 10.0.0.5:3306;
                proxy_protocol on;
                proxy_connect_timeout 1s;
                proxy_timeout 10m;
            }
            server { listen [::]:5432; proxy_pass 10.0.0.6:5432; }
        }",
    );
    assert!(checked.config.is_some(), "{}", checked.report(Path::new("nginx.conf"), true));
    let config = checked.config.unwrap();
    assert_eq!((config.sites.len(), config.streams.len()), (1, 2));
    let stream = &config.streams[0];
    assert_eq!((stream.connect, stream.idle), (Duration::from_secs(1), Duration::from_secs(600)));
    assert!(matches!(stream.app_proxy, Some(ProxyProtocol::V1)));
    // nginx opens these ports for one kind of address only.
    let addresses = |wanted: u16| -> Vec<IpAddr> {
        let all = config.listeners.iter().filter_map(|listener| match listener.address {
            Address::Ip(ip, port) if port == wanted => Some(ip),
            _ => None,
        });
        all.collect()
    };
    assert_eq!(addresses(3306), [IpAddr::from([0; 4])]);
    assert_eq!(addresses(5432), [IpAddr::from([0u16; 8])]);
}

#[test]
fn what_cannot_be_read_is_a_mistake() {
    let all = [
        ("server { listen 53 udp ssl; proxy_pass 10.0.0.5:53; }", "nginx does not take \"ssl\" together with \"udp\"".to_owned()),
        (
            "server { listen 53 udp; proxy_protocol on; proxy_pass 10.0.0.5:53; }",
            "jetgate cannot name the visitor to an application behind UDP yet".to_owned(),
        ),
        ("server { listen 5000-5010; proxy_pass 10.0.0.5:53; }", "jetgate cannot open a range of ports with one line yet".to_owned()),
        ("server { listen unix:/run/a.sock; proxy_pass 10.0.0.5:53; }", "\"unix:/run/a.sock\" is not a port. Only an address may stand before it".to_owned()),
        ("server { listen 25 reuseprt; proxy_pass 10.0.0.5:25; }", "nginx has nothing like \"reuseprt\" for a port".to_owned()),
        ("server { proxy_pass 10.0.0.5:25; }", "this server has no port, so nobody can reach it".to_owned()),
        ("server { listen 25; }", "nobody knows where the connections of this server go".to_owned()),
        ("server { listen 25; proxy_pass mail; }", "\"stream\" has no upstream \"mail\", and an address needs a port".to_owned()),
        (
            "upstream mail { server 10.0.0.5; } server { listen 25; proxy_pass mail; }",
            "\"10.0.0.5\" needs a port, because connections have no usual one".to_owned(),
        ),
        (
            "upstream mail { hash $remote_port; server 10.0.0.5:25; } server { listen 25; proxy_pass mail; }",
            "connections can only be shared by the address of the visitor".to_owned(),
        ),
        (
            "server { listen 25; proxy_pass 10.0.0.5:25; proxy_ssl on; }",
            "jetgate cannot do \"proxy_ssl\" in \"stream\" yet: what goes on to the application cannot be encrypted. Without \"ssl\" behind \
             \"listen\", the TLS of the visitor reaches it"
                .to_owned(),
        ),
        (
            "server { listen 25; return $remote_addr; }",
            "jetgate cannot do \"return\" in \"stream\" yet: it sends connections on, and cannot answer them by itself".to_owned(),
        ),
        (
            "server { listen 25; js_preread main.check; proxy_pass 10.0.0.5:25; }",
            "jetgate cannot do \"js_preread\" yet: programs of modules do not run here".to_owned(),
        ),
        (
            "server { listen 25; set $to 10.0.0.5:25; proxy_pass 10.0.0.5:25; }",
            "jetgate cannot do \"set\" in \"stream\" yet: connections have no variables".to_owned(),
        ),
        (
            "server { listen 25; limit_conn visitors 5; proxy_pass 10.0.0.5:25; }",
            "jetgate cannot do \"limit_conn\" in \"stream\" yet: the connections of one visitor cannot be limited".to_owned(),
        ),
        (
            "server { listen 25; root /var/www; proxy_pass 10.0.0.5:25; }",
            "\"root\" is a line for websites, and nginx has none in \"stream\"".to_owned(),
        ),
        (
            "server { listen 25; access_log /var/log/a.log basic if=$x; proxy_pass 10.0.0.5:25; }",
            "jetgate writes down every connection of a site, and cannot leave some of them out yet".to_owned(),
        ),
        (
            "server { listen 993 ssl; proxy_pass 10.0.0.5:143; }",
            "this server opens TLS, and it needs a certificate and its key for that".to_owned(),
        ),
        (
            "server { listen 993 ssl; ssl_certificate a.pem; ssl_certificate_key a.key; ssl_client_certificate ca.pem; ssl_verify_client on; \
             proxy_pass 10.0.0.5:143; }",
            "jetgate cannot ask for the certificate of a visitor in \"stream\" yet, so everybody would get in".to_owned(),
        ),
        ("map $ssl_preread_server_name $to { ~^a\\. 10.0.0.5:443; } server { listen 443; ssl_preread on; proxy_pass $to; }", "a pattern cannot choose yet where a connection goes".to_owned()),
        ("map $ssl_preread_server_name $to { hostnames; mail.* 10.0.0.5:443; } server { listen 443; ssl_preread on; proxy_pass $to; }", "a name like this cannot choose yet where a connection goes".to_owned()),
        ("map $ssl_preread_server_name $to { default $ssl_preread_server_name:443; } server { listen 443; ssl_preread on; proxy_pass $to; }", "jetgate only sends connections to addresses that stand in the file, and \"$ssl_preread_server_name:443\" can be any".to_owned()),
        ("map $ssl_preread_server_name $to { a.example.com shop; } server { listen 443; ssl_preread on; proxy_pass $to; }", "\"stream\" has no upstream \"shop\", and an address needs a port".to_owned()),
        ("map $ssl_preread_server_name $to { \"\" 10.0.0.5:22; default 10.0.0.5:443; } server { listen 443; ssl_preread on; proxy_pass $to; }", "who asks for no name gets to the same place as those whose name nobody has".to_owned()),
        ("map $ssl_preread_server_name $to { *.example.com 10.0.0.5:443; } server { listen 443; ssl_preread on; proxy_pass $to; }", "this map has no name that somebody can ask for, so nobody gets anywhere".to_owned()),
        ("map $ssl_preread_server_name $to { a.example.com 10.0.0.5:443; } server { listen 443; proxy_pass $to; }", "names choose here where connections go, and nginx only reads them with \"ssl_preread on\"".to_owned()),
        ("map $ssl_preread_server_name $backend { a.example.com 10.0.0.5:443; } server { listen 443; ssl_preread on; proxy_pass $backnd; }", "nothing in \"stream\" says what \"$backnd\" is".to_owned()),
        ("map $ssl_preread_alpn_protocols $to { h2 10.0.0.5:443; } server { listen 443; ssl_preread on; proxy_pass $to; }", "only the name in the greeting of TLS can choose where a connection goes, and not \"$ssl_preread_alpn_protocols\"".to_owned()),
        ("map $ssl_server_name $to { a.example.com 10.0.0.5:443; } server { listen 443; ssl_preread on; proxy_pass $to; }", "\"$ssl_server_name\" is always empty here: without \"ssl\" behind \"listen\" nginx does not open TLS".to_owned()),
        ("map $ssl_preread_server_name $to { a.example.com 10.0.0.5:80; } server { listen 443 ssl; proxy_pass $to; }", "\"$ssl_preread_server_name\" is always empty here: behind \"listen ... ssl\" nginx has opened TLS already".to_owned()),
        ("map $ssl_preread_server_name $to { a.example.com 10.0.0.5:443; } server { listen 443; ssl_preread on; proxy_pass $to; } server { listen 443; server_name b.example.com; proxy_pass 10.0.0.6:443; }", "another server has the same port, and only one of them can choose by a \"map\"".to_owned()),
        ("server { listen 443; proxy_pass $ssl_preread_server_name:443; }", "jetgate only sends connections to addresses that stand in the file, and \"$ssl_preread_server_name:443\" can be any".to_owned()),
        ("server { listen 443; server_name a.example.com; proxy_pass 10.0.0.5:443; } server { listen 443; server_name b.example.com; proxy_pass 10.0.0.6:443; }", "names choose here where connections go, and nginx only reads them with \"ssl_preread on\"".to_owned()),
        ("ssl_preread on; server { listen 443; server_name a.example.com; proxy_pass 10.0.0.5:443; } server { listen 443; server_name ~^b; proxy_pass 10.0.0.6:443; }", "a pattern cannot choose yet where a connection goes".to_owned()),
    ];
    for (text, wanted) in all {
        let checked = read("mistake", &format!("events {{}}\nstream {{\n{text}\n}}\n"));
        let said: Vec<&str> = checked.problems.iter().map(|problem| &*problem.text).collect();
        assert_eq!(said, [&*wanted], "{text}");
    }
}

#[test]
fn lines_that_are_not_needed_say_so() {
    let checked = read(
        "needless",
        "stream {
            preread_timeout 5s;
            log_format basic '$remote_addr';
            server { listen 25; ssl_preread on; access_log /var/log/a.log basic buffer=32k; server_name mail.example.com; proxy_ssl off; proxy_ssl_verify on; proxy_buffer_size 16k; proxy_pass 10.0.0.5:25; }
        }",
    );
    assert!(checked.config.is_some(), "{}", checked.report(Path::new("nginx.conf"), true));
    let notes: Vec<&str> = checked.notes.iter().map(|note| &*note.text).collect();
    for wanted in [
        "\"preread_timeout\" is not needed: the greeting of TLS has a limit for its size and its time here",
        "\"log_format\" is not needed: a log of connections has lines of its own form",
        "\"proxy_ssl off\" is not needed, because jetgate never does that",
        "\"proxy_ssl_verify\" is not needed without \"proxy_ssl on\"",
        "\"proxy_buffer_size\" is not needed",
        "\"server_name\" is not needed: this server gets everybody on its port",
        "\"ssl_preread\" is not needed: this server gets everybody on its port, whatever name they ask for",
        "the lines in this log look like jetgate's own, and not like \"basic\"",
    ] {
        assert!(notes.contains(&wanted), "{wanted}\n{notes:#?}");
    }
}

type Names<'a> = Vec<(&'a str, usize)>;

/// The sites that names lead to on port 443, for IPv4 and for IPv6: whole names, all names below one, and everybody else.
fn port(config: &Config, ip: IpAddr) -> (Names<'_>, Names<'_>, Option<usize>) {
    let listener = config.listeners.iter().find(|listener| listener.address == Address::Ip(ip, 443)).unwrap();
    let mut exact: Vec<_> = listener.streams.exact.iter().map(|(name, number)| (&**name, *number)).collect();
    exact.sort_unstable();
    let ends = listener.streams.ends.iter().map(|(end, number)| (&**end, *number)).collect();
    (exact, ends, listener.streams.other)
}

const FOUR: IpAddr = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
const SIX: IpAddr = IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED);

/// A file as people write it, with a `map` that has `lines` in it.
fn with_map(lines: &str) -> String {
    format!(
        "user www-data;
        worker_processes auto;
        events {{ worker_connections 1024; }}
        stream {{
            log_format basic '$remote_addr [$time_local] $ssl_preread_server_name $upstream_addr';
            access_log /var/log/nginx/stream.log basic;
            map $ssl_preread_server_name $to {{
                {lines}
                A.example.com one;
                *.example.com two;
                .example.net 10.0.0.7:8443;
                default three;
            }}
            upstream one {{ server 10.0.0.1:443; }}
            upstream two {{ server 10.0.0.2:443; server 10.0.0.3:443 backup; }}
            upstream three {{ server 127.0.0.1:8443; }}
            server {{
                listen 443;
                listen [::]:443;
                ssl_preread on;
                proxy_pass $to;
            }}
        }}"
    )
}

#[test]
fn a_map_chooses_by_the_name() {
    let checked = read("map", &with_map("hostnames;"));
    assert!(checked.config.is_some() && checked.problems.is_empty(), "{}", checked.report(Path::new("nginx.conf"), true));
    let config = checked.config.unwrap();
    let names: Vec<_> = config.streams.iter().map(|stream| stream.names.join(" ")).collect();
    let wanted = ["tcp://A.example.com:443", "tcp://*.example.com:443", "tcp://example.net:443 tcp://*.example.net:443", "tcp://:443"];
    assert_eq!(names, wanted);
    for ip in [FOUR, SIX] {
        let (exact, mut ends, other) = port(&config, ip);
        ends.sort_unstable();
        assert_eq!(
            (exact, ends, other),
            (vec![("a.example.com", 0), ("example.net", 2)], vec![(".example.com", 1), (".example.net", 2)], Some(3))
        );
    }
}

#[test]
fn without_hostnames_a_star_is_only_a_letter() {
    let checked = read("letters", &with_map(""));
    assert!(checked.config.is_some() && checked.problems.is_empty(), "{}", checked.report(Path::new("nginx.conf"), true));
    assert_eq!(port(checked.config.as_ref().unwrap(), FOUR), (vec![("a.example.com", 0)], vec![], Some(1)));
    let notes: Vec<_> =
        checked.notes.iter().filter(|note| note.text.contains("hostnames")).map(|note| (note.at.line, &*note.text)).collect();
    let text = |key: &str, below: &str| {
        format!(
            "\"{key}\" leads nowhere: without a line \"hostnames;\" in the map, nginx compares it letter by letter, and nobody asks for such a \
             name. Add that line if all names below {below} are meant"
        )
    };
    assert_eq!(notes, [(10, &*text("*.example.com", "example.com")), (11, &*text(".example.net", "example.net"))]);
}

#[test]
fn servers_share_a_port_by_their_names() {
    let checked = read(
        "names",
        "stream {
            ssl_preread on;
            server { listen 443; server_name a.example.com; proxy_pass 10.0.0.5:443; }
            server { listen 443; listen [::]:443; server_name b.example.com; proxy_pass 10.0.0.6:443; }
        }",
    );
    assert!(checked.config.is_some() && checked.problems.is_empty(), "{}", checked.report(Path::new("nginx.conf"), true));
    let config = checked.config.unwrap();
    // The first server of an address takes what is left there.
    assert_eq!(port(&config, FOUR), (vec![("a.example.com", 0), ("b.example.com", 1)], vec![], Some(0)));
    assert_eq!(port(&config, SIX), (vec![("b.example.com", 1)], vec![], Some(1)));
}

#[test]
fn a_port_that_websites_have_is_only_shared_by_names() {
    let all = [
        ("server { listen 8080; proxy_pass 10.0.0.5:443; }", "names that are sent on, and"),
        (
            "server { listen 8080 default_server; ssl_preread on; server_name a.example.com; proxy_pass 10.0.0.5:443; }",
            "names of this server are sent on",
        ),
        (
            "server { listen 8080; ssl_preread on; proxy_pass $to; } map $ssl_preread_server_name $to { a.example.com 10.0.0.5:443; default 10.0.0.6:443; }",
            "out of the map",
        ),
    ];
    let file = |stream: &str| {
        format!(
            "events {{}}\nhttp {{\nserver {{ listen 8080; server_name www.example.com; root /var/www; }}\n}}\nstream {{\n{stream}\n}}\n"
        )
    };
    for (text, fix) in all {
        let checked = read("shared", &file(text));
        let said: Vec<_> =
            checked.problems.iter().map(|problem| (&*problem.text, problem.at.line, problem.see.map(|at| at.line))).collect();
        assert_eq!(
            said,
            [("port 8080 has websites in \"http\" too, so not everybody who comes there can be sent on", 6, Some(3))],
            "{text}"
        );
        assert!(format!("{:?}", checked.problems[0].fix).contains(fix), "{:?}", checked.problems[0].fix);
    }
    let checked = read("beside", &file("server { listen 8080; ssl_preread on; server_name a.example.com; proxy_pass 10.0.0.5:443; }"));
    assert!(checked.config.is_some() && checked.problems.is_empty(), "{}", checked.report(Path::new("nginx.conf"), true));
}

#[test]
fn names_that_only_ipv4_sends_on_are_noted() {
    let note = "these names are sent on over IPv4 only, as in nginx, and over IPv6 the websites on port 443 get the visitors. Add \"listen \
                [::]:443;\" to send them on there too";
    let all = [
        ("listen 443; listen [::]:443;", "listen 443;", true),
        ("listen 443; listen [::]:443;", "listen 443; listen [::]:443;", false),
        ("listen 10.0.0.1:443;", "listen 10.0.0.1:443;", false),
        ("listen 8080; listen [::]:8080;", "listen 443;", false),
    ];
    for (website, sent_on, is_said) in all {
        let checked = read(
            "ipv6",
            &format!(
                "http {{
                    server {{ {website} server_name www.example.com; root /var/www; }}
                }}
                stream {{
                    server {{ {sent_on} ssl_preread on; server_name a.example.com; proxy_pass 10.0.0.5:443; }}
                }}"
            ),
        );
        assert!(checked.problems.is_empty(), "{}", checked.report(Path::new("nginx.conf"), true));
        let notes: Vec<&str> = checked.notes.iter().map(|note| &*note.text).collect();
        assert_eq!(notes.contains(&note), is_said, "{website} {sent_on}\n{notes:#?}");
        if is_said {
            // It is true: the port is open for IPv6, and the name leads on from IPv4 alone.
            let config = checked.config.unwrap();
            assert_eq!(port(&config, FOUR).0, [("a.example.com", 0)]);
            assert!(port(&config, SIX).0.is_empty());
        }
    }
}

#[test]
fn a_website_refuses_revoked_certificates_where_it_asks_for_one() {
    let site = |name: &str, asks: &str| {
        let files = "ssl_certificate a.pem; ssl_certificate_key a.key; ssl_client_certificate /etc/ssl/ca.pem;";
        let server = format!("server {{ listen 443 ssl; server_name example.com; root /var/www; {files} {asks} }}");
        let config = read(name, &format!("events {{}}\nhttp {{ ssl_crl /etc/ssl/revoked.pem; {server} }}")).config.unwrap();
        (config.sites[0].tls.clients.clone(), config.sites[0].tls.revoked.clone())
    };
    let authority = Some(("/etc/ssl/ca.pem".into(), false));
    assert_eq!(site("asks", "ssl_verify_client optional;"), (authority, Some("/etc/ssl/revoked.pem".into())));
    assert_eq!(site("does-not-ask", ""), (None, None));
}

#[test]
fn datagrams_are_sent_on_beside_connections() {
    let checked = read(
        "datagrams",
        "stream {
            upstream dns { server 10.0.0.1:53; server 10.0.0.2:53; }
            proxy_responses 1;
            server { listen 53 udp reuseport; listen 53; proxy_pass dns; proxy_connect_timeout 1s; proxy_timeout 20s; }
            server { listen 127.0.0.1:514 udp; proxy_pass 10.0.0.3:514; proxy_responses 0; }
            server { listen [::]:1812 udp ipv6only=off; proxy_pass 10.0.0.4:1812; }
        }",
    );
    assert!(checked.config.is_some(), "{}", checked.report(Path::new("nginx.conf"), true));
    let config = checked.config.unwrap();
    let sites = config.streams.iter().map(|site| (site.names.join(" "), site.udp.map(|udp| udp.answers), site.idle.as_secs()));
    let wanted = [
        ("tcp://:53", None, 20),
        ("udp://0.0.0.0:53", Some(Some(1)), 20),
        ("udp://127.0.0.1:514", Some(Some(0)), 600),
        ("udp://:1812", Some(Some(1)), 600),
    ];
    assert_eq!(sites.collect::<Vec<_>>(), wanted.map(|(names, answers, idle)| (names.to_owned(), answers, idle)));
    assert_eq!(config.streams[0].app, config.streams[1].app, "both go to the same group");
    let ports: Vec<_> = config.datagrams.iter().map(|port| (port.address.to_string(), port.stream)).collect();
    let wanted = [("0.0.0.0:53", 1), ("127.0.0.1:514", 2), ("0.0.0.0:1812", 3), ("[::]:1812", 3)];
    assert_eq!(ports, wanted.map(|(address, number)| (address.to_owned(), number)));
}
