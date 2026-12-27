//! Files of nginx with a `stream` block, whose connections are sent on.
use config::{
    model::{Address, ProxyProtocol},
    report::{Checked, check},
};
use std::{net::IpAddr, path::Path, time::Duration};

fn read(name: &str, text: &str) -> Checked {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("stream-{name}.conf"));
    std::fs::write(&path, text).unwrap();
    check(&path)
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
    let by_name = "jetgate does not read yet";
    let all = [
        ("server { listen 53 udp; proxy_pass 10.0.0.5:53; }", "jetgate sends TCP on, and not UDP yet".to_owned()),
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
            "log_format basic '$remote_addr'; server { listen 25; access_log /var/log/a.log basic; proxy_pass 10.0.0.5:25; }",
            "a log of connections has lines of its own form here, so \"basic\" has no meaning".to_owned(),
        ),
        (
            "server { listen 25 proxy_protocol; allow 10.0.0.2; deny all; proxy_pass 10.0.0.5:25; }",
            "with \"proxy_protocol\", jetgate compares this with the visitor that the server in front names, and nginx with that server itself"
                .to_owned(),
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
        (
            "map $ssl_preread_server_name $to { default 10.0.0.5:443; } server { listen 443; ssl_preread on; proxy_pass 10.0.0.5:443; }",
            format!("{by_name} where \"map\" sends a connection"),
        ),
        ("server { listen 443; proxy_pass $to; }", format!("{by_name} which address \"$to\" stands for")),
        (
            "server { listen 443; server_name a.example.com; proxy_pass 10.0.0.5:443; }
             server { listen 443; server_name b.example.com; proxy_pass 10.0.0.6:443; }",
            format!("another server has port 443 too, and {by_name} which name goes where"),
        ),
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
            server { listen 25; server_name mail.example.com; proxy_ssl off; proxy_ssl_verify on; proxy_buffer_size 16k; proxy_pass 10.0.0.5:25; }
        }",
    );
    assert!(checked.config.is_some(), "{}", checked.report(Path::new("nginx.conf"), true));
    let notes: Vec<&str> = checked.notes.iter().map(|note| &*note.text).collect();
    for wanted in [
        "\"preread_timeout\" is not needed: it only matters where the name in the greeting of TLS decides",
        "\"log_format\" is not needed: a log of connections has lines of its own form",
        "\"proxy_ssl off\" is not needed, because jetgate never does that",
        "\"proxy_ssl_verify\" is not needed without \"proxy_ssl on\"",
        "\"proxy_buffer_size\" is not needed",
        "\"server_name\" is not needed: this server gets everybody on its port",
    ] {
        assert!(notes.contains(&wanted), "{wanted}\n{notes:#?}");
    }
}
