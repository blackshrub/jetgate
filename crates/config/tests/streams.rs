//! Sites with `tcp://` and `tls://`, whose connections are sent on.
use config::{
    model::{Address, Certificate, Config, Listener, ProxyProtocol, Stream},
    report::{Checked, check_text, explain},
};
use std::{path::Path, time::Duration};

fn read(text: &str) -> Checked {
    let checked = check_text("jetgate.conf", text.to_owned(), "");
    assert!(checked.config.is_some(), "{}", checked.report(Path::new("jetgate.conf"), true));
    checked
}

fn notes(checked: &Checked) -> String {
    checked.notes.iter().map(|note| &*note.text).collect::<Vec<_>>().join("\n")
}

fn good(text: &str) -> Config {
    read(text).config.unwrap()
}

fn port(config: &Config, wanted: u16) -> &Listener {
    config.listeners.iter().find(|listener| matches!(listener.address, Address::Ip(_, port) if port == wanted)).unwrap()
}

/// The first name of the site that a connection goes to.
fn to<'a>(config: &'a Config, number: u16, name: Option<&str>) -> &'a str {
    port(config, number).stream(name).map_or("nobody", |number| &config.streams[number].names[0])
}

fn addresses(config: &Config, stream: &Stream) -> Vec<String> {
    config.groups[stream.app].members.iter().map(|member| member.address.to_string()).collect()
}

#[test]
fn a_name_without_a_port_is_for_443() {
    let config = good("tcp://turn.example.com { app 127.0.0.1:5349 }\ntls://live.example.com { app 127.0.0.1:1935 }");
    assert_eq!(config.listeners.len(), 2, "IPv4 and IPv6");
    assert_eq!(to(&config, 443, Some("turn.example.com")), "tcp://turn.example.com");
    assert_eq!(to(&config, 443, Some("live.example.com")), "tls://live.example.com");
    assert_eq!(to(&config, 443, Some("www.example.com")), "nobody");
    assert_eq!(to(&config, 443, None), "nobody");
    assert!(config.sites.is_empty() && config.streams[0].tls.is_none());
    let automatic = &config.streams[1].tls.as_ref().unwrap().certificate;
    assert!(matches!(automatic, Certificate::Automatic { names, .. } if names == &["live.example.com"]), "{automatic:?}");
}

#[test]
fn the_name_that_says_most_is_taken() {
    let config = good(
        "www.example.com, *.shop.example.com {\n certificate /a.pem /a.key\n files /var/www\n}
        tcp://*.example.com, tcp://TURN.example.com { app 10.0.0.5:443 }
        tcp://*.deep.shop.example.com { app 10.0.0.6:443 }",
    );
    for (name, wanted) in [
        ("turn.example.com", "tcp://*.example.com"),
        ("other.example.com", "tcp://*.example.com"),
        ("www.example.com", "nobody"),
        ("a.shop.example.com", "nobody"),
        ("a.deep.shop.example.com", "tcp://*.deep.shop.example.com"),
        ("example.com", "nobody"),
    ] {
        assert_eq!(to(&config, 443, Some(name)), wanted, "{name}");
    }
    assert!(port(&config, 443).tls && port(&config, 443).streams.has_names());
}

#[test]
fn a_port_without_a_name_gets_everybody_who_is_not_listed() {
    let config = good("tcp://:3306 { app 10.0.0.5:3306, 10.0.0.6:3306 backup }\ntcp://db.example.com:3306 app 10.0.0.7:3306");
    assert_eq!(to(&config, 3306, None), "tcp://:3306");
    assert_eq!(to(&config, 3306, Some("www.example.com")), "tcp://:3306");
    assert_eq!(to(&config, 3306, Some("db.example.com")), "tcp://db.example.com:3306");
    assert_eq!(addresses(&config, &config.streams[0]), ["10.0.0.5:3306", "10.0.0.6:3306"]);
    assert!(!good("tcp://:3306 app 10.0.0.5:3306").listeners[0].streams.has_names(), "nobody has to wait for a greeting");
}

#[test]
fn a_site_says_how_its_connections_go_on() {
    let config = good(
        "group db {\n 10.0.0.5:3306 weight 2\n 10.0.0.6:3306\n pick by {client}\n check every 2s\n}
        deny 203.0.113.7
        timeout connect 3s
        trust 10.0.0.0/8 from proxy
        tcp://:3306 {
            listen 10.0.0.1:3306 proxy
            trust 10.0.0.2 192.0.2.0/24 from proxy
            app db
            app-proxy v2
            idle 8h
            timeout connect 1s
            allow 10.0.0.0/8
            log /var/log/db.log
        }
        tcp://:3307 { app db; app-proxy v1 }",
    );
    let [first, second] = &config.streams[..] else { panic!("{}", config.streams.len()) };
    assert_eq!((first.app_proxy, second.app_proxy), (Some(ProxyProtocol::V2), Some(ProxyProtocol::V1)));
    assert_eq!((first.idle, second.idle), (Duration::from_secs(8 * 3600), Duration::from_secs(3600)));
    assert_eq!((first.idle_after_fin, second.idle_after_fin), (first.idle, Duration::from_secs(30)));
    assert_eq!((first.connect, second.connect), (Duration::from_secs(1), Duration::from_secs(3)));
    assert_eq!((first.app, first.logs.len(), second.logs.len()), (second.app, 1, 0));
    let trusted = [first, second].map(|stream| stream.trust_front.as_ref().map(Vec::len));
    assert_eq!(trusted, [Some(2), Some(1)]);
    // Whoever is let in keeps all others out, and what stands above the sites holds here too.
    assert!(matches!(first.access[..], [(true, Some(_), _), (false, None, _)]), "{:?}", first.access);
    assert!(matches!(second.access[..], [(false, Some(_), _)]), "{:?}", second.access);
    assert_eq!(port(&config, 3306).address.to_string(), "10.0.0.1:3306");
    assert!(port(&config, 3306).proxy && !port(&config, 3307).proxy);
}

#[test]
fn one_block_can_have_names_of_both_kinds() {
    let config = good("tcp://:1935, tls://live.example.com:1936 {\n certificate /a.pem /a.key\n app 127.0.0.1:1935\n}");
    assert_eq!((to(&config, 1935, None), port(&config, 1935).tls), ("tcp://:1935", false));
    assert_eq!((to(&config, 1936, Some("live.example.com")), port(&config, 1936).tls), ("tls://live.example.com:1936", true));
    let files = &config.streams[1].tls.as_ref().unwrap().certificate;
    assert!(matches!(files, Certificate::Files(files) if files.len() == 1), "{files:?}");
}

#[test]
fn websites_without_tls_can_have_such_a_neighbour() {
    let config = good("http://example.com files /var/www\ntcp://turn.example.com:80 app 10.0.0.5:443");
    assert_eq!((to(&config, 80, Some("turn.example.com")), to(&config, 80, None)), ("tcp://turn.example.com:80", "nobody"));
    assert!(port(&config, 80).hosts.any().is_some() && !port(&config, 80).tls);
}

#[test]
fn only_names_of_this_machine_keep_others_out() {
    let config = good("tcp://localhost:5000 app 10.0.0.5:5000\ntcp://:5001 app 10.0.0.5:5001");
    assert_eq!(port(&config, 5000).address.to_string(), "127.0.0.1:5000");
    assert_eq!(port(&config, 5001).address.to_string(), "0.0.0.0:5001");
}

#[test]
fn sending_people_to_https_takes_no_port_away() {
    let checked = read("tcp://:80 app 10.0.0.5:80\nexample.com files /var/www");
    let config = checked.config.as_ref().unwrap();
    assert_eq!(to(config, 80, None), "tcp://:80");
    assert!(port(config, 80).hosts.any().is_none() && port(config, 443).hosts.any().is_some());
    let shown = checked.report(Path::new("jetgate.conf"), true);
    assert!(shown.contains("this site has port 80, so nobody who comes with http:// is sent to https:// there"), "{shown}");
}

#[test]
fn a_check_may_ask_for_a_path_if_a_website_uses_the_group_too() {
    let group = "group web {\n 10.0.0.5:8080\n check /health every 5s\n}\ntcp://:3306 { app web }\n";
    // The second one may mean any group.
    for lines in ["app web", "set {to} {host}\n app {to}"] {
        let config = good(&format!("{group}example.com {{\n {lines}\n}}\n"));
        assert_eq!(config.groups[config.streams[0].app].check.as_ref().unwrap().path.as_deref(), Some("/health"), "{lines}");
    }
}

#[test]
fn the_log_of_requests_is_none_of_connections() {
    let shown = |own: &str| {
        let checked = read(&format!("log /var/log/access.log\ntcp://:3306 {{\n app 10.0.0.5:3306\n {own}\n}}"));
        notes(&checked).contains("the log above the sites has a line for every request")
    };
    assert!(shown("") && !shown("log /var/log/db.log") && !shown("log off"));
}

#[test]
fn the_summary_and_explain_say_where_connections_go() {
    let checked = read(
        "example.com files /var/www
tcp://turn.example.com:443 { app 127.0.0.1:5349; app-proxy v2; allow private }
tls://live.example.com:1936 app 127.0.0.1:1935
tcp://:3306 app 10.0.0.5:3306, 10.0.0.6:3306",
    );
    let shown = checked.report(Path::new("jetgate.conf"), true);
    let wanted = "jetgate.conf is valid: 4 sites in 1 file.

  example.com            https     files /var/www
  turn.example.com:443   tcp:443   goes on to 127.0.0.1:5349 as it came
  live.example.com:1936  tls:1936  opens TLS and goes on to 127.0.0.1:1935
  :3306                  tcp:3306  goes on to 10.0.0.5:3306 and 1 more as it came
";
    assert!(shown.starts_with(wanted), "{shown}");
    let wanted = "turn.example.com on port 443

  site      tcp://turn.example.com:443  (jetgate.conf:2)
  answer    goes on to 127.0.0.1:5349 as it came
  visitor   the application is told who it is, with version 2 of the PROXY protocol
  idle      ends when nothing has moved for 3600s, or 30s once one side has finished writing
  access    7 rules for addresses
";
    assert_eq!(explain(&checked, "tcp://turn.example.com").unwrap(), wanted);
    assert_eq!(explain(&checked, "https://turn.example.com/").unwrap(), wanted);
    assert!(explain(&checked, "tcp://:3306").unwrap().starts_with("port 3306\n"));
    assert!(explain(&checked, "https://example.com/").unwrap().contains("files /var/www"));
    let nobody = "No site on port 1936 has the name www.example.com. The connection is closed.";
    assert_eq!(explain(&checked, "tls://www.example.com:1936").unwrap_err(), nobody);
}

#[test]
fn explain_keeps_the_milliseconds_of_an_idle_timeout() {
    for (setting, time) in [("500ms", "500ms"), ("1s250ms", "1250ms"), ("2000ms", "2s")] {
        let checked = read(&format!("tcp://:9444 {{ app 127.0.0.1:9445; idle {setting} }}"));
        let shown = explain(&checked, "tcp://localhost:9444").unwrap();
        assert!(shown.contains(&format!("nothing has moved for {time}\n")), "{shown}");
    }
}

#[test]
fn datagrams_have_ports_of_their_own() {
    let text = "tcp://:53, udp://:53, udp://127.0.0.1:5353, udp://[::1]:5353 {
            app 10.0.0.1:53, 10.0.0.2:53 weight 2
            answers 1
            timeout idle 10s
        }
        udp://0.0.0.0:514 app 10.0.0.3:514";
    let config = good(text);
    let [tcp, dns, syslog] = &config.streams[..] else { panic!("{}", config.streams.len()) };
    assert!(tcp.udp.is_none() && tcp.names == ["tcp://:53"]);
    assert_eq!(dns.names, ["udp://:53", "udp://127.0.0.1:5353", "udp://[::1]:5353"]);
    assert_eq!(addresses(&config, dns), ["10.0.0.1:53", "10.0.0.2:53"]);
    let ways = [dns, syslog].map(|site| (site.udp.unwrap().answers, site.idle.as_secs()));
    assert_eq!(ways, [(Some(1), 10), (None, 60)], "without a line, an answer may come for a minute");
    let ports: Vec<_> = config.datagrams.iter().map(|port| (port.address.to_string(), port.stream)).collect();
    let wanted = [("0.0.0.0:53", 1), ("[::]:53", 1), ("127.0.0.1:5353", 1), ("[::1]:5353", 1), ("0.0.0.0:514", 2)];
    assert_eq!(ports, wanted.map(|(address, number)| (address.to_owned(), number)));
    assert_eq!(config.listeners.len(), 2, "only tcp:// opens ports for connections");
    let shown = read(text).report(Path::new("jetgate.conf"), true);
    assert!(shown.contains("udp:53 udp:5353") && shown.contains("udp:514"), "{shown}");
}

/// HTTP/3 comes in datagrams too. What happens when both want a port stands in mistakes.txt.
#[test]
fn datagrams_get_a_port_that_has_no_http3() {
    let all = [
        "example.com {\nfiles /var/www\nhttp3 off\n}\nudp://:443 app 10.0.0.1:51820",
        "http://example.com files /var/www\nudp://:80 app 10.0.0.1:51820",
        "tcp://:443, udp://:443 {\napp 10.0.0.1:443\n}",
        "tls://dns.example.com:853, udp://127.0.0.1:53, udp://[::1]:53 {\nlisten 10.0.0.9:853\napp 10.0.0.1:53\nidle 5s\nanswers 0\n}",
    ];
    for text in all {
        assert_eq!(good(text).datagrams.len(), 2, "{text}");
    }
}
