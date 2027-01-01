//! Says what would happen to one request under a configuration that no server runs yet. It goes the way of real requests, through
//! `exchange::prepare`, in a worker that never works: nobody else is asked, and nothing is counted, logged or noted outside this process.

use crate::{
    doors::Door,
    exchange,
    http::{self, Head},
    known::Visitor,
    route::Next,
    runtime,
    setup::{Live, Setup},
    why::Why,
};
use config::{
    model::{Address, Listener},
    report,
    tree::At,
};
use std::{
    cell::Cell,
    net::{IpAddr, SocketAddr},
    rc::Rc,
    sync::Arc,
};

/// The request that is tried.
pub struct Asked {
    pub is_secure: bool,
    /// As it stands in the address, with the port if that names one.
    pub host: String,
    pub port: u16,
    /// The path and the query.
    pub target: String,
    pub from: IpAddr,
    pub method: String,
    pub headers: Vec<(String, String)>,
}

/// Something in the configuration, and where it stands.
#[derive(Debug, PartialEq, Eq)]
pub struct Placed {
    pub what: String,
    pub place: String,
}

/// What would happen.
pub struct Outcome {
    /// Nothing if no site has this name.
    pub site: Option<Placed>,
    /// Nothing if the site itself answers.
    pub block: Option<Placed>,
    /// The address that counts as that of the visitor, which a server in front may have named.
    pub client: IpAddr,
    /// Nothing if somebody else decides about it, or if the connection ends without an answer.
    #[cfg_attr(not(test), expect(dead_code, reason = "`result` has it in words, and only programs need the number"))]
    pub status: Option<u16>,
    pub result: String,
    /// Why it is refused, with the line that decides.
    pub because: Option<Box<Why>>,
    /// The lines of the limits that count it. How full they are is only known to a running server.
    pub limits: Vec<Placed>,
}

/// Tries a request with a configuration that was made ready as for a check. `place` says where something stands.
pub fn of(mut live: Live, place: &dyn Fn(At) -> String, asked: &Asked) -> Result<Outcome, String> {
    let head = head(asked)?;
    let name = asked.host.rsplit_once(':').map_or(&*asked.host, |(name, _)| name).to_lowercase();
    let port = asked.port;
    let address = |listener: &Listener| match listener.address {
        Address::Ip(ip, own) if own == port => Some(SocketAddr::new(ip, own)),
        _ => None,
    };
    let fitting = || live.config.listeners.iter().enumerate().filter_map(|(n, own)| Some((n, own, address(own)?)));
    let (listener, known, server) = fitting()
        .find(|(_, own, _)| own.hosts.find(&name).is_some())
        .or_else(|| fitting().next())
        .ok_or_else(|| format!("No site listens on port {port}."))?;
    let target = known.hosts.find(&name).or_else(|| known.hosts.any());
    let target = target.ok_or_else(|| format!("No site on port {port} has the name {name}. The connection is closed."))?;
    let secure = match asked.is_secure {
        true => Some(live.ports.tried(target.site).ok_or_else(|| format!("Port {port} does not speak TLS. Write http:// instead."))?),
        false => None,
    };
    live.doors = vec![Some(Door { address: Some(server), listener, has_quic: false })];
    let peer = SocketAddr::new(asked.from, 50_000);
    let visitor = Visitor { requests: Cell::new(1), secure: secure.map(Box::new), ..Visitor::new(peer, server) };
    runtime::stand_in().map_err(|e| format!("The request cannot be tried: {e}"))?;
    let setup = Rc::new(Setup::new(Arc::new(live), None, 0));
    let mut fields = http::Fields::new();
    let Head::Ok(r) = http::request(&head, &mut fields) else {
        return Err("This is not a valid request. Look at the method, the address and the headers.".to_owned());
    };
    let mut plan = exchange::tried(&setup, &visitor, &r);
    let (known, next) = plan.outcome();
    let (status, result) = words(&setup, next, plan.may_be_stored());
    let is_ours = known.why.is_some() || status != Some(421);
    let placed = |what: &str, at| is_ours.then(|| Placed { what: what.to_owned(), place: place(at) });
    let quoted = |at| setup.live.quotes.of(at).map(|(place, what)| Placed { what: what.trim().to_owned(), place });
    Ok(Outcome {
        site: placed(&known.site.names.join(", "), known.site.at),
        block: placed(&known.area.title, known.area.at).filter(|_| !std::ptr::eq(known.area, &*known.site.area)),
        client: known.client.ip(),
        status,
        result,
        limits: plan.counted_by().filter_map(|limit| quoted(limit.at.0)).collect(),
        because: plan.reason(),
    })
}

/// The request as a visitor would send it.
fn head(asked: &Asked) -> Result<Vec<u8>, String> {
    let mut lines = format!("{} {} HTTP/1.1\r\n", asked.method, asked.target);
    let has_host = asked.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("host"));
    if !has_host {
        lines += &format!("Host: {}\r\n", asked.host);
    }
    asked.headers.iter().for_each(|(name, value)| lines += &format!("{name}: {value}\r\n"));
    // Otherwise a value could bring another header, and the answer would be about a request that nobody has asked about.
    let wanted = 1 + usize::from(!has_host) + asked.headers.len();
    if [lines.matches('\r').count(), lines.matches('\n').count()] != [wanted; 2] {
        return Err("The method, the address and the headers have to stand on one line each.".to_owned());
    }
    Ok((lines + "\r\n").into_bytes())
}

/// What comes next, for people. What only a running server or somebody else can know is said as that.
fn words(setup: &Setup, next: &Next, may_be_stored: bool) -> (Option<u16>, String) {
    let to = |status: u16, to: &[u8]| (Some(status), format!("{status}, sent on to {}", String::from_utf8_lossy(to)));
    let open = |text: &str| (None, text.to_owned());
    match next {
        Next::Forward(app) => {
            let name = report::target(setup.config(), &app.to);
            let cache = if may_be_stored { ", unless the cache has the answer" } else { "" };
            (None, format!("goes to app {name}{cache}"))
        }
        Next::Stored(..) => open("answered from the cache"),
        Next::File(_) => (Some(200), "200, a file".to_owned()),
        Next::List(..) => (Some(200), "200, the list of a folder".to_owned()),
        Next::Numbers(_) => (Some(200), "200, the numbers of the server".to_owned()),
        Next::Say(status, ..) => (Some(*status), format!("{status}, an answer from the configuration")),
        Next::Move(status, place) | Next::Secure(status, place) => to(*status, place),
        Next::Refuse(421) => (Some(421), "421, no site has this name".to_owned()),
        Next::Refuse(404) => (Some(404), "404, nothing is there".to_owned()),
        Next::Refuse(status) => (Some(*status), format!("{status}, refused")),
        Next::Drop => open("the connection is closed without an answer"),
        Next::Ask(_) => open("another server is asked first, and decides"),
        Next::Wait(_) => open("the provider of the sign-in is asked first"),
        Next::Back => open("the visitor comes back from the provider of the sign-in, which is asked"),
        Next::Out => open("the visitor is signed out"),
        Next::Purge(_) => open("pages are taken out of the cache"),
        Next::Drive(..) => open("the folder is used as a drive"),
        Next::Check(_) => open("a password is checked"),
        Next::Inside(_) => open("another path of this server answers"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::why::Quotes;
    use std::{fs, path::PathBuf, process::Command};

    const RULES: &str = "SecRuleEngine On\nSecRule ARGS \"@contains attack\" \"id:17,phase:2,deny,status:403,log,msg:'A bad word'\"\n";
    // The password is hidden-word.
    const USERS: &str = "bob:$apr1$12345678$rb/fpImftOmgZ04e5SC.K1\n";

    fn folder(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("jetgate-trial-{}", std::process::id())).join(name);
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("rules.conf"), RULES).unwrap();
        fs::write(folder.join("users"), USERS).unwrap();
        folder
    }

    /// Tries a request, written as `METHOD URL` with a header in each line that follows, with a file of this name.
    fn tried_in(folder: &std::path::Path, file: &str, text: &str, from: &str, request: &str) -> Outcome {
        fs::write(folder.join(file), text).unwrap();
        // The language of a file shows only when it is read as one.
        let mut checked = match file {
            "nginx.conf" | "Caddyfile" | "haproxy.cfg" => report::check_with(&folder.join(file), ""),
            _ => report::check_text(file, text.to_owned(), ""),
        };
        let problems: Vec<_> = checked.problems.iter().map(|problem| &problem.text).collect();
        assert!(checked.is_fine(), "{problems:?}");
        let config = checked.config.take().unwrap();
        let place = |at| checked.sources.place(at);
        let live = Live::new(config, folder, &place, &|config| Arc::new(Quotes::new(config, &checked)), None, true).unwrap();
        let mut lines = request.lines();
        let (method, url) = lines.next().unwrap().split_once(' ').unwrap();
        let (scheme, rest) = url.split_once("://").unwrap();
        let (host, path) = rest.split_once('/').unwrap();
        let port = host.split_once(':').map_or(if scheme == "https" { 443 } else { 80 }, |(_, port)| port.parse().unwrap());
        let headers = lines.map(|line| line.split_once(": ").map(|(name, value)| (name.to_owned(), value.to_owned())).unwrap());
        let asked = Asked {
            is_secure: scheme == "https",
            host: host.to_owned(),
            port,
            target: format!("/{path}"),
            from: from.parse().unwrap(),
            method: method.to_owned(),
            headers: headers.collect(),
        };
        of(live, &place, &asked).unwrap()
    }

    fn tried(name: &str, site: &str, from: &str, request: &str) -> Outcome {
        let text = format!("example.org {{\nlisten 127.0.0.1:8080\n{site}\n}}\n");
        tried_in(&folder(name), "jetgate.conf", &text, from, request)
    }

    /// The status, the kind of the reason and the line that decides.
    fn reason(outcome: &Outcome) -> (Option<u16>, Option<(&str, &str, &str)>) {
        let why = outcome.because.as_ref();
        (outcome.status, why.map(|why| (why.kind.word(), why.line.as_ref().map_or("", |(_, line)| line.trim()), &*why.detail)))
    }

    #[test]
    fn workers_schedule_file_cleanup_even_without_a_log() {
        use crate::runtime::tests::{in_both, task_count};

        fn visit() -> usize {
            let folder = folder("idle-files");
            fs::write(folder.join("index.html"), "Welcome").unwrap();
            let text = format!("log off\nrules off\nhttp://example.org {{\nfiles {}/\n}}\n", folder.display());
            let before = task_count();
            let answer = tried_in(&folder, "jetgate.conf", &text, "192.0.2.1", "GET http://example.org/index.html");
            assert_eq!(answer.result, "200, a file");
            task_count() - before
        }

        runtime::stand_in().unwrap();
        assert_eq!(visit(), 0);
        assert_eq!(in_both(|| async { visit() }), [1, 1]);
    }

    #[test]
    fn an_address_is_refused_or_let_in() {
        let site = "app http://127.0.0.1:3000\nlimit 10/s per client burst 5\n/admin/* {\nallow 192.0.2.7\ndeny all\n}";
        let refused = tried("address", site, "203.0.113.9", "GET http://example.org:8080/admin/x");
        assert_eq!(reason(&refused), (Some(403), Some(("access", "deny all", "This address may not come in here."))));
        assert_eq!(refused.because.unwrap().line.unwrap().0, "jetgate.conf:7");
        assert_eq!(refused.site, Some(Placed { what: "example.org".into(), place: "jetgate.conf:1".into() }));
        assert_eq!(refused.block.unwrap().place, "jetgate.conf:5");
        // It was refused before anything counted it.
        assert_eq!(refused.limits, []);
        let allowed = tried("address", site, "192.0.2.7", "GET http://example.org:8080/admin/x");
        assert_eq!(reason(&allowed), (None, None));
        assert_eq!(allowed.result, "goes to app 127.0.0.1:3000");
        assert_eq!(allowed.limits, [Placed { what: "limit 10/s per client burst 5".into(), place: "jetgate.conf:4".into() }]);
    }

    #[test]
    fn a_method_is_refused() {
        let site = "respond 200 open\n/get/* {\nexcept GET { deny all }\n}";
        let refused = tried("method", site, "192.0.2.1", "POST http://example.org:8080/get/x");
        assert_eq!(reason(&refused), (Some(403), Some(("access", "deny all", "This address may not send POST here."))));
        assert_eq!(tried("method", site, "192.0.2.1", "GET http://example.org:8080/get/x").status, Some(200));
    }

    #[test]
    fn a_condition_looks_at_a_header() {
        let site = "if {header.user-agent} ~* bot {\nrespond 410 gone\n}\nrespond 200 open";
        let bot = tried("header", site, "192.0.2.1", "GET http://example.org:8080/\nUser-Agent: A Bot");
        assert_eq!(bot.status, Some(410));
        assert_eq!(tried("header", site, "192.0.2.1", "GET http://example.org:8080/").status, Some(200));
    }

    #[test]
    fn each_line_of_a_header_counts_by_itself() {
        let folder = folder("header-lines");
        let ask = |name: &str, text: &str, lines: &[&str]| {
            let lines: String = lines.iter().map(|line| format!("\nX-Role: {line}")).collect();
            tried_in(&folder, name, text, "192.0.2.1", &format!("GET http://example.org:8080/{lines}"))
        };
        type Lines = &'static [&'static str];
        let cases: [(&str, &[Lines], &[Lines]); 12] = [
            ("header X-Role guest", &[&["guest"], &["admin", "guest"]], &[&[], &[""], &["a, guest"], &["guest, a"]]),
            ("header X-Role gu*", &[&["a", "guest"]], &[&[], &["a, guest"]]),
            (
                "header X-Role https://{host}",
                &[&["https://example.org"], &["a", "https://example.org"]],
                &[&[], &["a"], &["a, https://example.org"]],
            ),
            ("header X-Role \"\"", &[&[""], &["a", ""]], &[&[], &["a"], &["a", "b"]]),
            ("header X-Role *", &[&[""], &["0"], &["a", "b"]], &[&[]]),
            ("header !X-Role", &[&[]], &[&[""], &["a"]]),
            ("header_regexp X-Role ^[^,]+$", &[&["a"], &["a, b", "c"]], &[&[], &[""], &["a, b"]]),
            ("header_regexp X-Role ^a[^c]b$", &[&["a b"]], &[&["a", "b"]]),
            ("header_regexp X-Role ^a(?s:.)*\\sb$", &[&["a b"]], &[&["a", "b"], &["a", "c b"]]),
            ("header_regexp X-Role ^a[\\s,]\\Wb$", &[&["a, b"]], &[&["a", ",b"], &["a,", "b"]]),
            ("header_regexp X-Role ^$", &[&[""], &["a", ""]], &[&[], &["a"]]),
            ("header_regexp X-Role .*", &[&[""], &["a"]], &[&[]]),
        ];
        for (matcher, fits, others) in cases {
            let text = format!(":8080 {{\n\t@a {matcher}\n\trespond @a 403\n\trespond 200\n}}\n");
            for (all, status) in [(fits, 403), (others, 200)] {
                for lines in all {
                    assert_eq!(ask("Caddyfile", &text, lines).status, Some(status), "{matcher}: {lines:?}");
                }
            }
        }
        let text = ":8080 {\n\t@a header_regexp r X-Role ([^,\\s]+)$\n\tredir @a /{re.r.1}\n\trespond 200\n}\n";
        for (lines, part) in [(["a, b", "c"], "/b"), (["a,", "c"], "/c")] {
            let result = ask("Caddyfile", text, &lines).result;
            assert!(result.ends_with(part), "{result}");
        }
        let text = "defaults\n\tmode http\nfrontend web\n\tbind :8080\n\thttp-request deny if { hdr(x-role) -m found }\n\t\
                    default_backend shop\nbackend shop\n\tserver a 127.0.0.1:3000\n";
        let statuses = [&[] as Lines, &[""], &["0"], &["a", "b"]].map(|lines| ask("haproxy.cfg", text, lines).status);
        assert_eq!(statuses, [None, Some(403), Some(403), Some(403)]);
    }

    #[test]
    fn a_site_with_tls_sends_there() {
        let folder = folder("tls");
        let line = "req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=example.org \
                    -addext subjectAltName=DNS:example.org -keyout key -out chain";
        let made = Command::new("openssl").current_dir(&folder).args(line.split_whitespace()).output().unwrap();
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        let text = "example.org {\ncertificate chain key\nrespond 200 open\n}\n";
        let plain = tried_in(&folder, "jetgate.conf", text, "192.0.2.1", "GET http://example.org/a?b=c");
        assert!(matches!(plain.status, Some(301 | 308)), "{}", plain.result);
        assert!(plain.result.ends_with(", sent on to https://example.org/a?b=c"), "{}", plain.result);
        assert_eq!(tried_in(&folder, "jetgate.conf", text, "192.0.2.1", "GET https://example.org/a").status, Some(200));
    }

    #[test]
    fn a_rewrite_leads_to_another_block() {
        let site = "rewrite ^/old/(.*)$ /new/{1} go-on\nrespond 200 open\n/new/* {\ndeny all\n}";
        let refused = tried("rewrite", site, "192.0.2.1", "GET http://example.org:8080/old/x");
        assert_eq!((refused.status, refused.block.unwrap().place), (Some(403), "jetgate.conf:5".to_owned()));
    }

    #[test]
    fn a_server_in_front_names_the_visitor() {
        let site = "trust 10.0.0.0/8 from X-Forwarded-For\nrespond 200 open\n/shut/* {\ndeny 203.0.113.9\n}";
        let request = "GET http://example.org:8080/shut/x\nX-Forwarded-For: 203.0.113.9";
        let believed = tried("front", site, "10.0.0.1", request);
        assert_eq!((believed.status, believed.client), (Some(403), "203.0.113.9".parse().unwrap()));
        let other = tried("front", site, "192.0.2.1", request);
        assert_eq!((other.status, other.client), (Some(200), "192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn the_firewall_names_its_rule() {
        let refused = tried("firewall", "rules rules.conf\nrespond 200 open", "192.0.2.1", "GET http://example.org:8080/?q=attack");
        assert_eq!(refused.status, Some(403));
        let rules: Vec<_> = refused.because.unwrap().rules.into_iter().map(|found| (found.rule, found.message)).collect();
        assert_eq!(rules, [(17, "A bad word".to_owned())]);
    }

    #[test]
    fn a_password_is_missing_or_right() {
        let site = "respond 200 open\n/staff/* {\nlogin ./users \"Staff\"\n}";
        let asked = "GET http://example.org:8080/staff/x";
        assert_eq!(tried("login", site, "192.0.2.1", asked).status, Some(401));
        // bob:hidden-word and bob:wrong
        let with = |password: &str| tried("login", site, "192.0.2.1", &format!("{asked}\nAuthorization: Basic {password}"));
        assert_eq!(with("Ym9iOmhpZGRlbi13b3Jk").status, Some(200));
        let wrong = with("Ym9iOndyb25n");
        let detail = "The password for the name \"bob\" is wrong.";
        assert_eq!(reason(&wrong), (Some(401), Some(("login", "login ./users \"Staff\"", detail))));
    }

    #[test]
    fn a_file_of_nginx_says_it_too() {
        let text = "events {}\nhttp {\nserver {\nlisten 8080;\nserver_name example.org;\nlocation /admin {\nallow 192.0.2.7;\ndeny all;\n\
                    proxy_pass http://127.0.0.1:3000;\n}\n}\n}\n";
        let ask = |from: &str| tried_in(&folder("nginx"), "nginx.conf", text, from, "GET http://example.org:8080/admin");
        let refused = ask("203.0.113.9");
        assert_eq!(refused.status, Some(403));
        let (place, line) = refused.because.unwrap().line.unwrap();
        assert!(place.ends_with("nginx.conf:8"), "{place}");
        assert_eq!(line.trim(), "deny all;");
        assert_eq!(ask("192.0.2.7").result, "goes to app 127.0.0.1:3000");
    }

    #[test]
    fn a_header_cannot_bring_another_one() {
        let asked = |value: &str| Asked {
            is_secure: false,
            host: "example.org".to_owned(),
            port: 80,
            target: "/".to_owned(),
            from: "192.0.2.1".parse().unwrap(),
            method: "GET".to_owned(),
            headers: vec![("X-A".to_owned(), value.to_owned())],
        };
        assert!(head(&asked("b")).is_ok());
        assert!(["b\r\nX-B: c", "b\nX-B: c", "b\r"].iter().all(|value| head(&asked(value)).is_err()));
    }
}
