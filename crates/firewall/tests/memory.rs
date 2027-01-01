//! Collections that stay from one request to the next.
use firewall::{
    engine::{Firewall, Inspection, Purpose, Request, Verdict, Worker},
    memory::Memory,
    program::load_text,
};
use std::{net::SocketAddr, path::Path, sync::Arc, thread};

const ONE: &str = "192.0.2.1";
const TWO: &str = "192.0.2.2";
const OPEN: &str = "SecAction \"id:1,phase:1,nolog,pass,initcol:ip=%{REMOTE_ADDR}\"\n";

struct Site {
    firewall: Firewall,
    worker: Worker,
    inspection: Inspection,
}

impl Site {
    fn new(rules: &str, memory: Option<&Arc<Memory>>) -> Self {
        let program = load_text(&format!("SecRuleEngine On\n{rules}"), Path::new("test.conf")).unwrap();
        let firewall = Firewall::new(program);
        let firewall = if let Some(m) = memory { firewall.with_memory(m.clone()) } else { firewall };
        Self { worker: firewall.worker(), firewall, inspection: Inspection::default() }
    }

    /// The status that the rules give a request, 200 if they let it pass.
    fn ask(&mut self, address: &str, target: &str) -> u16 {
        ask(&self.firewall, &mut self.worker, &mut self.inspection, address, target, false)
    }

    /// The same for a request that another firewall has seen.
    fn ask_again(&mut self, address: &str, target: &str) -> u16 {
        ask(&self.firewall, &mut self.worker, &mut self.inspection, address, target, true)
    }
}

/// The target may have a method in front, as in `POST /login`.
fn ask(f: &Firewall, w: &mut Worker, t: &mut Inspection, address: &str, target: &str, is_counted: bool) -> u16 {
    let (method, target) = target.split_once(' ').unwrap_or(("GET", target));
    let request = Request {
        method: method.as_bytes(),
        target: target.as_bytes(),
        protocol: b"HTTP/1.1",
        headers: &[(b"host", b"example.test")],
        client: SocketAddr::new(address.parse().unwrap(), 40000),
        server: "192.0.2.100:443".parse().unwrap(),
        watch: false,
        purpose: Purpose::Page,
        is_counted,
    };
    match f.request_head(w, t, &request) {
        Verdict::Pass => 200,
        Verdict::Deny(status) => status,
        other => panic!("{other:?}"),
    }
}

/// A rule for one path, with these actions.
fn on(path: &str, id: u32, actions: &str) -> String {
    format!("SecRule REQUEST_URI \"@streq {path}\" \"id:{id},phase:1,nolog,pass,{actions}\"\n")
}

/// A rule that answers with a status when a variable is as expected.
fn when(id: u32, target: &str, test: &str, status: u16) -> String {
    format!("SecRule {target} \"{test}\" \"id:{id},phase:1,nolog,deny,status:{status}\"\n")
}

#[test]
fn counts_from_request_to_request() {
    let rules = OPEN.to_owned() + &on("/login", 2, "setvar:ip.tries=+1") + &when(3, "IP:tries", "@gt 5", 429);
    let memory = Arc::new(Memory::new(1 << 20));
    let mut site = Site::new(&rules, Some(&memory));
    assert!(site.firewall.program.remembers());
    let answers: Vec<u16> = (0..7).map(|_| site.ask(ONE, "/login")).collect();
    assert_eq!(answers, [200, 200, 200, 200, 200, 429, 429]);
    assert_eq!((site.ask(ONE, "/"), site.ask(TWO, "/login"), site.ask(TWO, "/")), (429, 200, 200));
    // Rules that are read again know the visitors of the old ones.
    let mut again = Site::new(&rules, Some(&memory));
    assert_eq!((again.ask(ONE, "/"), again.ask(TWO, "/")), (429, 200));
    // Only visitors that a rule wrote something about take room.
    again.ask("192.0.2.3", "/");
    assert_eq!(memory.len(), 2);
    // Without a memory, the collection ends with the request.
    let mut alone = Site::new(&rules, None);
    assert!((0..9).all(|_| alone.ask(ONE, "/login") == 200));
}

#[test]
fn variables_expire() {
    let count = on("/login", 2, "setvar:ip.tries=+1,setvar:ip.all=+1,expirevar:ip.tries=60");
    let rules = OPEN.to_owned() + &count + &on("/now", 5, "expirevar:ip.all=0") + &when(3, "IP:tries", "@ge 2", 429);
    let rules = rules + &when(4, "&IP:all", "@eq 1", 409);
    let memory = Arc::new(Memory::new(1 << 20));
    let mut site = Site::new(&rules, Some(&memory));
    assert_eq!([site.ask(ONE, "/login"), site.ask(ONE, "/login")], [409, 429]);
    memory.advance(50);
    assert_eq!(site.ask(ONE, "/"), 429);
    // The time starts again with every try.
    assert_eq!(site.ask(ONE, "/login"), 429);
    memory.advance(50);
    assert_eq!(site.ask(ONE, "/"), 429);
    memory.advance(11);
    assert_eq!(site.ask(ONE, "/"), 409);
    // The count starts again too.
    assert_eq!([site.ask(ONE, "/login"), site.ask(ONE, "/login")], [409, 429]);
    memory.advance(61);
    assert_eq!([site.ask(ONE, "/now"), site.ask(ONE, "/")], [200, 200]);
}

#[test]
fn collections_expire_after_the_last_change() {
    let rules = "SecCollectionTimeout 100\n".to_owned() + OPEN + &on("/count", 2, "setvar:ip.n=+1");
    let rules = rules + &on("/long", 3, "setvar:ip.long=1,expirevar:ip.long=500") + &when(4, "IP:n", "@ge 1", 409);
    let rules = rules + &when(5, "IP:long", "@eq 1", 410);
    let memory = Arc::new(Memory::new(1 << 20));
    let mut site = Site::new(&rules, Some(&memory));
    for _ in 0..3 {
        assert_eq!(site.ask(ONE, "/count"), 409);
        memory.advance(60);
    }
    // To read is no change.
    assert_eq!(site.ask(ONE, "/"), 409);
    memory.advance(45);
    assert_eq!(site.ask(ONE, "/"), 200);
    // A variable with a longer time of its own keeps it. The others do not.
    site.ask(ONE, "/count");
    assert_eq!(site.ask(ONE, "/long"), 409);
    memory.advance(150);
    assert_eq!(site.ask(ONE, "/"), 410);
    memory.advance(400);
    assert_eq!(site.ask(ONE, "/"), 200);
}

#[test]
fn numbers_fade() {
    let rules = OPEN.to_owned() + &on("/add", 2, "setvar:ip.score=10") + &on("/fade", 3, "deprecatevar:ip.score=2/60");
    let rules = rules + &(0..=10).map(|n| when(10 + n, "IP:score", &format!("@eq {n}"), 400 + n as u16)).collect::<String>();
    let memory = Arc::new(Memory::new(1 << 20));
    let mut site = Site::new(&rules, Some(&memory));
    assert_eq!([site.ask(ONE, "/add"), site.ask(ONE, "/fade")], [410, 410]);
    memory.advance(190);
    assert_eq!([site.ask(ONE, "/fade"), site.ask(ONE, "/fade")], [404, 404]);
    // The ten seconds that were left count for the next period.
    memory.advance(51);
    assert_eq!([site.ask(ONE, "/fade"), site.ask(ONE, "/")], [402, 402]);
    memory.advance(1000);
    assert_eq!([site.ask(ONE, "/fade"), site.ask(ONE, "/fade")], [400, 400]);
}

#[test]
fn rules_read_everything_about_a_collection() {
    let rules = "SecAction \"id:1,phase:1,nolog,pass,setvar:ip.early=1,initcol:ip=%{REMOTE_ADDR}\"\n".to_owned()
        + &when(2, "IP:early", "@eq 1", 500)
        + &on("/set", 3, "setvar:ip.name=Ann,setvar:ip.%{REQUEST_METHOD}_1=x,setvar:ip.n=5,setvar:ip.n=-2")
        + &on("/unset", 4, "setvar:!ip.name")
        + "SecRule REQUEST_URI \"@streq /is\" \"id:5,phase:1,nolog,deny,status:201,chain\"\nSecRule IP:IS_NEW \"@eq 1\"\n"
        + "SecRule REQUEST_URI \"@streq /is\" \"id:6,phase:1,nolog,deny,status:202,chain\"\nSecRule IP:name \"@streq Ann\" \"chain\"\n"
        + "SecRule IP:/^get_/ \"@streq x\" \"chain\"\nSecRule IP:n \"@eq 3\" \"chain\"\nSecRule IP:UPDATE_COUNTER \"@eq 1\" \"chain\"\n"
        + "SecRule IP:KEY \"@streq 192.0.2.1\" \"chain\"\nSecRule IP:TIMEOUT \"@eq 3600\" \"chain\"\nSecRule IP:CREATE_TIME \"@gt 1700000000\"\n"
        + "SecRule REQUEST_URI \"@streq /is\" \"id:7,phase:1,nolog,deny,status:203,chain\"\nSecRule &IP:name \"@eq 0\" \"chain\"\n"
        + "SecRule IP:n \"@eq 3\" \"chain\"\nSecRule IP:UPDATE_COUNTER \"@eq 2\"\n";
    let mut site = Site::new(&rules, Some(&Arc::new(Memory::new(1 << 20))));
    assert_eq!([site.ask(ONE, "/is"), site.ask(ONE, "/set"), site.ask(ONE, "/is")], [201, 200, 202]);
    assert_eq!([site.ask(TWO, "/is"), site.ask(ONE, "/unset"), site.ask(ONE, "/is")], [201, 200, 203]);
}

/// Work that is done beforehand or skipped must not lose what the next request needs.
#[test]
fn shortcuts_do_not_forget() {
    let rules = OPEN.to_owned()
        + &when(2, "IP:seen", "@eq 1", 403)
        + "SecRule IP:trusted \"@eq 1\" \"id:3,phase:1,nolog,pass,skipAfter:END\"\n"
        + &when(4, "ARGS", "@contains evil", 406)
        + "SecMarker END\n"
        + "SecRule ARGS:last \"@rx ^.*$\" \"id:5,phase:1,nolog,deny,status:407,capture,setvar:'ip.last=%{tx.0}',chain\"\nSecRule IP:last \"@streq no\"\n"
        + &on("/last", 6, "setvar:tx.a=1,chain").replace("\"\n", "\"\nSecRule IP:last \"@streq yes\" \"setvar:tx.b=1\"\n")
        + &when(7, "TX:b", "@eq 1", 408)
        + &on("/trust", 8, "setvar:ip.trusted=1")
        + "SecRule REQUEST_URI \"!@streq /see\" \"id:9,phase:1,nolog,pass,skipAfter:SEEN\"\nSecAction \"id:10,phase:1,nolog,pass,setvar:ip.seen=1\"\nSecMarker SEEN\n";
    for use_filter in [true, false] {
        let mut site = Site::new(&rules, Some(&Arc::new(Memory::new(1 << 20))));
        site.inspection.use_filter = use_filter;
        assert_eq!([site.ask(ONE, "/?a=evil"), site.ask(ONE, "/trust"), site.ask(ONE, "/?a=evil")], [406, 200, 200]);
        assert_eq!([site.ask(TWO, "/?a=evil"), site.ask(TWO, "/last"), site.ask(TWO, "/?last=yes")], [406, 200, 200]);
        assert_eq!([site.ask(TWO, "/last"), site.ask(TWO, "/?last=no"), site.ask(TWO, "/last")], [408, 407, 200]);
        assert_eq!([site.ask(TWO, "/see"), site.ask(TWO, "/"), site.ask(ONE, "/")], [200, 403, 200]);
    }
    let always = OPEN.to_owned() + &when(2, "IP:seen", "@eq 1", 403) + "SecAction \"id:3,phase:1,nolog,pass,setvar:ip.seen=1\"\n";
    let mut site = Site::new(&always, Some(&Arc::new(Memory::new(1 << 20))));
    assert_eq!([site.ask(ONE, "/"), site.ask(ONE, "/"), site.ask(TWO, "/")], [200, 403, 200]);
}

#[test]
fn sessions_users_and_resources_have_keys_of_their_own() {
    let rules = "SecAction \"id:1,phase:1,nolog,pass,setsid:%{ARGS.s},setuid:%{ARGS.u},setrsc:%{REQUEST_FILENAME},initcol:global=all\"\n"
        .to_owned()
        + "SecAction \"id:2,phase:1,nolog,pass,setvar:session.n=+1,setvar:user.n=+1,setvar:resource.n=+1,setvar:global.n=+1\"\n"
        + &when(3, "SESSION:n", "@eq 2", 402)
        + &when(4, "USER:n", "@eq 3", 403)
        + &when(5, "RESOURCE:n", "@eq 4", 404)
        + &when(6, "GLOBAL:n", "@eq 9", 409);
    let mut site = Site::new(&rules, Some(&Arc::new(Memory::new(1 << 20))));
    let asked = ["/a?s=1&u=1", "/a?s=1&u=1", "/a?s=2&u=1", "/a?s=1&u=2", "/b", "/b", "/b", "/c", "/d"];
    // Visitors without a session or a name share none.
    assert_eq!(asked.map(|target| site.ask(ONE, target)), [200, 402, 403, 404, 200, 200, 200, 200, 409]);
}

/// A visitor chooses the numbers of sessions. Many of them must not make the server forget whom it has shut out.
#[test]
fn a_flood_of_sessions_does_not_push_out_addresses() {
    let rules = OPEN.to_owned()
        + "SecAction \"id:2,phase:1,nolog,pass,setsid:%{ARGS.s},setvar:session.n=+1\"\n"
        + &on("/login", 3, "setvar:ip.tries=+1")
        + &when(4, "IP:tries", "@ge 2", 429);
    let memory = Arc::new(Memory::new(1 << 20));
    let mut site = Site::new(&rules, Some(&memory));
    assert_eq!([site.ask(ONE, "/login"), site.ask(ONE, "/login")], [200, 429]);
    for number in 0..20_000 {
        site.ask(TWO, &format!("/?s={number}"));
    }
    assert!(memory.len() < 10_000, "the flood has filled the memory");
    assert_eq!(site.ask(ONE, "/"), 429);
}

#[test]
fn threads_that_count_at_once_lose_nothing() {
    let rules = OPEN.to_owned()
        + "SecAction \"id:2,phase:1,nolog,pass,initcol:global=all\"\n"
        + &on("/count", 3, "setvar:ip.n=+1,setvar:global.n=+2")
        + &when(4, "IP:n", "@eq 8000", 408)
        + &when(5, "GLOBAL:n", "@eq 16000", 416);
    let site = Site::new(&rules, Some(&Arc::new(Memory::new(1 << 20))));
    let f = &site.firewall;
    let last = |_| {
        let (mut w, mut t) = (f.worker(), Inspection::default());
        (0..500).filter(|_| ask(f, &mut w, &mut t, ONE, "/count", false) != 200).count()
    };
    let reached: usize = thread::scope(|s| {
        let threads: Vec<_> = (0..16).map(|n| s.spawn(move || last(n))).collect();
        threads.into_iter().map(|t| t.join().unwrap()).sum()
    });
    // One request alone sees the last number.
    assert_eq!(reached, 1);
    let (mut w, mut t) = (f.worker(), Inspection::default());
    assert_eq!([ONE, TWO].map(|address| ask(f, &mut w, &mut t, address, "/", false)), [408, 416]);
}

#[test]
fn visitors_cannot_fill_the_memory() {
    let rules = "SecAction \"id:1,phase:1,nolog,pass,initcol:resource=%{ARGS.key}\"\n".to_owned()
        + &when(2, "RESOURCE:/^n/", "@streq known", 409)
        + "SecRule ARGS:name \"@rx .\" \"id:3,phase:1,nolog,pass,setvar:'resource.%{ARGS.name}=%{ARGS.value}'\"\n"
        + "SecRule REQUEST_FILENAME \"@streq /many\" \"id:4,phase:1,nolog,deny,status:410,chain\"\nSecRule &RESOURCE \"@eq 64\"\n";
    const ROOM: usize = 256 << 10;
    let memory = Arc::new(Memory::new(ROOM));
    let mut site = Site::new(&rules, Some(&memory));
    for n in 0..5000 {
        assert_eq!(site.ask(ONE, &format!("/?key={n}&name=n&value=known")), 200);
        assert!(memory.size() <= ROOM);
    }
    let many = memory.len();
    assert!(memory.size() > ROOM / 2 && (200..600).contains(&many), "{many} collections take {} bytes", memory.size());
    assert_eq!(site.ask(ONE, "/?key=4999"), 409);
    // Long keys with the same start stay apart, long names and values are no danger.
    let key = "k".repeat(5000);
    assert_eq!(site.ask(ONE, &format!("/?key={key}1&name=n&value=known")), 200);
    assert_eq!([site.ask(ONE, &format!("/?key={key}2")), site.ask(ONE, &format!("/?key={key}1"))], [200, 409]);
    site.ask(ONE, &format!("/?key=long&name={}&value=known", "n".repeat(300)));
    site.ask(ONE, &format!("/?key=long&name=v&value={}", "v".repeat(9000)));
    assert_eq!(site.ask(ONE, "/?key=long"), 200);
    for n in 0..200 {
        site.ask(ONE, &format!("/?key=many&name=v{n}&value=1"));
    }
    assert_eq!(site.ask(ONE, "/many?key=many"), 410);
    // Whoever sends long texts takes the room of others, but not more.
    let long = "v".repeat(4000);
    for n in 0..5000 {
        site.ask(ONE, &format!("/?key=long{}&name=n{}&value={long}", n % 100, n % 7));
        assert!(memory.size() <= ROOM + 64 * (7 * 4200 + 2000), "{}", memory.size());
    }
}

/// A visitor with IPv6 has a whole network of addresses, and each of them would start from zero.
#[test]
fn a_network_counts_as_one_visitor() {
    let rules = OPEN.to_owned()
        + &when(2, "REMOTE_ADDR", "@streq 2001:db8:1:2::9", 410)
        + &on("/", 3, "setvar:ip.n=+1")
        + &when(4, "IP:n", "@eq 3", 403);
    let mut site = Site::new(&rules, Some(&Arc::new(Memory::new(1 << 20))));
    for (addresses, last) in [
        (["2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:2:ffff::3"], 403),
        (["2001:db8:1:3::1", "2001:db8:1:4::1", "2001:db8:1:5::1"], 200),
        // In a private network each address is a machine of its own.
        (["fd00::1", "fd00::2", "fd00::3"], 200),
        // IPv4 inside IPv6 is IPv4.
        ([ONE, "::ffff:192.0.2.1", ONE], 403),
        (["::ffff:192.0.2.3", "::ffff:192.0.2.4", "::ffff:192.0.2.5"], 200),
    ] {
        assert_eq!(addresses.map(|address| site.ask(address, "/")), [200, 200, last], "{addresses:?}");
    }
    assert_eq!(site.ask("2001:db8:1:2::9", "/"), 410, "rules see the address itself");
}

/// The site with the flood makes room, although the other one has what expires first.
#[test]
fn a_flood_at_one_site_spares_the_others() {
    const ROOM: usize = 1 << 20;
    let rules = "SecAction \"id:1,phase:1,nolog,pass,initcol:resource=%{ARGS.key}\"\n".to_owned()
        + &when(2, "RESOURCE:n", "@eq 1", 409)
        + "SecAction \"id:3,phase:1,nolog,pass,setvar:resource.n=1\"\n";
    let memory = Arc::new(Memory::new(ROOM));
    let [mut shop, mut blog] = ["shop", "blog"].map(|own| Site::new(&format!("SecWebAppId {own}\n{rules}"), Some(&memory)));
    let ask = |site: &mut Site, key: usize| site.ask(ONE, &format!("/?key={key}"));
    assert!((0..64).all(|key| ask(&mut shop, key) == 200));
    memory.advance(10);
    for key in 0..5000 {
        assert_eq!(ask(&mut blog, key), 200);
        assert!(memory.size() <= ROOM);
    }
    assert!(memory.size() > ROOM / 2 && memory.len() < 4000, "{} collections take {} bytes", memory.len(), memory.size());
    assert_eq!((0..64).filter(|key| ask(&mut shop, *key) == 409).count(), 64, "the shop still knows all of its own");
    assert_eq!(ask(&mut blog, 4999), 409);
}

/// Two firewalls see the same request while new rules are on trial.
#[test]
fn a_second_judgement_does_not_count_again() {
    let rules = OPEN.to_owned()
        + &on("/", 2, "setvar:ip.n=+1,setvar:ip.last=%{ARGS.last}")
        + &on("/gone", 5, "expirevar:ip.n=0")
        + &when(3, "IP:n", "@gt 2", 403)
        + &when(4, "IP:last", "@streq x", 409);
    let memory = Arc::new(Memory::new(1 << 20));
    let (mut one, mut other) = (Site::new(&rules, Some(&memory)), Site::new(&rules, Some(&memory)));
    for wanted in [200, 200, 403] {
        assert_eq!(one.ask(ONE, "/"), wanted);
        assert_eq!([other.ask_again(ONE, "/"), other.ask_again(ONE, "/")], [wanted; 2]);
    }
    // What it sets or takes away holds for itself.
    assert_eq!([other.ask_again(ONE, "/gone"), one.ask(ONE, "/?a")], [200, 403]);
}

/// The same address is somebody else for another application.
#[test]
fn applications_have_collections_of_their_own() {
    let rules = OPEN.to_owned() + &on("/", 2, "setvar:ip.n=+1") + &when(3, "IP:n", "@eq 3", 403);
    let memory = Arc::new(Memory::new(1 << 20));
    let mut sites = ["", "SecWebAppId shop\n", "SecWebAppId blog\n"].map(|own| Site::new(&format!("{own}{rules}"), Some(&memory)));
    for wanted in [200, 200, 403] {
        assert_eq!(sites.each_mut().map(|site| site.ask(ONE, "/")), [wanted; 3]);
    }
    // The same rules once more, as after a change of the configuration.
    assert_eq!(Site::new(&rules, Some(&memory)).ask(ONE, "/"), 200, "it is the fourth");
}

#[test]
fn keys_have_names_of_their_own() {
    let rules = "SecAction \"id:1,phase:1,nolog,pass,setsid:%{ARGS.id},setuid:u%{SESSIONID}\"\n".to_owned()
        + &when(2, "SESSIONID", "@streq one", 401)
        + &when(3, "USERID", "@streq utwo", 402)
        + "SecRule &SESSIONID \"@eq 0\" \"id:4,phase:1,nolog,deny,status:403\"\n";
    let mut site = Site::new(&rules, Some(&Arc::new(Memory::new(1 << 20))));
    assert_eq!(["one", "two", "three", ""].map(|id| site.ask(ONE, &format!("/?id={id}"))), [401, 402, 200, 403]);
}

#[test]
fn mistakes_have_an_explanation() {
    let mistakes = [
        ("initcol:ip", "needs a key, as in ip="),
        ("initcol:tx=1", "opens the collections ip, global, session, user and resource"),
        ("expirevar:ip.a", "needs a number of seconds, as in ip.tries=60"),
        ("expirevar:a=60", "needs a collection"),
        ("deprecatevar:ip.a=1/0", "needs an amount and seconds, as in ip.tries=1/60"),
    ];
    for (action, text) in mistakes {
        let errors = load_text(&format!("SecAction \"id:1,phase:1,pass,{action}\""), Path::new("test.conf")).err();
        let errors = format!("{:?}", errors.unwrap_or_default());
        assert!(errors.contains(text), "{action}: {errors}");
    }
    let errors = format!("{:?}", load_text("SecCollectionTimeout soon", Path::new("test.conf")).err().unwrap_or_default());
    assert!(errors.contains("needs a number of seconds, such as 3600"), "{errors}");
}

#[test]
fn an_empty_key_reaches_no_other() {
    let rules = "SecAction \"id:1,phase:1,nolog,pass,initcol:ip=%{REMOTE_ADDR},setvar:ip.n=+1,initcol:ip=%{ARGS.key}\"\n".to_owned()
        + &when(2, "IP:n", "@ge 1", 409)
        + "SecAction \"id:3,phase:1,nolog,pass,setvar:ip.n=+5\"\n";
    let memory = Arc::new(Memory::new(1 << 20));
    let mut site = Site::new(&rules, Some(&memory));
    assert_eq!(["/", "/", "/?key=a", "/?key=a"].map(|target| site.ask(ONE, target)), [200, 200, 200, 409]);
    let mut other = Site::new(&(OPEN.to_owned() + &when(2, "IP:n", "@eq 4", 410)), Some(&memory));
    assert_eq!(other.ask(ONE, "/"), 410);
}

/// The documentation shows how to refuse whoever tries too many passwords.
#[test]
fn the_example_of_the_documentation_works() {
    let text = include_str!("../../../docs/firewall.md");
    let example = text.split("```modsecurity\n").find(|part| part.contains("initcol")).unwrap().split("```").next().unwrap();
    let memory = Arc::new(Memory::new(1 << 20));
    let mut site = Site::new(example, Some(&memory));
    assert_eq!([200, 200, 200, 200, 200, 429].map(|_| site.ask(ONE, "POST /login")), [200, 200, 200, 200, 200, 429]);
    memory.advance(500);
    assert_eq!(
        [(ONE, "/"), (TWO, "POST /login"), (ONE, "POST /login")].map(|(address, target)| site.ask(address, target)),
        [429, 200, 429]
    );
    memory.advance(601);
    assert_eq!(site.ask(ONE, "POST /login"), 200);
    let network = [1, 2, 3, 4, 5, 6].map(|n| site.ask(&format!("2001:db8::{n}"), "POST /login"));
    assert_eq!(network, [200, 200, 200, 200, 200, 429], "an IPv6 network is one visitor");
}

#[test]
fn collections_go_along_to_another_process() {
    let rules = [
        on("/a", 1, "initcol:ip=%{REMOTE_ADDR},setvar:ip.count=+1,setvar:ip.text=some words,expirevar:ip.text=50"),
        on("/b", 2, "initcol:global=all,setvar:global.count=-3"),
        when(3, "IP:COUNT", "@gt 2", 429),
    ];
    let rules = format!("SecWebAppId shop\nSecCollectionTimeout 100\n{}", rules.concat());
    let (before, after) = (Arc::new(Memory::new(1 << 20)), Arc::new(Memory::new(1 << 20)));
    let (mut one, mut other) = (Site::new(&rules, Some(&before)), Site::new(&rules, Some(&after)));
    for _ in 0..2 {
        one.ask("192.0.2.1", "/a");
    }
    one.ask("192.0.2.2", "/b");
    // This one has been here already, and what the new process knows about it counts.
    one.ask("192.0.2.3", "/a");
    for _ in 0..2 {
        other.ask("192.0.2.3", "/a");
    }
    before.all().for_each(|collection| after.take(collection));
    let sorted = |memory: &Memory| {
        let mut all: Vec<_> = memory.all().filter(|one| *one.key != *b"192.0.2.3").collect();
        all.sort_by(|a, b| a.key.cmp(&b.key));
        all
    };
    assert_eq!(sorted(&before), sorted(&after));
    assert_eq!((sorted(&after).len(), after.len()), (2, 3));
    assert!(before.size() == after.size() && *sorted(&after)[0].application == *"shop");
    assert_eq!([other.ask("192.0.2.1", "/a"), other.ask("192.0.2.1", "/a")], [429, 429]);
    assert_eq!(other.ask("192.0.2.3", "/a"), 429);
    // They end when they would have ended there.
    after.advance(60);
    assert!(after.all().all(|one| one.variables.iter().all(|variable| *variable.name != *b"text")));
    after.advance(100);
    assert_eq!(after.all().count(), 0);
}
