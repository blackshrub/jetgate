//! Shortcuts must never change a result. Random rule sets run with and without them on random requests.
//!
//! `SETS` is the number of rule sets, `SEED` the first of them. A failure prints the seed and the smallest rule set it found.
use firewall::{
    engine::{Firewall, Inspection, Purpose, Request, Verdict, Worker},
    program::load_text,
};
use std::{
    fmt::Write,
    path::Path,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    thread,
};

struct Random(u64);

impl Random {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) as usize % n
    }

    /// True once in `n` times.
    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    fn pick<'a>(&mut self, list: &[&'a str]) -> &'a str {
        list[self.below(list.len())]
    }
}

const SLOTS: [&str; 6] = ["a", "b", "c", "d", "e", "1"];
const VALUES: [&str; 9] = ["0", "1", "2", "3", "7", "ab", "b", "x1", ""];

/// Some values are long, because the filter treats those in another way.
const LONG: &str = match std::str::from_utf8(&[b'b'; 300]) {
    Ok(text) => text,
    Err(_) => "",
};

/// A target and an operator. Most rule sets compare their own variables more often than the request.
fn test(r: &mut Random, link: usize) -> String {
    let slot = r.pick(&SLOTS);
    let target = match r.below(12) {
        0..=3 => format!("TX:{slot}"),
        4 | 5 => format!("&TX:{slot}"),
        6 if r.one_in(3) => format!("TX:/^[{slot}c]$/"),
        6 => format!("TX:{slot}|TX:c"),
        7 if link > 0 => r.pick(&["MATCHED_VARS", "MATCHED_VAR", "MATCHED_VARS_NAMES"]).into(),
        7 => format!("TX:{slot}|ARGS:x"),
        8 => "ARGS".into(),
        9 => r.pick(&["ARGS:x|ARGS:y", "&ARGS", "ARGS_NAMES", "&ARGS:x", "RESPONSE_STATUS"]).into(),
        10 => r.pick(&["REQUEST_HEADERS:h", "REQUEST_METHOD", "ARGS|!ARGS:x", "TX|!TX:a"]).into(),
        _ => r.pick(&["ARGS:x", "ARGS:y"]).into(),
    };
    let not = if r.one_in(5) { "!" } else { "" };
    let operator = match r.below(10) {
        0..=3 => format!("@{} {}", r.pick(&["eq", "ge", "gt", "le", "lt"]), r.below(4)),
        4 => format!("@{} %{{tx.{}}}", r.pick(&["eq", "ge", "lt", "streq", "within"]), r.pick(&SLOTS)),
        5 => format!("@streq {}", r.pick(&VALUES)),
        6 => format!("@contains {}", r.pick(&["b", "1", "x1"])),
        7 => r.pick(&["@pm ab x1", "@pm 1 2", "@unconditionalMatch", "@beginsWith a"]).into(),
        _ => r.pick(&["@rx (a)?b", "@rx ^([0-9])$", "@rx x(1)|2", "@rx ab", "@rx ^$"]).into(),
    };
    format!("SecRule {target} \"{not}{operator}\"")
}

fn acts(r: &mut Random, rules: usize, list: &mut Vec<String>) {
    if r.one_in(5) {
        list.push("capture".into());
    }
    if r.one_in(6) {
        list.push(r.pick(&["t:lowercase", "t:none,t:lowercase,t:removeWhitespace", "multiMatch,t:hexDecode", "t:length"]).into());
    }
    for _ in 0..r.below(3) {
        let slot = r.pick(&SLOTS);
        let from = r.pick(&SLOTS);
        list.push(match r.below(12) {
            0..=3 => format!("setvar:tx.{slot}={}", r.below(4)),
            4 => format!("setvar:tx.{slot}=+1"),
            5 => format!("setvar:tx.{slot}=-%{{tx.{from}}}"),
            6 => format!("setvar:!tx.{slot}"),
            7 => format!("setvar:tx.{slot}=%{{tx.{from}}}"),
            8 => {
                format!("setvar:'tx.{slot}={}'", r.pick(&["%{MATCHED_VAR}", "%{ARGS.x}", "v%{tx.1}", "%{rule.id}", "%{MATCHED_VAR_NAME}"]))
            }
            9 => format!("setvar:'tx.%{{ARGS.x}}={}'", r.below(4)),
            10 => format!("setvar:'tx.{slot}=+%{{tx.{from}}}'"),
            _ => format!("setvar:tx.{slot}=ab"),
        });
    }
    if r.one_in(8) {
        let id = 1 + r.below(rules);
        list.push(match r.below(8) {
            0 | 1 => format!("ctl:ruleRemoveById={id}"),
            2 => format!("ctl:ruleRemoveById={id}-{}", id + r.below(5)),
            3 => format!("ctl:ruleRemoveByTag={}", r.pick(&["one", "two"])),
            4 => format!("ctl:ruleRemoveTargetById={id};{}", r.pick(&["TX:a", "ARGS:x", "ARGS"])),
            5 => format!("ctl:ruleRemoveTargetByTag=one;{}", r.pick(&["TX:b", "ARGS:y"])),
            6 => "ctl:ruleEngine=DetectionOnly".into(),
            _ => r.pick(&["ctl:ruleEngine=Off", "ctl:ruleEngine=On"]).into(),
        });
    }
}

/// A rule whose first link keeps a part of a text in a variable, and whose second link looks at that.
fn chain(r: &mut Random, start: &str, rules: usize, is_tidy: bool) -> String {
    let mut text = String::new();
    let mut actions = vec![start.to_string()];
    if r.one_in(4) {
        actions.push("chain".into());
        let _ = writeln!(text, "SecRule TX:{} \"@eq {}\" \"{}\"", r.pick(&SLOTS), r.below(3), actions.join(","));
        actions.clear();
    }
    let target =
        r.pick(&["ARGS", "ARGS", "ARGS_NAMES", "ARGS:x|ARGS:y", "REQUEST_HEADERS|ARGS:z", "ARGS|!ARGS:x", "RESPONSE_STATUS", "TX:a"]);
    let operator = match r.below(8) {
        0 => r.pick(&["!@rx ^$", "@gt 1", "@within %{tx.a} ab 1", "@unconditionalMatch"]),
        _ => r.pick(&["@rx ^.*$", "@rx ^(.)(.*)$", "@rx ([a-z])([0-9])?", "@rxGlobal ([a-z0-9])", "@pm ab x1 2", "@contains 1"]),
    };
    let captures = !r.one_in(8);
    if captures {
        actions.push("capture".into());
    }
    if r.one_in(3) {
        actions
            .push(r.pick(&["t:lowercase", "t:hexEncode", "multiMatch,t:hexDecode", "t:length", "t:removeWhitespace,t:uppercase"]).into());
    }
    let name = match r.below(30) {
        0 => "%{TX.0}",
        1 => "n_ab",
        _ => r.pick(&["n_%{TX.0}", "n_%{TX.0}", "N_%{TX.1}", "m_%{MATCHED_VAR}", "n_%{tx.a}", "k", "k"]),
    };
    let kept = r.pick(&["/%{TX.0}/", "/%{TX.0}/", "%{TX.1}", "%{MATCHED_VAR}", "%{tx.a}%{TX.2}", "x", "%{MATCHED_VAR_NAME}"]);
    actions.push(format!("setvar:'tx.{name}={kept}'"));
    if r.one_in(12) {
        acts(r, rules, &mut actions);
    }
    actions.push("chain".into());
    let _ = writeln!(text, "SecRule {target} \"{operator}\" \"{}\"", actions.join(","));
    let picked = match name {
        "k" if !r.one_in(8) => "TX:k",
        _ => r.pick(&["TX:/^n_/", "TX:/^n_/", "TX:/^n_/", "TX:/^m_/", "TX:/^m_/", "TX:/_x?1$/", "&TX:/^n_/", "TX:k", "TX:/^n_/|TX:k"]),
    };
    let second = match r.below(8) {
        0..=2 => r.pick(&["@within /ab/ /x1/ /2/", "@within %{tx.a} /1/ ab", "@within %{tx.c}"]),
        3 | 4 => r.pick(&["@rx ^.[ab]*.$", "@contains 1", "@pm ab x1", "@streq /ab/"]),
        5 => r.pick(&["@eq 2", "@ge %{tx.a}", "@streq %{MATCHED_VAR}", "@streq %{TX.0}"]),
        _ => r.pick(&["@streq /x1/", "@rx 7", "@beginsWith /a"]),
    };
    let not = if r.one_in(5) { "!" } else { "" };
    actions.clear();
    if r.one_in(4) {
        actions.push(r.pick(&["t:lowercase", "t:removeWhitespace", "t:length", "multiMatch,t:lowercase"]).into());
    }
    acts(r, rules, &mut actions);
    if r.one_in(5) {
        actions.push("chain".into());
        let _ = writeln!(text, "SecRule {picked} \"{not}{second}\" \"{}\"", actions.join(","));
        actions.clear();
        acts(r, rules, &mut actions);
        let _ = writeln!(text, "{} \"{}\"", test(r, 1), actions.join(","));
    } else {
        let _ = writeln!(text, "SecRule {picked} \"{not}{second}\" \"{}\"", actions.join(","));
    }
    if is_tidy && !(captures && ["@rx", "@pm", "@con", "@wit"].iter().any(|o| operator.starts_with(o))) {
        text = text.replace("TX.0", "MATCHED_VAR").replace("TX.1", "MATCHED_VAR").replace("TX.2", "tx.b");
    }
    if r.one_in(5) {
        return text;
    }
    // Most rules have names of their own for this.
    let own = 1 + r.below(200);
    let text = text.replace("n_", &format!("n{own}_")).replace("N_", &format!("N{own}_")).replace("m_", &format!("m{own}_"));
    text.replace("TX:k", &format!("TX:k{own}")).replace("tx.k", &format!("tx.k{own}"))
}

/// The rules of a good rule set do not read captures of each other, read all variables at once, or give them any name.
fn tidy(rule: &str) -> String {
    let rule = rule.replace("tx.0", "tx.e").replace("tx.1", "tx.e").replace("TX:1", "TX:e").replace("[1c]", "[ec]");
    rule.replace("TX|!TX:a", "TX:a|TX:d").replace("tx.%{ARGS.x}", "tx.q_%{ARGS.x}")
}

fn rule_set(r: &mut Random) -> Vec<String> {
    let rules = 4 + r.below(24);
    let mode = if r.one_in(6) { "DetectionOnly" } else { "On" };
    let is_tidy = !r.one_in(4);
    let chains = [0, 2, 5][r.below(3)];
    let mut all = vec![format!("SecRuleEngine {mode}")];
    for id in 1..=rules {
        if r.one_in(5) {
            all.push(format!("SecMarker M{}", r.below(4)));
        }
        // Rule sets start with rules that set things up.
        let phase = if id < rules / 3 { 1 } else { 1 + r.below(5) };
        let mut actions = vec![format!("id:{id}"), format!("phase:{phase}")];
        actions.push(match r.below(24) {
            0 => "deny,status:403".into(),
            1 => r.pick(&["allow", "allow:phase", "allow:request", "drop", "redirect:'http://a/%{tx.a}'"]).into(),
            _ => "pass".to_string(),
        });
        if r.one_in(3) {
            actions.push("log,msg:'%{tx.a},%{tx.b},%{tx.c} %{MATCHED_VAR_NAME}',logdata:'%{tx.0},%{tx.1} %{MATCHED_VAR}'".into());
        } else {
            actions.push("nolog".into());
        }
        if r.one_in(4) {
            actions.push(format!("tag:{}", r.pick(&["one", "two"])));
        }
        if r.one_in(12) {
            actions.push(format!("severity:{}", r.pick(&["CRITICAL", "NOTICE"])));
        }
        match r.below(12) {
            0 => actions.push(format!("skip:{}", 1 + r.below(4))),
            1 | 2 => actions.push(format!("skipAfter:M{}", r.below(4))),
            _ => {}
        }
        if r.below(10) < chains {
            all.push(chain(r, &actions.join(","), rules, is_tidy));
            continue;
        }
        if chains > 0 && r.one_in(12) {
            let target = r.pick(&["TX:/^n_/", "&TX:/^n_/", "TX:k", "TX:/^m_a/", "TX:/_ab$/", "TX:/1/", "TX|!TX:b"]);
            all.push(format!("SecRule {target} \"{}\" \"{}\"", r.pick(&["@rx b", "@gt 0", "@contains x1"]), actions.join(",")));
            continue;
        }
        if r.one_in(5) {
            acts(r, rules, &mut actions);
            all.push(format!("SecAction \"{}\"", actions.join(",")));
            continue;
        }
        let links = if r.one_in(5) { 2 + r.below(2) } else { 1 };
        let mut text = String::new();
        for link in 0..links {
            acts(r, rules, &mut actions);
            if link + 1 < links {
                actions.push("chain".into());
            }
            let _ = writeln!(text, "{} \"{}\"", test(r, link), actions.join(","));
            actions.clear();
        }
        all.push(text);
    }
    all.push("SecMarker M0\nSecMarker M1\nSecMarker M2\nSecMarker M3".into());
    all.push("SecAction \"id:9000,phase:5,log,pass,msg:'%{tx.a}|%{tx.b}|%{tx.c}|%{tx.d}|%{tx.e}|%{tx.1}|%{HIGHEST_SEVERITY}'\"".into());
    if is_tidy { all.iter().map(|rule| tidy(rule)).collect() } else { all }
}

struct Sent {
    target: String,
    header: Option<&'static str>,
    status: u16,
    /// The server gives up after this phase and goes on to phase 5.
    last: usize,
}

fn request(r: &mut Random) -> Sent {
    let mut target = "/p?".to_string();
    for name in ["x", "y", "z"] {
        if !r.one_in(3) {
            let _ = write!(target, "{name}={}{}&", r.pick(&VALUES), if r.one_in(8) { LONG } else { "" });
        }
    }
    let header = (!r.one_in(3)).then(|| r.pick(&VALUES));
    Sent { target, header, status: [200, 302, 500][r.below(3)], last: if r.one_in(4) { 1 + r.below(3) } else { 4 } }
}

/// Everything a request leaves behind: the verdicts and the log.
fn send(f: &Firewall, w: &mut Worker, t: &mut Inspection, s: &Sent) -> String {
    let headers: Vec<(&[u8], &[u8])> = s.header.iter().map(|h| (&b"H"[..], h.as_bytes())).collect();
    let address = "192.0.2.1:1234".parse().unwrap();
    let request = Request {
        method: b"GET",
        target: s.target.as_bytes(),
        protocol: b"HTTP/1.1",
        headers: &headers,
        client: address,
        server: address,
        watch: false,
        purpose: Purpose::Page,
        is_counted: false,
    };
    let mut all = String::new();
    for phase in 1..=s.last {
        let verdict = match phase {
            1 => f.request_head(w, t, &request),
            2 => f.request_body(w, t, b""),
            3 => f.response_head(w, t, b"HTTP/1.1", s.status, &[]),
            _ => f.response_body(w, t, None),
        };
        let _ = writeln!(all, "phase {phase}: {verdict:?}");
        if verdict != Verdict::Pass {
            break;
        }
    }
    f.finish(w, t);
    for e in t.events() {
        let mut line = Vec::new();
        t.write_event(&f.program, e, &mut line);
        let _ = writeln!(all, "{}", line.escape_ascii());
    }
    all
}

/// The first request for which shortcuts change the result. Notes whether the filter could decide a chain.
fn differs(rules: &[String], seed: u64, with_chains: &AtomicU64) -> Option<String> {
    let program = load_text(&rules.join("\n"), Path::new("random.conf")).unwrap_or_else(|e| panic!("{e:?}\n{}", rules.join("\n")));
    let f = Firewall::new(program);
    with_chains.fetch_add(u64::from(f.summary().matches(" 0 chains").count() < 2), Relaxed);
    let mut r = Random::new(seed ^ 0x5555);
    let (mut fast, mut plain) = (Inspection::default(), Inspection::default());
    plain.use_filter = false;
    // Most values come more than once, and the worker remembers them.
    let mut w = Worker::default();
    (0..24).find_map(|_| {
        let s = request(&mut r);
        let (a, b) = (send(&f, &mut w, &mut fast, &s), send(&f, &mut w, &mut plain, &s));
        (a != b).then(|| {
            format!("{} header {:?}, status {}, last phase {}\n--- with\n{a}--- without\n{b}", s.target, s.header, s.status, s.last)
        })
    })
}

#[test]
fn shortcuts_never_change_a_result() {
    let number = |name: &str, or: u64| std::env::var(name).ok().map_or(or, |v| v.parse().unwrap());
    let (sets, first, threads) = (number("SETS", 6000), number("SEED", 1), 12);
    let with_chains = &AtomicU64::new(0);
    thread::scope(|scope| {
        for thread in 0..threads {
            scope.spawn(move || {
                for seed in (first..first + sets).filter(|s| s % threads == thread) {
                    let mut rules = rule_set(&mut Random::new(seed));
                    let Some(mut difference) = differs(&rules, seed, with_chains) else { continue };
                    // Leave out what the difference does not need.
                    let mut i = rules.len();
                    while i > 1 {
                        i -= 1;
                        let mut fewer = rules.clone();
                        fewer.remove(i);
                        if let Some(d) = differs(&fewer, seed, with_chains) {
                            (rules, difference) = (fewer, d);
                        }
                    }
                    panic!("seed {seed}\n{}\n{difference}", rules.join("\n"));
                }
            });
        }
    });
    let with_chains = with_chains.load(Relaxed);
    println!("{with_chains} of {sets} rule sets had a chain that the filter decides");
    assert!(with_chains > sets / 10);
}
