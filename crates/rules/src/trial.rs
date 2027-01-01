//! New rules are tried out before a visitor meets them: harmless requests have to pass, attacks must not, and it may not take long.
use firewall::{
    engine::{Firewall, Inspection, Purpose, Request, Verdict, Worker},
    program,
};
use rustix::time::{ClockId, clock_gettime};
use std::{path::Path, time::Duration};

/// A line for each request: its method and its target, then the kind of its body or the name of a line in its head, and what that holds.
const HARMLESS: &str = include_str!("trial/harmless.txt");
const ATTACKS: &str = include_str!("trial/attacks.txt");
/// The least time of so many runs counts, because others work on the same machine.
const RUNS: usize = 5;
/// Rules that seem slow get more runs, up to this number. Five take only some milliseconds, and a busy moment can last longer.
const MOST_RUNS: usize = 200;
/// What every browser sends.
const BROWSER: [(&str, &str); 5] = [
    ("Host", "www.example.org"),
    ("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0"),
    ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
    ("Accept-Language", "en-US,en;q=0.5"),
    ("Accept-Encoding", "gzip, deflate, br"),
];

struct Sample {
    line: &'static str,
    is_harmless: bool,
    method: &'static str,
    target: &'static str,
    headers: Vec<(&'static str, String)>,
    body: String,
}

impl Sample {
    fn new(line: &'static str, is_harmless: bool) -> Self {
        let mut words = line.splitn(4, ' ');
        let mut next = || words.next().unwrap_or_default();
        let (method, target, kind, value) = (next(), next(), next(), next());
        let usual = BROWSER.iter().filter(|(name, _)| *name != kind);
        let mut headers: Vec<_> = usual.map(|&(name, value)| (name, value.to_owned())).collect();
        let (media, body) = match kind {
            "form" => ("application/x-www-form-urlencoded", value.to_owned()),
            "json" => ("application/json", value.to_owned()),
            "xml" => ("application/xml", value.to_owned()),
            "file" => {
                let (name, text) = value.split_once(' ').unwrap_or_default();
                let head = format!("Content-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\nContent-Type: text/plain");
                ("multipart/form-data; boundary=limit", format!("--limit\r\n{head}\r\n\r\n{text}\r\n--limit--\r\n"))
            }
            _ => ("", String::new()),
        };
        if !media.is_empty() {
            headers.extend([("Content-Type", media.to_owned()), ("Content-Length", body.len().to_string())]);
        } else if !kind.is_empty() {
            headers.push((kind, value.to_owned()));
        }
        Self { line, is_harmless, method, target, headers, body }
    }

    fn all() -> Vec<Self> {
        let lines = |text: &'static str| text.lines().filter(|line| !line.starts_with('#'));
        let harmless = lines(HARMLESS).map(|line| Self::new(line, true));
        harmless.chain(lines(ATTACKS).map(|line| Self::new(line, false))).collect()
    }
}

struct Judge {
    firewall: Firewall,
    worker: Worker,
    inspection: Inspection,
}

impl Judge {
    fn load(rules: &Path) -> Result<Self, String> {
        let program = program::load(rules).map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>().join(" "))?;
        let firewall = Firewall::new(program);
        Ok(Self { worker: firewall.worker(), firewall, inspection: Inspection::default() })
    }

    /// Whether a harmless request passes, or an attack is refused.
    fn is_right(&mut self, sample: &Sample) -> bool {
        let Self { firewall, worker, inspection } = self;
        let headers: Vec<_> = sample.headers.iter().map(|(name, value)| (name.as_bytes(), value.as_bytes())).collect();
        let head = Request {
            method: sample.method.as_bytes(),
            target: sample.target.as_bytes(),
            protocol: b"HTTP/1.1",
            headers: &headers,
            client: ([192, 0, 2, 1], 40000).into(),
            server: ([192, 0, 2, 2], 443).into(),
            watch: false,
            purpose: Purpose::Page,
            is_counted: false,
        };
        let passes = firewall.request_head(worker, inspection, &head) == Verdict::Pass
            && firewall.request_body(worker, inspection, sample.body.as_bytes()) == Verdict::Pass;
        firewall.finish(worker, inspection);
        passes == sample.is_harmless
    }
}

/// Why new rules are not used.
#[derive(Debug, PartialEq, Eq)]
pub enum No {
    /// They are wrong about a request, and will be the next time as well.
    Wrong(String),
    /// They took too long, which can also come from other work on the machine.
    Slow(String),
}

/// Whether the rules in a file may take the place of those in use. If not, it says why.
pub fn check(new: &Path, used: &Path) -> Result<(), No> {
    let samples = Sample::all();
    let load = |rules| Judge::load(rules).map_err(No::Wrong);
    let mut both = [load(new)?, load(used)?];
    if let Some(sample) = samples.iter().find(|sample| !both[0].is_right(sample)) {
        let what = if sample.is_harmless { "refuse a harmless request" } else { "let an attack pass" };
        return Err(No::Wrong(format!("they {what}: {}", sample.line)));
    }
    let (mut least, mut times) = ([Duration::MAX; 2], f64::MAX);
    for run in 1..=MOST_RUNS {
        // Work in turns and count only this thread's time. Either run may be interrupted.
        for (judge, least) in both.iter_mut().zip(&mut least) {
            let start = clock_gettime(ClockId::ThreadCPUTime);
            samples.iter().for_each(|sample| _ = judge.is_right(sample));
            let elapsed = Duration::try_from(clock_gettime(ClockId::ThreadCPUTime) - start)
                .ok()
                .filter(|time| !time.is_zero())
                .ok_or_else(|| No::Slow("the processor clock did not advance during the test".to_owned()))?;
            *least = elapsed.min(*least);
        }
        times = least[0].as_secs_f64() / least[1].as_secs_f64();
        if run >= RUNS && times <= 1.5 {
            return Ok(());
        }
    }
    Err(No::Slow(format!("they took {times:.1} times as long as the rules in use")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use firewall::source::owasp;
    use std::{env, fs, process};

    #[test]
    fn the_rules_in_the_program_are_right_about_every_request() {
        let samples = Sample::all();
        let harmless = samples.iter().filter(|sample| sample.is_harmless).count();
        assert!(harmless >= 60 && samples.len() - harmless >= 40, "{harmless} of {}", samples.len());
        for set in crate::Set::ALL {
            let mut judge = Judge::load(&set.built_in()).unwrap();
            let wrong: Vec<_> = samples.iter().filter(|sample| !judge.is_right(sample)).map(|sample| sample.line).collect();
            assert!(wrong.is_empty(), "{set:?}\n{}", wrong.join("\n"));
        }
    }

    #[test]
    fn slow_rules_are_not_taken() {
        let fast = env::temp_dir().join(format!("jetgate-fast-rules-{}.conf", process::id()));
        fs::write(&fast, "SecRuleEngine On\n").unwrap();
        let result = check(&owasp(), &fast);
        fs::remove_file(&fast).unwrap();
        assert!(matches!(&result, Err(No::Slow(why)) if why.contains("times as long")), "{result:?}");
    }
}
