//! Why somebody was refused: noted for the people who run the server, under a number that the visitor sees.
use crate::{control::Call, known::Known, say, setup};
use config::{
    model::{Answer, Config, Respond, Step},
    report::Checked,
    tree::At,
    value::Value,
};
use events::{Event, Limits, Store};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    ptr,
    sync::{
        Arc, PoisonError, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// The folder in the state folder.
pub const STORE: &str = "events";
const LIMITS: Limits = Limits { bytes: 64 << 20, days: 30 };
/// How the store calls an event of this kind.
const REFUSED: u8 = 1;
/// So many signs of a value are kept, and so many of the line in the configuration.
const LONGEST: usize = 1000;
const LONGEST_LINE: usize = 120;
/// So many rules of the firewall are named.
const RULES: usize = 40;
/// So many refusals stand in the list of `jetgate why`.
const LISTED: usize = 20;
/// The store waits one second for a disk that is busy, and then answers without its newest events. So often it is asked.
const TRIES: usize = 5;

static PLACE: RwLock<Option<Arc<Store>>> = RwLock::new(None);
/// Counts how often the store was wanted or given up, so that a thread that still waits for it knows whether it is too late.
static TURN: AtomicU64 = AtomicU64::new(0);

/// Opens the store as soon as no other process has it. The server before this one keeps it until it lets go.
pub fn open(path: PathBuf) {
    let turn = TURN.fetch_add(1, Ordering::SeqCst) + 1;
    let work = move || {
        while TURN.load(Ordering::SeqCst) == turn {
            match begin(&path) {
                Ok(store) => {
                    let mut place = PLACE.write().unwrap_or_else(PoisonError::into_inner);
                    if TURN.load(Ordering::SeqCst) == turn {
                        *place = Some(Arc::new(store));
                    }
                    return;
                }
                Err(why) if why.kind() == ErrorKind::ResourceBusy => thread::sleep(Duration::from_secs(1)),
                Err(why) => return complain(&format!("{}: {why}", path.display())),
            }
        }
    };
    if let Err(why) = thread::Builder::new().name(STORE.to_owned()).spawn(work) {
        complain(&why.to_string());
    }
}

fn begin(path: &Path) -> io::Result<Store> {
    fs::create_dir_all(path.parent().unwrap_or(path))?;
    Store::open(path, LIMITS)
}

fn complain(why: &str) {
    say::warning!("Whoever is refused gets no reference number, because the reasons cannot be kept: {why}");
}

/// Writes what is left, and leaves the store to the next process.
pub fn close() {
    TURN.fetch_add(1, Ordering::SeqCst);
    let store = PLACE.write().unwrap_or_else(PoisonError::into_inner).take();
    // Its end may wait for the disk, and nobody else should wait for that.
    drop(store);
}

/// Answers `jetgate why` with the refusal of this number, or with the last ones. The disk may take seconds, so a thread does it.
pub fn answer(call: Call, number: Option<u64>) {
    let work = move || call.answer(&told(number));
    // Without a thread the call ends here, and the command says that nothing has answered.
    let _ = thread::Builder::new().name("why".to_owned()).spawn(work);
}

/// The events, with an empty line between two. If there is none with this number, `last` and the number of the newest one.
fn told(number: Option<u64>) -> Result<String, String> {
    let last = |most| patiently(|store| store.between(0, u64::MAX, most));
    let events = match number {
        None => last(LISTED)?,
        Some(number) => match patiently(|store| store.find(number))? {
            Some(event) => vec![event],
            None => return Ok(format!("last {}\n", last(1)?.first().map_or(0, |event| event.number))),
        },
    };
    let one = |event: &Event| format!("number {}\ntime {}\n{}", event.number, event.time, String::from_utf8_lossy(&event.text));
    Ok(events.iter().map(one).collect::<Vec<_>>().join("\n"))
}

/// Asks the store until it did not have to give up waiting. In between, it can be left to the next process.
fn patiently<T>(ask: impl Fn(&Store) -> T) -> Result<T, String> {
    let mut tries = 0;
    loop {
        let store = PLACE.read().unwrap_or_else(PoisonError::into_inner).clone();
        let Some(store) = store else {
            return Err("This server cannot look up its refusals right now. After a start this takes a few seconds, so try it again in a \
                        moment. If that does not help, the messages of the server say why.\n"
                .to_owned());
        };
        let start = Instant::now();
        let found = ask(&store);
        tries += 1;
        if start.elapsed() < Duration::from_millis(900) || tries == TRIES {
            return Ok(found);
        }
    }
}

/// What has refused somebody.
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    Access,
    Login,
    Token,
    SignIn,
    Ask,
    Signed,
    Limit,
    Firewall,
    Upload,
    File,
    /// An answer that everybody gets at this place.
    Fixed,
}

impl Kind {
    pub fn word(self) -> &'static str {
        match self {
            Self::Access => "access",
            Self::Login => "login",
            Self::Token => "token",
            Self::SignIn => "sign-in",
            Self::Ask => "ask",
            Self::Signed => "signed",
            Self::Limit => "limit",
            Self::Firewall => "firewall",
            Self::Upload => "upload",
            Self::File => "file",
            Self::Fixed => "fixed",
        }
    }
}

/// The reason for a refusal. It never holds a password, a token or a cookie.
pub struct Why {
    pub kind: Kind,
    /// Where the line stands that has decided, and that line.
    pub line: Option<(String, String)>,
    /// The rules of the firewall that found something.
    pub rules: Vec<Finding>,
    /// A sentence for the people who run the server.
    pub detail: String,
    /// The rules only watch, so nobody was refused.
    is_watched: bool,
    /// It is in the store, or could not get there.
    is_noted: bool,
    /// Its number there.
    pub number: Option<u64>,
}

/// What a rule of the firewall has found.
#[derive(Default)]
pub struct Finding {
    pub rule: u32,
    pub message: String,
    /// The parts of the request in which it was, for example `ARGS:comment`.
    pub parts: Vec<String>,
    /// How it looks there, without secrets.
    pub piece: String,
}

/// Who was refused, and what they wanted.
struct Asked {
    client: String,
    request: String,
    /// The first name of the site.
    site: String,
    id: String,
}

impl Why {
    pub fn new(kind: Kind, detail: String) -> Self {
        Self { kind, line: None, rules: Vec::new(), detail, is_watched: false, is_noted: false, number: None }
    }

    /// The event as the store keeps it: a name and its value in each line.
    fn text(&self, status: u16, asked: &Asked) -> String {
        let mut out = String::new();
        let mut write = |name: &str, value: &str, most: usize| {
            if value.is_empty() {
                return;
            }
            // A visitor who sends the end of a line adds none.
            let value = value.chars().take(most).map(|c| if c.is_control() { ' ' } else { c });
            out.extend(name.chars().chain([' ']).chain(value).chain(['\n']));
        };
        write("kind", self.kind.word(), LONGEST);
        write("status", &status.to_string(), LONGEST);
        write("watched", if self.is_watched { "yes" } else { "" }, LONGEST);
        write("client", &asked.client, LONGEST);
        write("request", &asked.request, LONGEST);
        write("site", &asked.site, LONGEST);
        write("id", &asked.id, LONGEST);
        if let Some((place, line)) = &self.line {
            write("line", place, LONGEST);
            write("text", line.trim(), LONGEST_LINE);
        }
        for Finding { rule, message, parts, piece } in self.rules.iter().take(RULES) {
            write("rule", format!("{rule} {message}").trim_end(), LONGEST);
            parts.iter().for_each(|part| write("part", part, LONGEST));
            write("found", piece, LONGEST);
        }
        write("detail", &self.detail, LONGEST);
        out
    }
}

/// The lines of a configuration that can refuse somebody, as they stood in its files when it was read.
#[derive(Default)]
pub struct Quotes {
    /// By the numbers of the files.
    files: Vec<String>,
    /// In the order of their places, and where the words of each are in `text`.
    places: Vec<(At, u32, u32)>,
    /// Many lines say the same. It is here once.
    text: String,
}

impl Quotes {
    pub fn new(config: &Config, checked: &Checked) -> Self {
        let (all, secret) = refusing(config);
        let mut all: Vec<At> = all.into_iter().collect();
        all.sort_unstable();
        let files = checked.sources.paths().map(|path| path.display().to_string()).collect();
        let mut out = Self { files, places: Vec::with_capacity(all.len()), text: String::new() };
        let mut known = HashMap::new();
        for (&at, mut words) in all.iter().zip(checked.quotes(&all)) {
            if let Some(&sign) = secret.get(&at)
                && let Some(start) = words.find(sign)
            {
                words.replace_range(start.., &format!("{sign}..."));
            }
            let start = out.text.len() as u32;
            let (from, to) = *known.entry(words).or_insert_with_key(|words| {
                out.text.push_str(words);
                (start, out.text.len() as u32)
            });
            out.places.push((at, from, to));
        }
        out.text.shrink_to_fit();
        out
    }

    /// Where a rule stands, and what it says there.
    pub fn of(&self, at: At) -> Option<(String, String)> {
        let (_, from, to) = self.places[self.places.binary_search_by_key(&at, |place| place.0).ok()?];
        let file = self.files.get(at.file as usize)?;
        Some((format!("{file}:{}", at.line), self.text.get(from as usize..to as usize)?.to_owned()))
    }
}

/// Where the rules stand that can refuse somebody, and behind which sign some of them may hold a secret. Links are signed with one that is
/// in their line, and whoever is asked may want one in the query.
fn refusing(config: &Config) -> (HashSet<At>, HashMap<At, char>) {
    let (mut all, mut secret, mut seen) = (HashSet::new(), HashMap::new(), HashSet::new());
    for (site, area) in setup::blocks(config) {
        fixed(&site.steps, &mut all);
        fixed(&area.steps, &mut all);
        all.extend(setup::answers(area).filter_map(|answer| if let Answer::Respond(respond) = answer { refuses(respond) } else { None }));
        let settings = &*area.settings;
        // Many blocks share theirs.
        if !seen.insert(ptr::from_ref(settings)) {
            continue;
        }
        let of_methods = settings.other_methods.iter().flat_map(|(_, access)| access);
        all.extend(settings.access.iter().chain(of_methods).filter(|(lets_in, ..)| !lets_in).map(|(.., at)| at.0));
        all.extend(settings.limits.iter().map(|limit| limit.at.0));
        let lines = settings.lines;
        let others = [
            lines.login.filter(|_| settings.login.is_some()),
            lines.ask.filter(|_| settings.ask.is_some()),
            lines.signed.filter(|_| settings.signed.is_some()),
            lines.upload.filter(|_| settings.upload > 0),
            lines.rules.filter(|_| settings.rules.is_some()),
            settings.token.as_ref().map(|token| token.at),
            settings.sign_in.as_ref().map(|sign_in| sign_in.at),
        ];
        all.extend(others.into_iter().flatten());
        secret.extend(lines.signed.map(|at| (at, ' ')));
        secret.extend(lines.ask.map(|at| (at, '?')));
    }
    // Nobody has written these.
    all.retain(|at| at.line > 0);
    (all, secret)
}

fn fixed(steps: &[Step], all: &mut HashSet<At>) {
    for step in steps {
        match step {
            Step::Respond(respond) => all.extend(refuses(respond)),
            Step::If(branches) => branches.iter().for_each(|branch| fixed(&branch.steps, all)),
            Step::Late(step) => fixed(std::slice::from_ref(step), all),
            _ => {}
        }
    }
}

fn refuses(respond: &Respond) -> Option<At> {
    matches!(respond.status, 401 | 403 | 410 | 413 | 429 | 444).then_some(respond.at.0)
}

/// Says that this request is refused, and names the line of the configuration that has decided.
pub fn because(known: &mut Known, kind: Kind, at: Option<At>, detail: impl Into<String>) {
    let line = at.and_then(|at| known.setup.live.quotes.of(at));
    refused(known, Why { line, ..Why::new(kind, detail.into()) });
}

/// Says why this request is refused. The last reason counts, until it is noted.
pub fn refused(known: &mut Known, why: Why) {
    if !known.why.as_ref().is_some_and(|why| why.is_noted) {
        known.why = Some(Box::new(why));
    }
}

/// Notes the refusal, once, if somebody waits for the answer and its reason is known.
pub fn note(known: &mut Known, status: u16) {
    if known.is_beside || known.is_copy {
        return;
    }
    let Some(mut why) = known.why.take_if(|why| !why.is_noted) else { return };
    (why.is_noted, why.number) = (true, keep(&why, status, || asked(known)));
    known.why = Some(why);
}

/// Notes what the firewall would have refused if it did more than watch. The visitor has got the answer and sees no number.
pub fn watched(known: &Known, mut why: Why) {
    if known.is_beside || known.is_copy {
        return;
    }
    why.is_watched = true;
    keep(&why, known.status, || asked(known));
}

/// Gives it to the store, which has a number for it. Without a store nothing is written.
fn keep(why: &Why, status: u16, asked: impl FnOnce() -> Asked) -> Option<u64> {
    let place = PLACE.read().unwrap_or_else(PoisonError::into_inner);
    place.as_ref()?.note(REFUSED, why.text(status, &asked()).as_bytes())
}

/// The query may hold secrets, so it is left out.
fn asked(known: &Known) -> Asked {
    let mut request = [known.method(), if known.is_secure() { b" https://" } else { b" http://" }].concat();
    known.value(&Value::Host, &mut request);
    request.extend_from_slice(known.asked_path());
    let request = String::from_utf8_lossy(&request).into_owned();
    let site = known.site.names.first().cloned().unwrap_or_default();
    Asked { client: known.client.ip().to_string(), request, site, id: known.written_id() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn somebody(request: &str) -> Asked {
        Asked { client: "192.0.2.7".to_owned(), request: request.to_owned(), site: "example.org".to_owned(), id: "00ff".to_owned() }
    }

    #[test]
    fn the_text_has_every_line_in_its_order() {
        let mut why = Why::new(Kind::Firewall, "One sentence.".to_owned());
        why.line = Some(("/etc/jetgate/jetgate.conf:12".to_owned(), format!("  rules {}", "x".repeat(200))));
        let parts = vec!["ARGS:a".to_owned(), "ARGS:b".to_owned()];
        why.rules = vec![
            Finding { rule: 942_100, message: "SQL injection".to_owned(), parts, piece: "1' or".to_owned() },
            Finding { rule: 7, ..Finding::default() },
        ];
        let wanted = format!(
            "kind firewall\nstatus 403\nclient 192.0.2.7\nrequest GET https://example.org/admin\nsite example.org\nid 00ff\n\
             line /etc/jetgate/jetgate.conf:12\ntext rules {}\nrule 942100 SQL injection\npart ARGS:a\npart ARGS:b\nfound 1' or\nrule 7\ndetail One sentence.\n",
            "x".repeat(114)
        );
        assert_eq!(why.text(403, &somebody("GET https://example.org/admin")), wanted);
    }

    #[test]
    fn a_value_with_the_end_of_a_line_adds_none() {
        let mut why = Why::new(Kind::Access, "one\u{85}two".to_owned());
        why.rules = vec![Finding { rule: 1, message: "a\r\nrule 2 b".to_owned(), ..Finding::default() }];
        let text = why.text(403, &somebody("GET http://example.org/\nkind login\0"));
        let wanted = "kind access\nstatus 403\nclient 192.0.2.7\nrequest GET http://example.org/ kind login \nsite example.org\nid 00ff\n\
                      rule 1 a  rule 2 b\ndetail one two\n";
        assert_eq!(text, wanted);
        let long = why.text(403, &somebody(&"ä".repeat(70_000)));
        assert!(long.len() < events::LONGEST / 2, "{}", long.len());
    }

    #[test]
    fn each_kind_has_its_word() {
        use Kind::*;
        let all = [Access, Login, Token, SignIn, Ask, Signed, Limit, Firewall, Upload, File, Fixed];
        let words = all.map(|kind| {
            let text = Why::new(kind, String::new()).text(401, &somebody("GET /"));
            text.lines().next().unwrap().strip_prefix("kind ").unwrap().to_owned()
        });
        let wanted = "access login token sign-in ask signed limit firewall upload file fixed";
        assert_eq!(words.join(" "), wanted);
    }

    /// The store is one for the whole process, so its life is a single test.
    #[test]
    fn without_a_store_there_is_no_number() {
        let why = Why::new(Kind::Access, String::new());
        assert_eq!(keep(&why, 403, || unreachable!("nothing is written without a store")), None);
        let folder = std::env::temp_dir().join(format!("jetgate-why-{}", std::process::id())).join("one");
        let other = begin(&folder).unwrap();
        open(folder.clone());
        thread::sleep(Duration::from_millis(100));
        assert_eq!(keep(&why, 403, || unreachable!("another one has the store")), None);
        drop(other);
        let number = (0..100).find_map(|_| {
            thread::sleep(Duration::from_millis(50));
            keep(&why, 403, || somebody("GET /"))
        });
        close();
        assert_eq!(keep(&why, 403, || unreachable!("it is closed")), None);
        let event = begin(&folder).unwrap().find(number.unwrap()).unwrap();
        assert!(event.text.starts_with(b"kind access\n"));
    }
}
