//! `jetgate allow`: lets a request through that the firewall has refused by mistake, and as little as possible beside it.
use super::{
    Asked, fail, tell,
    why::{self, Refusal, Rule, grouped},
};
use crate::{
    clock,
    control::Server,
    guide::screen::{Choice, Screen},
};
use config::allowed;
use firewall::transform::percent_decode;
use std::{
    fmt::Write as _,
    fs, io,
    path::{Path, PathBuf},
};
use tokens::json::quote;

/// So many refusals of one visitor in the list look like somebody who tries doors.
const MANY: usize = 5;

/// What the rules look for, by the first digits of their numbers, in the words of everyday. Whether a mistake is likely there: people do write
/// about databases and HTML, but hardly a path to the passwords of the server. First the engine, then the rules of OWASP.
const KINDS: &[(&str, &str, bool)] = &[
    ("202000", "This way of asking (the method) is not usual for a page.", true),
    ("202001", "Only attacks have a header field with this name.", false),
    ("202002", "The end of a line or a zero stands in the address, where some programs stop reading.", false),
    ("202003", "A zero stands in the text, where some programs stop reading.", false),
    ("202004", "The parts of an upload are written in another way than browsers write them.", true),
    ("202005", "The request is written in letters that hide what it says.", false),
    ("202006", "This asks for an answer in letters that hide what it says.", false),
    ("202007", "This looks like a file that somebody has left behind, and that no visitor should read.", false),
    ("202008", "This looks like a path to files that no visitor should read.", false),
    ("202009", "This looks like a path to files that no visitor should read.", false),
    ("202010", "This would put a program on the server.", false),
    ("202011", "This is what a program sends that searches servers for weak points.", false),
    ("202012", "The name of this file leads out of its folder.", false),
    ("202013", "This is a document with a script in it, which would run in the browser of others.", true),
    ("202020", "This looks like a path to files that no visitor should read.", false),
    ("202021", "This looks like a path to files that no visitor should read.", false),
    ("202022", "This looks like a command for the operating system.", false),
    ("202023", "This looks like a command for the operating system.", false),
    ("202024", "This looks like a command for a database.", true),
    ("202025", "This looks like a condition for a database.", true),
    ("202026", "This looks like HTML or a script that would run in the browser of others.", true),
    ("202027", "This looks like program code in PHP.", false),
    ("202028", "This looks like code for a template of the application.", false),
    ("202029", "Here stands the address of another server, or one that only the server itself reaches.", true),
    ("202030", "This looks like program code, or an object that runs when somebody opens it.", false),
    ("202031", "This looks like a question to a directory or a document of the application.", false),
    ("202032", "This could hide a second request inside the first one.", false),
    ("202033", "This looks like an attack, though not like one of a known kind.", true),
    ("20205", "The answer of the application shows visitors something that is only for you.", true),
    ("911", "This way of asking (the method) is not usual for a page.", true),
    ("913", "This is what a program sends that searches servers for weak points.", false),
    ("920", "The request is written in another way than browsers write it.", true),
    ("921", "This could hide a second request inside the first one.", false),
    ("922", "The parts of an upload are written in another way than browsers write them.", true),
    ("930", "This looks like a path to files that no visitor should read.", false),
    ("931", "Here stands the address of another server, where a name is expected.", true),
    ("932", "This looks like a command for the operating system.", false),
    ("933", "This looks like program code in PHP.", false),
    ("934", "This looks like program code.", false),
    ("941", "This looks like HTML or a script that would run in the browser of others.", true),
    ("942", "This looks like a command for a database.", true),
    ("943", "This looks like somebody who wants to choose the session of another visitor.", false),
    ("944", "This looks like program code in Java.", false),
];

/// An exception as it will stand in the file.
struct Exception<'r> {
    rule: &'r Rule<'r>,
    part: Option<String>,
}

impl Exception<'_> {
    fn line(&self, place: &str) -> String {
        let part = self.part.as_deref().map(|part| format!(" {part}")).unwrap_or_default();
        format!("{place} {}{part}", self.rule.number)
    }
}

/// How the question was answered.
struct Wish {
    /// The site with the address, as it stands in the file.
    place: String,
    what: String,
}

pub fn allow(asked: &mut Asked) -> bool {
    let Some(number) = why::number(asked) else {
        let server = asked.server("allow");
        return tell(&list(&file_of(&server)));
    };
    let server = asked.server("allow");
    let text = why::ask(&server, Some(number));
    let refusal = Refusal::of(&text);
    let rules: Vec<_> = refusal.rules().filter(|rule| !rule.adds_up()).collect();
    if refusal.get("kind") != "firewall" || rules.is_empty() {
        return no_exception(&refusal, asked.json);
    }
    let all = exceptions(&rules);
    let wishes = wishes(&refusal);
    let doubt = doubt(&refusal, &rules, &server);
    let file = file_of(&server);
    let lines = |wish: &Wish| all.iter().map(|one| one.line(&wish.place)).collect::<Vec<_>>();
    if asked.json || asked.is_try {
        let new = missing(&file, lines(&wishes[0]));
        if asked.json && !asked.yes || asked.is_try {
            return tell(&if asked.json { json(number, &file, &new, doubt.as_deref(), None) } else { new.join("\n") + "\n" });
        }
    }
    let screen = Screen::open();
    if !asked.json {
        show(&screen, &refusal, &rules);
    }
    let wish = if asked.yes {
        &wishes[0]
    } else if !screen.is_there() {
        let how = "Nobody can answer a question here. See the lines with --try, and write them with --yes:";
        fail(format_args!("{how}\n  jetgate allow {number} --yes"));
    } else {
        match choose(&screen, &wishes, &all, doubt.as_deref()) {
            Some(wish) => wish,
            None => return tell("\n  Nothing was changed.\n\n"),
        }
    };
    let new = missing(&file, lines(wish));
    if new.is_empty() {
        let text = "This exception is there already. If the visitor is still refused, the refusal has another number now: jetgate why";
        return tell(&if asked.json { json(number, &file, &new, doubt.as_deref(), None) } else { format!("\n  {text}\n\n") });
    }
    let before = write(&file, number, &rules, &new);
    match server.ask(&format!("allow {number}")) {
        Ok(Ok(before)) => {
            if asked.json {
                return tell(&json(number, &file, &new, doubt.as_deref(), Some(before.trim())));
            }
            screen.done("Allowed", &wish.what);
            screen.note(format_args!("Everything else is refused as before.\nWritten into {}", file.display()));
            let next = if refusal.is_watched() {
                "It will not be refused when you switch the firewall on."
            } else {
                "The visitor can try again now."
            };
            let (before, pid) = (before.trim(), server.number());
            if before.is_empty() {
                println!("\n  {next} To undo this change, remove the new lines from {} and run jetgate reload {pid}\n", file.display());
            } else {
                println!("\n  {next} Take it back with: {}\n", screen.bold(format_args!("jetgate back {before} {pid}")));
            }
            true
        }
        answer => {
            restore(&file, before);
            match answer {
                Ok(Err(why)) => {
                    let why = why.trim_end();
                    fail(format_args!("Nothing was changed, because the configuration cannot be used as it is now:\n\n{why}"))
                }
                Err(e) => fail(format_args!("Nothing was changed, because the server has not answered: {e}")),
                Ok(Ok(_)) => unreachable!("answered above"),
            }
        }
    }
}

/// Where the exceptions of this server stand: beside its configuration.
fn file_of(server: &Server) -> PathBuf {
    let path = server.path.as_ref().map_or_else(|why| fail(why), PathBuf::from);
    let folder = if path.is_dir() { path } else { path.parent().unwrap_or(Path::new("/")).to_owned() };
    folder.join(allowed::FILE)
}

fn list(file: &Path) -> String {
    let text = fs::read_to_string(file).unwrap_or_default();
    let rows: Vec<_> = text.lines().filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#')).collect();
    if rows.is_empty() {
        return "The firewall has no exceptions of yours. The page of a refused visitor shows a number, and this lets the request through:\n  \
                jetgate allow NUMBER\nSee the last refusals with: jetgate why\n"
            .to_owned();
    }
    let rows: String = rows.iter().map(|row| format!("  {row}\n")).collect();
    format!("The firewall lets these through:\n{rows}To end one, take its line out of {} and say: jetgate reload\n", file.display())
}

/// Somebody else than a rule has refused it, and the line that did so says more than an exception could.
fn no_exception(refusal: &Refusal, is_json: bool) -> bool {
    if is_json {
        tell(&format!("{{\"number\":{},\"kind\":{},\"lines\":[]}}\n", refusal.number(), quote(refusal.get("kind"))));
        return false;
    }
    let why = if refusal.get("kind") == "firewall" {
        "The firewall could not read this request, so there is no rule to make an exception of."
    } else {
        "The firewall has not refused this. A line of your configuration has, so no exception would help."
    };
    tell(&format!("{why}\n\n{}", refusal.page()));
    false
}

/// One for each rule and each part of the request in which it has found something.
fn exceptions<'r>(rules: &'r [Rule<'r>]) -> Vec<Exception<'r>> {
    let mut all: Vec<Exception> = Vec::new();
    for rule in rules {
        // The name of a field is narrower than the whole of something. The method alone says nothing about what was found.
        let (named, whole): (Vec<&str>, Vec<&str>) = rule.parts.iter().partition(|part| part.contains(':'));
        let whole = whole.into_iter().filter(|part| !matches!(*part, "REQUEST_METHOD" | "REQUEST_PROTOCOL")).collect::<Vec<_>>();
        let parts = if named.is_empty() { whole } else { named };
        let mut parts: Vec<_> = parts.into_iter().map(|part| Some(allowed::part(part))).collect();
        parts.dedup();
        if parts.is_empty() {
            parts.push(None);
        }
        all.extend(parts.into_iter().map(|part| Exception { rule, part }));
    }
    all
}

/// The addresses for which it may hold, the best one first.
fn wishes(refusal: &Refusal) -> Vec<Wish> {
    let request = refusal.get("request");
    let address = request.split_once("://").map_or("", |(_, rest)| rest);
    let (host, path) = address.find('/').map_or((address, "/"), |at| address.split_at(at));
    // A site without a name answers for every one, and so does the exception.
    let site = match refusal.get("site") {
        "" | "_" => "*",
        site if site.starts_with([':', '*', '~']) || site.contains("://") => &allowed::exact(host.as_bytes()),
        // The owner has written this one, and in "www.shop.*" the * means what it says.
        site => site.split_once(':').map_or(site, |(name, _)| name),
    };
    let path = unwritten(path);
    let wish = |path: &str, what: String| Wish { place: format!("{site}{path}"), what };
    let mut all = Vec::new();
    // The next page of this kind has another number, and nobody wants to come back for each of them.
    let general = without_numbers(&path);
    if general != path {
        all.push(wish(&general, format!("At {general}, where * is any number or name")));
        all.push(wish(&path, format!("Only at {path}")));
    } else {
        all.push(wish(&path, format!("At {path}")));
    }
    if path != "/" || general != path {
        all.push(wish("/*", format!("On all pages of {}", if site == "*" { "this server" } else { site })));
    }
    all
}

/// The path as the firewall sees it. Only the signs that cannot stand in the file keep their escapes.
fn unwritten(path: &str) -> String {
    let mut out = Vec::with_capacity(path.len());
    percent_decode(path.as_bytes(), &mut out);
    allowed::exact(&out)
}

/// Puts a * where a piece of the path is a number or an identifier of 32 digits.
fn without_numbers(path: &str) -> String {
    let is_number = |piece: &str| {
        let digits = piece.bytes().filter(|&c| c != b'-').collect::<Vec<_>>();
        !digits.is_empty() && (digits.iter().all(u8::is_ascii_digit) || digits.len() == 32 && digits.iter().all(u8::is_ascii_hexdigit))
    };
    path.split('/').map(|piece| if is_number(piece) { "*" } else { piece }).collect::<Vec<_>>().join("/")
}

/// Why this may have been no mistake at all.
fn doubt(refusal: &Refusal, rules: &[Rule], server: &Server) -> Option<String> {
    if let Some((_, what, _)) = rules.iter().filter_map(Rule::kind).find(|(_, _, is_likely)| !is_likely) {
        return Some(format!("{what} Honest visitors hardly ever send that."));
    }
    let last = why::ask(server, None);
    let client = refusal.get("client");
    let mut places: Vec<_> = why::refusals(&last).iter().filter(|one| one.get("client") == client).map(|one| one.get("request")).collect();
    places.sort_unstable();
    places.dedup();
    let count = places.len();
    (count >= MANY).then(|| format!("{client} was refused at {count} different addresses just now, as somebody who looks for a way in."))
}

fn show(screen: &Screen, refusal: &Refusal, rules: &[Rule]) {
    println!(
        "\n  {}  {}\n",
        screen.badge(" jetgate allow "),
        screen.quiet(format_args!("Refusal {}, {} UTC", grouped(refusal.number()), refusal.time()))
    );
    let row = |name: &str, value: &str| println!("  {name:<10}{value}");
    row("Visitor", refusal.get("client"));
    row("Request", refusal.get("request"));
    // Several rules often find the same in the same place, and once is enough to read.
    let about =
        |rule: &Rule| (rule.kind().map_or(String::new(), |(_, what, _)| (*what).to_owned()), rule.parts.join(" "), rule.found.to_owned());
    for same in rules.chunk_by(|one, next| about(one) == about(next)) {
        let first = &same[0];
        println!();
        row(if refusal.is_watched() { "Noticed" } else { "Refused" }, first.kind().map_or(first.message, |(_, what, _)| what));
        for (at, part) in first.parts.iter().enumerate() {
            row(if at == 0 { "  in" } else { "" }, &spoken(part));
        }
        if !first.found.is_empty() {
            row("  found", first.found);
        }
        for (at, rule) in same.iter().enumerate() {
            row(if at == 0 { "  rule" } else { "" }, &format!("{} {}", rule.number, rule.message));
        }
    }
    println!();
}

/// A part of a request as people call it.
fn spoken(part: &str) -> String {
    let (kind, name) = part.split_once(':').unwrap_or((part, ""));
    match (kind, name) {
        ("ARGS" | "ARGS_GET" | "ARGS_POST", name) if !name.is_empty() => format!("the field \"{name}\""),
        ("ARGS_NAMES" | "ARGS_GET_NAMES" | "ARGS_POST_NAMES", name) if !name.is_empty() => format!("the name of the field \"{name}\""),
        ("REQUEST_COOKIES", name) if !name.is_empty() => format!("the cookie \"{name}\""),
        ("REQUEST_COOKIES_NAMES", name) if !name.is_empty() => format!("the name of the cookie \"{name}\""),
        ("REQUEST_HEADERS", name) if !name.is_empty() => format!("the header \"{name}\""),
        ("FILES" | "FILES_NAMES", _) => "the name of an uploaded file".to_owned(),
        ("REQUEST_FILENAME" | "REQUEST_BASENAME" | "REQUEST_URI" | "REQUEST_URI_RAW" | "PATH_INFO", _) => {
            "the address of the page".to_owned()
        }
        ("QUERY_STRING", _) => "the address behind the question mark".to_owned(),
        ("REQUEST_BODY", _) => "the body of the request".to_owned(),
        ("REQUEST_LINE", _) => "the first line of the request".to_owned(),
        ("REQUEST_METHOD", _) => "the method".to_owned(),
        _ => part.to_owned(),
    }
}

fn choose<'w>(screen: &Screen, wishes: &'w [Wish], all: &[Exception], doubt: Option<&str>) -> Option<&'w Wish> {
    let mut parts: Vec<_> = all.iter().map(|one| one.part.as_deref().map_or_else(|| "everything there".to_owned(), spoken)).collect();
    parts.sort_unstable();
    parts.dedup();
    let more = if parts.len() == 1 { parts.remove(0) } else { format!("{} parts of the request", parts.len()) };
    let mut choices: Vec<_> = wishes.iter().map(|wish| Choice { what: wish.what.clone(), more: more.clone() }).collect();
    let no = Choice { what: "Nowhere".to_owned(), more: "nothing changes".to_owned() };
    let question = "Where should this be let through from now on?";
    if let Some(doubt) = doubt {
        screen.warn(format_args!("This may be a real attack.\n{doubt}"));
        println!();
        // Whoever only presses Enter is on the safe side.
        choices.insert(0, no);
        return screen.choose("", question, &choices).checked_sub(1).map(|at| &wishes[at]);
    }
    choices.push(no);
    wishes.get(screen.choose("", question, &choices))
}

/// Those lines that are not in the file yet.
fn missing(file: &Path, lines: Vec<String>) -> Vec<String> {
    let text = fs::read_to_string(file).unwrap_or_default();
    let known: Vec<_> = text.lines().map(|line| words(line.split(" #").next().unwrap_or_default())).collect();
    let mut new: Vec<String> = Vec::new();
    for line in lines {
        if !known.contains(&words(&line)) && !new.contains(&line) {
            new.push(line);
        }
    }
    new
}

fn words(line: &str) -> Vec<&str> {
    line.split_whitespace().collect()
}

/// Writes the lines at the end of the file, and returns what stood in it before.
fn write(file: &Path, number: u64, rules: &[Rule], lines: &[String]) -> Option<String> {
    let before = match fs::read_to_string(file) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => fail(format_args!("{} cannot be read: {e}", file.display())),
    };
    let mut text = before.clone().unwrap_or_else(|| allowed::HEAD.to_owned());
    if !text.ends_with('\n') {
        text.push('\n');
    }
    let message = rules.first().map_or("", |rule| rule.message);
    let _ = writeln!(text, "\n# Refusal {number}, allowed on {}: {message}", &clock::iso(clock::since_1970())[..10]);
    lines.iter().for_each(|line| _ = writeln!(text, "{line}"));
    if let Err(e) = put(file, &text) {
        let root = if e.kind() == io::ErrorKind::PermissionDenied { " Only root may do that: sudo jetgate allow ..." } else { "" };
        fail(format_args!(
            "{} cannot be written: {e}.{root}\nNothing was changed. These lines belong into it, and then: jetgate reload\n  {}",
            file.display(),
            lines.join("\n  ")
        ));
    }
    before
}

fn restore(file: &Path, before: Option<String>) {
    let done = match before {
        Some(text) => put(file, &text),
        None => fs::remove_file(file),
    };
    if let Err(e) = done {
        eprintln!("{} still has the new lines, because it cannot be written: {e}. Take them out by hand.", file.display());
    }
}

/// Writes all of it or nothing: whoever reads the file at this moment finds the old one or the new one.
fn put(file: &Path, text: &str) -> io::Result<()> {
    let new = file.with_extension(format!("new-{}", std::process::id()));
    let done = fs::write(&new, text).and_then(|()| fs::File::open(&new)?.sync_all()).and_then(|()| fs::rename(&new, file));
    if done.is_err() {
        let _ = fs::remove_file(&new);
    }
    done
}

/// `back`: the change to return to, if the lines were written.
fn json(number: u64, file: &Path, lines: &[String], doubt: Option<&str>, back: Option<&str>) -> String {
    let lines: Vec<_> = lines.iter().map(|line| quote(line)).collect();
    let mut said = format!("{{\"number\":{number},\"file\":{},\"lines\":[{}]", quote(&file.display().to_string()), lines.join(","));
    if let Some(doubt) = doubt {
        let _ = write!(said, ",\"doubt\":{}", quote(doubt));
    }
    let _ = write!(said, ",\"written\":{}", back.is_some());
    if let Some(back) = back.and_then(|back| back.parse::<u64>().ok()) {
        let _ = write!(said, ",\"back\":{back}");
    }
    said + "}\n"
}

impl Rule<'_> {
    fn kind(&self) -> Option<&'static (&'static str, &'static str, bool)> {
        KINDS.iter().find(|(start, ..)| self.number.len() == 6 && self.number.starts_with(start))
    }
}
