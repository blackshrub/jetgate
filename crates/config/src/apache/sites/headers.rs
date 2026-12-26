//! What answers and requests carry along: headers, how long browsers keep a file, types, sizes and times.
use super::{Line, Sites, Word, all, last, values};
use crate::{
    nginx::{make, word},
    value::plain,
};

/// The endings that files of a type have.
const ENDINGS: &[(&str, &str)] = &[
    ("text/html", "html htm"),
    ("text/css", "css"),
    ("text/javascript", "js mjs"),
    ("application/javascript", "js mjs"),
    ("application/x-javascript", "js mjs"),
    ("application/json", "json"),
    ("application/ld+json", "jsonld"),
    ("application/manifest+json", "webmanifest"),
    ("text/xml", "xml"),
    ("application/xml", "xml"),
    ("application/rss+xml", "rss"),
    ("application/atom+xml", "atom"),
    ("text/plain", "txt"),
    ("text/calendar", "ics"),
    ("text/markdown", "md"),
    ("text/vtt", "vtt"),
    ("text/x-component", "htc"),
    ("image/gif", "gif"),
    ("image/jpeg", "jpg jpeg"),
    ("image/jpg", "jpg jpeg"),
    ("image/png", "png"),
    ("image/webp", "webp"),
    ("image/avif", "avif"),
    ("image/svg+xml", "svg"),
    ("image/x-icon", "ico"),
    ("image/vnd.microsoft.icon", "ico"),
    ("image/bmp", "bmp"),
    ("image/tiff", "tif tiff"),
    ("font/woff", "woff"),
    ("font/woff2", "woff2"),
    ("font/ttf", "ttf"),
    ("font/otf", "otf"),
    ("font/opentype", "otf"),
    ("font/truetype", "ttf"),
    ("application/font-woff", "woff"),
    ("application/font-woff2", "woff2"),
    ("application/x-font-woff", "woff"),
    ("application/x-font-ttf", "ttf"),
    ("application/x-font-opentype", "otf"),
    ("application/vnd.ms-fontobject", "eot"),
    ("video/mp4", "mp4"),
    ("video/webm", "webm"),
    ("video/ogg", "ogv"),
    ("audio/mpeg", "mp3"),
    ("audio/ogg", "ogg oga"),
    ("application/pdf", "pdf"),
    ("application/zip", "zip"),
    ("application/wasm", "wasm"),
];

const UNITS: &[(&str, u64)] =
    &[("year", 31_536_000), ("month", 2_592_000), ("week", 604_800), ("day", 86_400), ("hour", 3_600), ("minute", 60), ("second", 1)];

/// 2592000 seconds are `30d`.
fn span(seconds: u64) -> String {
    let unit = [(86_400, "d"), (3_600, "h"), (60, "m")].into_iter().find(|(long, _)| seconds > 0 && seconds.is_multiple_of(*long));
    let (long, unit) = unit.unwrap_or((1, "s"));
    format!("{}{unit}", seconds / long)
}

/// 1048576 bytes are `1MB`.
fn bytes(count: u64) -> String {
    let unit = [(1 << 30, "GB"), (1 << 20, "MB"), (1 << 10, "KB")].into_iter().find(|(large, _)| count.is_multiple_of(*large));
    unit.map_or(count.to_string(), |(large, unit)| format!("{}{unit}", count / large))
}

/// The seconds in `access plus 1 month 2 days` or `A2592000`, and whether they count from the last change of the file.
fn seconds(text: &str) -> Option<(u64, bool)> {
    let text = text.to_ascii_lowercase();
    if let Some(short) = text.strip_prefix(['a', 'm']).and_then(|short| short.parse().ok()) {
        return Some((short, text.starts_with('m')));
    }
    let mut words = text.split_whitespace();
    let from_change = match words.next()? {
        "access" | "now" => false,
        "modification" => true,
        _ => return None,
    };
    let words: Vec<_> = words.filter(|word| *word != "plus").collect();
    let mut sum = 0u64;
    for pair in words.chunks(2) {
        let (_, long) = UNITS.iter().find(|(name, _)| Some(*name) == pair.get(1).map(|unit| unit.trim_end_matches('s')))?;
        sum = sum.checked_add(pair[0].parse::<u64>().ok()?.checked_mul(*long)?)?;
    }
    (!words.is_empty()).then_some((sum, from_change))
}

/// Our value for a variable of Apache. Above the sites nobody knows whether there is TLS.
fn value(name: &str, tls: Option<bool>) -> Option<&'static str> {
    Some(match (name, tls) {
        ("HTTPS", Some(true)) => "on",
        ("HTTPS", Some(false)) => "off",
        ("REQUEST_SCHEME", Some(true)) => "https",
        ("REQUEST_SCHEME", Some(false)) => "http",
        ("HTTP_HOST" | "SERVER_NAME", _) => "{host}",
        ("REMOTE_ADDR", _) => "{client}",
        ("SSL_PROTOCOL", _) => "{tls}",
        ("SSL_CIPHER", _) => "{tls.cipher}",
        _ => return None,
    })
}

/// The value of a header with our values in it, or the first code that jetgate has no value for.
fn text(from: &str, tls: Option<bool>) -> Result<String, String> {
    if let Some(expression) = from.strip_prefix("expr=") {
        let name = expression.strip_prefix("%{").and_then(|rest| rest.strip_suffix('}'));
        return name.and_then(|name| value(name, tls)).map(str::to_owned).ok_or_else(|| from.to_owned());
    }
    let (mut out, mut rest) = (String::new(), from);
    while let Some((before, code)) = rest.split_once('%') {
        let (name, after) = code.strip_prefix('{').and_then(|inner| inner.split_once('}')).unwrap_or(("", code));
        let sign = after.chars().next().map_or("", |sign| &after[..sign.len_utf8()]);
        let after = &after[sign.len()..];
        let ours = match (sign, name) {
            ("%", "") => Some("%".to_owned()),
            ("i", "Host" | "host") => Some("{host}".to_owned()),
            ("i", name) if !name.is_empty() => Some(format!("{{header.{}}}", name.to_ascii_lowercase())),
            ("s" | "e", name) => value(name, tls).map(str::to_owned),
            _ => None,
        };
        out += &plain(before);
        out += &ours.ok_or_else(|| rest[before.len()..rest.len() - after.len()].to_owned())?;
        rest = after;
    }
    Ok(out + &plain(rest))
}

/// Whether a condition holds for every request of a site, or for none.
fn holds(condition: &str, tls: Option<bool>) -> Option<bool> {
    match &*condition.replace([' ', '\'', '"'], "") {
        "env=HTTPS" | "expr=%{HTTPS}==on" | "expr=%{HTTPS}-eqon" => tls,
        "env=!HTTPS" | "expr=%{HTTPS}!=on" | "expr=%{HTTPS}==off" => tls.map(|tls| !tls),
        _ => None,
    }
}

fn ending(word: &Word) -> String {
    word.text.trim_start_matches('.').to_ascii_lowercase()
}

/// A header of the answers: its name, its value, whether every answer has it, and our line.
type Header = (String, Option<String>, bool, Line);

impl<'a> Sites<'a> {
    /// All that holds above the sites and in one of them.
    pub fn answers(&mut self, lines: &'a [Line], out: &mut Vec<Line>) {
        let engine = last(lines, "sslengine").or_else(|| last(self.main, "sslengine"));
        let tls = (!std::ptr::eq(lines, self.main)).then(|| engine.is_some_and(|word| word.text.eq_ignore_ascii_case("on")));
        let mut done = Vec::new();
        for line in lines {
            match line.name() {
                "header" | "requestheader" => self.header(line, tls, &mut done, out),
                "addtype" => self.file_type(line, out),
                _ => {}
            }
        }
        out.extend(done.into_iter().map(|(.., line)| line));
        if let Some(line) = all(lines, "adddefaultcharset").next_back() {
            let name = match &*line.words.get(1).map(|word| word.text.to_ascii_lowercase()).unwrap_or_default() {
                "on" => "iso-8859-1".to_owned(),
                name => name.to_owned(),
            };
            out.push(make(line, "charset", vec![word(&line.words[0], name)]));
        }
        if let Some((line, count)) = self.number(lines, "limitrequestbody", "bytes, such as 10485760 for 10 MB") {
            let largest = if count == 0 { "unlimited".to_owned() } else { bytes(count) };
            out.push(make(line, "upload", vec![word(&line.words[0], largest)]));
        }
        // Apache waits this long for every piece that it reads or writes, on both sides.
        if let Some((line, count)) = self.number(lines, "timeout", "seconds, such as 60") {
            for what in ["body", "send", "app-send", "answer"] {
                out.push(make(line, "timeout", vec![word(&line.words[0], what), word(&line.words[0], span(count))]));
            }
        }
        let short = last(lines, "keepalivetimeout").filter(|word| word.text.ends_with("ms"));
        let idle = match (short, all(lines, "keepalivetimeout").next_back()) {
            (Some(short), Some(line)) => Some((line, short.text.clone())),
            _ => self.number(lines, "keepalivetimeout", "seconds, such as 5").map(|(line, count)| (line, span(count))),
        };
        if let Some((line, time)) = idle {
            out.push(make(line, "timeout", vec![word(&line.words[0], "idle"), word(&line.words[0], time)]));
        }
    }

    /// The number in the last line with this name.
    fn number(&mut self, lines: &'a [Line], name: &'static str, what: &str) -> Option<(&'a Line, u64)> {
        let line = all(lines, name).next_back()?;
        let number = line.words.get(1).and_then(|word| word.text.parse().ok());
        if number.is_none() {
            self.wrong(line.at(), format!("\"{}\" is not a number", self.shown(line)), format!("Write the number of {what}."));
        }
        Some((line, number?))
    }

    fn file_type(&mut self, line: &Line, out: &mut Vec<Line>) {
        let Some(kind) = line.words.get(1).filter(|_| line.words.len() > 2) else { return };
        if kind.text.to_ascii_lowercase().contains("httpd") {
            self.wrong(
                line.at(),
                format!("\"{}\" makes programs of these files, and PHP comes with a later step", self.shown(line)),
                "Take the line out, and write the way to PHP into the site in our own language: php /run/php/php-fpm.sock",
            );
            return;
        }
        let mut words = vec![word(kind, &*kind.text)];
        words.extend(line.words[2..].iter().map(|one| word(one, ending(one))));
        out.push(make(line, "type", words));
    }

    /// `Header` and `RequestHeader`.
    fn header(&mut self, line: &Line, tls: Option<bool>, done: &mut Vec<Header>, out: &mut Vec<Line>) {
        let is_request = line.name() == "requestheader";
        let mut words = &line.words[1..];
        let is = |word: Option<&Word>, name: &str| word.is_some_and(|word| word.text.eq_ignore_ascii_case(name));
        let always = is(words.first(), "always");
        if always || is(words.first(), "onsuccess") {
            words = &words[1..];
        }
        if is(words.last(), "early") {
            words = &words[..words.len() - 1];
        }
        let shown = format!("\"{}\"", self.shown(line));
        let action = words.first().map(|word| word.text.to_ascii_lowercase()).unwrap_or_default();
        let needed = if action == "unset" { 2 } else { 3 };
        let Some(name) = words.get(1).filter(|_| words.len() >= needed || action == "echo") else {
            self.wrong(line.at(), format!("{shown} has no name or no value"), "Write it like: Header set X-Frame-Options DENY");
            return;
        };
        let (place, name) = (name, name.text.trim_end_matches(':'));
        let ours = if is_request { "app-header" } else { "header" };
        match &*action {
            "set" | "unset" | "add" | "append" | "merge" => {}
            "setifempty" if is_request => {}
            "setifempty" => {
                self.wrong(
                    line.at(),
                    format!("{shown} keeps what the application says, and jetgate would write over it"),
                    format!("Write \"Header set {name}\" if this value may always hold. If not, let the application send it."),
                );
                return;
            }
            "echo" => {
                self.wrong(
                    line.at(),
                    format!("{shown} sends headers of the visitor back, and jetgate does that for one name at a time"),
                    "Take it out, and write a line for each name in our own language: header X-Id {header.x-id}",
                );
                return;
            }
            _ => {
                self.wrong(
                    line.at(),
                    format!("{shown} changes a part of {name}, and jetgate only sets or removes a whole header"),
                    format!("Write the whole value with \"set\", or let the application send {name} the way you want it."),
                );
                return;
            }
        }
        if let Some(condition) = words.get(needed) {
            match holds(&condition.text, tls) {
                Some(true) => {}
                Some(false) => return self.note(line.at(), format!("{} never holds in this site, so {name} is left out", condition.text)),
                None => {
                    let rest: Vec<_> = line.words[1..].iter().map(|word| &*word.text).filter(|text| *text != condition.text).collect();
                    self.wrong(
                        line.at(),
                        format!("jetgate has no condition for a header, so {name} would not go by \"{}\"", condition.text),
                        format!("To have it always, write: {} {}. If not, take the line out.", self.spelled(line.at()), rest.join(" ")),
                    );
                    return;
                }
            }
        }
        let text = match words.get(2).filter(|_| action != "unset").map(|from| text(&from.text, tls)).transpose() {
            Ok(text) => text,
            Err(code) => {
                self.wrong(
                    line.at(),
                    format!("jetgate has no value for {code}, so {name} would be wrong"),
                    "Write a fixed text, or take the line out. Our own language has {host}, {client}, {tls}, {time} and {header.x-y}.",
                );
                return;
            }
        };
        let key = name.to_ascii_lowercase();
        let by_itself = match (&*key, text.as_deref()) {
            ("x-forwarded-for", Some("{client}")) | ("x-forwarded-host", Some("{host}")) => is_request,
            ("x-forwarded-proto", Some(text)) => is_request && tls.is_some_and(|tls| text == if tls { "https" } else { "http" }),
            ("connection" | "keep-alive" | "transfer-encoding", _) => true,
            _ => false,
        };
        if by_itself {
            if self.is_new(&format!("{ours} {key}")) {
                self.note(line.at(), format!("jetgate takes care of {name} by itself"));
            }
            return;
        }
        let about = match (&*action, is_request) {
            ("setifempty", _) => format!("jetgate always sets {name}, and Apache only if the visitor did not send it"),
            ("add" | "append" | "merge", true) => format!("jetgate sets {name} anew, and Apache also keeps what the visitor sent"),
            ("append" | "merge", _) => {
                format!("jetgate sends {name} as a line of its own, and Apache adds it to the one that is there. It means the same")
            }
            _ => String::new(),
        };
        if !about.is_empty() && self.is_new(&about) {
            self.note(line.at(), about);
        }
        let sign = match &*action {
            "unset" => "-",
            "add" | "append" | "merge" if !is_request => "+",
            _ => "",
        };
        let mut new = vec![word(place, format!("{sign}{name}"))];
        new.extend(text.iter().map(|text| word(place, &**text)));
        if is_request {
            return out.push(make(line, ours, new));
        }
        if !always && sign != "-" {
            new.push(word(place, "ok"));
        }
        // Apache keeps two lists. A line changes only its own, and ours writes over what the application sent.
        if sign != "+" {
            done.retain(|(known, value, every, _)| *known != key || (value.is_some() && *every != always));
        }
        if sign == "-" && done.iter().any(|(known, ..)| *known == key) {
            return;
        }
        let new = make(line, ours, new);
        match done.iter_mut().find(|(known, value, ..)| *known == key && *value == text) {
            Some(same) if always => *same = (key, text, always, new),
            Some(_) => {}
            None => done.push((key, text, always, new)),
        }
    }

    /// The seconds of a line about how long browsers keep something.
    fn kept_for(&mut self, line: &Line, when: Option<&Word>) -> Option<u64> {
        let found = when.and_then(|when| seconds(&when.text));
        if let Some((seconds, false)) = found {
            return Some(seconds);
        }
        // A line above the sites is read for each of them.
        if self.is_new(&format!("{:?}", line.at())) {
            let shown = format!("\"{}\"", self.shown(line));
            match found {
                Some((seconds, _)) => {
                    let when = when.map(|when| when.text.to_ascii_lowercase()).unwrap_or_default();
                    let is_long = when.starts_with("mod");
                    let instead = if is_long { when.replacen("modification", "access", 1) } else { format!("A{seconds}") };
                    self.wrong(
                        line.at(),
                        format!("{shown} counts from the last change of a file, and jetgate only from the visit"),
                        format!("Write \"{instead}\". Browsers ask again after that, and get a short answer if nothing changed."),
                    );
                }
                None => {
                    self.wrong(line.at(), format!("{shown} has no time that jetgate can read"), "Write it like \"access plus 1 month\".")
                }
            }
        }
        None
    }

    /// How long browsers keep the files of a site. What stands above the sites holds here too.
    pub fn kept(&mut self, lines: &'a [Line], out: &mut Vec<Line>) {
        let main = self.main;
        let named = |name: &str| -> Vec<&'a Line> { main.iter().chain(lines).filter(|line| line.name() == name).collect() };
        let (default, mut by_type, own) = (named("expiresdefault"), named("expiresbytype"), named("addtype"));
        let is_on = named("expiresactive").last().is_some_and(|line| values(line).eq_ignore_ascii_case("on"));
        if !is_on {
            if let Some(line) = default.first().or(by_type.first()).filter(|_| named("expiresactive").is_empty() && self.is_new("expires"))
            {
                self.note(line.at(), "without \"ExpiresActive On\" Apache does nothing with the lines about how long browsers keep a file");
            }
            return;
        }
        let usual = default.last().and_then(|line| self.kept_for(line, line.words.get(1)));
        if let (Some(line), Some(time)) = (default.last(), usual) {
            out.push(make(line, "expires", vec![word(&line.words[0], span(time))]));
        }
        // A whole group such as image/* counts less than a type.
        by_type.sort_by_key(|line| !line.words.get(1).is_some_and(|kind| kind.text.ends_with("/*")));
        let mut endings: Vec<(String, u64, &Line)> = Vec::new();
        for line in by_type {
            let Some(time) = self.kept_for(line, line.words.get(2)) else { continue };
            let kind = line.words[1].text.to_ascii_lowercase();
            let fits = |one: &str| kind.strip_suffix('*').map_or(one.eq_ignore_ascii_case(&kind), |group| one.starts_with(group));
            let mut known: Vec<_> =
                ENDINGS.iter().filter(|(one, _)| fits(one)).flat_map(|(_, all)| all.split(' ').map(str::to_owned)).collect();
            let own = own.iter().filter(|line| line.words.get(1).is_some_and(|one| fits(&one.text)));
            known.extend(own.flat_map(|line| line.words[2..].iter().map(ending)));
            if known.is_empty() && self.is_new(&format!("{:?}", line.at())) {
                self.wrong(
                    line.at(),
                    format!("jetgate goes by the ending of a file here, and it does not know one for {kind}"),
                    format!(
                        "Say which one it is in a line of its own, such as: AddType {kind} .{}",
                        kind.rsplit(['/', '-', '.']).next().unwrap_or_default()
                    ),
                );
            }
            for ending in known {
                endings.retain(|(one, ..)| *one != ending);
                endings.push((ending, time, line));
            }
        }
        let mut blocks: Vec<(u64, Line)> = Vec::new();
        for (ending, time, line) in endings.into_iter().filter(|(_, time, _)| Some(*time) != usual) {
            let head = word(&line.words[1], format!("*.{ending}"));
            match blocks.iter_mut().find(|(one, _)| *one == time) {
                Some((_, block)) => block.words.push(head),
                None => {
                    let expires = make(line, "expires", vec![word(&line.words[1], span(time))]);
                    blocks.push((time, Line { words: vec![head], block: Some(vec![expires]), ..Line::default() }));
                }
            }
        }
        if let Some((_, block)) = blocks.first().filter(|_| self.is_new("by ending")) {
            self.note(
                block.at(),
                "how long browsers keep a type goes by the ending of the file here, so answers of an application are left as they are",
            );
        }
        out.extend(blocks.into_iter().map(|(_, block)| block));
    }
}
