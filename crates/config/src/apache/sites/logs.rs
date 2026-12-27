//! What is written about every request: the files of logs, and how their lines look.
use super::{Line, Sites, Word, all, marks};
use crate::{
    nginx::{make, word},
    tree::At,
};

/// The format that jetgate knows by itself.
const COMBINED: &str = "{client} - {user} [{time}] \"{request}\" {status} {sent.body} \"{header.referer}\" \"{header.user-agent}\"";

/// Names that the main file of most systems gives. A file with a site alone uses them without saying what they are.
const USUAL: &[(&str, &str)] = &[
    ("combined", "%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\""),
    ("common", "%h %l %u %t \"%r\" %>s %b"),
    ("CLF", "%h %l %u %t \"%r\" %>s %b"),
    ("vhost_combined", "%v:%p %h %l %u %t \"%r\" %>s %O \"%{Referer}i\" \"%{User-Agent}i\""),
];

/// Takes the first code of a text apart: all of `%!200,304{Referer}i`, then `Referer`, then `i`.
fn code(text: &str) -> (&str, &str, &str) {
    let (mut name, mut rest) = ("", &text[1..]);
    loop {
        if let Some((inner, after)) = rest.strip_prefix('{').and_then(|rest| rest.split_once('}')) {
            (name, rest) = (inner, after);
        } else if rest.starts_with(|sign: char| "<>,!".contains(sign) || sign.is_ascii_digit()) {
            rest = &rest[1..];
        } else {
            break;
        }
    }
    let count = if rest.starts_with('^') { 3 } else { 1 };
    let end = rest.char_indices().nth(count).map_or(rest.len(), |(at, _)| at);
    (&text[..text.len() - rest.len() + end], name, &rest[..end])
}

/// Our value for a code, if there is one.
fn value(name: &str, sign: &str) -> Option<String> {
    let value = match (sign, name) {
        ("%", _) => "%",
        // Nobody asks the computer of a visitor for a name any more, so Apache writes this too.
        ("l", _) => "-",
        ("h" | "a", "c") => "{peer}",
        ("h" | "a", _) => "{client}",
        ("A", _) => "{server.address}",
        ("u", _) => "{user}",
        ("t", "") => "[{time}]",
        ("t", form) => time(form).0,
        ("r", _) => "{request}",
        ("m", _) => "{method}",
        ("U", _) => "{path}",
        ("q", _) => "{?query}",
        ("H", _) => "{protocol}",
        ("s", _) => "{status}",
        ("b" | "B", _) => "{sent.body}",
        ("O", _) => "{sent}",
        ("I", _) => "{request.size}",
        ("D" | "T", _) => "{seconds}",
        ("v", _) => "{site}",
        ("V", _) | ("i", "Host" | "host") => "{host}",
        ("p", "remote") => "{client.port}",
        ("p", _) => "{port}",
        ("P", "" | "pid") => "{process}",
        ("k", _) => "{connection.requests}",
        ("f", _) => "{file}",
        ("x", "SSL_PROTOCOL") | ("c", "version") => "{tls}",
        ("x", "SSL_CIPHER") | ("c", "cipher") => "{tls.cipher}",
        (_, name) => {
            let is_name = !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_-.".contains(&byte));
            return match sign {
                "i" if is_name => Some(format!("{{header.{}}}", name.to_ascii_lowercase())),
                "o" if is_name => Some(format!("{{answer.{}}}", name.to_ascii_lowercase())),
                "C" if is_name => Some(format!("{{cookie.{name}}}")),
                _ => None,
            };
        }
    };
    Some(value.to_owned())
}

/// The value that comes closest to a time in a form of its own, and how it looks.
fn time(form: &str) -> (&'static str, &'static str) {
    match form.strip_prefix("begin:").or_else(|| form.strip_prefix("end:")).unwrap_or(form) {
        "sec" | "msec" | "usec" | "%s" => ("{time.unix}", "1798761599.000"),
        form if form.contains("%Y-%m-%d") || form.contains("%F") => ("{time.iso}", "2026-12-31T23:59:59+00:00"),
        _ => ("{time}", "31/Dec/2026:23:59:59 +0000"),
    }
}

/// What the value says in another way than Apache.
fn difference(code: &str, name: &str, sign: &str) -> Option<String> {
    let unit = match (sign, name) {
        ("D", _) | ("T", "us") => "microseconds",
        ("T", "ms") => "milliseconds",
        ("T", _) => "whole seconds",
        ("k", _) => return Some(format!("{code} counts the first request of a connection as 1 here, and Apache as 0")),
        // This is the usual form, spelled out.
        ("t", "" | "%d/%b/%Y:%H:%M:%S %z") => return None,
        ("t", form) => return Some(format!("{code} becomes {}, which looks like {}", time(form).0, time(form).1)),
        _ if code.starts_with(|sign: char| "%!".contains(sign))
            && code[1..].starts_with(|sign: char| sign == '!' || sign.is_ascii_digit()) =>
        {
            return Some(format!("{code} is in every line here, and Apache writes it only for some answers"));
        }
        _ => return None,
    };
    Some(format!("{code} is in seconds here, and Apache writes {unit}"))
}

/// The file that rotatelogs or cronolog writes, by a name that stays the same from day to day.
fn rotated(command: &str) -> Option<String> {
    let mut words = command.trim_start_matches(['|', '$']).split_ascii_whitespace();
    // The options with a value, and those of them that name the newest file.
    let (with_value, links) = match words.next()?.rsplit('/').next()? {
        "rotatelogs" => ("Lnp", "L"),
        "cronolog" => ("HSlPpdxsz", "HSl"),
        _ => return None,
    };
    // A name with spaces cannot be told from two words.
    if command.contains(['"', '\'']) {
        return None;
    }
    let mut link = None;
    loop {
        let word = words.next()?;
        let Some(option) = word.strip_prefix('-') else {
            return Some(link.map_or_else(|| without_date(word), str::to_owned));
        };
        if let Some((name, value)) = option.strip_prefix('-').map(|long| long.split_once('=').unwrap_or((long, ""))) {
            link = matches!(name, "symlink" | "link" | "hardlink").then_some(value).or(link);
        } else if let Some(at) = option.find(|letter| with_value.contains(letter)) {
            let value = if at + 1 < option.len() { &option[at + 1..] } else { words.next()? };
            link = links.contains(&option[at..=at]).then_some(value).or(link);
        }
    }
}

/// `/var/log/%Y/access.%m-%d.log` without the date is `/var/log/access.log`.
fn without_date(path: &str) -> String {
    let mut parts = Vec::new();
    let mut left = path.split('/').peekable();
    while let Some(part) = left.next() {
        let mut pieces = part.split('%');
        let mut name = pieces.next().unwrap_or_default().to_owned();
        for piece in pieces {
            name.truncate(name.trim_end_matches(['.', '-', '_']).len());
            name.push_str(piece.get(1..).unwrap_or_default());
        }
        if part.contains('%') {
            name = name.trim_start_matches(['-', '_']).to_owned();
            if left.peek().is_none() && (name.is_empty() || name.starts_with('.')) {
                name.insert_str(0, "access");
            }
            if name.is_empty() {
                continue;
            }
        }
        parts.push(name);
    }
    parts.join("/")
}

impl<'a> Sites<'a> {
    /// The logs of one site, or those above the sites. The latter hold for every site that has none of its own.
    pub(super) fn logs(&mut self, lines: &'a [Line], out: &mut Vec<Line>) {
        let logs = |lines: &'a [Line]| lines.iter().filter(|line| matches!(line.name(), "customlog" | "transferlog"));
        let is_site = !std::ptr::eq(lines, self.main);
        // A site without logs has those above it. They stand in it once more if it sets what they go by.
        let changes = |log: &Line| log.words.get(3).and_then(marks::goes_by).is_some_and(|(_, name)| marks::is_set(lines, &name));
        let is_again = is_site && logs(lines).next().is_none() && logs(self.main).any(changes);
        let from = if is_again { self.main } else { lines };
        if let Some(first) = logs(from).next().filter(|_| is_site && logs(self.main).next().is_some()) {
            out.push(make(first, "log", vec![word(&first.words[0], "off")]));
        }
        for line in logs(from) {
            out.extend(self.log(line, from, lines));
        }
    }

    /// `lines` have the formats that the log may name, and `site` says which variables a request has.
    fn log(&mut self, line: &'a Line, lines: &'a [Line], site: &'a [Line]) -> Option<Line> {
        let Some(file) = line.words.get(1) else {
            let name = self.spelled(line.at());
            let fix = format!("Write the file after it, such as {name} /var/log/apache2/access.log");
            self.once(line.at(), format!("\"{name}\" does not say where the log goes"), Some(&fix));
            return None;
        };
        // This is how a site of Apache goes without a log.
        if file.text == "/dev/null" {
            return None;
        }
        let condition = match line.words.get(3) {
            Some(condition) => self.condition(condition, site)?,
            None => None,
        };
        let format = self.format(line, lines);
        let path = if file.text.starts_with('|') { self.path_behind(file) } else { Some(self.path(file)) };
        let mut words = vec![path?];
        words.extend(format.filter(|name| name != "combined").map(|name| word(line.words.get(2).unwrap_or(file), name)));
        if let Some(value) = condition {
            words.extend(["if", &value].map(|text| word(&line.words[3], text)));
        }
        Some(make(line, "log", words))
    }

    /// The file that a program behind `|` writes. jetgate writes files only by itself.
    fn path_behind(&mut self, from: &Word) -> Option<Word> {
        let command = from.text.trim_start_matches(['|', '$']).trim_start();
        let Some(path) = rotated(command) else {
            let text = format!("jetgate writes logs only into files, so nothing would get to \"{command}\"");
            let fix = "Write a file here, such as /var/log/apache2/access.log, and let the program read that file.";
            self.once(from.at, text, Some(fix));
            return None;
        };
        let path = self.path(&word(from, path));
        let program = command.split_ascii_whitespace().next().unwrap_or_default();
        let text =
            format!("this log goes straight into {}, without {program}. A later version of jetgate keeps logs short by itself", path.text);
        self.once(from.at, text, None);
        Some(path)
    }

    /// The name of the format that a log has. A format without a name gets one, and so does a second one with the same name.
    fn format(&mut self, line: &'a Line, lines: &'a [Line]) -> Option<String> {
        let main = self.main;
        let unnamed = |lines| all(lines, "logformat").rfind(|line| line.words.len() == 2).map(|line| &line.words[1]);
        let given = line.words.get(2).or_else(|| unnamed(lines)).or_else(|| unnamed(main));
        let wanted = given.map_or("common", |word| &*word.text);
        let is_it = |name: &str| name.eq_ignore_ascii_case(wanted);
        let named = |lines| all(lines, "logformat").rfind(|line| line.words.get(2).is_some_and(|name| is_it(&name.text)));
        let (name, from) = if let Some(line) = given.and_then(|_| named(lines).or_else(|| named(main))) {
            (&*line.words[2].text, line.words[1].clone())
        } else if let Some((name, text)) = USUAL.iter().find(|(name, _)| is_it(name)) {
            (*name, word(&line.words[0], *text))
        } else if let Some(text) = given.filter(|text| text.text.contains('%')) {
            ("", text.clone())
        } else {
            let mut known: Vec<_> = USUAL.iter().map(|(name, _)| *name).collect();
            known.extend(all(main, "logformat").chain(all(lines, "logformat")).filter_map(|line| Some(&*line.words.get(2)?.text)));
            known.sort_unstable();
            known.dedup();
            let text = format!("no LogFormat has the name \"{wanted}\", so every line of this log would only say \"{wanted}\"");
            self.once(given?.at, text, Some(&format!("Write one of these names: {}", known.join(", "))));
            return None;
        };
        let mut text = self.text(&from)?;
        // Debian counts the head of an answer in as well.
        if name.eq_ignore_ascii_case("combined") && text.replace("{sent}", "{sent.body}") == COMBINED {
            COMBINED.clone_into(&mut text);
        }
        let known = |name: &str| self.formats.iter().find(|line| line.words[1].text == name).map(|line| &*line.words[2].text);
        let wanted = match name {
            "" if text == COMBINED => "combined".to_owned(),
            "" => match self.formats.iter().find(|line| line.words[2].text == text) {
                Some(line) => line.words[1].text.clone(),
                None => format!("custom_{}", self.formats.iter().filter(|line| line.words[1].text.starts_with("custom_")).count() + 1),
            },
            name => name.to_owned(),
        };
        let name = (1..)
            .map(|number| if number == 1 { wanted.clone() } else { format!("{wanted}_{number}") })
            .find(|name| known(name).is_none_or(|known| known == text))?;
        if known(&name).is_none() {
            self.formats.push(make(line, "log-format", vec![word(&from, &*name), word(&from, text)]));
        }
        Some(name)
    }

    /// The formats that logs use, for the place above the sites.
    pub(super) fn formats(&mut self) -> Vec<Line> {
        let mut lines = std::mem::take(&mut self.formats);
        lines.retain(|line| line.words[1].text != "combined" || line.words[2].text != COMBINED);
        lines
    }

    /// A format with our values in it. Something that jetgate cannot write is a problem.
    fn text(&mut self, from: &Word) -> Option<String> {
        let (mut out, mut rest, mut is_whole, mut after_time) = (String::new(), &*from.text, true, None);
        while let Some(first) = rest.chars().next() {
            let mut shown = &rest[..first.len_utf8()];
            let value = match rest.as_bytes() {
                [b'%', ..] => {
                    let (whole, name, sign) = code(rest);
                    shown = whole;
                    let is_time = sign == "t" && !name.is_empty();
                    // Several times with nothing else between them are one time in pieces.
                    let is_piece = |end: &usize| !out[*end..].contains(|sign: char| sign.is_alphanumeric() && sign != 'T');
                    if let Some(end) = after_time.filter(|end| is_time && is_piece(end)) {
                        out.truncate(end);
                        Some(String::new())
                    } else {
                        if let Some(text) = difference(whole, name, sign) {
                            self.once(self.inside(from.at, whole), text, None);
                        }
                        let value = value(name, sign);
                        after_time = value.as_ref().filter(|_| is_time).map(|value| out.len() + value.len()).or(after_time);
                        value
                    }
                }
                [b'\\', b't', ..] => {
                    shown = &rest[..2];
                    Some("\t".to_owned())
                }
                // A line ends by itself, and a backslash would keep the value after it from being filled in.
                [b'\\', b'n' | b'r', ..] | [b'\\', b'\\', b'%', ..] => {
                    shown = &rest[..2];
                    None
                }
                [b'\\', b'%', ..] => None,
                [b'\\', b'\\', ..] => {
                    shown = &rest[..2];
                    Some("\\".to_owned())
                }
                [b'{', ..] => Some("\\{".to_owned()),
                _ => Some(shown.to_owned()),
            };
            if let Some(value) = value {
                out.push_str(&value);
            } else {
                is_whole = false;
                let text = format!("jetgate has nothing that it could write for {shown} in a log");
                let fix = format!("Take {shown} out of the format, or write - in its place so that the others keep theirs.");
                self.once(self.inside(from.at, shown), text, Some(&fix));
            }
            rest = &rest[shown.len()..];
        }
        is_whole.then_some(out)
    }

    /// The place of a code in a long format.
    fn inside(&self, at: At, code: &str) -> At {
        let start = self.spelled(at).find(code).and_then(|start| u32::try_from(start).ok());
        let length = u32::try_from(code.len()).ok();
        start.zip(length).map_or(at, |(start, length)| At { column: at.column + start, length, ..at })
    }
}
