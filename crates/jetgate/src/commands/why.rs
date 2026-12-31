//! What `jetgate why` says: from the number that a refused visitor reads out to the line that has decided.
use super::{Asked, Display, OsStr, fail, names_process, refuse, tell};
use crate::{clock, control::Server, errors};
use std::fmt::Write as _;
use tokens::json::quote;

/// So many signs of a request stand in the list.
const LONGEST: usize = 100;

pub fn why(asked: &mut Asked) -> bool {
    let number = if names_process(&asked.free) { None } else { number(asked) };
    let text = ask(&asked.server("why"), number);
    let refusals = refusals(&text);
    match (number, asked.json) {
        (Some(_), true) => tell(&refusals.iter().map(|refusal| refusal.json() + "\n").collect::<String>()),
        (Some(_), false) => tell(&refusals.iter().map(Refusal::page).collect::<String>()),
        (None, true) => tell(&format!("[{}]\n", refusals.iter().map(Refusal::json).collect::<Vec<_>>().join(","))),
        (None, false) => tell(&list(&refusals)),
    }
}

/// What the server has noted about this refusal, or about the last ones.
pub fn ask(server: &Server, number: Option<u64>) -> String {
    let word = number.map_or_else(|| "why".to_owned(), |number| format!("why {number}"));
    let text = match server.ask(&word) {
        Ok(Ok(text)) => plain(&text),
        Ok(Err(text)) => fail(text.trim_end()),
        Err(e) => fail(format_args!("The server has not answered: {e}")),
    };
    if let (Some(number), Some(last)) = (number, text.strip_prefix("last ")) {
        fail(missing(number, last.trim().parse().unwrap_or(0)));
    }
    text
}

pub fn refusals(text: &str) -> Vec<Refusal<'_>> {
    text.split("\n\n").filter(|text| !text.trim().is_empty()).map(Refusal::of).collect()
}

/// The number, also in groups as the page of the visitor writes it, whether these are one word or several.
pub fn number(asked: &mut Asked) -> Option<u64> {
    let mut number = digits(asked.free.first()?)?;
    asked.free.remove(0);
    let is_grouped = number.len() <= 3;
    while let Some(group) = asked.free.first().filter(|_| is_grouped).and_then(|word| digits(word)).filter(|group| group.len() == 3) {
        number.push_str(&group);
        asked.free.remove(0);
    }
    Some(number.parse().unwrap_or_else(|_| refuse(format_args!("{number} is too long for the number of a refusal."))))
}

fn digits(word: &OsStr) -> Option<String> {
    let digits: String = word.to_str()?.chars().filter(|c| !matches!(c, ' ' | '\u{a0}' | '\u{202f}' | '-')).collect();
    Some(digits).filter(|digits| !digits.is_empty() && digits.bytes().all(|c| c.is_ascii_digit()))
}

/// A visitor has written a part of it, so nothing in it may move or hide what a terminal shows.
pub fn plain(text: &str) -> String {
    let is_hidden = |c: char| {
        c != '\n' && c.is_control()
            || matches!(c, '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
    };
    text.chars().map(|c| if is_hidden(c) { ' ' } else { c }).collect()
}

pub fn grouped(number: u64) -> String {
    errors::grouped(number).replace('\u{a0}', " ")
}

fn missing(number: u64, last: u64) -> String {
    let detail = match last {
        0 => "This server has no refusals on file.".to_owned(),
        _ if number > last => format!("The latest refusal on file is {}.", grouped(last)),
        _ => "Records can expire after 30 days or when the store reaches 64 MB.".to_owned(),
    };
    format!("Refusal {} is unavailable. {detail} Check the number and the server. List recent refusals with: jetgate why", grouped(number))
}

fn list(refusals: &[Refusal]) -> String {
    if refusals.is_empty() {
        return "This server has no refusals on file.\n".to_owned();
    }
    let rows: Vec<_> = refusals
        .iter()
        .map(|one| {
            let (request, mut short) = (one.get("request"), String::new());
            short.extend(request.chars().take(LONGEST));
            if short.len() < request.len() {
                short.push_str(" ...");
            }
            [
                grouped(one.number()),
                one.time(),
                one.get("status").to_owned(),
                if one.is_watched() { "watched" } else { one.get("kind") }.to_owned(),
                one.get("client").to_owned(),
                short,
            ]
        })
        .collect();
    let head = ["Number", "Time (UTC)", "Status", "Reason", "Visitor", "Request"].map(str::to_owned);
    let wide = |at: usize| rows.iter().chain([&head]).map(|row| row[at].chars().count()).max().unwrap_or(0);
    let wide: [usize; 5] = std::array::from_fn(wide);
    let mut said = String::new();
    for row in [&head].into_iter().chain(&rows) {
        let _ = write!(said, "{:>1$}", row[0], wide[0]);
        row[1..5].iter().zip(&wide[1..]).for_each(|(value, &wide)| _ = write!(said, "  {value:wide$}"));
        let _ = writeln!(said, "  {}", row[5]);
    }
    said + "More about one of them: jetgate why NUMBER\n"
}

/// A rule of the firewall that has found something.
pub struct Rule<'t> {
    pub number: &'t str,
    pub message: &'t str,
    /// The parts of the request in which it was.
    pub parts: Vec<&'t str>,
    pub found: &'t str,
}

impl Rule<'_> {
    /// Whether it only adds up what the others have found.
    pub fn adds_up(&self) -> bool {
        self.number.len() == 6 && ["949", "959", "980"].iter().any(|start| self.number.starts_with(start))
    }
}

/// What the server has noted: names and their values.
pub struct Refusal<'t>(Vec<(&'t str, &'t str)>);

impl<'t> Refusal<'t> {
    pub fn of(text: &'t str) -> Self {
        Self(text.lines().filter_map(|line| line.split_once(' ')).collect())
    }

    fn all(&self, name: &str) -> impl Iterator<Item = &'t str> {
        self.0.iter().filter(move |(one, _)| *one == name).map(|(_, value)| *value)
    }

    /// Nothing if the server has not noted it.
    pub fn get(&self, name: &str) -> &'t str {
        self.all(name).next().unwrap_or_default()
    }

    /// Whether the firewall would have refused it if it did more than watch.
    pub fn is_watched(&self) -> bool {
        !self.get("watched").is_empty()
    }

    pub fn number(&self) -> u64 {
        self.get("number").parse().unwrap_or(0)
    }

    fn moment(&self) -> String {
        clock::iso(self.get("time").parse::<u64>().unwrap_or(0) / 1000)
    }

    pub fn time(&self) -> String {
        let time = self.moment();
        format!("{} {}", &time[..10], &time[11..19])
    }

    /// The rules of the firewall that have found something.
    pub fn rules(&self) -> impl Iterator<Item = Rule<'t>> {
        let starts = self.0.iter().enumerate().filter(|(_, (name, _))| *name == "rule");
        starts.map(|(at, (_, rule))| {
            let (number, message) = rule.split_once(' ').unwrap_or((rule, ""));
            let own = || self.0[at + 1..].iter().take_while(|(name, _)| matches!(*name, "part" | "found"));
            let all = |wanted: &'static str| own().filter(move |(name, _)| *name == wanted).map(|(_, value)| *value);
            Rule { number, message, parts: all("part").collect(), found: all("found").next().unwrap_or_default() }
        })
    }

    pub fn page(&self) -> String {
        let what = if self.is_watched() { "Let through, because the firewall only watches:" } else { "Refusal" };
        let mut said = format!("{what} {}, {} UTC\n\n", grouped(self.number()), self.time());
        let mut write = |name: &str, value: &dyn Display| _ = writeln!(said, "{name:<12} {value}");
        write("Visitor", &self.get("client"));
        write("Request", &self.get("request"));
        write("Answer", &self.get("status"));
        if !self.get("id").is_empty() {
            write("Request ID", &self.get("id"));
        }
        if !self.get("line").is_empty() {
            write(if self.is_watched() { "Watched by" } else { "Refused by" }, &self.get("line"));
            write("", &self.get("text"));
        }
        for (at, Rule { number, message, parts, found }) in self.rules().enumerate() {
            write(if at == 0 { "Rules" } else { "" }, &format_args!("{number} {message}"));
            if !parts.is_empty() {
                let found = if found.is_empty() { String::new() } else { format!(": {found}") };
                write("", &format_args!("  in {}{found}", parts.join(", ")));
            }
        }
        if !self.get("detail").is_empty() {
            write("Reason", &self.get("detail"));
        }
        if let Some((how, lines)) = self.cure() {
            let _ = writeln!(said, "\nIf that was a mistake, {how}");
            lines.iter().for_each(|line| _ = writeln!(said, "{:<12} {line}", ""));
        }
        said
    }

    /// What lets the visitor in: a sentence, and what to write.
    fn cure(&self) -> Option<(String, Vec<String>)> {
        let (client, text, detail) = (self.get("client"), self.get("text"), self.get("detail"));
        let one = |how: &str, line: String| Some((how.to_owned(), vec![line]));
        match self.get("kind") {
            _ if self.get("kind") != "firewall" && text.is_empty() => None,
            // Files of nginx take one address in a line, and those of other servers have lines of their own for it.
            "access" if text.starts_with("allow ") && !text.ends_with(';') => {
                one("write this address into that line as well:", client.to_owned())
            }
            "access" if text.starts_with("deny ") && !text.starts_with("deny from ") => {
                let end = if text.ends_with(';') { ";" } else { "" };
                one("write this in a line of its own above that line, within the same braces:", format!("allow {client}{end}"))
            }
            "limit" if detail.contains("rate") => Some(("raise the rate or the burst of this limit.".to_owned(), vec![])),
            "limit" => Some(("raise the number of this limit.".to_owned(), vec![])),
            "upload" => {
                let length = detail.strip_prefix("The body has ").and_then(|rest| rest.split_once(" bytes")?.0.parse::<u64>().ok());
                match length.filter(|_| text.starts_with("upload ")) {
                    Some(length) => one("write this instead of that line, or more:", format!("upload {}MB", length.div_ceil(1_000_000))),
                    None => Some(("write a higher number into that line.".to_owned(), vec![])),
                }
            }
            "firewall" => {
                let has_rule = self.rules().any(|rule| !rule.adds_up());
                let how = "let it through. This asks where, and changes nothing before:";
                has_rule.then(|| one(how, format!("jetgate allow {}", self.number())))?
            }
            _ => None,
        }
    }

    pub fn json(&self) -> String {
        let mut said = format!("{{\"number\":{},\"time\":{}", self.number(), quote(&self.moment()));
        if self.is_watched() {
            said.push_str(",\"watched\":true");
        }
        for name in ["kind", "status", "client", "request", "site", "id", "line", "text", "detail"] {
            match self.get(name) {
                "" => {}
                status if name == "status" => _ = write!(said, ",\"status\":{}", status.parse::<u16>().unwrap_or(0)),
                value => _ = write!(said, ",\"{name}\":{}", quote(value)),
            }
        }
        let rule = |rule: Rule| {
            let parts: Vec<_> = rule.parts.iter().map(|part| quote(part)).collect();
            let (id, message, found) = (quote(rule.number), quote(rule.message), quote(rule.found));
            format!("{{\"id\":{id},\"message\":{message},\"parts\":[{}],\"found\":{found}}}", parts.join(","))
        };
        let rules: Vec<_> = self.rules().map(rule).collect();
        if !rules.is_empty() {
            let _ = write!(said, ",\"rules\":[{}]", rules.join(","));
        }
        said + "}"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(words: &[&str]) -> (Option<u64>, usize) {
        let mut asked = Asked { free: words.iter().map(Into::into).collect(), ..Asked::default() };
        (number(&mut asked), asked.free.len())
    }

    #[test]
    fn a_number_comes_as_somebody_reads_or_copies_it() {
        for words in [&["4821093"][..], &["4 821 093"], &["4\u{a0}821\u{a0}093"], &["4-821-093"], &["4", "821", "093"]] {
            assert_eq!(asked(words), (Some(4_821_093), 0), "{words:?}");
        }
        assert_eq!(asked(&["4821093", "123"]), (Some(4_821_093), 1));
        assert_eq!(asked(&["4", "821", "/etc/jetgate"]), (Some(4821), 1));
        assert_eq!(asked(&["/etc/jetgate"]), (None, 1));
        assert_eq!(asked(&[]), (None, 0));
    }

    #[test]
    fn the_cure_fits_the_line() {
        let cure = |text: &str| Refusal::of(text).cure().map(|(how, lines)| format!("{how} {}", lines.join(" | "))).unwrap_or_default();
        assert!(cure("kind access\nclient 192.0.2.7\ntext deny all").ends_with("within the same braces: allow 192.0.2.7"));
        assert!(cure("kind access\nclient 192.0.2.7\ntext deny all;").ends_with(" allow 192.0.2.7;"));
        assert!(cure("kind access\nclient 192.0.2.7\ntext allow 10.0.0.0/8").ends_with("into that line as well: 192.0.2.7"));
        assert!(cure("kind upload\ntext upload 1MB\ndetail The body has 1048577 bytes, and 1048576 are allowed.").ends_with(" upload 2MB"));
        let rules = cure("number 12\nkind firewall\nrule 942100 SQL\npart ARGS:a\nrule 949110 Score");
        assert!(rules.ends_with(": jetgate allow 12"), "{rules}");
        assert_eq!(cure("number 12\nkind firewall\nrule 949110 Score"), "");
        assert_eq!(cure("kind login\ntext login ./users"), "");
        // These are lines of Apache and HAProxy, where "allow" is written in another way.
        for text in ["deny from all", "Require ip 10.0.0.0/8", "http-request deny if !inside"] {
            assert_eq!(cure(&format!("kind access\nclient 192.0.2.7\ntext {text}")), "", "{text}");
        }
        assert_eq!(cure("kind access\ndetail No certificate."), "");
    }

    #[test]
    fn nothing_that_a_visitor_sends_moves_the_terminal() {
        assert_eq!(plain("a\u{1b}[2Jb\u{9b}c\u{202e}d\re\nf\u{a0}g"), "a [2Jb c d e\nf\u{a0}g");
    }
}
