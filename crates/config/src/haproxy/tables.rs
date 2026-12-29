//! The tables in which HAProxy counts the requests of each visitor, and who gets into a site how often.
use super::{conditions::Reader, is_in};
use crate::{
    nginx::{make, word},
    tree::{Line, Word},
};

/// What a table can count here. All three count requests, because "http-request track-sc0" stands with each of them.
const COUNTERS: &str = " conn_cur conn_rate http_req_rate ";
const PATTERN: &str = "Write these lines: http-request track-sc0 src, and below it \
                       http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }";
const STORE: &str = "Write it into this part: stick-table type ip size 100k expire 30s store http_req_rate(10s)";
const REFUSED: &str = "Who is refused here gets nothing of an application, but still the answers of jetgate itself, such as a redirect";
const STATUS: &str = "Write the same number behind each deny_status.";

/// What a line "http-request track-sc0" counts, and in which table.
pub(super) struct Tracked<'a> {
    number: &'a str,
    /// The name of the part with the table, and the table. Without it there is a problem already.
    table: Option<(&'a str, &'a Line)>,
}

/// The name of a counter or a fetch, and what stands in its brackets.
fn split(text: &str) -> (&str, &str) {
    text.strip_suffix(')').and_then(|text| text.split_once('(')).unwrap_or((text, ""))
}

/// Is this a table that only counts what a limit of ours counts too?
pub(super) fn is_table(line: &Line) -> bool {
    let is_known = |pair: &[Word]| match pair {
        [name, value] => match &*name.text {
            "type" => matches!(&*value.text, "ip" | "ipv6"),
            "store" => value.text.split(',').all(|counter| is_in(COUNTERS, split(counter).0)),
            other => matches!(other, "size" | "expire"),
        },
        _ => false,
    };
    line.name() == "stick-table"
        && ["type", "store"].iter().all(|name| line.words.iter().any(|word| word.text == *name))
        && line.words[1..].chunks(2).all(is_known)
}

/// The counter that a fetch such as sc_http_req_rate(0) or sc0_http_req_rate reads: its name, the number and the table.
fn counter(fetch: &str) -> Option<(&str, &str, &str)> {
    let (name, inner) = split(fetch);
    let rest = name.strip_prefix("sc")?;
    let (name, number, table) = match rest.strip_prefix('_') {
        Some(name) => {
            let (number, table) = inner.split_once(',').unwrap_or((inner, ""));
            (name, number, table)
        }
        None => rest.split_once('_').map(|(number, name)| (name, number, inner))?,
    };
    number.parse::<u8>().is_ok().then_some((name, number, table))
}

/// A time of HAProxy in milliseconds, which are meant without a unit.
fn milliseconds(text: &str) -> Option<u64> {
    let (number, unit) = text.split_at(text.find(|sign: char| !sign.is_ascii_digit()).unwrap_or(text.len()));
    let unit = match unit {
        "" | "ms" => 1,
        "s" => 1000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return None,
    };
    number.parse::<u64>().ok()?.checked_mul(unit).filter(|time| *time > 0)
}

/// So many requests in this time, with the first unit that needs no fraction.
fn rate(count: u32, time: u64) -> String {
    let units = [("s", 1000), ("m", 60_000), ("h", 3_600_000), ("d", 86_400_000)];
    let all = |unit: u64| u64::from(count) * unit;
    let (name, unit) = units.into_iter().find(|(_, unit)| all(*unit).is_multiple_of(time)).unwrap_or(units[3]);
    // A visitor who got through before must not be refused now.
    format!("{}/{name}", all(unit).div_ceil(time))
}

impl<'a> Reader<'_, 'a> {
    /// Reads a line that counts the visitors, or one that refuses those with too many requests. Is it one of them?
    pub fn is_counted(&mut self, line: &'a Line) -> bool {
        let action = line.words.get(1).map_or("", |word| &*word.text);
        if let Some(number) = action.strip_prefix("track-sc") {
            let table = self.track(line);
            self.tracked.push(Tracked { number, table });
            return true;
        }
        let words = line.words.get(2..).unwrap_or_default();
        let is_it = action == "deny" && self.find_asked(words, |fetch| counter(fetch).map(drop)).is_some();
        if is_it {
            self.limit(line);
        }
        is_it
    }

    fn track(&mut self, line: &'a Line) -> Option<(&'a str, &'a Line)> {
        let name = match line.words.get(2..).unwrap_or_default() {
            [by] if by.text == "src" => self.part.name(),
            [by, table, name] if by.text == "src" && table.text == "table" => &name.text,
            _ => return self.wrong(line.at(), "jetgate can count the requests of each address here, and only all of them", PATTERN),
        };
        let table = self.tables.iter().find(|(part, _)| *part == name).copied();
        table.or_else(|| self.wrong(line.at(), format!("the part \"{name}\" has no line \"stick-table\""), STORE))
    }

    /// Our limit for a line that refuses those over a number.
    fn limit(&mut self, line: &'a Line) -> Option<()> {
        let part = self.part;
        let at = line.words.iter().position(|word| matches!(&*word.text, "if" | "unless"))?;
        let status = match &line.words[2..at] {
            [] => "403",
            [name, status] if matches!(&*name.text, "deny_status" | "status") && matches!(status.text.parse(), Ok(400..=599_u16)) => {
                &*status.text
            }
            _ => return self.wrong(line.at(), "a limit answers with a status from 400 to 599 and nothing else", PATTERN),
        };
        let asked = match &line.words[at..] {
            [so, open, asked @ .., close] if so.text == "if" && open.text == "{" && close.text == "}" => asked,
            [so, name] if so.text == "if" => {
                let is_it = |line: &&Line| line.name() == "acl" && line.words.get(1).is_some_and(|word| word.text == name.text);
                let mut named = part.own.iter().filter(is_it);
                named.next().filter(|_| named.next().is_none()).map_or(&[][..], |line| &line.words[2..])
            }
            _ => &[],
        };
        let read = match asked {
            [fetch, how, count] => count.text.parse::<u32>().ok().zip(counter(&fetch.text)).and_then(|(count, counter)| {
                let count = match &*how.text {
                    "gt" => count,
                    "ge" => count.checked_sub(1)?,
                    _ => return None,
                };
                (count > 0 && is_in(COUNTERS, counter.0)).then_some((count, counter))
            }),
            _ => None,
        };
        let Some((count, (name, number, of))) = read else {
            return self.wrong(line.at(), "jetgate can only refuse here who has more requests than a number", PATTERN);
        };
        let Some(tracked) = self.tracked.iter().find(|tracked| tracked.number == number) else {
            return self.wrong(line.at(), format!("no line above this one counts with \"track-sc{number}\""), PATTERN);
        };
        let (table, stick) = tracked.table?;
        if !of.is_empty() && of != table {
            return self.wrong(line.at(), format!("\"track-sc{number}\" counts in the table \"{table}\", not in \"{of}\""), PATTERN);
        }
        let mut stored = stick.words.iter().skip_while(|word| word.text != "store").flat_map(|word| word.text.split(',')).map(split);
        let Some((_, time)) = stored.find(|(stored, _)| *stored == name) else {
            return self.wrong(line.at(), format!("the table \"{table}\" does not store \"{name}\""), STORE);
        };
        let mut words = if name == "conn_cur" {
            vec![count.to_string(), "connections".into(), "per".into(), "client".into()]
        } else {
            let Some(time) = milliseconds(time) else {
                return self.wrong(stick.at(), format!("\"{name}\" needs a time, such as {name}(10s)"), STORE);
            };
            // The first request is not one of the burst.
            vec![rate(count, time), "per".into(), "client".into(), "burst".into(), (count - 1).to_string()]
        };
        // A frontend can become several sites, and several frontends can count in one table.
        let shared = if name == "http_req_rate" { table.to_owned() } else { format!("{table}-{name}") };
        words.extend(["as".to_owned(), shared]);
        self.limits.push(make(line, "limit", words.into_iter().map(|text| word(&line.words[0], text)).collect()));
        match self.refused_with {
            Some(before) if before != status => {
                return self.wrong(line.at(), format!("another limit of this part answers with the status {before}"), STATUS);
            }
            None if status != "429" => self.limits.push(make(line, "limit-status", vec![word(&line.words[0], status)])),
            _ => {}
        }
        self.refused_with = Some(status);
        Some(())
    }

    /// Who gets into the site, and how often.
    pub fn gates(&mut self) -> Vec<Line> {
        let part = self.part;
        let mut out = self.sites.doors(part, part, true);
        if let Some(at) = out.first().map(Line::at) {
            // Only then "allow" and "deny" ask for another address than HAProxy.
            if self.port.is_none() {
                let text = "with \"option forwardfor except\" this line asks for the address of the server in front, and jetgate \
                            for the visitor's";
                let _: Option<()> = self.wrong(at, text, "Write a line for requests in its place: http-request deny if { src 10.0.0.9 }");
                return Vec::new();
            }
            let action = |line: &Line| line.words.get(1).is_some_and(|word| matches!(&*word.text, "redirect" | "return"));
            let is_own = |line: &Line| match line.name() {
                "http-request" => action(line),
                name => matches!(name, "monitor-uri" | "redirect"),
            };
            if part.own.iter().any(is_own) {
                self.sites.note(at, REFUSED, "tcp-request");
            }
        }
        out.append(&mut self.limits);
        out
    }
}
