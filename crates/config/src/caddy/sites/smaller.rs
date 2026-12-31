//! The smaller lines of Caddy: those that send visitors away, and those that hold for a whole site.
use super::{Sites, fields::Change};
use crate::{
    load,
    nginx::{make, word},
    tree::{Line, Word},
};
use std::net::{IpAddr, Ipv4Addr};

/// Lines that say nothing about who answers.
pub(super) const WHOLE: &[&str] = &["tls", "bind", "encode", "request_body", "log"];

/// Our log for a site of Caddy that names no file.
const LOG: &str = "/var/log/jetgate/access.log";

/// A line of a log as JSON.
const JSON: &str = r#"\{"time":"{time.iso}","client":"{client}","host":"{host}","request":"{method} {path}","status":{status},"bytes":{sent.body},"seconds":{seconds}}"#;

const EVERYWHERE: &str = "jetgate compresses texts for every request, and not only for those that are named here";

/// The lines of a site that takes visitors on some addresses only.
pub(super) fn listens(bound: &[Word], port: u16, tls: bool) -> impl Iterator<Item = Line> {
    bound.iter().map(move |address| {
        let mut line = Line::new(address.at, ["listen".to_owned(), format!("{}{port}", address.text)]);
        line.words.extend(tls.then(|| word(address, "tls")));
        line
    })
}

/// Keep the original unit only when it means the same number of bytes. Caddy counts 1,000,000 per MB and 1,048,576 per MiB.
pub(super) fn byte_limit(text: &str, zero: &str) -> Option<String> {
    let end = text.find(|c: char| !matches!(c, '0'..='9' | '.' | ',')).unwrap_or(text.len());
    let unit = text[end..].trim().to_lowercase();
    let (step, letter) = match unit.strip_suffix("ib").or_else(|| unit.strip_suffix('i')) {
        Some(letter) => (1024_u64, letter),
        None => (1000, unit.strip_suffix('b').unwrap_or(&unit)),
    };
    let steps = ["", "k", "m", "g", "t"].iter().position(|own| *own == letter)?;
    let scale = step.pow(steps as u32);
    let number = text[..end].replace(',', "");
    let (whole, fraction) = number.split_once('.').unwrap_or((&number, ""));
    if whole.is_empty() && fraction.is_empty() || !fraction.bytes().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    let whole = if whole.is_empty() { 0 } else { whole.parse::<u64>().ok()? };
    // Count the fractional bytes from right to left so that 1.001 kB stays exactly 1001 bytes.
    let extra = fraction.bytes().rev().fold(0, |rest, digit| (u64::from(digit - b'0') * scale + rest) / 10);
    let bytes = whole.checked_mul(scale)?.checked_add(extra)?;
    Some(match bytes {
        0 => zero.to_owned(),
        _ if load::size(text) == Some(bytes) => text.to_owned(),
        _ => bytes.to_string(),
    })
}

impl Sites<'_> {
    /// "redir", "abort" and "error". Lines in a "handle_path" do not see `cut` at the start of the path.
    pub(super) fn away(&mut self, line: &Line, words: &[Word], cut: Option<&str>) -> Option<Line> {
        match line.name() {
            "redir" => self.redir(line, words, cut.is_some_and(|cut| !cut.is_empty())),
            "abort" => self.abort(line, words),
            _ => self.error(line, words),
        }
    }

    fn redir(&mut self, line: &Line, words: &[Word], is_cut: bool) -> Option<Line> {
        let (to, code) = match words {
            [to] => (to, None),
            [to, code] => (to, Some(code)),
            _ => {
                let fix = "Write redir /old /new, or redir https://example.com{uri} for every path";
                self.wrong(line.at(), "\"redir\" needs an address, and takes one status behind it", fix);
                return None;
            }
        };
        let status = match code.map_or("302", |code| &*code.text) {
            "temporary" => "302",
            "permanent" => "301",
            status @ ("301" | "302" | "303" | "307" | "308") => status,
            "html" => {
                let fix = "Write a status such as 302. Browsers follow it as well";
                self.wrong(line.at(), "jetgate has no page that sends visitors on, and \"html\" asks for one", fix);
                "302"
            }
            other => {
                self.wrong(line.at(), format!("jetgate does not redirect with \"{other}\""), "Write 301, 302, 303, 307 or 308");
                "302"
            }
        };
        line.block.iter().flatten().for_each(|option| self.unread(option, "\"redir\""));
        // Without a value of ours the problem is told, and any address will do.
        let to = self.value(to).unwrap_or_else(|| word(to, "/"));
        if is_cut && ["{uri}", "{path}"].iter().any(|name| to.text.contains(name)) {
            let text = "in \"handle_path\" Caddy leaves out the start of the path here, and jetgate puts in the whole path";
            self.wrong(line.at(), text, "jetgate has a line for that: rewrite ^/old/(.*)$ https://example.com/{1} 302");
        }
        Some(make(line, "redirect", vec![word(code.unwrap_or(&line.words[0]), status), to]))
    }

    fn abort(&mut self, line: &Line, words: &[Word]) -> Option<Line> {
        if !words.is_empty() || line.block.is_some() {
            self.wrong(line.at(), "\"abort\" takes one matcher and nothing else", "Write abort, or abort /private/*");
        }
        Some(make(line, "respond", vec![word(&line.words[0], "444")]))
    }

    fn error(&mut self, line: &Line, words: &[Word]) -> Option<Line> {
        let number = |word: &Word| word.text.parse::<u16>().ok().filter(|_| word.text.len() == 3);
        let (mut text, status) = match words {
            [status] if number(status).is_some() => (None, Some(status)),
            [text] => (Some(text), None),
            [text, status] => (Some(text), Some(status)),
            _ => {
                self.wrong(line.at(), "\"error\" takes a text and a status", "Write error \"Not found\" 404");
                return None;
            }
        };
        for option in line.block.iter().flatten() {
            match (option.name(), &option.words[1..]) {
                ("message", [message]) => text = Some(message),
                _ => self.unread(option, "\"error\""),
            }
        }
        if let Some(status) = status.filter(|status| !number(status).is_some_and(|status| (400..600).contains(&status))) {
            let text = format!("\"error\" needs a status from 400 to 599, and {} is not one", status.text);
            self.wrong(status.at, text, "Write error 404. For any other status write respond 204");
        }
        if let Some(text) = text {
            self.note(text.at, "Caddy writes the text of \"error\" only to its log, and jetgate leaves it out");
        }
        Some(make(line, "respond", vec![status.cloned().unwrap_or_else(|| word(&line.words[0], "500"))]))
    }

    /// One of the lines for a whole site stands in a block.
    pub(super) fn misplaced(&mut self, line: &Line) {
        if line.name() == "encode" {
            return self.note(line.at(), EVERYWHERE);
        }
        let text = format!("\"{}\" is for a whole site, and here it stands in a block", line.name());
        self.wrong(line.at(), text, "Move it out of the block");
    }

    /// "request_body" and "encode".
    pub(super) fn whole(&mut self, site: &Line, lines: &[Line], out: &mut Vec<Line>) {
        for line in lines.iter().filter(|line| line.name() == "request_body") {
            self.request_body(line, out);
        }
        for line in lines.iter().filter(|line| line.name() == "log") {
            self.log(line, out);
        }
        let all: Vec<_> = lines.iter().filter(|line| line.name() == "encode").collect();
        if let Some(first) = all.first() {
            let words = self.encode(first, &all);
            out.push(make(first, "compress", words));
        } else {
            self.note(
                site.at(),
                "Caddy compresses only with \"encode\", and jetgate compresses texts by itself unless a site has \"compress off\"",
            );
        }
    }

    /// "log" gives a site a log of its own.
    fn log(&mut self, line: &Line, out: &mut Vec<Line>) {
        let (mut file, mut is_json) = (None, false);
        for option in line.block.iter().flatten() {
            let what = option.words.get(1).map_or("", |word| &*word.text);
            match (option.name(), what) {
                ("output", "file") if option.words.len() == 3 => {
                    file = Some(self.path(&option.words[2]));
                    for roll in option.block.iter().flatten() {
                        if roll.name().starts_with("roll_") {
                            self.note(
                                roll.at(),
                                "Caddy itself starts new files for its logs. Here logrotate does that, see docs/running.md",
                            );
                        } else {
                            self.unread(roll, "\"output file\"");
                        }
                    }
                }
                ("output", "stdout" | "stderr") | ("format", "console") => {}
                ("output", "discard") => file = Some(word(&option.words[1], "off")),
                ("format", "json") => is_json = true,
                ("level", level) if ["debug", "info"].contains(&&*level.to_lowercase()) => {}
                ("level", _) => self.note(option.at(), "jetgate writes every request into this log, and not only those with an error"),
                (name @ ("output" | "format"), _) => {
                    if name == "output" {
                        file = Some(word(&option.words[0], LOG));
                    }
                    let fix = match name {
                        "output" => "Write output file /var/log/jetgate/shop.log, and let another program read that file",
                        _ => "Write format json or format console. In the language of jetgate \"log-format\" says what a line holds",
                    };
                    self.wrong(option.at(), format!("jetgate does not read \"{name} {what}\" of \"log\""), fix);
                }
                _ => self.unread(option, "\"log\""),
            }
        }
        let file = file.unwrap_or_else(|| {
            self.note(line.at(), "Caddy writes this log to its own output, and jetgate into /var/log/jetgate/access.log");
            word(&line.words[0], LOG)
        });
        let format = (is_json && file.text != "off").then(|| word(&line.words[0], "json"));
        if format.is_some() && !self.top.iter().any(|line| line.name() == "log-format") {
            self.note(line.at(), "\"log-format\" says what a line of this log holds as JSON, and its names are not those of Caddy");
            self.top.push(Line::new(line.at(), ["log-format", "json", JSON]));
        }
        out.push(make(line, "log", std::iter::once(file).chain(format).collect()));
    }

    /// "log_skip" leaves requests out of the logs. A block has the lines of those around it, and jetgate has none that takes "log off"
    /// back, so the paths have to stand in the line itself.
    pub(super) fn log_skip(&mut self, line: &Line, is_inside: bool) -> Option<Change> {
        let name = line.name();
        if is_inside {
            let fix = format!("Move it out of that block, with the whole path behind it: {name} /health");
            self.wrong(line.at(), format!("jetgate does not read \"{name}\" inside another block"), fix);
            return None;
        }
        Some(Change { lines: vec![make(line, "log", vec![word(&line.words[0], "off")])], is_late: false })
    }

    fn request_body(&mut self, line: &Line, out: &mut Vec<Line>) {
        if line.words.get(1).is_some_and(|word| word.text != "*") {
            let fix = "Take the matcher out. For some paths jetgate has a line of its own: /upload/* { upload 10MB }";
            return self.wrong(line.at(), "jetgate reads \"request_body\" only for a whole site, without a matcher", fix);
        }
        for option in line.block.iter().flatten() {
            match (option.name(), &option.words[1..]) {
                ("max_size", [size]) => out.extend(self.size(size).map(|size| make(option, "upload", vec![size]))),
                _ => self.unread(option, "\"request_body\""),
            }
        }
    }

    fn size(&mut self, size: &Word) -> Option<Word> {
        let Some(limit) = byte_limit(&size.text, "unlimited") else {
            self.wrong(size.at, format!("\"{}\" is not a size", size.text), "Write a number and a unit, such as 10MB");
            return None;
        };
        Some(word(size, limit))
    }

    /// What stands behind "compress" for all lines "encode" of a site.
    fn encode(&mut self, first: &Line, lines: &[&Line]) -> Vec<Word> {
        let (mut forms, mut least) = (Vec::new(), Vec::new());
        for line in lines {
            let mut words = line.words[1..].iter().peekable();
            if let Some(matcher) = words.next_if(|word| word.text.starts_with(['*', '/', '@']))
                && matcher.text != "*"
            {
                self.note(matcher.at, EVERYWHERE);
            }
            words.for_each(|name| self.form(name, None, &mut forms));
            for option in line.block.iter().flatten() {
                match (option.name(), &option.words[1..]) {
                    ("minimum_length", [size]) => least = vec![word(size, "over"), size.clone()],
                    ("match", _) => self.note(option.at(), "jetgate sees by the type of an answer whether it is worth compressing"),
                    (_, [] | [_]) => self.form(&option.words[0], option.words.get(1), &mut forms),
                    _ => self.unread(option, "\"encode\""),
                }
            }
        }
        if forms.is_empty() {
            forms.extend(["zstd", "gzip"].map(|name| word(&first.words[0], name)));
        }
        forms.append(&mut least);
        forms
    }

    fn form(&mut self, name: &Word, level: Option<&Word>, out: &mut Vec<Word>) {
        let own = match &*name.text {
            "gzip" | "zstd" => &*name.text,
            "br" => "brotli",
            other => return self.wrong(name.at, format!("jetgate does not compress with \"{other}\""), "Write encode zstd gzip"),
        };
        out.push(word(name, own));
        out.extend(level.map(|level| match &*level.text {
            "fastest" => word(level, "1"),
            "default" => word(level, "3"),
            "better" => word(level, "7"),
            "best" => word(level, "11"),
            _ => level.clone(),
        }));
    }

    /// The addresses that a site is bound to, as they stand in front of a port.
    pub(super) fn bind(&mut self, lines: &[Line]) -> Vec<Word> {
        let mut bound = Vec::new();
        for line in lines.iter().filter(|line| line.name() == "bind") {
            line.block.iter().flatten().for_each(|option| self.unread(option, "\"bind\""));
            for host in &line.words[1..] {
                let text = host.text.trim_matches(['[', ']']);
                match if text == "localhost" { Ok(Ipv4Addr::LOCALHOST.into()) } else { text.parse() } {
                    // Caddy also takes visitors over IPv4 there.
                    Ok(IpAddr::V6(ip)) if ip.is_unspecified() => bound.push(word(host, "")),
                    Ok(IpAddr::V6(ip)) => bound.push(word(host, format!("[{ip}]:"))),
                    Ok(IpAddr::V4(ip)) => bound.push(word(host, format!("{ip}:"))),
                    Err(_) => {
                        let fix = match text.split_once('/') {
                            Some((kind, _)) if kind.starts_with("unix") => "jetgate has a line for that: listen unix:/run/jetgate.sock",
                            Some((kind, _)) if kind.starts_with("fd") => {
                                "Write its address, such as bind 192.0.2.5. jetgate opens it itself"
                            }
                            _ => "Write the address itself, such as bind 192.0.2.5. The command \"ip address\" shows those of this server",
                        };
                        self.wrong(host.at, format!("jetgate binds a site to an address, and {} is not one", host.text), fix);
                    }
                }
            }
        }
        bound
    }
}
