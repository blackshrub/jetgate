//! One mail over SMTP (RFC 5321). Without TLS nothing but the greeting is said.
use crate::message::{Message, clean, clock};
use certificates::{Client, Timed, base64, day};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::IpAddr,
    time::Duration,
};

/// Bytes of all answers of a server.
const MOST: u64 = 1 << 16;
const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

pub(crate) struct Mail {
    to: String,
    from: String,
    host: String,
    port: u16,
    /// The connection begins without TLS and changes to it (STARTTLS).
    changes: bool,
    login: Option<(String, String)>,
}

enum Broken {
    Line(io::Error),
    Said(String),
}

impl From<io::Error> for Broken {
    fn from(error: io::Error) -> Self {
        Self::Line(error)
    }
}

impl From<String> for Broken {
    fn from(text: String) -> Self {
        Self::Said(text)
    }
}

impl Mail {
    pub fn new(to: &str, through: &str, password: Option<&str>) -> Result<Self, String> {
        if !is_address(to) {
            return Err(format!("{to:?} is no address of a mail, such as me@example.org."));
        }
        // Not the text itself: somebody may have written the password into it.
        let wrong = || "The mail server has to be written as smtps://NAME@HOST or smtp://NAME@HOST, without the password.".to_string();
        let (scheme, rest) = through.split_once("://").ok_or_else(wrong)?;
        let (changes, usual) = match scheme {
            "smtps" => (false, 465),
            "smtp" => (true, 587),
            _ => return Err(wrong()),
        };
        let (user, place) = rest.rsplit_once('@').map_or((None, rest), |(user, place)| (Some(user), place));
        let port = place.rsplit_once(':').filter(|(_, port)| !port.ends_with(']'));
        let (host, port) = port.map_or(Some((place, usual)), |(host, port)| Some((host, port.parse().ok()?))).ok_or_else(wrong)?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let is_host = host.bytes().all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte)) || host.parse::<IpAddr>().is_ok();
        let is_user = user.is_none_or(|user| !user.is_empty() && user.bytes().all(|byte| byte.is_ascii_graphic() && byte != b':'));
        if host.is_empty() || port == 0 || !is_host || !is_user {
            return Err(wrong());
        }
        let domain = if host.parse::<IpAddr>().is_ok() { "localhost" } else { host };
        let from = user.filter(|user| user.contains('@')).map_or(format!("{}@{domain}", user.unwrap_or("jetgate")), str::to_string);
        if !is_address(&from) {
            return Err(wrong());
        }
        let password = password.map(|password| password.trim_end_matches(['\r', '\n']));
        let login = match (user, password) {
            (Some(_), Some(password)) if password.is_empty() || password.contains(char::is_control) => {
                return Err("The file with the password of the mail server has to hold the password and nothing else.".to_string());
            }
            (Some(user), Some(password)) => Some((user.to_string(), password.to_string())),
            (None, None) => None,
            (Some(_), None) => return Err("The mail server has a NAME for the login, but there is no file with the password.".to_string()),
            (None, Some(_)) => return Err(wrong()),
        };
        Ok(Self { to: to.to_string(), from, host: host.to_string(), port, changes, login })
    }

    /// `sent` says at the end whether the server may have taken the mail although there is a mistake.
    pub fn send(&self, client: &Client, limit: Duration, message: &Message, sent: &mut bool) -> Result<(), String> {
        let result = client.talk(&self.host, self.port, limit, |line| self.talk(client, line, message, sent))?;
        result.map_err(|broken| match broken {
            Broken::Line(error) => client.explain(&self.host, &error, limit),
            Broken::Said(text) => text,
        })
    }

    fn talk(&self, client: &Client, line: Timed, message: &Message, sent: &mut bool) -> Result<(), Broken> {
        let hello = message.server.bytes().all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte)) && !message.server.is_empty();
        let hello = format!("EHLO {}", if hello { &message.server } else { "localhost" });
        let line = if self.changes { self.change(line, &hello)? } else { line };
        // From here on everything is encrypted, and nobody else can be on the other side.
        let mut talk = self.over(client.encrypt(&self.host, line)?);
        if !self.changes {
            talk.answer("the connection", 220)?;
        }
        let can = talk.ask("the greeting", &hello, 250)?;
        if let Some((user, password)) = &self.login {
            let ways: Vec<_> = can.iter().filter(|line| line.starts_with("AUTH")).flat_map(|line| line[4..].split([' ', '='])).collect();
            if ways.contains(&"PLAIN") {
                talk.ask("the login", &format!("AUTH PLAIN {}", base64(format!("\0{user}\0{password}").as_bytes())), 235)?;
            } else if ways.contains(&"LOGIN") {
                talk.ask("the login", "AUTH LOGIN", 334)?;
                talk.ask("the login", &base64(user.as_bytes()), 334)?;
                talk.ask("the login", &base64(password.as_bytes()), 235)?;
            } else {
                return Err(format!("{} offers no login with a password (PLAIN or LOGIN).", self.host).into());
            }
        }
        talk.ask("the sender", &format!("MAIL FROM:<{}>", self.from), 250)?;
        talk.ask("the address", &format!("RCPT TO:<{}>", self.to), 250)?;
        talk.ask("the mail", "DATA", 354)?;
        talk.stream.get_mut().write_all(stuffed(&self.write(message)).as_bytes())?;
        *sent = true;
        match talk.ask("the mail", ".", 250) {
            Ok(_) => {
                let _ = talk.say("QUIT");
                Ok(())
            }
            Err(broken) => {
                *sent = matches!(broken, Broken::Line(_));
                Err(broken)
            }
        }
    }

    /// Asks a server that begins without TLS to change to it.
    fn change(&self, line: Timed, hello: &str) -> Result<Timed, Broken> {
        let mut talk = self.over(line);
        talk.answer("the connection", 220)?;
        if !talk.ask("the greeting", hello, 250)?.iter().any(|line| line == "STARTTLS") {
            return Err(format!("{} offers no TLS (STARTTLS), so it gets neither the password nor the mail.", self.host).into());
        }
        talk.ask("TLS", "STARTTLS", 220)?;
        // Whatever came along with this answer was not encrypted: somebody in between may have written it.
        if !talk.stream.buffer().is_empty() {
            return Err(format!("{} sent more than it may before TLS began.", self.host).into());
        }
        Ok(talk.stream.into_inner())
    }

    fn over<S: Read + Write>(&self, stream: S) -> Talk<'_, S> {
        Talk { host: &self.host, stream: BufReader::new(stream), left: MOST }
    }

    /// The mail with its headers. Every line of it ends with CR and LF.
    fn write(&self, message: &Message) -> String {
        let (day, domain) = (day(message.at), self.from.rsplit('@').next().unwrap_or_default());
        let month = day.get(5..7).and_then(|month| MONTHS.get(month.parse::<usize>().ok()?.checked_sub(1)?)).unwrap_or(&MONTHS[0]);
        let date = format!("{} {month} {} {} +0000", &day[8..], &day[..4], clock(message.at));
        let text = message.text();
        // A line of commands can exceed the 1000 bytes that SMTP allows including CR and LF.
        let (encoding, body) = if text.is_ascii() && text.lines().all(|line| line.len() <= 998) {
            ("7bit", text.replace('\n', "\r\n"))
        } else {
            // Pieces of 57 bytes are lines of 76 letters.
            ("base64", text.replace('\n', "\r\n").as_bytes().chunks(57).map(base64).collect::<Vec<_>>().join("\r\n"))
        };
        format!(
            "Date: {date}\r\nFrom: jetgate <{}>\r\nTo: <{}>\r\nSubject: {}\r\nMessage-ID: <{}.{}@{domain}>\r\nAuto-Submitted: auto-generated\r\n\
             MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: {encoding}\r\n\r\n{body}\r\n",
            self.from,
            self.to,
            header(&message.title()),
            message.id,
            message.at,
        )
    }
}

struct Talk<'a, S: Read + Write> {
    host: &'a str,
    stream: BufReader<S>,
    left: u64,
}

impl<S: Read + Write> Talk<'_, S> {
    fn say(&mut self, line: &str) -> io::Result<()> {
        self.stream.get_mut().write_all(format!("{line}\r\n").as_bytes())?;
        self.stream.get_mut().flush()
    }

    fn ask(&mut self, what: &str, line: &str, good: u16) -> Result<Vec<String>, Broken> {
        self.say(line)?;
        self.answer(what, good)
    }

    /// The lines of an answer in capitals, without their numbers.
    fn answer(&mut self, what: &str, good: u16) -> Result<Vec<String>, Broken> {
        let mut lines = Vec::new();
        loop {
            let mut line = Vec::new();
            self.left -= (&mut self.stream).take(self.left).read_until(b'\n', &mut line)? as u64;
            if line.pop() != Some(b'\n') {
                return Err(Broken::Line(io::ErrorKind::UnexpectedEof.into()));
            }
            let line = clean(&String::from_utf8_lossy(&line));
            let code: Option<u16> = line.get(..3).and_then(|code| code.parse().ok());
            let code = code.ok_or_else(|| format!("{} does not speak SMTP.", self.host))?;
            if code / 100 != good / 100 {
                // An answer to a login may repeat the password.
                let said = if what == "the login" { "" } else { line[3..].trim_start_matches(['-', ' ']) };
                let said = if said.is_empty() { String::new() } else { format!(": {}", said.trim_end_matches('.')) };
                return Err(format!("{} refused {what} ({code}){said}.", self.host).into());
            }
            lines.push(line.get(4..).unwrap_or_default().trim().to_ascii_uppercase());
            if line.as_bytes().get(3) != Some(&b'-') {
                return Ok(lines);
            }
        }
    }
}

/// A line that begins with a dot gets another one, because a dot alone ends the mail.
pub(crate) fn stuffed(mail: &str) -> String {
    mail.lines().map(|line| format!("{}{}\r\n", if line.starts_with('.') { "." } else { "" }, line.replace('\r', " "))).collect()
}

/// The value of a header in one piece, with signs outside of ASCII as RFC 2047 writes them.
pub(crate) fn header(value: &str) -> String {
    let value = clean(value);
    if value.is_ascii() && !value.contains("=?") {
        return value;
    }
    let mut parts = vec![String::new()];
    for letter in value.chars() {
        if parts.last().is_some_and(|part| part.len() + letter.len_utf8() > 45) {
            parts.push(String::new());
        }
        parts.last_mut().expect("it begins with one").push(letter);
    }
    parts.iter().map(|part| format!("=?utf-8?B?{}?=", base64(part.as_bytes()))).collect::<Vec<_>>().join("\r\n ")
}

fn is_address(address: &str) -> bool {
    let is_good = |byte: u8| byte.is_ascii_graphic() && !b"<>()[]\\,;:\"@".contains(&byte);
    address.len() < 255
        && address.split_once('@').is_some_and(|(name, host)| {
            !name.is_empty()
                && name.bytes().all(is_good)
                && !host.is_empty()
                && host.bytes().all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
        })
}

#[test]
fn long_lines_of_commands_survive_mail_in_one_piece() {
    let mail = Mail::new("reader@example.org", "smtps://example.org", None).unwrap();
    let mut message = Message::test("web1", 1_798_527_600);
    for length in [998, 999] {
        message.notes[0].see = format!("tail {}", "a".repeat(length - "To see more: tail ".len()));
        let text = message.text().replace('\n', "\r\n");
        assert_eq!(text.lines().last().unwrap().len(), length);
        let letter = mail.write(&message);
        let (headers, body) = letter.split_once("\r\n\r\n").unwrap();
        assert!(body.lines().all(|line| line.len() <= 998));
        if length == 998 {
            assert!(headers.ends_with("Content-Transfer-Encoding: 7bit"));
            assert_eq!(body, format!("{text}\r\n"));
        } else {
            assert!(headers.ends_with("Content-Transfer-Encoding: base64"));
            assert_eq!(certificates::from_base64(&body.lines().collect::<String>()).unwrap(), text.as_bytes());
        }
    }
}
