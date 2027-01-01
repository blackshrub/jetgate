//! What goes wrong with an application: the status that the visitor gets, and the line in the log that says why.
use crate::{
    application::Group,
    clock,
    known::Known,
    log::one_line,
    numbers::Reason,
    rights,
    say::{self, Level},
};
use config::{model::To, report};
use std::{
    borrow::Cow,
    collections::HashMap,
    io::{self, ErrorKind},
    mem,
    sync::{LazyLock, Mutex, PoisonError},
    time::Duration,
};

/// The same line comes once in this many milliseconds.
const PAUSE: u64 = 60_000;
/// So many different lines are known at once.
const MOST: usize = 1000;
const CLOSED: &str = "it closed the connection without an answer. The log of the application may say why";

/// The lines of the last minute, and whether they were about copies: until when each is not written again, and how often it would have been.
type Said = HashMap<(String, bool), (u64, u64)>;

/// Why there is no answer.
pub struct Fault {
    pub status: u16,
    /// Empty if there was one, and only another application may have a better one.
    why: Cow<'static, str>,
    /// What it is counted as. Nothing if the application cannot help it.
    reason: Option<Reason>,
    /// Nothing more comes over its connection, so the next request can take it.
    pub is_whole: bool,
}

impl Fault {
    pub fn new(status: u16, why: impl Into<Cow<'static, str>>, reason: Reason) -> Self {
        Self { status, why: why.into(), reason: Some(reason), is_whole: false }
    }

    /// The visitor has not sent what belongs to the request.
    pub fn of_client(status: u16) -> Self {
        Self { status, why: "".into(), reason: None, is_whole: false }
    }

    /// Nobody could be reached.
    pub fn away(e: &io::Error, time: Duration) -> Self {
        let why: Cow<'static, str> = match e.kind() {
            ErrorKind::TimedOut => {
                format!("no connection within {}. Does a firewall stand in between, or is the application overloaded?", said(time)).into()
            }
            ErrorKind::ConnectionRefused => "nobody listens there. Start the application, or correct its address".into(),
            ErrorKind::NotFound => "there is no such socket. Start the application, or correct the path".into(),
            ErrorKind::PermissionDenied => {
                format!("this server may not write to the socket. Allow it to the user \"{}\", who asks", rights::own_name()).into()
            }
            _ => insecure(e).unwrap_or_else(|| format!("it cannot be reached: {e}").into()),
        };
        Self::new(super::status_of(e), why, Reason::Unreachable)
    }

    /// It was reached, but then nothing came.
    pub fn silent(e: &io::Error, time: Duration) -> Self {
        match e.kind() {
            ErrorKind::TimedOut => {
                let why = format!("no answer within {}. If it needs longer, write: timeout answer {}", said(time), said(time * 5));
                Self::new(504, why, Reason::Timeout)
            }
            ErrorKind::ConnectionReset | ErrorKind::BrokenPipe => Self::closed(),
            _ => Self::new(502, format!("the connection broke before there was an answer: {e}"), Reason::Closed),
        }
    }

    pub fn closed() -> Self {
        Self::new(502, CLOSED, Reason::Closed)
    }

    /// Somebody has ended what was under way there. The log says that once, and the application cannot help it.
    pub fn ended() -> Self {
        Self { status: 502, why: "".into(), reason: None, is_whole: false }
    }

    /// It has answered, but another application may have something better.
    pub fn answered(status: u16, is_whole: bool) -> Self {
        Self { is_whole, ..Self::new(status, "", Reason::Status) }
    }

    pub fn is_answer(&self) -> bool {
        matches!(self.reason, Some(Reason::Status))
    }

    /// Whether the application is to blame. One that only does not have a page is well.
    pub fn is_failure(&self) -> bool {
        !self.is_answer() || self.status >= 500 || self.status == 429
    }

    pub fn why(&self) -> &str {
        &self.why
    }

    /// What came is not what the configuration says. Applications that speak FastCGI have a name of their own there.
    pub fn strange(is_script: bool) -> Self {
        let why = match is_script {
            true => "the answer is not FastCGI. If it speaks HTTP, write \"app\" in front of its address",
            false => "the answer is not HTTP. If it speaks FastCGI, as PHP-FPM does, write \"php\" in front of its address",
        };
        Self::new(502, why, Reason::Invalid)
    }

    /// It is an answer, but nobody can say where it ends or what its lines mean.
    pub fn garbled(is_too_long: bool) -> Self {
        let why = match is_too_long {
            true => "the headers of the answer are longer than 64 KB, which is the most that jetgate reads. Look for a cookie that grows",
            false => {
                "the headers of the answer cannot be read: two different lengths, a length that is no number, or a line that is no header"
            }
        };
        Self::new(502, why, Reason::Invalid)
    }

    /// Counts it, and writes down why, with the request that has shown it.
    pub fn log(&self, known: &Known) {
        let Some(member) = &known.reply.member else { return };
        self.reason.into_iter().for_each(|reason| member.count_failure(reason, known.is_copy));
        if self.why.is_empty() {
            return;
        }
        let is_misled = self.why == CLOSED && known.area.fcgi().is_none() && is_like_php(&member.name);
        let hint = if is_misled { ". PHP-FPM does so if it is asked in HTTP: write \"php\" instead of \"app\"" } else { "" };
        say(format!("{}: {}{hint}", member.name, self.why), known);
    }
}

/// Counts an answer that has broken off, and writes down why. The visitor sees at most that something is missing.
pub fn cut(known: &Known, e: &io::Error) {
    // If somebody has ended what was under way there, the log says that once.
    let Some(member) = known.reply.member.as_ref().filter(|member| !member.health.is_ended()) else { return };
    member.count_failure(Reason::Cut, known.is_copy);
    let why: Cow<'static, str> = match e.kind() {
        ErrorKind::TimedOut => "it stopped in the middle of its answer, and nothing more came for a long time".into(),
        ErrorKind::InvalidData => "the body of its answer is not written as HTTP has it, so nobody knows where it ends".into(),
        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset => {
            "it closed the connection in the middle of its answer. The log of the application may say why".into()
        }
        _ => format!("the connection broke in the middle of its answer: {e}").into(),
    };
    say(format!("{}: {why}", member.name), known);
}

/// Writes down that an application has led to a path with `..`, which nobody follows.
pub fn climbs(known: &Known) {
    let Some(member) = &known.reply.member else { return };
    let text = "its header X-Accel-Redirect names a path with \"..\", which may lead out of the folder that it means. The visitor gets 404. \
                Have the application send the path without \"..\", and check the names that it puts there";
    say(format!("{}: {text}", member.name), known);
}

/// Writes down that a value of the request would lead to another machine than the one that the configuration means.
pub fn leads_away(to: &To, known: &Known) {
    let text = "a value of this request would change which machine or socket this leads to, so nobody is asked. The visitor gets 502. If \
                ordinary requests end like this, write the addresses into a map, and the value of the map into this line";
    say(format!("{}: {text}", report::target(known.setup.config(), to)), known);
}

/// Writes down that nobody may answer, and how to change that.
pub fn paused(group: &Group, known: &Known) {
    let names: Vec<_> = group.members().iter().filter(|member| member.health.is_paused()).map(|member| &*member.name).collect();
    let all = if names.len() == 1 { "it is" } else { "all of them are" };
    let first = names.first().unwrap_or(&"");
    say(format!("{}: {all} paused, so nobody answers. To send requests again: jetgate resume {first}", names.join(", ")), known);
}

/// Writes down that all applications have as many requests as they may.
pub fn full(group: &Group, known: &Known) {
    let names: Vec<_> = group.members().iter().map(|member| &*member.name).collect();
    let all = if names.len() == 1 { "it has as many requests as its" } else { "all of them have as many requests as their" };
    let more = if group.has_queue() { ", and nobody else could wait, or wait any longer" } else { "" };
    say(format!("{}: {all} limit allows{more}", names.join(", ")), known);
}

/// Writes a line into the log, with the request that it is about. The same one comes once a minute at most, and once about copies: those
/// say nothing about visitors.
pub fn say(line: String, known: &Known) {
    say_about(line, known, known.is_copy);
}

/// The same about a copy of this request.
pub fn say_of_copy(line: String, known: &Known) {
    say_about(line, known, true);
}

fn say_about(line: String, known: &Known, is_copy: bool) {
    static SAID: LazyLock<Mutex<Said>> = LazyLock::new(Mutex::default);
    let line = one_line(line);
    let now = clock::now();
    let more = {
        let mut all = SAID.lock().unwrap_or_else(PoisonError::into_inner);
        if all.len() >= MOST {
            all.clear();
        }
        let (until, more) = all.entry((line.clone(), is_copy)).or_default();
        if now < *until {
            *more += 1;
            return;
        }
        *until = now + PAUSE;
        mem::take(more)
    };
    let more = if more > 0 { format!(", and {more} more since the last time") } else { String::new() };
    let what = if is_copy { "a copy of " } else { "" };
    let text = format!("{line} ({what}{}{more})", fastcgi::log_line(&known.asked()));
    let mut place = Vec::new();
    let [client, site, request] = known.about(&mut place);
    say::write(Level::Error, &text, &[client, site, request, ("copy", if is_copy { b"yes" } else { b"" })]);
}

/// Whether an address is one where PHP-FPM usually listens.
fn is_like_php(name: &str) -> bool {
    name.ends_with(":9000") || name.starts_with("unix:") && (name.contains("php") || name.contains("fpm"))
}

/// A time as the configuration has it.
pub fn said(time: Duration) -> String {
    match time.as_millis() {
        ms if ms % 1000 != 0 => format!("{ms}ms"),
        ms if ms % 60_000 != 0 || ms == 60_000 => format!("{}s", ms / 1000),
        ms => format!("{}m", ms / 60_000),
    }
}

/// What was wrong with the encryption on the way to an application.
fn insecure(e: &io::Error) -> Option<Cow<'static, str>> {
    use tls::rustls::{CertificateError as Bad, Error as Broken};
    if e.kind() == ErrorKind::UnexpectedEof {
        return Some("it closed the connection during the TLS handshake. Does it speak TLS at this port?".into());
    }
    let error = match e.get_ref()?.downcast_ref()? {
        tls::Error::Tls(error) => error,
        other => {
            return Some(
                format!("it cannot be asked with https: {other}. Write the name behind \"as\": app-certificate checked as NAME").into(),
            );
        }
    };
    Some(match error {
        Broken::InvalidMessage(_) => "it does not speak TLS there. Correct the port, or write http:// instead of https://".into(),
        Broken::InvalidCertificate(Bad::Expired | Bad::ExpiredContext { .. }) => {
            "its certificate has expired. Renew it, or accept it as it is with: app-certificate any".into()
        }
        Broken::InvalidCertificate(Bad::NotValidYet | Bad::NotValidYetContext { .. }) => {
            "its certificate is not valid yet. Compare the clocks of both machines".into()
        }
        Broken::InvalidCertificate(Bad::NotValidForNameContext { expected, .. }) => {
            let name = expected.to_str();
            format!("its certificate is not for {name}. If it is the right application, write: app-certificate checked as NAME").into()
        }
        Broken::InvalidCertificate(Bad::UnknownIssuer) => {
            "its certificate comes from an authority that is not known here. Name the file of that authority with: app-certificate FILE"
                .into()
        }
        Broken::InvalidCertificate(Bad::Revoked) => {
            "its authority has revoked its certificate. Order a new one for the application, and take this one out".into()
        }
        Broken::InvalidCertificate(Bad::UnknownRevocationStatus) => {
            "no list of revoked certificates is from the authority of its certificate. Put the lists of all authorities of the chain into the \
             file behind \"revoked\""
                .into()
        }
        Broken::InvalidCertificate(Bad::ExpiredRevocationList | Bad::ExpiredRevocationListContext { .. }) => {
            "the list of revoked certificates of its authority has ended. Put the next list into the file behind \"revoked\"".into()
        }
        // rustls has no name of its own for what openssl makes with "req -x509".
        Broken::InvalidCertificate(other) if format!("{other:?}").contains("CaUsedAsEndEntity") => {
            "it has a self-signed certificate, made like one of an authority. Accept it with: app-certificate any".into()
        }
        Broken::InvalidCertificate(_) => format!("its certificate cannot be accepted: {error}").into(),
        Broken::AlertReceived(alert) => format!("it ended the TLS handshake with the alert {alert:?}").into(),
        _ => format!("the TLS handshake failed: {error}").into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_broken_encryption_is_told_in_plain_words() {
        use tls::rustls::{CertificateError as Bad, Error as Broken, InvalidMessage};
        let why = |error| Fault::away(&io::Error::new(ErrorKind::InvalidData, tls::Error::Tls(error)), Duration::ZERO).why().to_owned();
        assert!(why(Broken::InvalidCertificate(Bad::Expired)).starts_with("its certificate has expired"));
        assert!(why(Broken::InvalidCertificate(Bad::NotValidYet)).starts_with("its certificate is not valid yet"));
        assert!(why(Broken::InvalidCertificate(Bad::UnknownIssuer)).contains("an authority that is not known here"));
        assert!(why(Broken::InvalidMessage(InvalidMessage::InvalidContentType)).starts_with("it does not speak TLS there"));
    }

    #[test]
    fn times_are_said_as_they_are_written() {
        let said = |ms| said(Duration::from_millis(ms));
        assert_eq!(
            [said(250), said(1250), said(5000), said(60_000), said(90_000), said(300_000)],
            ["250ms", "1250ms", "5s", "60s", "90s", "5m"]
        );
    }

    #[test]
    fn php_is_known_by_its_address() {
        let known = ["127.0.0.1:9000", "app:9000", "unix:/run/php/php8.4-fpm.sock"].map(is_like_php);
        assert_eq!((known, is_like_php("127.0.0.1:3000"), is_like_php("unix:/run/app.sock")), ([true; 3], false, false));
    }
}
