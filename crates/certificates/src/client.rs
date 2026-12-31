//! HTTPS requests to an issuer, one after the other over the same connection.
use crate::{Control, text::from_http_date};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned, crypto::aws_lc_rs::default_provider, pki_types::CertificateDer,
    pki_types::ServerName,
};
use std::{
    io::{self, BufRead, BufReader, Error, ErrorKind, Read, Write},
    net::{TcpStream, ToSocketAddrs},
    sync::{
        Arc,
        mpsc::{self, RecvTimeoutError},
    },
    thread,
    time::{Duration, Instant, SystemTime},
};
use tokens::issuer::is_safe;

const LOOKUP: Duration = Duration::from_secs(10);
const CONNECT: Duration = Duration::from_secs(10);
const ANSWER: Duration = Duration::from_secs(30);
/// For a question outside of an order, from the search for the address to the last byte.
const WHOLE: Duration = Duration::from_secs(10);
/// For a file, with all the addresses that lead to it.
const FILE: Duration = Duration::from_secs(60);
/// So many addresses are asked for one file.
const STEPS: usize = 5;
/// Bytes of one answer, with its headers.
const MOST: usize = 1 << 20;
/// Seconds that an issuer can ask to wait: a day.
const LONGEST_WAIT: u64 = 86400;
/// What jetgate says about itself to whoever it has something to do with, and what it wants to hear.
const OWN: &str = concat!("User-Agent: jetgate/", env!("CARGO_PKG_VERSION"), "\r\nAccept: application/json");

/// The parts of an answer that an order needs.
#[derive(Debug, Default, PartialEq)]
pub struct Answer {
    pub status: u16,
    pub nonce: Option<String>,
    pub location: Option<String>,
    /// Seconds to wait before the next question, at most a day.
    pub wait: Option<u64>,
    /// For how many seconds the answer is good, if it says so.
    pub max_age: Option<u64>,
    links: Vec<String>,
    pub body: Vec<u8>,
}

impl Answer {
    /// The address that the answer names for this purpose.
    pub fn link(&self, purpose: &str) -> Option<&str> {
        let purpose = format!("rel=\"{purpose}\"");
        let link = self.links.iter().flat_map(|links| links.split(',')).find(|link| link.contains(&purpose))?;
        Some(link.split_once('<')?.1.split_once('>')?.0)
    }
}

pub struct Client {
    config: Arc<ClientConfig>,
    control: Arc<Control>,
    /// The connection of the last request and where it goes.
    open: Option<(String, Connection)>,
}

type Connection = BufReader<StreamOwned<ClientConnection, Timed>>;

/// A socket that gives up at a set time, however slowly the other side sends.
pub struct Timed {
    pub(crate) socket: TcpStream,
    pub(crate) until: Instant,
}

impl Timed {
    fn left(&self) -> io::Result<Option<Duration>> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() { Err(ErrorKind::TimedOut.into()) } else { Ok(Some(left)) }
    }
}

impl Read for Timed {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(self.left()?)?;
        self.socket.read(into)
    }
}

impl Write for Timed {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(self.left()?)?;
        self.socket.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

impl Client {
    /// Trusts the authorities that browsers trust, and these.
    pub fn new(roots: &[CertificateDer<'static>], control: Arc<Control>) -> Result<Self, String> {
        let mut trusted = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        for root in roots {
            trusted.add(root.clone()).map_err(|error| format!("An authority that this server is to trust cannot be read: {error}."))?;
        }
        let config = ClientConfig::builder_with_provider(Arc::new(default_provider())).with_safe_default_protocol_versions();
        let config = config.map_err(|error| error.to_string())?.with_root_certificates(trusted).with_no_client_auth();
        Ok(Self { config: Arc::new(config), control, open: None })
    }

    pub(crate) fn send(&mut self, method: &str, url: &str, body: Option<&str>) -> Result<Answer, String> {
        let wrong = || format!("{url:?} is no address of an issuer. It has to begin with https://.");
        if url.bytes().any(|byte| !byte.is_ascii_graphic()) {
            return Err(wrong());
        }
        let (place, path) = url.strip_prefix("https://").ok_or_else(wrong)?.split_once('/').ok_or_else(wrong)?;
        let mut request = format!("{method} /{path} HTTP/1.1\r\nHost: {place}\r\nUser-Agent: jetgate/{}\r\n", env!("CARGO_PKG_VERSION"));
        if let Some(body) = body {
            request.push_str(&format!("Content-Type: application/jose+json\r\nContent-Length: {}\r\n\r\n{body}", body.len()));
        } else {
            request.push_str("\r\n");
        }
        let mut kept = self.open.take().filter(|(open, _)| open == place).map(|(_, connection)| connection);
        loop {
            let was_kept = kept.is_some();
            let mut connection = match kept.take() {
                Some(connection) => connection,
                None => self.connect(place).ok_or_else(wrong)??,
            };
            connection.get_mut().sock.until = Instant::now() + ANSWER;
            let sent = connection.get_mut().write_all(request.as_bytes()).and_then(|()| connection.get_mut().flush());
            let error = match sent.and_then(|()| connection.fill_buf().map(<[u8]>::is_empty)) {
                Ok(false) => match read_answer(&mut connection, method == "HEAD", MOST) {
                    Ok((answer, keep)) => {
                        self.open = keep.then(|| (place.to_string(), connection));
                        return Ok(answer);
                    }
                    Err(error) => error,
                },
                // The other side closes a connection that was idle for long: once more over a new one.
                Ok(true) | Err(_) if was_kept && !self.control.stopped() => continue,
                Ok(true) => ErrorKind::UnexpectedEof.into(),
                Err(error) => error,
            };
            return Err(self.explain(place, &error, ANSWER));
        }
    }

    /// Asks an address once, over a connection of its own, and reads at most so many bytes. If the answer names another address, that one
    /// is not asked. Only this machine itself is asked without TLS. Returns the status, for how many seconds the answer is good if it
    /// says so, and the body.
    pub fn fetch(&self, url: &str, most: usize) -> Result<(u16, Option<u64>, Vec<u8>), String> {
        let answer = self.once(("GET", url), OWN, "", most, (WHOLE, Instant::now() + WHOLE))??;
        Ok((answer.status, answer.max_age, answer.body))
    }

    /// Sends a form to an address in the same way. `authorization` is the value of the header with this name. Returns the status and the
    /// body.
    pub fn post(&self, url: &str, authorization: Option<&str>, form: &str, most: usize) -> Result<(u16, Vec<u8>), String> {
        let who = authorization.map(|value| format!("\r\nAuthorization: {value}")).unwrap_or_default();
        let headers = format!("{OWN}{who}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}", form.len());
        let answer = self.once(("POST", url), &headers, form, most, (WHOLE, Instant::now() + WHOLE))??;
        Ok((answer.status, answer.body))
    }

    /// Sends JSON to an address once, with more headers if there are any. The address may hold a secret, so no mistake names more of it
    /// than the host. Returns the status, the seconds to wait if the answer names them, and the body. With the outer mistake nothing has
    /// left this machine, with the inner one the other side may have read it.
    #[allow(clippy::type_complexity)]
    pub fn deliver(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        json: &str,
        limit: Duration,
    ) -> Result<Result<(u16, Option<u64>, Vec<u8>), String>, String> {
        let more: String = headers.iter().map(|(name, value)| format!("\r\n{name}: {value}")).collect();
        let headers = format!("{OWN}{more}\r\nContent-Type: application/json\r\nContent-Length: {}", json.len());
        let answer = self.once(("POST", url), &headers, json, MOST, (limit, Instant::now() + limit));
        let answer = answer.map_err(|error| error.replace(&format!("{url:?}"), "The address"))?;
        Ok(answer.map(|answer| (answer.status, answer.wait, answer.body)))
    }

    /// Sends a request with a text of this kind, or with nothing, to an address once. Returns the status and the body.
    pub(crate) fn call(&self, method: &str, url: &str, kind: &str, headers: &[(&str, &str)], body: &str) -> Result<(u16, Vec<u8>), String> {
        let more: String = headers.iter().map(|(name, value)| format!("\r\n{name}: {value}")).collect();
        let (version, length) = (env!("CARGO_PKG_VERSION"), body.len());
        let headers = format!("User-Agent: jetgate/{version}\r\nAccept: {kind}{more}\r\nContent-Type: {kind}\r\nContent-Length: {length}");
        let answer = self.once((method, url), &headers, body, MOST, (WHOLE, Instant::now() + WHOLE))??;
        Ok((answer.status, answer.body))
    }

    /// Connects for another protocol than HTTP. Whatever is read or written ends after `limit`, however slowly the other side sends.
    pub fn talk<T>(&self, host: &str, port: u16, limit: Duration, talk: impl FnOnce(Timed) -> T) -> Result<T, String> {
        let until = Instant::now() + limit;
        let result = talk(Timed { socket: self.reach(host, port, until, false)?, until });
        self.control.release();
        Ok(result)
    }

    /// Goes on with TLS, and only if the certificate is good for this host.
    pub fn encrypt(&self, host: &str, plain: Timed) -> Result<impl Read + Write + use<>, String> {
        let name = ServerName::try_from(host.to_string()).map_err(|_| format!("{host:?} is no name of a server."))?;
        Ok(StreamOwned::new(self.secure(host, name)?, plain))
    }

    /// The address that this one leads to. That one is not asked.
    pub fn leads_to(&self, url: &str) -> Result<String, String> {
        let answer = self.get_public(url, MOST, Instant::now() + FILE)?;
        let there = answer.location.filter(|_| (300..400).contains(&answer.status));
        there.ok_or_else(|| format!("{url} does not lead to another address (status {}).", answer.status))
    }

    /// Fetches a file, and goes where the answers lead. Each answer has at most so many bytes, with its headers.
    pub fn download(&self, url: &str, most: usize) -> Result<Vec<u8>, String> {
        let (until, mut next) = (Instant::now() + FILE, url.to_string());
        for _ in 0..STEPS {
            let answer = self.get_public(&next, most, until)?;
            match answer.location {
                Some(there) if (300..400).contains(&answer.status) => next = there,
                _ if answer.status == 200 => return Ok(answer.body),
                _ => return Err(format!("{url} cannot be fetched (status {}).", answer.status)),
            }
        }
        Err(format!("{url} leads from one address to the next, more than {STEPS} times."))
    }

    /// Asks only over https, and does not say which server asks.
    fn get_public(&self, url: &str, most: usize, until: Instant) -> Result<Answer, String> {
        if !url.starts_with("https://") {
            return Err(format!("{url:?} is not asked. The address has to begin with https://."));
        }
        self.once(("GET", url), "User-Agent: https-client\r\nAccept: */*", "", most, (FILE, until))?
    }

    /// `limit` is how long it may take in all, for the message, and `until` when that is over. The outer mistake is one before the
    /// request has left, the inner one a mistake after that: the other side may have read it.
    fn once(
        &self,
        (method, url): (&str, &str),
        headers: &str,
        body: &str,
        most: usize,
        (limit, until): (Duration, Instant),
    ) -> Result<Result<Answer, String>, String> {
        let wrong = || format!("{url:?} cannot be asked. The address has to begin with https://.");
        let (scheme, rest) = url.split_once("://").filter(|_| is_safe(url)).ok_or_else(wrong)?;
        let is_plain = scheme == "http";
        let (place, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        let (host, port) = split(place, if is_plain { 80 } else { 443 }).ok_or_else(wrong)?;
        let request = format!(
            "{method} {}{path} HTTP/1.1\r\nHost: {place}\r\n{headers}\r\nConnection: close\r\n\r\n{body}",
            if path.starts_with('/') { "" } else { "/" }
        );
        let secure = match ServerName::try_from(host.to_string()) {
            _ if is_plain => None,
            Ok(name) => Some(self.secure(host, name)?),
            Err(_) => return Err(wrong()),
        };
        let stream = Timed { socket: self.reach(host, port, until, is_plain)?, until };
        let answer = match secure {
            Some(connection) => ask(StreamOwned::new(connection, stream), &request, most),
            None => ask(stream, &request, most),
        };
        self.control.release();
        Ok(answer.map_err(|error| self.explain(place, &error, limit)))
    }

    /// `None` if this is no name or address that one can connect to.
    fn connect(&self, place: &str) -> Option<Result<Connection, String>> {
        let (host, port) = split(place, 443)?;
        let name = ServerName::try_from(host.to_string()).ok()?;
        let until = Instant::now() + LOOKUP + CONNECT;
        Some(
            self.reach(host, port, until, false)
                .and_then(|socket| Ok(BufReader::new(StreamOwned::new(self.secure(host, name)?, Timed { socket, until })))),
        )
    }

    fn secure(&self, host: &str, name: ServerName<'static>) -> Result<ClientConnection, String> {
        ClientConnection::new(self.config.clone(), name).map_err(|error| format!("No connection to {host}: {error}."))
    }

    /// Connects, and remembers the socket, so that `stop` can end the wait for an answer.
    pub(crate) fn reach(&self, host: &str, port: u16, until: Instant, only_here: bool) -> Result<TcpStream, String> {
        let left = |most: Duration| until.saturating_duration_since(Instant::now()).min(most);
        let wanted = (host.to_string(), port);
        let Some(Ok(mut found)) = self.within(left(LOOKUP), move || wanted.to_socket_addrs().map(Vec::from_iter)) else {
            return Err(format!("The address of {host} was not found. Does DNS work on this server?"));
        };
        // Whatever the name leads to.
        found.retain(|address| !only_here || address.ip().is_loopback());
        let limit = left(CONNECT);
        let until = Instant::now() + limit;
        // Each address gets its share of the time, so one that does not answer leaves some for the others.
        let socket = self.within(limit, move || {
            found.iter().enumerate().find_map(|(at, address)| {
                let share = until.saturating_duration_since(Instant::now()) / (found.len() - at) as u32;
                TcpStream::connect_timeout(address, share.max(Duration::from_millis(1))).ok()
            })
        });
        let Some(Some(socket)) = socket else {
            return Err(format!("No connection to {host}. May this server open connections to port {port}?"));
        };
        let ready = socket.set_nodelay(true).and_then(|()| self.control.hold(&socket));
        ready.map_err(|error| self.explain(host, &error, CONNECT))?;
        Ok(socket)
    }

    /// Does what nobody can cut short in a thread of its own. `None` if the time is over or the server stops before it is done.
    /// The thread then lives on until the system gives up.
    fn within<T: Send + 'static>(&self, limit: Duration, work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        let (until, (send, result)) = (Instant::now() + limit, mpsc::channel());
        thread::Builder::new().spawn(move || send.send(work())).ok()?;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            match result.recv_timeout(left.min(Duration::from_millis(100))) {
                Ok(result) => return Some(result),
                Err(RecvTimeoutError::Timeout) if !left.is_zero() && !self.control.stopped() => {}
                Err(_) => return None,
            }
        }
    }

    /// What a broken connection means, for a person.
    pub fn explain(&self, place: &str, error: &Error, limit: Duration) -> String {
        if self.control.stopped() {
            return "The server is stopping.".to_string();
        }
        match (error.kind(), error.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>())) {
            (ErrorKind::TimedOut | ErrorKind::WouldBlock, _) => format!("{place} did not answer within {} seconds.", limit.as_secs()),
            (_, Some(rustls::Error::InvalidCertificate(error))) => {
                format!("The certificate of {place} is not trusted ({error}). Is the clock of this server right?")
            }
            _ => format!("The connection to {place} broke: {error}."),
        }
    }
}

fn wrong(what: &str) -> Error {
    Error::new(ErrorKind::InvalidData, what)
}

/// A line without its end. What it may still use up gets less.
fn read_line(stream: &mut impl BufRead, left: &mut usize) -> io::Result<String> {
    let mut line = Vec::new();
    *left -= stream.take(*left as u64).read_until(b'\n', &mut line)?;
    if line.pop() != Some(b'\n') {
        return Err(wrong("the answer is cut off or too large"));
    }
    Ok(String::from_utf8_lossy(&line).trim_end().to_string())
}

fn read_body(stream: &mut impl BufRead, length: usize, left: &mut usize, body: &mut Vec<u8>) -> io::Result<()> {
    *left = left.checked_sub(length).ok_or_else(|| wrong("the answer is too large"))?;
    if stream.take(length as u64).read_to_end(body)? < length { Err(wrong("the answer is cut off")) } else { Ok(()) }
}

/// Reads a `Retry-After`, which holds a number of seconds or a date.
fn read_wait(value: &str, now: u64) -> Option<u64> {
    let wait = value.parse().ok().or_else(|| Some(from_http_date(value)?.saturating_sub(now)))?;
    Some(wait.min(LONGEST_WAIT))
}

/// For how many seconds an answer is good (RFC 9111, 5.2.2), if it says so.
fn read_max_age(value: &str) -> Option<u64> {
    let seconds = |part: &str| {
        let (name, seconds) = part.split_once('=').unwrap_or((part, ""));
        match name.trim().to_ascii_lowercase().as_str() {
            "max-age" => seconds.trim().trim_matches('"').parse().ok(),
            "no-cache" | "no-store" => Some(0),
            _ => None,
        }
    };
    value.split(',').filter_map(seconds).min()
}

/// The host and the port of a place such as `example.org:444` or `[::1]`.
pub(crate) fn split(place: &str, usual: u16) -> Option<(&str, u16)> {
    let port = place.rsplit_once(':').filter(|(_, port)| !port.ends_with(']'));
    let (host, port) = port.map_or(Some((place, usual)), |(host, port)| Some((host, port.parse().ok()?)))?;
    Some((host.trim_start_matches('[').trim_end_matches(']'), port))
}

/// Sends a request and reads the answer.
fn ask(mut stream: impl Read + Write, request: &str, most: usize) -> io::Result<Answer> {
    stream.write_all(request.as_bytes())?;
    stream.flush()?;
    Ok(read_answer(&mut BufReader::new(stream), false, most)?.0)
}

/// Reads one answer, and says whether the connection is good for another request.
fn read_answer(stream: &mut impl BufRead, only_head: bool, most: usize) -> io::Result<(Answer, bool)> {
    let mut left = most;
    loop {
        let line = read_line(stream, &mut left)?;
        let status = line.strip_prefix("HTTP/1.").and_then(|rest| rest.get(2..5)?.parse().ok());
        let mut answer = Answer { status: status.ok_or_else(|| wrong("the answer is not HTTP"))?, ..Answer::default() };
        let (mut length, mut chunked, mut keep) = (None, false, line.starts_with("HTTP/1.1"));
        let (mut wait, mut date, mut age) = (None, None, 0);
        loop {
            let line = read_line(stream, &mut left)?;
            if line.is_empty() {
                break;
            }
            let (name, value) = line.split_once(':').ok_or_else(|| wrong("the answer has a broken header"))?;
            let value = value.trim();
            match name.to_ascii_lowercase().as_str() {
                "replay-nonce" => answer.nonce = Some(value.to_string()),
                "location" => answer.location = Some(value.to_string()),
                "retry-after" => wait = Some(value.to_string()),
                "date" => date = from_http_date(value),
                "cache-control" => answer.max_age = read_max_age(value).or(answer.max_age),
                "age" => age = value.parse().unwrap_or(0),
                "link" => answer.links.push(value.to_string()),
                "content-length" => length = Some(value.parse().map_err(|_| wrong("the answer has a broken length"))?),
                "transfer-encoding" => chunked = value.eq_ignore_ascii_case("chunked"),
                "connection" => keep &= !value.eq_ignore_ascii_case("close"),
                _ => {}
            }
        }
        // The clock of this server may be wrong, so it counts only if the answer has no date.
        let now = date.unwrap_or_else(|| SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |now| now.as_secs()));
        answer.wait = wait.and_then(|wait| read_wait(&wait, now));
        answer.max_age = answer.max_age.map(|seconds| seconds.saturating_sub(age));
        match (length, chunked) {
            // An interim answer: the real one follows.
            _ if (100..200).contains(&answer.status) => continue,
            _ if only_head || answer.status == 204 || answer.status == 304 => {}
            (_, true) => loop {
                let line = read_line(stream, &mut left)?;
                let length = usize::from_str_radix(line.split(';').next().unwrap_or_default().trim(), 16);
                let length = length.map_err(|_| wrong("the answer has a broken part"))?;
                if length == 0 {
                    while !read_line(stream, &mut left)?.is_empty() {}
                    break;
                }
                read_body(stream, length, &mut left, &mut answer.body)?;
                read_line(stream, &mut left)?;
            },
            (Some(length), _) => read_body(stream, length, &mut left, &mut answer.body)?,
            (None, _) => {
                keep = false;
                if stream.take(left as u64 + 1).read_to_end(&mut answer.body)? > left {
                    return Err(wrong("the answer is too large"));
                }
            }
        }
        return Ok((answer, keep));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::Key;
    use rustls::{ServerConfig, ServerConnection};
    use std::net::TcpListener;

    fn read(text: &str) -> io::Result<(Answer, bool)> {
        read_answer(&mut BufReader::with_capacity(7, text.as_bytes()), false, MOST)
    }

    #[test]
    fn answers_of_all_kinds_are_read() {
        let (answer, keep) = read(
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nReplay-Nonce: n1\r\nLOCATION:https://a/1\r\nRetry-After: 3\r\n\
             Link: <https://a/dir>;rel=\"index\", <https://a/2>; rel=\"up\"\r\nTransfer-Encoding: chunked\r\n\r\n4;x=y\r\nabcd\r\n2\r\nef\r\n0\r\nT: 1\r\n\r\n",
        )
        .unwrap();
        assert_eq!((answer.status, answer.wait, keep), (201, Some(3), true));
        assert_eq!((answer.nonce.as_deref(), answer.location.as_deref()), (Some("n1"), Some("https://a/1")));
        assert_eq!((answer.link("up"), answer.link("alternate"), answer.body.as_slice()), (Some("https://a/2"), None, &b"abcdef"[..]));
        let (answer, keep) = read("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nabcd").unwrap();
        assert_eq!((answer.body.as_slice(), keep), (&b"ab"[..], false));
        let (answer, keep) = read("HTTP/1.0 200 OK\r\n\r\nabcd").unwrap();
        assert_eq!((answer.body.as_slice(), keep), (&b"abcd"[..], false));
        assert!(read("HTTP/1.1 204 No Content\r\n\r\n").unwrap().1);
    }

    #[test]
    fn the_wait_is_a_number_or_a_date() {
        let now = from_http_date("Sun, 06 Nov 1994 08:49:37 GMT").unwrap();
        for (value, wait) in [
            ("0", Some(0)),
            ("120", Some(120)),
            ("18446744073709551615", Some(86400)),
            ("Sun, 06 Nov 1994 08:51:37 GMT", Some(120)),
            ("Sun, 06 Nov 1994 08:49:37 GMT", Some(0)),
            ("Sat, 05 Nov 1994 08:49:37 GMT", Some(0)),
            ("Fri, 31 Dec 9999 23:59:59 GMT", Some(86400)),
            ("soon", None),
        ] {
            assert_eq!(read_wait(value, now), wait, "{value}");
        }
        // Counted from the date of the answer, whichever comes first, and from the clock if it has none.
        for (headers, wait) in [
            ("Retry-After: Sun, 06 Nov 1994 08:51:37 GMT\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT", 120),
            ("Date: Sun, 06 Nov 1994 08:49:37 GMT\r\nRetry-After: Sun, 06 Nov 1994 08:51:37 GMT", 120),
            ("Retry-After: Sun, 06 Nov 1994 08:51:37 GMT", 0),
            ("Retry-After: Fri, 31 Dec 9999 23:59:59 GMT", 86400),
        ] {
            let (answer, _) = read(&format!("HTTP/1.1 503 Busy\r\n{headers}\r\nContent-Length: 0\r\n\r\n")).unwrap();
            assert_eq!(answer.wait, Some(wait), "{headers}");
        }
    }

    #[test]
    fn broken_and_endless_answers_are_refused() {
        for text in [
            "",
            "HTTP/1.1",
            "HTTP/1.1 x\r\n\r\n",
            "SSH-2.0\r\n",
            "HTTP/1.1 200 OK\r\nbroken\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nx\r\n",
        ] {
            assert!(read(text).is_err(), "{text}");
        }
        assert!(read(&format!("HTTP/1.1 200 OK\r\n\r\n{}", "a".repeat(MOST))).is_err());
        assert!(read(&format!("HTTP/1.1 200 OK\r\n{}", "a: b\r\n".repeat(MOST))).is_err());
    }

    /// Answers two requests on each connection and then closes it without a word.
    fn issuer() -> (String, CertificateDer<'static>) {
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
        let key = Key::new().unwrap();
        let certificate = CertificateDer::from(key.sign_itself("127.0.0.1", &[], now).unwrap());
        let config = ServerConfig::builder_with_provider(Arc::new(default_provider())).with_safe_default_protocol_versions().unwrap();
        let config = config.with_no_client_auth().with_single_cert(vec![certificate.clone()], key.pkcs8.try_into().unwrap()).unwrap();
        let (config, listener) = (Arc::new(config), TcpListener::bind("127.0.0.1:0").unwrap());
        let url = format!("https://{}/dir", listener.local_addr().unwrap());
        thread::spawn(move || {
            for (number, socket) in listener.incoming().enumerate() {
                let mut stream = BufReader::new(StreamOwned::new(ServerConnection::new(config.clone()).unwrap(), socket.unwrap()));
                for _ in 0..2 {
                    let mut line = String::new();
                    while stream.read_line(&mut line).is_ok_and(|length| length > 2) {}
                    let _ = write!(stream.get_mut(), "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{number}");
                }
            }
        });
        (url, certificate)
    }

    #[test]
    fn one_connection_serves_several_requests() {
        let (url, root) = issuer();
        let mut client = Client::new(&[root], Arc::default()).unwrap();
        let mut ask = || client.send("GET", &url, None).unwrap().body[0];
        assert_eq!([ask(), ask(), ask(), ask(), ask()], *b"00112");
    }

    #[test]
    fn a_lookup_that_never_answers_is_given_up() {
        let client = Client::new(&[], Arc::default()).unwrap();
        let (_silent, answer) = mpsc::channel::<Vec<u8>>();
        let started = Instant::now();
        assert_eq!(client.within(Duration::from_millis(250), move || answer.recv()), None);
        let took = started.elapsed();
        assert!((Duration::from_millis(250)..Duration::from_secs(8)).contains(&took), "{took:?}");
        assert_eq!(client.within(LOOKUP, || "found"), Some("found"));
        // A stop does not wait for it either.
        client.control.stop();
        let (_silent, answer) = mpsc::channel::<Vec<u8>>();
        let started = Instant::now();
        assert_eq!(client.within(LOOKUP, move || answer.recv()), None);
        assert!(started.elapsed() < Duration::from_secs(8), "{:?}", started.elapsed());
    }

    #[test]
    fn what_goes_wrong_is_said_plainly() {
        let (url, _) = issuer();
        let mut client = Client::new(&[], Arc::default()).unwrap();
        let mut fails = |url: &str| client.send("GET", url, None).unwrap_err();
        assert!(fails(&url).contains("is not trusted"), "{}", fails(&url));
        assert_eq!(fails("https://127.0.0.1:1/dir"), "No connection to 127.0.0.1. May this server open connections to port 1?");
        for wrong in ["http://127.0.0.1/", "https://127.0.0.1", "https://a b/", "https://127.0.0.1:x/", "https:///", "https://a/\r\nX: y"] {
            assert!(fails(wrong).contains("is no address of an issuer"), "{wrong}");
        }
    }

    #[test]
    fn an_answer_says_for_how_long_it_is_good() {
        for (value, seconds) in [
            ("max-age=60", Some(60)),
            ("public, Max-Age=\"60\", immutable", Some(60)),
            ("max-age=60, no-cache", Some(0)),
            ("no-store", Some(0)),
            ("s-maxage=60", None),
            ("max-age=soon", None),
        ] {
            assert_eq!(read_max_age(value), seconds, "{value}");
        }
    }

    #[test]
    fn a_question_outside_of_an_order_is_asked_once_and_never_in_the_open() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let home = format!("http://{}", listener.local_addr().unwrap());
        let seen = thread::spawn(move || {
            let answers = [
                "200 OK\r\nCache-Control: public, max-age=60\r\nAge: 10\r\nContent-Length: 3\r\n\r\nabc",
                "302 Found\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n",
                "200 OK\r\nContent-Length: 2000\r\n\r\n",
            ];
            answers.map(|answer| {
                let mut stream = BufReader::new(listener.accept().unwrap().0);
                let mut head = String::new();
                while stream.read_line(&mut head).unwrap() > 2 {}
                stream.get_mut().write_all(format!("HTTP/1.1 {answer}").as_bytes()).unwrap();
                head
            })
        });
        let client = Client::new(&[], Arc::default()).unwrap();
        assert_eq!(client.fetch(&format!("{home}/a?b"), 1000), Ok((200, Some(50), b"abc".to_vec())));
        assert_eq!(client.fetch(&home, 1000), Ok((302, None, Vec::new())));
        assert!(client.fetch(&home, 1000).unwrap_err().contains("too large"));
        let [first, second, _] = seen.join().unwrap();
        assert!(first.starts_with("GET /a?b HTTP/1.1\r\n") && second.starts_with("GET / HTTP/1.1\r\n"), "{first}{second}");
        for url in ["http://192.0.2.1/", "http://example.org/", "ftp://127.0.0.1/", "127.0.0.1"] {
            assert!(client.fetch(url, 1000).unwrap_err().contains("https://"), "{url}");
        }
    }
}
