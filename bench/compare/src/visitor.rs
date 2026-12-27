//! A visitor with one connection, over HTTP/1.1, HTTP/2 or HTTP/3. It asks for one page at a time and notes how long it had to wait.
use protocols::{
    http2::hpack::{Decoder, Encoder},
    http3::qpack,
};
use quinn_proto::{
    Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig, Event, ReadError, StreamId, VarInt, WriteError,
    crypto::rustls::QuicClientConfig,
};
use rustls::{ClientConfig, ClientConnection, StreamOwned, pki_types::ServerName};
use std::{
    io::{self, BufRead, BufReader, ErrorKind, Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, UdpSocket},
    os::fd::{AsRawFd, FromRawFd},
    sync::Arc,
    time::{Duration, Instant},
};

const PATIENCE: Duration = Duration::from_secs(30);
/// What browsers let a server send before they have read any of it.
const WINDOW: u32 = 6 << 20;
/// What a browser says with each request. Firewalls and compression depend on it.
const LINES: [(&str, &str); 4] = [
    ("user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"),
    ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"),
    ("accept-encoding", "gzip, deflate, br, zstd"),
    ("accept-language", "en-US,en;q=0.9"),
];

#[derive(Default, Clone)]
pub struct Answer {
    pub status: u16,
    pub fields: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Links that came before the answer (103).
    pub hints: bool,
    /// Until the first line of the answer, and until its last byte.
    pub first: Duration,
    pub whole: Duration,
}

impl Answer {
    /// Takes a head. Returns whether it was the last one: those with 1xx are only news.
    fn begin<'a>(&mut self, fields: impl Iterator<Item = (&'a [u8], &'a [u8])>, since: Instant) -> bool {
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        let (status, fields): (Vec<_>, Vec<_>) =
            fields.map(|(name, value)| (text(name), text(value))).partition(|(name, _)| name == ":status");
        let status = status.first().and_then(|(_, value)| value.parse().ok()).unwrap_or(0);
        if status < 200 {
            self.hints |= status == 103;
            return false;
        }
        // Trailers come after the body and change nothing here.
        if self.status == 0 {
            (self.status, self.fields, self.first) = (status, fields, since.elapsed());
        }
        true
    }

    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields.iter().find(|(n, _)| n == name).map(|(_, value)| &**value)
    }
}

fn broken(what: impl Into<String>) -> io::Error {
    io::Error::other(what.into())
}

/// A TCP connection from this address, so that limits for each visitor count many of them.
fn dial(from: Option<IpAddr>, to: SocketAddr) -> io::Result<TcpStream> {
    let stream = match (from, to) {
        (Some(IpAddr::V4(from)), SocketAddr::V4(to)) => {
            let name = |ip: std::net::Ipv4Addr, port: u16| libc::sockaddr_in {
                sin_family: libc::AF_INET as _,
                sin_port: port.to_be(),
                sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(ip.octets()) },
                sin_zero: [0; 8],
            };
            let length = size_of::<libc::sockaddr_in>() as u32;
            // SAFETY: plain calls with names that live long enough, and the descriptor has one owner from the first moment on.
            unsafe {
                let stream = TcpStream::from_raw_fd(match libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) {
                    -1 => return Err(io::Error::last_os_error()),
                    descriptor => descriptor,
                });
                let (from, to) = (name(from, 0), name(*to.ip(), to.port()));
                let is_open = libc::bind(stream.as_raw_fd(), (&raw const from).cast(), length) == 0
                    && libc::connect(stream.as_raw_fd(), (&raw const to).cast(), length) == 0;
                if !is_open {
                    return Err(io::Error::last_os_error());
                }
                stream
            }
        }
        _ => TcpStream::connect(to)?,
    };
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(PATIENCE))?;
    Ok(stream)
}

type Secure = BufReader<StreamOwned<ClientConnection, TcpStream>>;

fn secure(from: Option<IpAddr>, to: SocketAddr, host: &str, tls: &Arc<ClientConfig>, protocol: &str) -> io::Result<Secure> {
    let mut tls = ClientConfig::clone(tls);
    tls.alpn_protocols = vec![protocol.as_bytes().to_vec()];
    let name = ServerName::try_from(host.to_owned()).map_err(|e| broken(e.to_string()))?;
    let mut stream = StreamOwned::new(ClientConnection::new(Arc::new(tls), name).map_err(|e| broken(e.to_string()))?, dial(from, to)?);
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    match stream.conn.alpn_protocol() {
        Some(chosen) if chosen == protocol.as_bytes() => Ok(BufReader::with_capacity(64 << 10, stream)),
        None if protocol == "http/1.1" => Ok(BufReader::with_capacity(64 << 10, stream)),
        other => Err(broken(format!("the server does not speak {protocol} but {:?}", other.map(String::from_utf8_lossy)))),
    }
}

pub enum Visitor {
    One(Box<Secure>, String),
    Two(Box<Two>),
    Three(Box<Three>),
}

impl Visitor {
    /// Opens a connection. `protocol` is 1, 2 or 3.
    pub fn new(protocol: u8, from: Option<IpAddr>, to: SocketAddr, host: &str, tls: &Arc<ClientConfig>) -> io::Result<Self> {
        Ok(match protocol {
            1 => Self::One(secure(from, to, host, tls, "http/1.1")?.into(), host.to_owned()),
            2 => Self::Two(Two::new(secure(from, to, host, tls, "h2")?, host)?.into()),
            _ => Self::Three(Three::new(from, to, host, tls)?.into()),
        })
    }

    pub fn get(&mut self, target: &str) -> io::Result<Answer> {
        match self {
            Self::One(stream, host) => one(stream, host, target),
            Self::Two(connection) => connection.get(target),
            Self::Three(connection) => connection.get(target),
        }
    }
}

fn line(from: &mut Secure) -> io::Result<String> {
    let mut line = Vec::new();
    if from.read_until(b'\n', &mut line)? == 0 {
        return Err(ErrorKind::UnexpectedEof.into());
    }
    Ok(String::from_utf8_lossy(&line).trim_end().to_owned())
}

fn one(stream: &mut Secure, host: &str, target: &str) -> io::Result<Answer> {
    let mut request = format!("GET {target} HTTP/1.1\r\nhost: {host}\r\n");
    LINES.iter().for_each(|(name, value)| request += &format!("{name}: {value}\r\n"));
    request += "\r\n";
    let (since, mut answer) = (Instant::now(), Answer::default());
    stream.get_mut().write_all(request.as_bytes())?;
    stream.get_mut().flush()?;
    loop {
        let status = line(stream)?.split(' ').nth(1).unwrap_or_default().to_owned();
        let mut fields = vec![(":status".to_owned(), status)];
        loop {
            let line = line(stream)?;
            let Some((name, value)) = line.split_once(':') else { break };
            fields.push((name.to_ascii_lowercase(), value.trim().to_owned()));
        }
        if answer.begin(fields.iter().map(|(name, value)| (name.as_bytes(), value.as_bytes())), since) {
            break;
        }
    }
    if answer.field("transfer-encoding").is_some_and(|value| value.eq_ignore_ascii_case("chunked")) {
        loop {
            let size = usize::from_str_radix(line(stream)?.split(';').next().unwrap_or_default(), 16).map_err(|e| broken(e.to_string()))?;
            stream.take(size as u64).read_to_end(&mut answer.body)?;
            line(stream)?;
            if size == 0 {
                break;
            }
        }
    } else if let Some(length) = answer.field("content-length").and_then(|value| value.parse().ok()) {
        stream.take(length).read_to_end(&mut answer.body)?;
    } else if !matches!(answer.status, 204 | 304) {
        // The end of the connection is the end of the answer.
        match stream.read_to_end(&mut answer.body) {
            Err(e) if e.kind() != ErrorKind::UnexpectedEof => return Err(e),
            _ => {}
        }
    }
    answer.whole = since.elapsed();
    Ok(answer)
}

fn fields<'a>(host: &'a str, target: &'a str) -> impl Iterator<Item = (&'a [u8], &'a [u8])> {
    let first = [(":method", "GET"), (":scheme", "https"), (":authority", host), (":path", target)];
    first.into_iter().chain(LINES).map(|(name, value)| (name.as_bytes(), value.as_bytes()))
}

pub struct Two {
    stream: Secure,
    host: String,
    decoder: Decoder,
    encoder: Encoder,
    last: u32,
}

impl Two {
    fn new(stream: Secure, host: &str) -> io::Result<Self> {
        let mut new = Self { stream, host: host.to_owned(), decoder: Decoder::default(), encoder: Encoder::default(), last: 0 };
        let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        // No pushes, and as much room as browsers give.
        hello.extend(Self::frame(4, 0, 0, &[&[0, 2, 0, 0, 0, 0, 0, 4][..], &WINDOW.to_be_bytes()].concat()));
        hello.extend(Self::frame(8, 0, 0, &(2 * WINDOW).to_be_bytes()));
        new.stream.get_mut().write_all(&hello)?;
        Ok(new)
    }

    fn frame(kind: u8, flags: u8, stream: u32, content: &[u8]) -> Vec<u8> {
        let mut frame = (content.len() as u32).to_be_bytes()[1..].to_vec();
        frame.extend([kind, flags]);
        frame.extend(stream.to_be_bytes());
        frame.extend(content);
        frame
    }

    fn get(&mut self, target: &str) -> io::Result<Answer> {
        self.last = if self.last == 0 { 1 } else { self.last + 2 };
        let mut block = Vec::new();
        self.encoder.start(&mut block);
        fields(&self.host, target).for_each(|(name, value)| self.encoder.field(name, value, &mut block));
        let (since, mut answer) = (Instant::now(), Answer::default());
        self.stream.get_mut().write_all(&Self::frame(1, 5, self.last, &block))?;
        self.stream.get_mut().flush()?;
        let (mut heads, mut read) = (Vec::new(), 0);
        loop {
            let mut head = [0; 9];
            self.stream.read_exact(&mut head)?;
            let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
            let (kind, flags, stream) = (head[3], head[4], u32::from_be_bytes([head[5], head[6], head[7], head[8]]));
            let mut content = vec![0; length as usize];
            self.stream.read_exact(&mut content)?;
            let mut say = Vec::new();
            match kind {
                0 => {
                    let padding = if flags & 8 != 0 { usize::from(content[0]) + 1 } else { 0 };
                    let from = usize::from(flags & 8 != 0);
                    answer.body.extend_from_slice(&content[from..content.len() + from - padding]);
                    read += length;
                }
                1 | 9 => {
                    let from = if kind == 1 { usize::from(flags & 8 != 0) + if flags & 32 != 0 { 5 } else { 0 } } else { 0 };
                    let padding = if kind == 1 && flags & 8 != 0 { usize::from(content[0]) } else { 0 };
                    heads.extend_from_slice(&content[from..content.len() - padding]);
                    if flags & 4 != 0 {
                        let fields = self
                            .decoder
                            .decode(&std::mem::take(&mut heads), 200_000)
                            .ok()
                            .flatten()
                            .ok_or_else(|| broken("a head that cannot be read"))?;
                        answer.begin(fields.iter(), since);
                    }
                }
                3 if stream == self.last => return Err(broken(format!("the answer was given up with the error {}", content[3]))),
                4 if flags & 1 == 0 => say = Self::frame(4, 1, 0, &[]),
                6 if flags & 1 == 0 => say = Self::frame(6, 1, 0, &content),
                7 => return Err(broken(format!("the server leaves with the error {}", content.get(7).copied().unwrap_or(0)))),
                _ => {}
            }
            let is_over = stream == self.last && kind <= 1 && flags & 1 != 0;
            // Gives back what was read, in large pieces as browsers do.
            if read > WINDOW / 2 || is_over && read > 0 {
                say.extend(Self::frame(8, 0, 0, &read.to_be_bytes()));
                if !is_over {
                    say.extend(Self::frame(8, 0, self.last, &read.to_be_bytes()));
                }
                read = 0;
            }
            if is_over {
                answer.whole = since.elapsed();
            }
            if !say.is_empty() {
                self.stream.get_mut().write_all(&say)?;
                self.stream.get_mut().flush()?;
            }
            if is_over {
                return Ok(answer);
            }
        }
    }
}

pub struct Three {
    socket: UdpSocket,
    to: SocketAddr,
    host: String,
    endpoint: Endpoint,
    handle: ConnectionHandle,
    quic: Connection,
    left: Option<String>,
}

/// The first number of these bytes, and how long it is.
fn varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let length = 1 << (bytes.first()? >> 6);
    let number = bytes.get(..length)?.iter().fold(0, |number, &byte| number << 8 | u64::from(byte));
    Some((number & (u64::MAX >> (66 - 8 * length)), length))
}

impl Three {
    fn new(from: Option<IpAddr>, to: SocketAddr, host: &str, tls: &Arc<ClientConfig>) -> io::Result<Self> {
        let mut tls = ClientConfig::clone(tls);
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut config = quinn_proto::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).map_err(|e| broken(e.to_string()))?));
        let mut transport = quinn_proto::TransportConfig::default();
        transport.stream_receive_window(VarInt::from_u32(WINDOW)).receive_window(VarInt::from_u32(2 * WINDOW));
        config.transport_config(Arc::new(transport));
        let any = if to.is_ipv4() { IpAddr::from([0, 0, 0, 0]) } else { IpAddr::from([0_u16; 8]) };
        let socket = UdpSocket::bind((from.unwrap_or(any), 0))?;
        let room = WINDOW;
        // SAFETY: a plain call. Without the room, a large answer would lose packets on this side.
        unsafe { libc::setsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, (&raw const room).cast(), 4) };
        socket.connect(to)?;
        let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
        let (handle, quic) = endpoint.connect(Instant::now(), config, to, host).map_err(|e| broken(e.to_string()))?;
        let mut new = Self { socket, to, host: host.to_owned(), endpoint, handle, quic, left: None };
        let since = Instant::now();
        while new.quic.is_handshaking() {
            new.step(since)?;
        }
        // Its control stream, with settings that say nothing.
        let control = new.quic.streams().open(Dir::Uni).ok_or_else(|| broken("no stream may be opened"))?;
        new.quic.send_stream(control).write(&[0, 4, 0]).map_err(|e| broken(e.to_string()))?;
        Ok(new)
    }

    fn send(&mut self) -> io::Result<()> {
        let mut buffer = Vec::new();
        while self.quic.poll_transmit(Instant::now(), 1, &mut buffer).is_some() {
            self.socket.send(&buffer)?;
            buffer.clear();
        }
        Ok(())
    }

    /// Sends what there is to send, and takes all that has come.
    fn step(&mut self, since: Instant) -> io::Result<()> {
        if since.elapsed() > PATIENCE {
            return Err(ErrorKind::TimedOut.into());
        }
        self.send()?;
        let due = self.quic.poll_timeout().map_or(PATIENCE, |at| at.saturating_duration_since(Instant::now()));
        self.socket.set_read_timeout(Some(due.clamp(Duration::from_micros(50), Duration::from_millis(50))))?;
        let (mut datagram, mut buffer) = ([0; 2000], Vec::new());
        let mut flags = 0;
        // Waits for one, and takes those that are there with it.
        loop {
            // SAFETY: the buffer is as long as the call is told.
            let length = unsafe { libc::recv(self.socket.as_raw_fd(), datagram.as_mut_ptr().cast(), datagram.len(), flags) };
            if length < 0 {
                match io::Error::last_os_error() {
                    e if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => break,
                    e => return Err(e),
                }
            }
            let datagram = datagram[..length as usize].into();
            if let Some(DatagramEvent::ConnectionEvent(_, event)) =
                self.endpoint.handle(Instant::now(), self.to, None, None, datagram, &mut buffer)
            {
                self.quic.handle_event(event);
            }
            flags = libc::MSG_DONTWAIT;
        }
        if self.quic.poll_timeout().is_some_and(|at| at <= Instant::now()) {
            self.quic.handle_timeout(Instant::now());
        }
        while let Some(event) = self.quic.poll_endpoint_events() {
            if let Some(event) = self.endpoint.handle_event(self.handle, event) {
                self.quic.handle_event(event);
            }
        }
        while let Some(event) = self.quic.poll() {
            if let Event::ConnectionLost { reason } = event {
                self.left = Some(reason.to_string());
            }
        }
        while self.quic.streams().accept(Dir::Uni).is_some() {}
        self.left.take().map_or(Ok(()), |reason| Err(broken(reason)))
    }

    /// Takes what has come of an answer. Returns whether that was all of it.
    fn read(&mut self, stream: StreamId, rest: &mut Vec<u8>, answer: &mut Answer, since: Instant) -> io::Result<bool> {
        let mut is_over = false;
        {
            let mut from = self.quic.recv_stream(stream);
            let Ok(mut chunks) = from.read(true) else { return Ok(false) };
            loop {
                match chunks.next(usize::MAX) {
                    Ok(Some(chunk)) => rest.extend_from_slice(&chunk.bytes),
                    Ok(None) => break is_over = true,
                    Err(ReadError::Reset(code)) => return Err(broken(format!("the answer was given up with the error {code}"))),
                    Err(ReadError::Blocked) => break,
                }
            }
        }
        let mut used = 0;
        loop {
            let left = &rest[used..];
            let Some((kind, first)) = varint(left) else { break };
            let Some((length, second)) = varint(&left[first..]) else { break };
            let Some(content) = left[first + second..].get(..length as usize) else { break };
            match kind {
                0 => answer.body.extend_from_slice(content),
                1 => {
                    let fields = qpack::decode(content, 200_000).map_err(|_| broken("a head that cannot be read"))?;
                    answer.begin(fields.iter(), since);
                }
                _ => {}
            }
            used += first + second + length as usize;
        }
        rest.drain(..used);
        Ok(is_over)
    }

    fn get(&mut self, target: &str) -> io::Result<Answer> {
        let mut block = Vec::new();
        qpack::encode(None, fields(&self.host, target), &mut block);
        let mut request = vec![1];
        request.extend((block.len() as u32 | 0x8000_0000).to_be_bytes());
        request.extend(block);
        let (since, mut answer, mut rest) = (Instant::now(), Answer::default(), Vec::new());
        let stream = loop {
            match self.quic.streams().open(Dir::Bi) {
                Some(stream) => break stream,
                None => self.step(since)?,
            }
        };
        let mut left = &request[..];
        while !left.is_empty() {
            match self.quic.send_stream(stream).write(left) {
                Ok(count) => left = &left[count..],
                Err(WriteError::Blocked) => self.step(since)?,
                Err(e) => return Err(broken(e.to_string())),
            }
        }
        self.quic.send_stream(stream).finish().map_err(|e| broken(e.to_string()))?;
        while !self.read(stream, &mut rest, &mut answer, since)? {
            self.step(since)?;
        }
        answer.whole = since.elapsed();
        Ok(answer)
    }
}

impl Drop for Three {
    /// Says good-bye, as browsers do.
    fn drop(&mut self) {
        self.quic.close(Instant::now(), VarInt::from_u32(0x100), Default::default());
        let _ = self.send();
    }
}
