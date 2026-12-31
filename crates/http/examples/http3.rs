//! A small server to try HTTP/3 with other clients: `cargo run --example http3 -- 127.0.0.1:4433 cert.pem key.pem`.
use bytes::{Buf, Bytes, BytesMut};
use handshake::{Identity, Key, One, Site};
use http::{
    Fields,
    http3::{Arrival, Body, Endpoint, Handler, Home, Limits, Stream},
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{
    collections::HashMap,
    error::Error,
    io::ErrorKind,
    net::UdpSocket,
    sync::Arc,
    time::{Duration, Instant},
};

/// Asks for 50 small answers and a large one, has a body sent back, all at the same time, and shows what came.
const PAGE: &[u8] = br#"<!doctype html><title>HTTP/3</title><pre id="out">waiting</pre><script>
const byte = (_, i) => i % 251;
const same = bytes => new Uint8Array(bytes).every((is, i) => is === i % 251);
(async () => {
  const small = Array.from({ length: 50 }, (_, i) => fetch(`/small/${i}`).then(answer => answer.text()));
  const large = fetch('/bytes/5000000').then(answer => answer.arrayBuffer());
  const echo = fetch('/', { method: 'POST', body: new Uint8Array(3000000).map(byte) }).then(answer => answer.arrayBuffer());
  const texts = await Promise.all(small), [down, back] = [await large, await echo];
  out.textContent = JSON.stringify({
    small: texts.filter((text, i) => text === `hello /small/${i}\n`).length,
    large: [down.byteLength, same(down)],
    echo: [back.byteLength, same(back)],
    protocols: [...new Set(performance.getEntries().map(entry => entry.nextHopProtocol).filter(Boolean))],
  });
})().catch(error => out.textContent = `failed: ${error}`);
</script>
"#;

/// The most that goes into one DATA frame.
const PIECE: usize = 64 << 10;

/// What a request still waits for.
enum Work {
    Text(Bytes),
    /// How many bytes were sent, and how many it shall be.
    Bytes(usize, usize),
    /// The body goes back as it comes. This part of it did not fit yet.
    Echo(Bytes),
}

#[derive(Default)]
struct App {
    asked: Vec<(Stream, Fields)>,
    ready: Vec<Stream>,
    work: HashMap<Stream, Work>,
}

impl Handler for App {
    type Visitor = ();
    fn visitor(&mut self, _: Arrival) {}
    fn request(&mut self, (): &(), stream: Stream, fields: Fields, _: Option<u64>, _: bool) {
        self.asked.push((stream, fields));
    }
    fn readable(&mut self, stream: Stream) {
        self.ready.push(stream);
    }
    fn writable(&mut self, stream: Stream) {
        self.ready.push(stream);
    }
    fn reset(&mut self, stream: Stream) {
        self.asked.retain(|asked| asked.0 != stream);
        self.work.remove(&stream);
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    let [address, certificates, key] = &arguments[..] else { return Err("give an address, a certificate and its key".into()) };
    let certificates = CertificateDer::pem_file_iter(certificates)?.collect::<Result<Vec<_>, _>>()?;
    let key = Key::from_der(PrivateKeyDer::from_pem_file(key)?.secret_der()).ok_or("this kind of key is not known")?;
    let identity = Identity::new(&certificates, key, &[]).ok_or("the file has no certificate")?;
    let site = Site::new(vec![Arc::new(identity)], b"h3");
    let mut secret = [0; 32];
    aws_lc_rs::rand::fill(&mut secret)?;
    let mut endpoint = Endpoint::new(Arc::new(One(Arc::new(site))), Limits::default(), Home { worker: 0, generation: 0 }, secret)
        .ok_or("the cipher for the first packets is missing")?;
    // A server on a real network also has to set "do not fragment" here.
    let socket = UdpSocket::bind(address)?;
    println!("listening on {}", socket.local_addr()?);

    let pattern: Vec<u8> = (0..PIECE + 251).map(|i| (i % 251) as u8).collect();
    let (mut app, mut input, mut output) = (App::default(), vec![0; 1 << 16], Vec::new());
    loop {
        let wait = endpoint.deadline().map_or(Duration::MAX, |at| at.saturating_duration_since(Instant::now()));
        if wait.is_zero() {
            endpoint.tick(Instant::now(), &mut app);
        } else {
            socket.set_read_timeout((wait < Duration::MAX).then_some(wait))?;
            match socket.recv_from(&mut input) {
                Ok((length, from)) => {
                    endpoint.receive(Instant::now(), from, None, None, BytesMut::from(&input[..length]), &mut app);
                }
                Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {}
                Err(error) => return Err(error.into()),
            }
        }
        for (stream, fields) in std::mem::take(&mut app.asked) {
            if let Some(work) = answer(&mut endpoint, stream, &fields) {
                app.work.insert(stream, work);
                app.ready.push(stream);
            }
        }
        for stream in std::mem::take(&mut app.ready) {
            if let Some(mut work) = app.work.remove(&stream)
                && !proceed(&mut endpoint, stream, &mut work, &pattern)
            {
                app.work.insert(stream, work);
            }
        }
        while let Some(transmit) = endpoint.transmit(Instant::now(), 10, &mut output) {
            for datagram in output.chunks(transmit.segment.unwrap_or(output.len())) {
                // One that does not leave is like one that got lost.
                let _ = socket.send_to(datagram, transmit.to);
            }
        }
    }
}

fn answer(endpoint: &mut Endpoint<()>, stream: Stream, fields: &Fields) -> Option<Work> {
    let [method, path] = [&b":method"[..], b":path"].map(|name| fields.get(name).unwrap_or(b""));
    let number = path.strip_prefix(b"/bytes/").and_then(|number| std::str::from_utf8(number).ok()?.parse().ok());
    let (kind, length, work) = match (method, path, number) {
        (b"POST", ..) => (&b"application/octet-stream"[..], None, Work::Echo(Bytes::new())),
        (_, _, Some(number)) => (&b"application/octet-stream"[..], Some(number), Work::Bytes(0, number)),
        (_, b"/page", _) => (&b"text/html"[..], Some(PAGE.len()), Work::Text(Bytes::from_static(PAGE))),
        _ => {
            let text = [b"hello ", path, b"\n"].concat();
            (&b"text/plain"[..], Some(text.len()), Work::Text(text.into()))
        }
    };
    let length = length.map(|length| length.to_string());
    let fields = [(&b"content-type"[..], kind)].into_iter();
    let fields = fields.chain(length.as_ref().map(|length| (&b"content-length"[..], length.as_bytes())));
    endpoint.respond(stream, 200, fields, method == b"HEAD");
    (method != b"HEAD").then_some(work)
}

/// Goes on as far as the client lets it. Whether the request is done.
fn proceed(endpoint: &mut Endpoint<()>, stream: Stream, work: &mut Work, pattern: &[u8]) -> bool {
    loop {
        match work {
            Work::Text(text) => {
                text.advance(endpoint.send(stream, text, true));
                return text.is_empty();
            }
            Work::Bytes(sent, all) => {
                let part = &pattern[*sent % 251..][..PIECE.min(*all - *sent)];
                let end = *sent + part.len() == *all;
                let taken = endpoint.send(stream, part, end);
                *sent += taken;
                if end || taken < part.len() {
                    return *sent == *all;
                }
            }
            Work::Echo(rest) => {
                rest.advance(endpoint.send(stream, rest, false));
                if !rest.is_empty() {
                    return false;
                }
                match endpoint.body(stream) {
                    Body::Data(data) => *rest = data,
                    Body::Trailers(_) => {}
                    Body::Nothing => return false,
                    Body::Reset => return true,
                    Body::End => {
                        endpoint.send(stream, &[], true);
                        return true;
                    }
                }
            }
        }
    }
}
