//! The first message of a client, RFC 8446 section 4.1.2, and the writers for ours.
use crate::Alert;

const SERVER_NAME: u16 = 0;
const GROUPS: u16 = 10;
const SCHEMES: u16 = 13;
const PROTOCOLS: u16 = 16;
const COMPRESSIONS: u16 = 27;
const TICKET: u16 = 41;
const EARLY_DATA: u16 = 42;
const VERSIONS: u16 = 43;
const TICKET_MODES: u16 = 45;
const SHARES: u16 = 51;
const QUIC: u16 = 57;

pub(crate) const TLS13: u16 = 0x0304;
const OLD_VERSION: [u8; 2] = [3, 3];
/// The random bytes of a HelloRetryRequest, RFC 8446 section 4.1.3.
const RETRY: [u8; 32] =
    *b"\xcf\x21\xad\x74\xe5\x9a\x61\x11\xbe\x1d\x8c\x02\x1e\x65\xb8\x91\xc2\xa2\x11\x16\x7a\xbb\x8c\x5e\x07\x9e\x09\xe2\xc8\xa8\x33\x9c";

/// A list of two bytes each.
#[derive(Clone, Copy, Debug, Default)]
pub struct Numbers<'a>(&'a [u8]);

impl<'a> Numbers<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, Alert> {
        (!bytes.is_empty() && bytes.len().is_multiple_of(2)).then_some(Self(bytes)).ok_or(Alert::DecodeError)
    }

    pub fn iter(self) -> impl Iterator<Item = u16> + 'a {
        self.0.chunks_exact(2).map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
    }

    pub fn contains(self, number: u16) -> bool {
        self.iter().any(|one| one == number)
    }

    /// Browsers begin with a number that nobody knows, so that servers get used to such numbers: RFC 8701.
    pub fn first(self) -> Option<u16> {
        self.iter().find(|number| number & 0x0f0f != 0x0a0a)
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Ticket<'a> {
    identities: &'a [u8],
    binders: &'a [u8],
    /// The part of the message that the binders sign.
    pub signed: usize,
}

impl<'a> Ticket<'a> {
    /// Each ticket with its binder.
    pub fn iter(self) -> impl Iterator<Item = (&'a [u8], &'a [u8])> {
        let (mut identities, mut binders) = (self.identities, self.binders);
        std::iter::from_fn(move || {
            let ticket = long(&mut identities).ok()?;
            identities = identities.get(4..)?;
            Some((ticket, short(&mut binders).ok()?))
        })
    }
}

/// What a client says first. Nothing in it is proven yet.
#[derive(Clone, Copy, Debug, Default)]
pub struct Hello<'a> {
    pub(crate) session: &'a [u8],
    pub suites: Numbers<'a>,
    /// The site that the client wants, if it is a name and not an address.
    pub name: Option<&'a str>,
    pub versions: Numbers<'a>,
    pub groups: Numbers<'a>,
    pub schemes: Numbers<'a>,
    pub(crate) compressions: Numbers<'a>,
    protocols: &'a [u8],
    pub(crate) shares: Option<&'a [u8]>,
    pub(crate) has_ticket_mode: bool,
    pub(crate) ticket: Option<Ticket<'a>>,
    pub(crate) quic: Option<&'a [u8]>,
}

fn take<'a>(bytes: &mut &'a [u8], size: usize) -> Result<&'a [u8], Alert> {
    bytes.split_off(..size).ok_or(Alert::DecodeError)
}

fn number(bytes: &mut &[u8]) -> Result<u16, Alert> {
    take(bytes, 2).map(|two| u16::from_be_bytes([two[0], two[1]]))
}

/// What stands behind a length of one byte.
fn short<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8], Alert> {
    let size = take(bytes, 1)?[0];
    take(bytes, size.into())
}

/// What stands behind a length of two bytes.
fn long<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8], Alert> {
    let size = number(bytes)?;
    take(bytes, size.into())
}

/// For a list that has to fill its extension.
fn whole<'a>(mut bytes: &'a [u8], read: fn(&mut &'a [u8]) -> Result<&'a [u8], Alert>) -> Result<&'a [u8], Alert> {
    let list = read(&mut bytes)?;
    if bytes.is_empty() { Ok(list) } else { Err(Alert::DecodeError) }
}

/// Finds what comes twice. Real clients send about 20 extensions, and a stranger can send 16,000.
#[derive(Default)]
struct Seen {
    first: [u16; 32],
    count: usize,
    rest: Option<Box<[u64; 1024]>>,
}

impl Seen {
    fn is_new(&mut self, kind: u16) -> bool {
        if let Some(rest) = &mut self.rest {
            let (word, bit) = (&mut rest[usize::from(kind >> 6)], 1 << (kind & 63));
            return std::mem::replace(word, *word | bit) & bit == 0;
        }
        if self.first[..self.count].contains(&kind) {
            return false;
        }
        if let Some(free) = self.first.get_mut(self.count) {
            *free = kind;
            self.count += 1;
            return true;
        }
        let mut rest = Box::new([0; 1024]);
        self.first.iter().for_each(|kind| rest[usize::from(kind >> 6)] |= 1 << (kind & 63));
        self.rest = Some(rest);
        self.is_new(kind)
    }
}

impl<'a> Hello<'a> {
    /// `message` has its head of four bytes.
    pub(crate) fn read(message: &'a [u8]) -> Result<Self, Alert> {
        let mut rest = message.get(4..).ok_or(Alert::DecodeError)?;
        take(&mut rest, 2 + 32)?;
        let mut hello = Self { session: short(&mut rest)?, ..Self::default() };
        hello.suites = Numbers::new(long(&mut rest)?)?;
        let compressions = short(&mut rest)?;
        if hello.session.len() > 32 || compressions.is_empty() {
            return Err(Alert::DecodeError);
        }
        // Without extensions it is older than TLS 1.3.
        let mut extensions = if rest.is_empty() { rest } else { whole(rest, long)? };
        let mut seen = Seen::default();
        while !extensions.is_empty() {
            let (kind, body) = (number(&mut extensions)?, long(&mut extensions)?);
            // The ticket signs all that stands before it.
            if !seen.is_new(kind) || hello.ticket.is_some() {
                return Err(Alert::IllegalParameter);
            }
            hello.extension(kind, body, message.len())?;
        }
        let is_new = hello.versions.contains(TLS13);
        if is_new && compressions != [0] { Err(Alert::IllegalParameter) } else { Ok(hello) }
    }

    fn extension(&mut self, kind: u16, mut body: &'a [u8], end: usize) -> Result<(), Alert> {
        match kind {
            SERVER_NAME => self.name = name(whole(body, long)?)?,
            GROUPS => self.groups = Numbers::new(whole(body, long)?)?,
            SCHEMES => self.schemes = Numbers::new(whole(body, long)?)?,
            VERSIONS => self.versions = Numbers::new(whole(body, short)?)?,
            COMPRESSIONS => self.compressions = Numbers::new(whole(body, short)?)?,
            SHARES => self.shares = Some(whole(body, long)?),
            QUIC => self.quic = Some(body),
            EARLY_DATA if !body.is_empty() => return Err(Alert::DecodeError),
            TICKET_MODES => self.has_ticket_mode = whole(body, short)?.contains(&1),
            PROTOCOLS => {
                self.protocols = whole(body, long)?;
                let mut rest = self.protocols;
                while !rest.is_empty() {
                    if short(&mut rest)?.is_empty() {
                        return Err(Alert::DecodeError);
                    }
                }
                if self.protocols.is_empty() {
                    return Err(Alert::DecodeError);
                }
            }
            TICKET => {
                let identities = long(&mut body)?;
                let signed = end - body.len();
                let ticket = Ticket { identities, binders: whole(body, long)?, signed };
                let (mut rest, mut count) = (identities, 0);
                while !rest.is_empty() {
                    let is_empty = long(&mut rest)?.is_empty();
                    take(&mut rest, 4)?;
                    count += 1;
                    if is_empty {
                        return Err(Alert::DecodeError);
                    }
                }
                let mut rest = ticket.binders;
                while !rest.is_empty() {
                    if short(&mut rest)?.len() < 32 {
                        return Err(Alert::DecodeError);
                    }
                    count -= 1;
                }
                if identities.is_empty() || count != 0 {
                    return Err(Alert::IllegalParameter);
                }
                self.ticket = Some(ticket);
            }
            _ => {}
        }
        Ok(())
    }

    pub fn protocols(&self) -> impl Iterator<Item = &'a [u8]> {
        let mut rest = self.protocols;
        std::iter::from_fn(move || short(&mut rest).ok())
    }

    /// The key of the client for this group. None when it has not sent one.
    pub(crate) fn share(&self, group: u16) -> Result<Option<&'a [u8]>, Alert> {
        let (mut rest, mut found) = (self.shares.ok_or(Alert::MissingExtension)?, None);
        while !rest.is_empty() {
            let (kind, key) = (number(&mut rest)?, long(&mut rest)?);
            if key.is_empty() {
                return Err(Alert::DecodeError);
            }
            if kind == group && found.replace(key).is_some() {
                return Err(Alert::IllegalParameter);
            }
        }
        Ok(found)
    }
}

/// RFC 6066 section 3. An address is not a name, and some clients send one: it is as if they had said nothing.
fn name(mut list: &[u8]) -> Result<Option<&str>, Alert> {
    let kind = take(&mut list, 1)?[0];
    let name = long(&mut list)?;
    if kind != 0 {
        return Ok(None);
    }
    // There is one kind of name, and a second one of it is forbidden.
    if name.is_empty() || !list.is_empty() {
        return Err(Alert::DecodeError);
    }
    let is_good = |byte: &u8| byte.is_ascii_alphanumeric() || b"-_.".contains(byte);
    let text = std::str::from_utf8(name).map_err(|_| Alert::IllegalParameter)?;
    if text.parse::<std::net::IpAddr>().is_ok() {
        return Ok(None);
    }
    let is_name = name.len() <= 253 && name.iter().all(is_good) && !text.split('.').any(|label| label.is_empty() || label.len() > 63);
    if is_name { Ok(Some(text)) } else { Err(Alert::IllegalParameter) }
}

/// Writes a message. Its length is known at the end.
pub(crate) fn message(kind: u8, out: &mut Vec<u8>, body: impl FnOnce(&mut Vec<u8>)) {
    out.extend_from_slice(&[kind, 0]);
    list(out, body);
}

/// Writes something behind its length of two bytes. All of ours is shorter than 64 KB, certificates aside.
pub(crate) fn list(out: &mut Vec<u8>, body: impl FnOnce(&mut Vec<u8>)) {
    let start = out.len() + 2;
    out.extend_from_slice(&[0; 2]);
    body(out);
    let size = (out.len() - start) as u16;
    out[start - 2..start].copy_from_slice(&size.to_be_bytes());
}

fn extension(kind: u16, out: &mut Vec<u8>, body: impl FnOnce(&mut Vec<u8>)) {
    out.extend_from_slice(&kind.to_be_bytes());
    list(out, body);
}

/// The answer with our key, or the wish for a key of another group when there is none.
pub(crate) fn write_hello(
    random: Option<&[u8; 32]>,
    session: &[u8],
    suite: u16,
    group: u16,
    key: &[u8],
    ticket: Option<u16>,
    out: &mut Vec<u8>,
) {
    message(2, out, |out| {
        out.extend_from_slice(&OLD_VERSION);
        out.extend_from_slice(random.unwrap_or(&RETRY));
        out.push(session.len() as u8);
        out.extend_from_slice(session);
        out.extend_from_slice(&suite.to_be_bytes());
        out.push(0);
        list(out, |out| {
            extension(VERSIONS, out, |out| out.extend_from_slice(&TLS13.to_be_bytes()));
            extension(SHARES, out, |out| {
                out.extend_from_slice(&group.to_be_bytes());
                if random.is_some() {
                    list(out, |out| out.extend_from_slice(key));
                }
            });
            if let Some(ticket) = ticket {
                extension(TICKET, out, |out| out.extend_from_slice(&ticket.to_be_bytes()));
            }
        });
    });
}

/// EncryptedExtensions.
pub(crate) fn write_extensions(names_site: bool, protocol: Option<&[u8]>, quic: Option<&[u8]>, out: &mut Vec<u8>) {
    message(8, out, |out| {
        list(out, |out| {
            if names_site {
                extension(SERVER_NAME, out, |_| {});
            }
            if let Some(protocol) = protocol {
                extension(PROTOCOLS, out, |out| {
                    list(out, |out| {
                        out.push(protocol.len() as u8);
                        out.extend_from_slice(protocol);
                    });
                });
            }
            if let Some(quic) = quic {
                extension(QUIC, out, |out| out.extend_from_slice(quic));
            }
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(extensions: &[(u16, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        message(1, &mut out, |out| {
            out.extend_from_slice(&OLD_VERSION);
            out.extend_from_slice(&[7; 32]);
            out.extend_from_slice(&[0, 0, 4, 0x1a, 0x1a, 0x13, 0x01, 1, 0]);
            list(out, |out| extensions.iter().for_each(|(kind, body)| extension(*kind, out, |out| out.extend_from_slice(body))));
        });
        out
    }

    fn read(extensions: &[(u16, &[u8])]) -> Result<(), Alert> {
        Hello::read(&hello(extensions)).map(|_| ())
    }

    #[test]
    fn everything_is_found() {
        let ticket = [&[0, 8, 0, 2, 5, 5, 1, 2, 3, 4, 0, 33, 32][..], &[9; 32]].concat();
        let all: [(u16, &[u8]); 9] = [
            (0x2a2a, b""),
            (SERVER_NAME, b"\0\x0e\0\0\x0bexample.com"),
            (VERSIONS, &[4, 3, 4, 3, 3]),
            (GROUPS, &[0, 4, 0, 0x1d, 0, 0x17]),
            (SHARES, &[0, 6, 0, 0x1d, 0, 2, 8, 8]),
            (PROTOCOLS, b"\0\x05\x02h3\x01x"),
            (TICKET_MODES, &[1, 1]),
            (QUIC, b"abc"),
            (TICKET, &ticket),
        ];
        let message = hello(&all);
        let read = Hello::read(&message).unwrap();
        assert_eq!((read.name, read.quic, read.suites.first()), (Some("example.com"), Some(&b"abc"[..]), Some(0x1301)));
        assert!(read.has_ticket_mode && read.versions.contains(TLS13) && read.protocols().eq([&b"h3"[..], b"x"]));
        assert_eq!((read.share(0x1d), read.share(0x17)), (Ok(Some(&[8, 8][..])), Ok(None)));
        let ticket = read.ticket.unwrap();
        assert!(ticket.iter().eq([(&[5, 5][..], &[9; 32][..])]));
        assert_eq!(ticket.signed, message.len() - 35);
        // Cut right before the extensions, it is the whole message of an old client.
        let old = 4 + 2 + 32 + 1 + 6 + 2;
        assert!(!Hello::read(&message[..old]).unwrap().versions.contains(TLS13));
        assert!((0..message.len()).filter(|end| *end != old).all(|end| Hello::read(&message[..end]).is_err()));
    }

    #[test]
    fn what_is_wrong_is_refused() {
        let (illegal, damaged) = (Err(Alert::IllegalParameter), Err(Alert::DecodeError));
        assert_eq!(read(&[(77, b""), (78, b""), (77, b"")]), illegal);
        assert_eq!(read(&[(PROTOCOLS, b"\0\x01\0")]), damaged);
        assert_eq!(read(&[(PROTOCOLS, b"\0\0")]), damaged);
        assert_eq!(read(&[(GROUPS, &[0, 3, 1, 2, 3])]), damaged);
        assert_eq!(read(&[(EARLY_DATA, b"x")]), damaged);
        let ticket = [&[0, 7, 0, 1, 5, 1, 2, 3, 4, 0, 33, 32][..], &[9; 32]].concat();
        assert_eq!(read(&[(TICKET, &ticket), (77, b"")]), illegal);
        let no_binder = [0, 7, 0, 1, 5, 1, 2, 3, 4, 0, 0];
        assert_eq!(read(&[(TICKET, &no_binder)]), illegal);
        for (name, is_good) in [("a..b", false), ("a b", false), ("ex\u{e4}mple", false), ("a_b.example", true), ("10.0.0.1", true)] {
            let list = [&[0, name.len() as u8 + 3, 0, 0, name.len() as u8], name.as_bytes()].concat();
            assert_eq!(read(&[(SERVER_NAME, &list)]).is_ok(), is_good, "{name}");
        }
    }

    #[test]
    fn many_extensions_cost_little() {
        let kinds: Vec<(u16, &[u8])> = (1000..15000).map(|kind| (kind, &b""[..])).collect();
        assert_eq!(read(&kinds), Ok(()));
        let twice = [&kinds[..], &[(1000, b"")]].concat();
        assert_eq!(read(&twice), Err(Alert::IllegalParameter));
        assert_eq!(read(&[&kinds[..], &[(14999, b"")]].concat()), Err(Alert::IllegalParameter));
    }
}
