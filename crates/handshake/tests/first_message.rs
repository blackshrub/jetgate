//! First messages that no honest client sends, and the choices that depend on a single line of one. Written by hand, byte for byte.
use handshake::{Alert, Found, Group, Identity, Key, Level, One, Server, Site, Step, Suite};
use std::sync::Arc;

const NAME: u16 = 0;
const GROUPS: u16 = 10;
const SCHEMES: u16 = 13;
const PROTOCOLS: u16 = 16;
const COMPRESSIONS: u16 = 27;
const EARLY_DATA: u16 = 42;
const VERSIONS: u16 = 43;
const SHARES: u16 = 51;
const QUIC: u16 = 57;

/// The longest message that is taken, without its head of four bytes.
const LONGEST: u32 = (1 << 16) - 4;

fn long(bytes: &[u8]) -> Vec<u8> {
    [&(bytes.len() as u16).to_be_bytes(), bytes].concat()
}

fn short(bytes: &[u8]) -> Vec<u8> {
    [&[bytes.len() as u8], bytes].concat()
}

fn numbers(all: &[u16]) -> Vec<u8> {
    all.iter().flat_map(|number| number.to_be_bytes()).collect()
}

/// What a client says first. Each test changes one thing.
#[derive(Clone)]
struct Hello {
    session: Vec<u8>,
    suites: Vec<u16>,
    compressions: Vec<u8>,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl Hello {
    /// With keys for these groups.
    fn new(groups: &[Group], keys: &[Group]) -> Self {
        let keys: Vec<u8> = keys.iter().flat_map(|group| [numbers(&[*group as u16]), long(&key(*group))].concat()).collect();
        let extensions = vec![
            (VERSIONS, short(&numbers(&[0x0304]))),
            (GROUPS, long(&numbers(&groups.iter().map(|group| *group as u16).collect::<Vec<_>>()))),
            (SCHEMES, long(&numbers(&[0x0403, 0x0804]))),
            (SHARES, long(&keys)),
        ];
        Self { session: vec![], suites: vec![Suite::Aes128 as u16, Suite::Aes256 as u16], compressions: vec![0], extensions }
    }

    fn with(mut self, kind: u16, body: &[u8]) -> Self {
        match self.extensions.iter_mut().find(|(other, _)| *other == kind) {
            Some((_, old)) => *old = body.to_vec(),
            None => self.extensions.push((kind, body.to_vec())),
        }
        self
    }

    fn with_name(self, name: &str) -> Self {
        self.with(NAME, &long(&[&[0], &long(name.as_bytes())[..]].concat()))
    }

    fn bytes(&self) -> Vec<u8> {
        let extensions: Vec<u8> = self.extensions.iter().flat_map(|(kind, body)| [numbers(&[*kind]), long(body)].concat()).collect();
        let parts =
            [&[3, 3][..], &[7; 32], &short(&self.session), &long(&numbers(&self.suites)), &short(&self.compressions), &long(&extensions)];
        let body = parts.concat();
        [&(1 << 24 | body.len() as u32).to_be_bytes(), &body[..]].concat()
    }
}

/// A key as a client sends it. The points of the curves are their base points.
fn key(group: Group) -> Vec<u8> {
    match group {
        Group::X25519 => [&[9][..], &[0; 31]].concat(),
        Group::P256 => vec![
            0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81,
            0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e,
            0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf,
            0x51, 0xf5,
        ],
        _ => vec![1; 1216],
    }
}

/// The number of a way to compress a certificate, and the way itself.
type Compressor<'a> = (u16, &'a dyn Fn(&[u8]) -> Option<Vec<u8>>);

fn identity(kind: &'static rcgen::SignatureAlgorithm, compressors: &[Compressor]) -> Arc<Identity> {
    let key = rcgen::KeyPair::generate_for(kind).unwrap();
    let made = rcgen::CertificateParams::new(vec!["example.com".to_owned()]).unwrap().self_signed(&key).unwrap();
    Arc::new(Identity::new(&[made.der()], Key::from_der(&key.serialize_der()).unwrap(), compressors).unwrap())
}

fn site() -> Site {
    Site::new(vec![identity(&rcgen::PKCS_ECDSA_P256_SHA256, &[])], b"h3")
}

fn server(site: &Site, is_quic: bool) -> Server {
    Server::new(Arc::new(One(Arc::new(site.clone()))), is_quic.then(|| b"ours"[..].into()), 10_000)
}

/// What a server over TCP makes of it.
fn say(site: &Site, hello: &Hello) -> Result<Found, Alert> {
    let mut server = server(site, false);
    server.read(Level::Initial, &hello.bytes())?;
    Ok(server.into_found())
}

const GOOD: [Group; 1] = [Group::X25519];

#[test]
fn the_second_message_may_change_nothing() {
    let site = site();
    let (first, other) = (Group::X25519MlKem768, Group::X25519);
    let asked = Hello::new(&[first, other], &[other]);
    let again = |second: &Hello| {
        let mut server = server(&site, false);
        server.read(Level::Initial, &asked.bytes()).unwrap();
        assert!(matches!(server.step(), Ok(Some(Step::Send(Level::Initial, _)))), "the client is asked for another key");
        assert!(matches!(server.step(), Ok(None)));
        server.read(Level::Initial, &second.bytes())
    };
    // The key is still missing, another group is the best one now, or another suite.
    assert_eq!(again(&asked), Err(Alert::IllegalParameter));
    assert_eq!(again(&Hello::new(&[other], &[other])), Err(Alert::IllegalParameter));
    let good = Hello::new(&[first, other], &[first]);
    assert_eq!(again(&Hello { suites: vec![Suite::Aes256 as u16], ..good }), Err(Alert::IllegalParameter));
}

#[test]
fn what_belongs_to_quic_stays_there() {
    let (site, hello) = (site(), Hello::new(&GOOD, &GOOD).with(PROTOCOLS, &long(&short(b"h3"))));
    let say = |hello: &Hello, is_quic| server(&site, is_quic).read(Level::Initial, &hello.bytes());
    let with = hello.clone().with(QUIC, b"theirs");
    assert_eq!((say(&hello, false), say(&with, true)), (Ok(()), Ok(())));
    assert_eq!(say(&hello, true), Err(Alert::MissingExtension));
    assert_eq!(say(&with, false), Err(Alert::UnsupportedExtension));
    // RFC 9001 section 8.4.
    assert_eq!(say(&Hello { session: vec![1], ..with }, true), Err(Alert::IllegalParameter));
}

#[test]
fn every_part_has_its_limits() {
    let (site, hello) = (site(), Hello::new(&GOOD, &GOOD));
    let session = |size| say(&site, &Hello { session: vec![1; size], ..hello.clone() }).map(|_| ());
    assert_eq!((session(32), session(33)), (Ok(()), Err(Alert::DecodeError)));
    assert_eq!(say(&site, &Hello { compressions: vec![], ..hello.clone() }).unwrap_err(), Alert::DecodeError);
    assert_eq!(say(&site, &Hello { compressions: vec![0, 1], ..hello.clone() }).unwrap_err(), Alert::IllegalParameter);
    assert!(say(&site, &hello.clone().with(EARLY_DATA, b"")).is_ok());
    assert_eq!(say(&site, &hello.clone().with(EARLY_DATA, b"x")).unwrap_err(), Alert::DecodeError);
    // The size in the head is judged before the rest has come.
    let head = |size: u32| server(&site, false).read(Level::Initial, &(1 << 24 | size).to_be_bytes());
    assert_eq!((head(LONGEST), head(LONGEST + 1)), (Ok(()), Err(Alert::DecodeError)));
}

#[test]
fn only_a_name_is_a_name() {
    let (site, hello) = (site(), Hello::new(&GOOD, &GOOD));
    let name = |name: &str| say(&site, &hello.clone().with_name(name)).map(|found| found.name.map(String::from));
    let longest = [&"a".repeat(63)[..]; 4].join(".")[..253].to_owned();
    for good in ["example.com", &"a".repeat(63), &longest] {
        assert_eq!(name(good), Ok(Some(good.to_owned())));
    }
    for bad in [&"a".repeat(64), &format!("{longest}a"), "a..b", ".a", "a/b"] {
        assert_eq!(name(bad), Err(Alert::IllegalParameter), "{bad}");
    }
    assert_eq!(name("127.0.0.1"), Ok(None));
    let two = long(&[[&[0], &long(b"a")[..]].concat(), [&[0], &long(b"b")[..]].concat()].concat());
    for list in [two, long(&[&[0], &long(b"")[..]].concat())] {
        assert_eq!(say(&site, &hello.clone().with(NAME, &list)).unwrap_err(), Alert::DecodeError);
    }
}

#[test]
fn the_order_of_the_site_decides_among_equals() {
    for groups in [[Group::P256, Group::X25519], [Group::X25519, Group::P256]] {
        let site = Site { groups: groups.to_vec(), ..site() };
        for theirs in [[Group::P256, Group::X25519], [Group::X25519, Group::P256]] {
            assert_eq!(say(&site, &Hello::new(&theirs, &theirs)).unwrap().group, Some(groups[0]));
        }
    }
    assert_eq!(Group::ALL.map(|group| Group::from_number(group as u16)), Group::ALL.map(Some));
    assert_eq!(Group::from_number(0x0019), None);
}

#[test]
fn a_protocol_may_be_missing_only_if_one_side_names_none() {
    let (with, hello) = (site(), Hello::new(&GOOD, &GOOD));
    let without = Site { protocols: vec![], ..with.clone() };
    let other = hello.clone().with(PROTOCOLS, &long(&short(b"h2")));
    for (site, hello) in [(&with, &hello), (&without, &hello), (&without, &other)] {
        assert_eq!(say(site, hello).unwrap().protocol, None);
    }
    assert_eq!(say(&with, &other).unwrap_err(), Alert::NoApplicationProtocol);
}

#[test]
fn a_slow_signature_is_known_before_it_is_made() {
    for (kind, schemes, is_slow) in
        [(&rcgen::PKCS_ECDSA_P256_SHA256, &[0x0403][..], false), (&rcgen::PKCS_RSA_SHA256, &[0x0804, 0x0805, 0x0806], true)]
    {
        let site = Site::new(vec![identity(kind, &[])], b"h3");
        for scheme in schemes {
            let mut server = server(&site, false);
            assert!(!server.is_slow_next());
            server.read(Level::Initial, &Hello::new(&GOOD, &GOOD).with(SCHEMES, &long(&numbers(&[*scheme]))).bytes()).unwrap();
            // What is ready goes out first.
            assert!(!server.is_slow_next());
            let mut sent = 0;
            while server.step().unwrap().is_some() {
                sent += 1;
                if server.is_slow_next() {
                    break;
                }
            }
            assert_eq!((server.is_slow_next(), sent > 1), (is_slow, true), "{scheme:#x}");
        }
    }
}

#[test]
fn a_short_certificate_goes_to_those_who_can_read_it() {
    let squeeze = |_: &[u8]| Some(b"short".to_vec());
    let site = Site::new(vec![identity(&rcgen::PKCS_ECDSA_P256_SHA256, &[(2, &squeeze)])], b"h3");
    let sent = |hello: &Hello| {
        let mut server = server(&site, false);
        server.read(Level::Initial, &hello.bytes()).unwrap();
        let mut all = Vec::new();
        while let Some(step) = server.step().unwrap() {
            if let Step::Send(Level::Handshake, bytes) = step {
                all.extend(bytes);
            }
        }
        all.windows(5).any(|bytes| bytes == b"short")
    };
    let hello = Hello::new(&GOOD, &GOOD);
    assert!(!sent(&hello) && !sent(&hello.clone().with(COMPRESSIONS, &short(&numbers(&[1])))));
    assert!(sent(&hello.with(COMPRESSIONS, &short(&numbers(&[1, 2])))));
}
