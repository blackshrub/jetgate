//! Writes the few structures of X.509 that an order needs, and reads from a certificate what its renewal needs.
use crate::text::{base64url, from_digits, to_digits};
use aws_lc_rs::{
    digest::{SHA256, digest},
    rand::{self, SystemRandom},
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use std::net::IpAddr;

pub const INTEGER: u8 = 0x02;
pub const BITS: u8 = 0x03;
pub const BYTES: u8 = 0x04;
pub const IDENTIFIER: u8 = 0x06;
const TEXT: u8 = 0x0c;
const SHORT_TIME: u8 = 0x17;
const TIME: u8 = 0x18;
pub const LIST: u8 = 0x30;
const SET: u8 = 0x31;
/// Names and addresses in the list of alternative names.
pub const DNS: u8 = 0x82;
pub const ADDRESS: u8 = 0x87;

const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const ALTERNATIVE_NAMES: &[u8] = &[0x55, 0x1d, 0x11];
pub const AUTHORITY_KEY: &[u8] = &[0x55, 0x1d, 0x23];
const ACME_IDENTIFIER: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f];
const WANTED_EXTENSIONS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
/// "ECDSA with SHA-256", as a whole element.
const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const ECDSA: &[u8] = &[LIST, 10, IDENTIFIER, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
/// "Public key on the curve P-256", as a whole element.
const P256: &[u8] =
    &[LIST, 19, IDENTIFIER, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, IDENTIFIER, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// The length of a point on this curve, with the byte in front that says how it is written.
const POINT: usize = 65;

/// The key of one certificate.
pub struct Key {
    pair: EcdsaKeyPair,
    pub pkcs8: Vec<u8>,
}

impl Key {
    pub fn new() -> Result<Self, String> {
        let broken = |_| "The system gave no random numbers for a new key.".to_string();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new()).map_err(broken)?.as_ref().to_vec();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8).map_err(|_| "The new key is broken.")?;
        Ok(Self { pair, pkcs8 })
    }

    /// One that was made before.
    pub fn open(pkcs8: Vec<u8>) -> Option<Self> {
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8).ok()?;
        Some(Self { pair, pkcs8 })
    }

    pub fn public(&self) -> Vec<u8> {
        public(self.pair.public_key().as_ref())
    }

    /// The content with its signature behind it.
    fn sign(&self, content: &[u8]) -> Result<Vec<u8>, String> {
        let signature = self.pair.sign(&SystemRandom::new(), content).map_err(|_| "The new key could not sign.")?;
        Ok(element(LIST, &[content, ECDSA, &element(BITS, &[&[0], signature.as_ref()])]))
    }

    /// What the issuer gets to see: the names and the public key.
    pub fn request(&self, names: &[String]) -> Result<Vec<u8>, String> {
        let extensions = element(SET, &[&element(LIST, &[&alternative_names(names)])]);
        let attribute = element(LIST, &[&element(IDENTIFIER, &[WANTED_EXTENSIONS]), &extensions]);
        self.sign(&element(LIST, &[&[INTEGER, 1, 0], &element(LIST, &[]), &self.public(), &element(0xa0, &[&attribute])]))
    }

    /// A certificate for one name that this key signs itself, valid for a week.
    pub fn sign_itself(&self, name: &str, extension: &[u8], now: u64) -> Result<Vec<u8>, String> {
        let own = named("jetgate");
        let extensions = [&alternative_names(&[name.to_string()]), extension];
        self.vouch([&own, &own], &self.public(), [now.saturating_sub(86400), now + 6 * 86400], &extensions)
    }

    /// A certificate that this key signs, for whoever has the other one. The names are those of the authority and of the owner.
    pub fn vouch(
        &self,
        [issuer, subject]: [&[u8]; 2],
        public: &[u8],
        [from, until]: [u64; 2],
        extensions: &[&[u8]],
    ) -> Result<Vec<u8>, String> {
        let mut serial = [0; 16];
        rand::fill(&mut serial).map_err(|_| "The system gave no random numbers for a certificate.")?;
        // Positive, and without a zero in front.
        serial[0] = serial[0] & 0x3f | 0x40;
        self.sign(&content(&serial, [issuer, subject], public, [from, until], extensions))
    }

    /// The certificate that proves to the issuer over TLS that this server is the one of the name (RFC 8737).
    pub fn challenge(&self, name: &str, authorization: &str, now: u64) -> Result<Vec<u8>, String> {
        let digest = element(BYTES, &[digest(&SHA256, authorization.as_bytes()).as_ref()]);
        self.sign_itself(name, &extension(ACME_IDENTIFIER, true, &digest), now)
    }
}

/// A public key on the curve P-256.
fn public(point: &[u8]) -> Vec<u8> {
    element(LIST, &[P256, &element(BITS, &[&[0], point])])
}

/// All of a certificate that is signed.
fn content(serial: &[u8], [issuer, subject]: [&[u8]; 2], public: &[u8], [from, until]: [u64; 2], extensions: &[&[u8]]) -> Vec<u8> {
    element(
        LIST,
        &[
            &[0xa0, 3, INTEGER, 1, 2],
            &element(INTEGER, &[serial]),
            ECDSA,
            issuer,
            &element(LIST, &[&time(from), &time(until)]),
            subject,
            public,
            &element(0xa3, &[&element(LIST, extensions)]),
        ],
    )
}

/// Whether this is, byte for byte, what a key of ours writes about itself with this name and these extensions, which may depend on the
/// key. A certificate in any other form may mean something else to another program than to the reader in this file.
pub fn is_vouched<const N: usize>(der: &[u8], name: &[u8], extensions: impl Fn(&[u8]) -> [Vec<u8>; N]) -> bool {
    let again = || {
        let about = Certificate::read(der)?;
        let mut whole = Reader(Reader(der).take(LIST)?);
        let mut signed = Reader(whole.take(LIST)?);
        whole.take(LIST)?;
        signed.take(0xa0)?;
        signed.take(INTEGER)?;
        // The way of signing, the authority, the dates and the owner.
        (0..4).try_for_each(|_| signed.take(LIST).map(drop))?;
        let key = signed.take(LIST)?;
        let key = public(&key[key.len().checked_sub(POINT)?..]);
        let extensions = extensions(&key);
        let content = content(&about.serial, [name, name], &key, [about.from, about.until], &extensions.each_ref().map(|one| &**one));
        Some(element(LIST, &[&content, ECDSA, &element(BITS, &[whole.take(BITS)?])]))
    };
    again().is_some_and(|again| again == der)
}

/// The name of an authority or of the owner of a certificate, with nothing but the common name.
pub fn named(name: &str) -> Vec<u8> {
    let name = element(LIST, &[&element(IDENTIFIER, &[COMMON_NAME]), &element(TEXT, &[name.as_bytes()])]);
    element(LIST, &[&element(SET, &[&name])])
}

/// Whoever does not know a critical one has to refuse the certificate.
pub fn extension(identifier: &[u8], is_critical: bool, value: &[u8]) -> Vec<u8> {
    let critical: &[u8] = if is_critical { &[0x01, 1, 0xff] } else { &[] };
    element(LIST, &[&element(IDENTIFIER, &[identifier]), critical, &element(BYTES, &[value])])
}

/// The name of the owner, as a whole element, the way it has to stand in all that this certificate signs.
pub fn subject(der: &[u8]) -> Option<Vec<u8>> {
    let mut content = Reader(Reader(Reader(der).take(LIST)?).take(LIST)?);
    content.take(0xa0);
    content.take(INTEGER)?;
    // The way of signing, the authority and the dates.
    (0..3).try_for_each(|_| content.take(LIST).map(drop))?;
    Some(element(LIST, &[content.take(LIST)?]))
}

/// The first common name in such a name.
pub fn common_name(subject: &[u8]) -> Option<&str> {
    let identifier = element(IDENTIFIER, &[COMMON_NAME]);
    let at = subject.windows(identifier.len()).position(|part| part == identifier)?;
    std::str::from_utf8(Reader(&subject[at + identifier.len()..]).take(TEXT)?).ok()
}

/// A tag, the length and the content.
pub fn element(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    let mut out = vec![tag];
    if length < 0x80 {
        out.push(length as u8);
    } else {
        let bytes = length.to_be_bytes();
        let zeros = length.leading_zeros() as usize / 8;
        out.push(0x80 | (bytes.len() - zeros) as u8);
        out.extend_from_slice(&bytes[zeros..]);
    }
    parts.iter().for_each(|part| out.extend_from_slice(part));
    out
}

pub fn alternative_names(names: &[String]) -> Vec<u8> {
    let names = names.iter().map(|name| match name.parse() {
        Ok(IpAddr::V4(address)) => element(ADDRESS, &[&address.octets()]),
        Ok(IpAddr::V6(address)) => element(ADDRESS, &[&address.octets()]),
        Err(_) => element(DNS, &[name.as_bytes()]),
    });
    let names = element(LIST, &[&names.collect::<Vec<_>>().concat()]);
    extension(ALTERNATIVE_NAMES, false, &names)
}

/// Years from 2050 on have four digits, those before only two.
fn time(at: u64) -> Vec<u8> {
    let digits = to_digits(at);
    if digits.as_str() < "2050" { element(SHORT_TIME, &[&digits.as_bytes()[2..]]) } else { element(TIME, &[digits.as_bytes()]) }
}

/// Goes through the elements of a content, one after the other.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn next(&mut self) -> Option<(u8, &'a [u8])> {
        let (&[tag, length], rest) = self.0.split_first_chunk()?;
        let (length, rest) = if length < 0x80 {
            (usize::from(length), rest)
        } else {
            let (bytes, rest) = rest.split_at_checked(usize::from(length & 0x7f)).filter(|(bytes, _)| (1..=4).contains(&bytes.len()))?;
            (bytes.iter().fold(0, |length, byte| length << 8 | usize::from(*byte)), rest)
        };
        let (content, rest) = rest.split_at_checked(length)?;
        self.0 = rest;
        Some((tag, content))
    }

    /// The content of the next element if it has this tag. Another one stays where it is.
    fn take(&mut self, tag: u8) -> Option<&'a [u8]> {
        if *self.0.first()? == tag { Some(self.next()?.1) } else { None }
    }
}

/// What a certificate says about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    /// Valid from and until, in seconds since 1970.
    pub from: u64,
    pub until: u64,
    pub names: Vec<String>,
    /// Its key is of the old kind. Each visit costs the server many times as much work with it.
    is_rsa: bool,
    serial: Vec<u8>,
    authority: Option<Vec<u8>>,
}

/// Whether a certificate with these names is good for this one. A star stands for exactly one part.
pub fn covers(names: &[String], name: &str) -> bool {
    let above = name.split_once('.').filter(|(part, _)| !part.is_empty()).map(|(_, above)| above);
    names.iter().any(|known| known == name || known.strip_prefix("*.").is_some_and(|rest| Some(rest) == above))
}

impl Certificate {
    pub fn read(der: &[u8]) -> Option<Self> {
        let mut content = Reader(Reader(Reader(der).take(LIST)?).take(LIST)?);
        content.take(0xa0);
        let serial = content.take(INTEGER)?.to_vec();
        content.take(LIST)?;
        content.take(LIST)?;
        let mut dates = Reader(content.take(LIST)?);
        let mut date = || {
            let (tag, digits) = dates.next()?;
            let digits = std::str::from_utf8(digits).ok()?;
            match tag {
                SHORT_TIME => from_digits(&format!("{}{digits}", if digits < "50" { "20" } else { "19" })),
                TIME => from_digits(digits),
                _ => None,
            }
        };
        let mut certificate = Self { from: date()?, until: date()?, names: Vec::new(), is_rsa: false, serial, authority: None };
        content.take(LIST)?;
        let kind = Reader(content.take(LIST)?).take(LIST).and_then(|kind| Reader(kind).take(IDENTIFIER));
        certificate.is_rsa = kind == Some(RSA);
        content.take(0x81);
        content.take(0x82);
        let mut extensions = Reader(content.take(0xa3).and_then(|list| Reader(list).take(LIST)).unwrap_or_default());
        while let Some(extension) = extensions.take(LIST) {
            let mut extension = Reader(extension);
            let identifier = extension.take(IDENTIFIER)?;
            extension.take(0x01);
            let mut values = Reader(Reader(extension.take(BYTES)?).take(LIST).unwrap_or_default());
            if identifier == ALTERNATIVE_NAMES {
                while let Some((tag, value)) = values.next() {
                    certificate.names.extend(name(tag, value));
                }
            } else if identifier == AUTHORITY_KEY {
                certificate.authority = values.take(0x80).map(<[u8]>::to_vec);
            }
        }
        Some(certificate)
    }

    /// To choose between two: the one for more of these names, then the one with the quicker key, then the one that lasts longer.
    pub fn rank(&self, names: &[String]) -> (usize, bool, u64) {
        (names.iter().filter(|name| covers(&self.names, name)).count(), !self.is_rsa, self.until)
    }

    /// Whether more than a sixth of its lifetime is left, so that there is still time for more tries to renew it.
    pub fn lasts(&self, now: u64) -> bool {
        self.until.saturating_sub(now) > self.until.saturating_sub(self.from) / 6
    }

    /// Whether it has ended, or whoever renews it should have done so long ago. A month is enough for everybody.
    pub fn is_ending(&self, now: u64) -> bool {
        !self.lasts(now) && self.until.saturating_sub(now) < 30 * 86_400
    }

    /// After two thirds of its lifetime, if the issuer says nothing else.
    pub fn renewal(&self) -> u64 {
        self.from + self.until.saturating_sub(self.from) / 3 * 2
    }

    /// What the issuer calls it when it is asked for the best time of the renewal (RFC 9773).
    pub fn id(&self) -> Option<String> {
        Some(format!("{}.{}", base64url(self.authority.as_ref()?), base64url(&self.serial)))
    }
}

fn name(tag: u8, value: &[u8]) -> Option<String> {
    match tag {
        DNS => std::str::from_utf8(value).ok().map(str::to_ascii_lowercase),
        ADDRESS if value.len() == 4 => <[u8; 4]>::try_from(value).ok().map(|bytes| IpAddr::from(bytes).to_string()),
        ADDRESS => <[u8; 16]>::try_from(value).ok().map(|bytes| IpAddr::from(bytes).to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    /// What `openssl` says about it, or nothing on a machine without it.
    fn openssl(arguments: &str, input: &[u8]) -> Option<String> {
        let arguments = arguments.split(' ');
        let mut run =
            Command::new("openssl").args(arguments).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().ok()?;
        run.stdin.take()?.write_all(input).ok()?;
        let output = run.wait_with_output().ok()?;
        let said = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        // Versions before 3.2 write `CN = name`, and later ones `CN=name`.
        Some(said.replace("CN = ", "CN="))
    }

    fn names() -> Vec<String> {
        ["example.com", "www.example.com", "192.0.2.7", "2001:db8::7"].map(String::from).to_vec()
    }

    #[test]
    fn a_star_stands_for_one_part() {
        let covers = |names: &str, name: &str| covers(&names.split(' ').map(str::to_owned).collect::<Vec<_>>(), name);
        assert!(covers("a.example b.example", "b.example") && covers("*.a.example", "x.a.example"));
        for name in ["a.example", "x.y.a.example", ".a.example", "xa.example"] {
            assert!(!covers("*.a.example", name), "{name}");
        }
    }

    #[test]
    fn openssl_reads_the_request() {
        let request = Key::new().unwrap().request(&names()).unwrap();
        let Some(said) = openssl("req -inform DER -noout -text -verify", &request) else { return };
        for part in
            ["verify OK", "DNS:example.com, DNS:www.example.com, IP Address:192.0.2.7, IP Address:2001:DB8:0:0:0:0:0:7", "prime256v1"]
        {
            assert!(said.contains(part), "{part} is missing in {said}");
        }
        let many: Vec<_> = (0..100).map(|number| format!("a-rather-long-name-{number}.example.com")).collect();
        let said = openssl("req -inform DER -noout -text -verify", &Key::new().unwrap().request(&many).unwrap()).unwrap();
        assert!(said.contains("verify OK") && said.contains("DNS:a-rather-long-name-99.example.com"), "{said}");
    }

    #[test]
    fn openssl_reads_the_challenge() {
        let challenge = Key::new().unwrap().challenge("example.com", "token.thumb", 1_798_295_400).unwrap();
        let read = Certificate::read(&challenge).unwrap();
        assert_eq!((read.from, read.until), (1_798_295_400 - 86400, 1_798_295_400 + 6 * 86400));
        assert_eq!((read.names, read.authority), (vec!["example.com".to_string()], None));
        let Some(said) = openssl("x509 -inform DER -noout -text", &challenge) else { return };
        let digest: String = digest(&SHA256, b"token.thumb").as_ref()[..4].iter().map(|byte| format!("{byte:02X}:")).collect();
        for part in ["DNS:example.com", "1.3.6.1.5.5.7.1.31: critical", "Not After : Jan  1 14:30:00 2027 GMT", "CN=jetgate"] {
            assert!(said.contains(part), "{part} is missing in {said}");
        }
        let dump = openssl("asn1parse -inform DER", &challenge).unwrap();
        assert!(dump.contains(&format!("0420{}", digest.replace(':', ""))), "{dump}");
    }

    #[test]
    fn a_certificate_of_openssl_is_read() {
        let make = "req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null -outform DER -days 90 -subj /CN=test -set_serial 0x8765 \
                    -addext subjectAltName=DNS:Example.com,IP:192.0.2.7,IP:2001:db8::7,email:a@b.c -addext authorityKeyIdentifier=keyid:always";
        let run = Command::new("openssl").args(make.split_whitespace()).output();
        let Some(der) = run.ok().map(|output| output.stdout).filter(|der| !der.is_empty()) else { return };
        let read = Certificate::read(&der).unwrap();
        assert_eq!(read.names, ["example.com", "192.0.2.7", "2001:db8::7"]);
        assert_eq!(read.until - read.from, 90 * 86400);
        assert_eq!(read.serial, [0, 0x87, 0x65]);
        assert_eq!(read.authority.as_ref().map(Vec::len), Some(20));
        assert!(read.id().unwrap().ends_with(".AIdl"));
        // No part of it and no wrong byte in it makes the reader stumble.
        for at in 0..der.len() {
            Certificate::read(&der[..at]);
            let mut wrong = der.clone();
            for byte in [0, 0x7f, 0x80, 0x84, 0xff] {
                wrong[at] = byte;
                Certificate::read(&wrong);
            }
        }
    }
}
