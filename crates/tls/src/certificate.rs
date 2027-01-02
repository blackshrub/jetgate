use crate::locked::{Refusal, unlock};
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use rustls::{Error, InconsistentKeys, RootCertStore};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use std::{fmt, io};

/// What is wrong with the settings and how to repair it, in words for the person who wrote them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub cause: String,
    pub cure: String,
}

impl Problem {
    pub(crate) fn new(cause: impl Into<String>, cure: impl Into<String>) -> Self {
        Self { cause: cause.into(), cure: cure.into() }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}. {}.", self.cause, self.cure)
    }
}

impl std::error::Error for Problem {}

/// The certificates of a site, its own first, and the private key. Cheap to clone.
#[derive(Debug, Clone)]
pub struct Certificate {
    pub(crate) key: Arc<CertifiedKey>,
    expires: Option<u64>,
}

impl Certificate {
    /// `password` is for a key that is locked: a file with one password in each line.
    pub fn from_files(chain: &Path, key: &Path, password: Option<&Path>) -> Result<Self, Problem> {
        let from = (format!("the file {}", chain.display()), format!("the file {}", key.display()));
        Self::check(certificates(&read(chain, MEGABYTES)?, &from.0)?, &private_key(key, password)?, &from.0, &from.1)
    }

    pub fn from_pem(chain: &[u8], key: &[u8]) -> Result<Self, Problem> {
        let from = ("the certificate text", "the key text");
        Self::check(certificates(chain, from.0)?, &open(key, None, from.1)?, from.0, from.1)
    }

    pub fn from_der(chain: Vec<CertificateDer<'static>>, key: &PrivateKeyDer<'_>) -> Result<Self, Problem> {
        Self::check(chain, key, "the certificate data", "the key data")
    }

    fn check(chain: Vec<CertificateDer<'static>>, key: &PrivateKeyDer<'_>, chain_from: &str, key_from: &str) -> Result<Self, Problem> {
        let key = any_supported_type(key).map_err(|_| {
            let cure = "Use RSA with 2048 to 8192 bits, P-256, P-384 or Ed25519";
            Problem::new(format!("The private key in {key_from} is of a kind that cannot be used"), cure)
        })?;
        let expires = chain.first().and_then(|first| expiry(first));
        let key = CertifiedKey::new(chain, key);
        match key.keys_match() {
            Ok(()) | Err(Error::InconsistentKeys(InconsistentKeys::Unknown)) => Ok(Self { key: Arc::new(key), expires }),
            Err(Error::InconsistentKeys(_)) => Err(Problem::new(
                format!("The private key in {key_from} does not belong to the certificate in {chain_from}"),
                "Take the key that the certificate was requested with, and put the certificate of the site first in its file",
            )),
            Err(_) => Err(Problem::new(
                format!("The certificate in {chain_from} cannot be read"),
                "Copy it again from the authority that issued it",
            )),
        }
    }

    /// The full chain that a visitor receives, starting with the certificate of the site.
    pub fn chain(&self) -> &[CertificateDer<'static>] {
        &self.key.cert
    }

    /// The certificate of the site itself, without those of its authorities.
    pub fn first(&self) -> Option<&CertificateDer<'static>> {
        self.key.cert.first()
    }

    /// The end of its validity in seconds since 1970.
    pub fn expires(&self) -> Option<u64> {
        self.expires
    }

    /// An expired certificate still works here, but browsers refuse it. This is the sentence for the log.
    pub fn warning(&self, now: SystemTime) -> Option<String> {
        let now = now.duration_since(UNIX_EPOCH).ok()?.as_secs();
        let days = now.checked_sub(self.expires?)? / 86_400;
        Some(format!("The certificate expired {days} days ago, so browsers refuse it. Renew it and load it again."))
    }
}

/// The certificates of the authorities whose visitors a site accepts.
pub fn authorities(path: &Path) -> Result<Vec<CertificateDer<'static>>, Problem> {
    certificates(&read(path, MEGABYTES)?, &format!("the file {}", path.display()))
}

/// The lists of revoked certificates in a file, as PEM or DER, for somebody who accepts these authorities.
pub fn revoked(path: &Path, authorities: &[CertificateDer<'static>]) -> Result<Vec<CertificateRevocationListDer<'static>>, Problem> {
    let (bytes, from) = (read(path, MEGABYTES_OF_LISTS)?, format!("the file {}", path.display()));
    let found = CertificateRevocationListDer::pem_slice_iter(&bytes).collect::<Result<Vec<_>, _>>();
    let mut lists =
        found.map_err(|_| Problem::new(format!("The list of revoked certificates in {from} is damaged"), "Copy the whole file again"))?;
    if lists.is_empty() {
        lists.push(bytes.into());
    }
    let Some(issuers) = lists.iter().map(|list| Some(about(list)?.issuer)).collect::<Option<Vec<_>>>() else {
        let cure = "It must have a part that begins with -----BEGIN X509 CRL-----";
        return Err(Problem::new(format!("There is no list of revoked certificates in {from}"), cure));
    };
    let mut store = RootCertStore::empty();
    store.add_parsable_certificates(authorities.iter().cloned());
    // An authority between these and the visitor has a list as well, so not every list has to be from one of these.
    if !issuers.iter().any(|issuer| store.roots.iter().any(|root| *root.subject == **issuer)) {
        let cure = "Give the list of the authority whose certificate stands in the file before \"revoked\"";
        return Err(Problem::new(format!("The list of revoked certificates in {from} is from another authority"), cure));
    }
    Ok(lists)
}

/// When the first of these lists begins and ends, in seconds since 1970.
pub fn time_of(lists: &[CertificateRevocationListDer<'static>]) -> Option<(u64, u64)> {
    lists.iter().filter_map(|list| about(list)?.time).min_by_key(|(_, end)| *end)
}

/// The private key in a file. If it is locked, the file `password` has the password, or several with a line for each.
pub fn private_key(path: &Path, password: Option<&Path>) -> Result<PrivateKeyDer<'static>, Problem> {
    open(&read(path, MEGABYTES)?, password, &format!("the file {}", path.display()))
}

fn open(pem: &[u8], password: Option<&Path>, from: &str) -> Result<PrivateKeyDer<'static>, Problem> {
    if let Ok(key) = PrivateKeyDer::from_pem_slice(pem) {
        return Ok(key);
    }
    if !String::from_utf8_lossy(pem).contains("ENCRYPTED") {
        let cure = "It must have a part that begins with -----BEGIN PRIVATE KEY----- and is not cut off";
        return Err(Problem::new(format!("There is no private key in {from}"), cure));
    }
    let passwords = password.map(|path| read(path, MEGABYTES)).transpose()?.unwrap_or_default();
    unlock(pem, &passwords).map_err(|refusal| match (refusal, password) {
        (Refusal::Password, None) => Problem::new(
            format!("The private key in {from} is locked with a password"),
            "Write the password into a file, and name it after the key, such as: password /etc/ssl/key.password",
        ),
        (Refusal::Password, Some(file)) => Problem::new(
            format!("The private key in {from} is locked, and no password in the file {} opens it", file.display()),
            "Write the right password into that file, in a line of its own",
        ),
        (Refusal::Method(how), _) => Problem::new(
            format!("The private key in {from} is locked {how}, which is not supported"),
            "Write it without the password with: openssl pkey -in old.pem -out new.pem",
        ),
        (Refusal::Damaged, _) => Problem::new(format!("The locked private key in {from} is damaged"), "Copy the whole file again"),
    })
}

fn certificates(pem: &[u8], from: &str) -> Result<Vec<CertificateDer<'static>>, Problem> {
    let found = CertificateDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>();
    let found = found.map_err(|_| Problem::new(format!("The certificate in {from} is damaged"), "Copy the whole file again"))?;
    if found.is_empty() {
        let cure = "It must have a part that begins with -----BEGIN CERTIFICATE-----";
        return Err(Problem::new(format!("There is no certificate in {from}"), cure));
    }
    Ok(found)
}

/// So many megabytes are more than enough for certificates and for a key.
const MEGABYTES: u64 = 4;
/// The lists of revoked certificates of a large authority have tens of megabytes.
const MEGABYTES_OF_LISTS: u64 = 256;

fn read(path: &Path, megabytes: u64) -> Result<Vec<u8>, Problem> {
    plain::read(path, megabytes).map_err(|error| {
        let (cause, cure) = match error.kind() {
            io::ErrorKind::NotFound => ("does not exist".into(), "Correct the path or put the file there"),
            io::ErrorKind::PermissionDenied => ("may not be read".into(), "Give the user that starts the server the right to read it"),
            io::ErrorKind::InvalidInput => (format!("cannot be read: {error}"), "Put the file itself there, and no folder, pipe or device"),
            io::ErrorKind::FileTooLarge => (format!("cannot be read: {error}"), "Check that it is the right file"),
            _ => (format!("cannot be read: {error}"), "Check the path and the disk"),
        };
        Problem::new(format!("The file {} {cause}", path.display()), cure)
    })
}

/// The end of the validity, read straight from the DER of a certificate.
pub(crate) fn expiry(certificate: &[u8]) -> Option<u64> {
    let (_, certificate, _) = element(certificate)?;
    let (_, mut fields, _) = element(certificate)?;
    // An optional version, then serial number, algorithm and issuer come before the validity.
    if fields.first() == Some(&0xa0) {
        fields = element(fields)?.2;
    }
    for _ in 0..3 {
        fields = element(fields)?.2;
    }
    let (_, validity, _) = element(fields)?;
    let (_, _, end) = element(validity)?;
    time(end)
}

/// What a list of revoked certificates says about itself.
struct About<'a> {
    issuer: &'a [u8],
    /// Its beginning and its end. A list may leave out the end.
    time: Option<(u64, u64)>,
}

/// None if this is no such list.
fn about(list: &[u8]) -> Option<About<'_>> {
    let (_, list, _) = element(list)?;
    let (_, mut fields, _) = element(list)?;
    // An optional version, then the algorithm, the authority and the beginning come before the end.
    if fields.first() == Some(&0x02) {
        fields = element(fields)?.2;
    }
    let (0x30, _, fields) = element(fields)? else { return None };
    let (0x30, issuer, fields) = element(fields)? else { return None };
    let (0x17 | 0x18, _, end) = element(fields)? else { return None };
    Some(About { issuer, time: time(fields).zip(time(end)) })
}

/// A time in DER, in seconds since 1970.
fn time(bytes: &[u8]) -> Option<u64> {
    let (tag @ (0x17 | 0x18), end, _) = element(bytes)? else { return None };
    let end = std::str::from_utf8(end).ok()?;
    // The short form of a time has two digits for the year, and 50 stands for 1950.
    let digits = if tag == 0x17 { 2 } else { 4 };
    let year: i64 = end.get(..digits)?.parse().ok()?;
    let year = if tag != 0x17 { year } else { year + if year < 50 { 2000 } else { 1900 } };
    let part = |index: usize| end.get(digits + index * 2..digits + index * 2 + 2)?.parse::<i64>().ok();
    let seconds = days(year, part(0)?, part(1)?) * 86_400 + part(2)? * 3_600 + part(3)? * 60 + part(4)?;
    u64::try_from(seconds).ok()
}

/// Tag, content and what follows of the first DER element.
pub(crate) fn element(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let (digits, rest) = rest.split_at_checked((first & 0x7f) as usize).filter(|(digits, _)| digits.len() <= 4)?;
        (digits.iter().fold(0, |length, &digit| length << 8 | digit as usize), rest)
    };
    let (content, rest) = rest.split_at_checked(length)?;
    Some((tag, content, rest))
}

/// Days from 1970 to a date. The year is counted from March, so that the leap day is its last one.
fn days(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    year * 365 + year.div_euclid(4) - year.div_euclid(100) + year.div_euclid(400) + of_year - 719_468
}
