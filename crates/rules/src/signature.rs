//! Checks the signature of a file: OpenPGP (RFC 9580) in version 4, with RSA and SHA-256 or SHA-512, as GnuPG writes it.
use crate::key;
use aws_lc_rs::{
    digest::{SHA1_FOR_LEGACY_USE_ONLY, digest},
    signature::{RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA512, RsaPublicKeyComponents},
};
use certificates::from_base64;

const EXPONENT: &[u8] = &[1, 0, 1];

/// An RSA key with the usual exponent, 65537.
pub struct Key {
    modulus: Vec<u8>,
    fingerprint: Vec<u8>,
}

impl Key {
    /// The key of the OWASP Core Rule Set.
    pub fn of_the_project() -> Self {
        Self::new(key::MADE, key::MODULUS)
    }

    /// `made` is the second in which the key was made. The modulus has no zeros in front.
    pub fn new(made: u32, modulus: &[u8]) -> Self {
        let mut packet = vec![4];
        packet.extend(made.to_be_bytes());
        packet.push(1);
        for number in [modulus, EXPONENT] {
            let unused = number.first().map_or(0, |first| first.leading_zeros() as usize);
            packet.extend(((number.len() * 8 - unused) as u16).to_be_bytes());
            packet.extend(number);
        }
        let whole = [&[0x99][..], &(packet.len() as u16).to_be_bytes(), &packet].concat();
        Self { modulus: modulus.to_vec(), fingerprint: digest(&SHA1_FOR_LEGACY_USE_ONLY, &whole).as_ref().to_vec() }
    }

    pub fn fingerprint(&self) -> &[u8] {
        &self.fingerprint
    }

    /// Whether this key has signed the file, and whether the signature is still good in this second.
    pub fn check(&self, file: &[u8], armour: &str, now: u64) -> Result<(), String> {
        let packet = unwrap(armour).unwrap_or_default();
        let signature = read(&packet);
        let signature = signature.ok_or("The signature cannot be read. It has to be one of OpenPGP, with RSA and SHA-256 or SHA-512.")?;
        match signature.kind {
            0 => {}
            0x20 | 0x28 | 0x30 => return Err("The signature is withdrawn.".to_owned()),
            _ => return Err("The signature is not one of a file.".to_owned()),
        }
        if let Some(issuer) = signature.issuer.filter(|issuer| *issuer != self.fingerprint) {
            let issuer: String = issuer.iter().map(|byte| format!("{byte:02X}")).collect();
            return Err(format!("The file is signed with another key: {issuer}."));
        }
        let length = (signature.signed.len() as u32).to_be_bytes();
        let message = [file, signature.signed, &[4, 0xff], &length].concat();
        // The packet leaves out the zeros in front of the number.
        let mut value = vec![0; self.modulus.len().saturating_sub(signature.value.len())];
        value.extend(signature.value);
        let method = if signature.is_long { &RSA_PKCS1_2048_8192_SHA512 } else { &RSA_PKCS1_2048_8192_SHA256 };
        let is_right = RsaPublicKeyComponents { n: &self.modulus[..], e: EXPONENT }.verify(method, &message, &value);
        is_right.map_err(|_| "The signature does not fit the file, which was changed after it was signed.")?;
        if signature.ends.is_some_and(|ends| ends <= now) {
            return Err("The signature has expired.".to_owned());
        }
        Ok(())
    }
}

struct Signature<'a> {
    kind: u8,
    /// SHA-512 instead of SHA-256.
    is_long: bool,
    /// The part of the packet that is signed together with the file.
    signed: &'a [u8],
    issuer: Option<&'a [u8]>,
    ends: Option<u64>,
    value: &'a [u8],
}

/// The bytes in the text form. Above its empty line stand remarks, and the line with `=` has a sum that the signature makes needless.
fn unwrap(armour: &str) -> Option<Vec<u8>> {
    let (_, inner) = armour.split_once("-----BEGIN PGP SIGNATURE-----")?;
    let (inner, _) = inner.split_once("-----END PGP SIGNATURE-----")?;
    let lines = inner.lines().map(str::trim).skip(1).skip_while(|line| !line.is_empty());
    from_base64(&lines.filter(|line| !line.starts_with('=')).collect::<String>())
}

/// Reads the packet of one signature.
fn read(mut packet: &[u8]) -> Option<Signature<'_>> {
    let size = match number(&mut packet, 1)? {
        0x88 => number(&mut packet, 1)?,
        0x89 => number(&mut packet, 2)?,
        0xc2 => length(&mut packet)?,
        _ => return None,
    };
    let mut rest = Some(packet).filter(|packet| packet.len() == size)?;
    let &[4, kind, 1, hash @ (8 | 10)] = rest.split_off(..4)? else { return None };
    let size = number(&mut rest, 2)?;
    let mut parts = rest.split_off(..size)?;
    let signed = &packet[..6 + size];
    // Nobody vouches for the parts that are not signed.
    let size = number(&mut rest, 2)?;
    rest.split_off(..size)?;
    let (mut made, mut lasts, mut issuer) = (None, 0, None);
    while !parts.is_empty() {
        let size = length(&mut parts)?;
        let mut part = parts.split_off(..size)?;
        let name = number(&mut part, 1)?;
        match name & 0x7f {
            2 => made = Some(number(&mut part, 4)?),
            3 => lasts = number(&mut part, 4)?,
            33 => issuer = part.strip_prefix(&[4]),
            // It says that whoever does not know this part has to refuse the signature.
            _ if name > 0x7f => return None,
            _ => {}
        }
    }
    let made = made?;
    // Two bytes of the hash, and how many bits the number has.
    rest.split_off(..4)?;
    Some(Signature { kind, is_long: hash == 10, signed, issuer, ends: (lasts > 0).then_some((made + lasts) as u64), value: rest })
}

fn number(from: &mut &[u8], size: usize) -> Option<usize> {
    Some(from.split_off(..size)?.iter().fold(0, |number, byte| number << 8 | usize::from(*byte)))
}

/// A length in one, two or five bytes.
fn length(from: &mut &[u8]) -> Option<usize> {
    match number(from, 1)? {
        255 => number(from, 4),
        first @ 192.. => Some(((first - 192) << 8) + number(from, 1)? + 192),
        first => Some(first),
    }
}
