//! What logs and applications want to know about the certificate of a visitor, written the way openssl writes it.
use crate::certificate::{element, expiry};
use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use std::fmt::Write;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identity {
    /// Such as `CN=visitor,O=Example Ltd`, the nearest name first.
    pub subject: String,
    pub issuer: String,
    /// In hexadecimal digits, as is the fingerprint.
    pub serial: String,
    pub fingerprint: String,
    /// The last second in which it is valid, counted from 1970.
    pub until: Option<u64>,
}

/// The short names of what a name can consist of, by the bytes of their number.
const KINDS: [(&[u8], &str); 16] = [
    (&[85, 4, 3], "CN"),
    (&[85, 4, 4], "SN"),
    (&[85, 4, 5], "serialNumber"),
    (&[85, 4, 6], "C"),
    (&[85, 4, 7], "L"),
    (&[85, 4, 8], "ST"),
    (&[85, 4, 9], "street"),
    (&[85, 4, 10], "O"),
    (&[85, 4, 11], "OU"),
    (&[85, 4, 12], "title"),
    (&[85, 4, 17], "postalCode"),
    (&[85, 4, 42], "GN"),
    (&[85, 4, 97], "organizationIdentifier"),
    (&[42, 134, 72, 134, 247, 13, 1, 9, 1], "emailAddress"),
    (&[9, 146, 38, 137, 147, 242, 44, 100, 1, 1], "UID"),
    (&[9, 146, 38, 137, 147, 242, 44, 100, 1, 25], "DC"),
];

impl Identity {
    /// Reads a certificate in DER.
    pub fn of(certificate: &[u8]) -> Option<Self> {
        let (_, fields, _) = element(certificate)?;
        let (_, mut fields, _) = element(fields)?;
        if fields.first() == Some(&0xa0) {
            fields = element(fields)?.2;
        }
        let (_, serial, fields) = element(fields)?;
        let (_, _, fields) = element(fields)?;
        let (_, issuer, fields) = element(fields)?;
        let (_, _, fields) = element(fields)?;
        let (_, subject, _) = element(fields)?;
        // A zero in front only says that the number is not negative.
        let serial = if serial.len() > 1 && serial[0] == 0 { &serial[1..] } else { serial };
        let digits = |bytes: &[u8]| bytes.iter().fold(String::new(), |all, byte| all + &format!("{byte:02x}"));
        Some(Self {
            subject: name(subject)?,
            issuer: name(issuer)?,
            serial: digits(serial).to_ascii_uppercase(),
            fingerprint: digits(digest(&SHA1_FOR_LEGACY_USE_ONLY, certificate).as_ref()),
            until: expiry(certificate),
        })
    }
}

/// A name after RFC 2253: the last part comes first.
fn name(mut parts: &[u8]) -> Option<String> {
    let mut all = Vec::new();
    while !parts.is_empty() {
        let (_, mut part, rest) = element(parts)?;
        parts = rest;
        let mut text = String::new();
        while !part.is_empty() {
            let (_, pair, rest) = element(part)?;
            part = rest;
            let (_, kind, value) = element(pair)?;
            let (tag, value, _) = element(value)?;
            if !text.is_empty() {
                text.push('+');
            }
            match KINDS.iter().find(|(number, _)| *number == kind) {
                Some((_, known)) => text.push_str(known),
                None => number(kind, &mut text),
            }
            text.push('=');
            escape(&characters(tag, value), &mut text);
        }
        all.push(text);
    }
    all.reverse();
    Some(all.join(","))
}

/// The number of a kind that has no short name, such as `1.2.3`.
fn number(kind: &[u8], out: &mut String) {
    let mut value = 0_u64;
    let mut is_first = true;
    for byte in kind {
        value = value << 7 | u64::from(byte & 0x7f);
        if byte & 0x80 != 0 {
            continue;
        }
        let _ = if is_first {
            let top = (value / 40).min(2);
            write!(out, "{top}.{}", value - top * 40)
        } else {
            write!(out, ".{value}")
        };
        (value, is_first) = (0, false);
    }
}

/// The text as UTF-8, whatever it was written in.
fn characters(tag: u8, value: &[u8]) -> Vec<u8> {
    let wide = |units: Vec<u32>| units.into_iter().map(|unit| char::from_u32(unit).unwrap_or('?')).collect::<String>().into_bytes();
    match tag {
        // Two bytes, or four, for each character.
        0x1e => wide(value.chunks_exact(2).map(|pair| u32::from(pair[0]) << 8 | u32::from(pair[1])).collect()),
        0x1c => wide(value.chunks_exact(4).map(|four| four.iter().fold(0, |all, &byte| all << 8 | u32::from(byte))).collect()),
        0x14 => value.iter().map(|&byte| char::from(byte)).collect::<String>().into_bytes(),
        _ => value.to_vec(),
    }
}

fn escape(value: &[u8], out: &mut String) {
    for (place, &byte) in value.iter().enumerate() {
        let is_edge = place == 0 || place + 1 == value.len();
        match byte {
            b',' | b'+' | b'"' | b'\\' | b'<' | b'>' | b';' => out.extend(['\\', char::from(byte)]),
            b' ' if is_edge => out.push_str("\\ "),
            b'#' if place == 0 => out.push_str("\\#"),
            0..0x20 | 0x7f.. => _ = write!(out, "\\{byte:02X}"),
            _ => out.push(char::from(byte)),
        }
    }
}
